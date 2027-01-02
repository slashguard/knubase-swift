import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Security)
import Security
#endif

/// KnuBase Offline-First Sync & SQLCipher SDK for iOS / macOS (Swift).
///
/// Designed for iOS field apps and ruggedized scanners syncing offline with KnuBase
/// (`POST /v1/sync/push` & `GET /v1/sync/pull`). Uses monotonic RFC 9562 UUIDv7
/// (`SecRandomCopyBytes`) matching PostgreSQL 18 `uuidv7()`, `natural_key` canonical merge,
/// and native `async/await` `URLSession` with zero third-party dependencies.
public enum KnuBaseSyncConstants {
    /// Maximum number of mutations sent per `POST /v1/sync/push` request.
    public static let maxSyncPushBatchSize = 200

    /// Default page size for `GET /v1/sync/pull`.
    public static let defaultSyncPullLimit = 100

    /// Maximum page size for `GET /v1/sync/pull`.
    public static let maxSyncPullLimit = 500

    /// Default FIFO cap on recorded conflict events in `InMemorySyncStore`.
    public static let defaultMaxConflicts = 200

    /// Default FIFO cap on settled mutation receipts in `InMemorySyncStore`.
    public static let defaultMaxAppliedHistory = 1000

    /// Maximum pull/snapshot pagination pages per sync cycle (loop-DoS guard).
    public static let maxSyncPaginationPages = 10_000

    static let maxPushResponseBytes = 8 * 1024 * 1024
    static let maxPullResponseBytes = 16 * 1024 * 1024
}

public enum KnuBaseSyncError: Error, LocalizedError, Equatable, Sendable {
    case invalidConfiguration(String)
    case invalidSQLCipherKey(String)
    case invalidSQLCipherPath(String)
    case sqlCipherVerificationFailed(String)
    case resyncRequired(minValidCursorXID: Int64)
    case apiError(statusCode: Int, message: String)
    case invalidResponse(String)

    public var errorDescription: String? {
        switch self {
        case .invalidConfiguration(let msg):
            return "knubase: invalid configuration: \(msg)"
        case .invalidSQLCipherKey(let msg):
            return "knubase: invalid SQLCipher key: \(msg)"
        case .invalidSQLCipherPath(let msg):
            return "knubase: invalid SQLCipher path: \(msg)"
        case .sqlCipherVerificationFailed(let msg):
            return "knubase: SQLCipher verification failed: \(msg)"
        case .resyncRequired(let minValid):
            return "knubase: resync_required (min_valid_cursor_xid=\(minValid))"
        case .apiError(let status, let msg):
            return "knubase: HTTP \(status): \(msg)"
        case .invalidResponse(let msg):
            return "knubase: invalid response: \(msg)"
        }
    }
}

private func hasControlChars(_ value: String) -> Bool {
    value.unicodeScalars.contains { $0 == "\r" || $0 == "\n" || $0 == "\u{0000}" }
}

private func validateSQLCipherFilePath(_ rawPath: String) throws -> String {
    guard !rawPath.isEmpty,
          !hasControlChars(rawPath),
          rawPath == rawPath.trimmingCharacters(in: .whitespacesAndNewlines) else {
        throw KnuBaseSyncError.invalidSQLCipherPath(rawPath)
    }
    return rawPath
}

private func canonicalSQLCipherPath(_ url: URL) -> String {
    let standardized = url.standardizedFileURL
    if FileManager.default.fileExists(atPath: standardized.path) {
        return standardized.resolvingSymlinksInPath().path
    }
    let parent = standardized.deletingLastPathComponent().resolvingSymlinksInPath()
    return parent.appendingPathComponent(standardized.lastPathComponent).path
}

private func isSafeTableName(_ table: String) -> Bool {
    guard !table.isEmpty, table.count <= 128 else { return false }
    let scalars = Array(table.unicodeScalars)
    guard let first = scalars.first else { return false }
    let isAlnum: (UnicodeScalar) -> Bool = { s in
        (s >= "a" && s <= "z") || (s >= "A" && s <= "Z") || (s >= "0" && s <= "9")
    }
    guard isAlnum(first) else { return false }
    return scalars.allSatisfy { s in
        isAlnum(s) || s == "." || s == "_" || s == ":" || s == "-"
    }
}

private func bytesToHex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
    let hexDigits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    for byte in bytes {
        out.append(hexDigits[Int(byte >> 4)])
        out.append(hexDigits[Int(byte & 0x0f)])
    }
    return String(decoding: out, as: UTF8.self)
}

private final class MonotonicUUIDv7Generator: @unchecked Sendable {
    static let shared = MonotonicUUIDv7Generator()

    private let lock = NSLock()
    private var lastMs: UInt64 = 0
    private var seq: UInt16 = 0

    func next() -> String {
        var rb = [UInt8](repeating: 0, count: 10)
        #if canImport(Security)
        let status = SecRandomCopyBytes(kSecRandomDefault, rb.count, &rb)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed with OSStatus \(status)")
        #else
        var rng = SystemRandomNumberGenerator()
        for i in 0..<rb.count {
            rb[i] = UInt8.random(in: 0...255, using: &rng)
        }
        #endif

        let rawNow = Date().timeIntervalSince1970 * 1000.0
        let nowMs: UInt64 = rawNow > 0 ? UInt64(rawNow) : 0

        lock.lock()
        if nowMs > lastMs {
            lastMs = nowMs
            // Seed 12-bit monotonic counter with 11 CSPRNG bits (MSB=0 guard bit per RFC 9562 §6.2).
            seq = (UInt16(rb[0] & 0x07) << 8) | UInt16(rb[1])
        } else {
            seq &+= 1
            if seq > 0x0fff {
                lastMs &+= 1
                seq = 0
            }
        }
        let ts = lastMs
        let currentSeq = seq
        lock.unlock()

        var u = [UInt8](repeating: 0, count: 16)
        // 48-bit big-endian Unix epoch milliseconds (bytes 0..5).
        u[0] = UInt8((ts >> 40) & 0xff)
        u[1] = UInt8((ts >> 32) & 0xff)
        u[2] = UInt8((ts >> 24) & 0xff)
        u[3] = UInt8((ts >> 16) & 0xff)
        u[4] = UInt8((ts >> 8) & 0xff)
        u[5] = UInt8(ts & 0xff)

        // Version 7 (0111) + 12-bit monotonic sub-ms sequence (rand_a, bytes 6..7).
        u[6] = UInt8((currentSeq >> 8) & 0x0f) | 0x70
        u[7] = UInt8(currentSeq & 0xff)

        // RFC 9562 variant 10xx + 62 bits of CSPRNG (rand_b, bytes 8..15).
        u[8] = (rb[2] & 0x3f) | 0x80
        for i in 0..<7 {
            u[9 + i] = rb[3 + i]
        }

        let hex = bytesToHex(u)
        let i0 = hex.startIndex
        let i8 = hex.index(i0, offsetBy: 8)
        let i12 = hex.index(i0, offsetBy: 12)
        let i16 = hex.index(i0, offsetBy: 16)
        let i20 = hex.index(i0, offsetBy: 20)
        return "\(hex[i0..<i8])-\(hex[i8..<i12])-\(hex[i12..<i16])-\(hex[i16..<i20])-\(hex[i20...])"
    }
}

/// Generates a thread-safe, strictly monotonic RFC 9562 Section 5.7 UUIDv7 string matching
/// PostgreSQL 18 `uuidv7()` semantics:
/// - 48-bit big-endian Unix epoch millisecond timestamp (`bytes[0..5]`)
/// - Version 7 (`0x70`) + 12-bit monotonic sub-ms counter (`rand_a`, `bytes[6..7]`),
///   incrementing the timestamp by +1ms if the counter wraps past 4095
/// - Variant `10` (`0x80`) + 62 bits of CSPRNG via `SecRandomCopyBytes`
///
/// Offline devices generate local UUIDv7 `recordId` values independently and send
/// `naturalKey` so KnuBase merges duplicates canonically via `merged_into_canonical`.
public func generateUUIDv7() -> String {
    MonotonicUUIDv7Generator.shared.next()
}

private func validateDEK32(_ raw32ByteKey: Data) throws -> String {
    guard raw32ByteKey.count == 32 else {
        throw KnuBaseSyncError.invalidSQLCipherKey(
            "SQLCipher DEK must be exactly 32 bytes (got \(raw32ByteKey.count))"
        )
    }
    var nonZero: UInt8 = 0
    for byte in raw32ByteKey {
        nonZero |= byte
    }
    guard nonZero != 0 else {
        throw KnuBaseSyncError.invalidSQLCipherKey("SQLCipher DEK must not be all zero bytes")
    }
    return bytesToHex(raw32ByteKey)
}

/// Validates a 32-byte (256-bit) raw DEK stored in iOS Keychain / Secure Enclave and emits
/// a zero-PBKDF2 SQLCipher raw-key PRAGMA:
/// `PRAGMA key = "x'<64-hex>'";`
public func sqlCipherKeyPragma(raw32ByteKey: Data) throws -> String {
    let hex = try validateDEK32(raw32ByteKey)
    return #"PRAGMA key = "x'\#(hex)'";"#
}

/// Returns the ordered SQLCipher AES-256 initialization pragmas for crash-safe WAL mode,
/// full durability, and foreign-key enforcement.
public func sqlCipherInitPragmas(raw32ByteKey: Data) throws -> [String] {
    [
        try sqlCipherKeyPragma(raw32ByteKey: raw32ByteKey),
        "PRAGMA cipher_compatibility = 4;",
        "PRAGMA journal_mode = WAL;",
        "PRAGMA synchronous = FULL;",
        "PRAGMA foreign_keys = ON;",
    ]
}

/// SQLite header metadata preserved across SQLCipher `sqlcipher_export` key rotation (L33).
public struct SQLCipherDatabaseMarkers: Equatable, Sendable {
    public var userVersion: Int32
    public var applicationId: Int32

    public init(userVersion: Int32, applicationId: Int32) {
        self.userVersion = userVersion
        self.applicationId = applicationId
    }
}

/// Minimal zero-dependency SQLCipher/SQLite connection adapter used by `rotateSQLCipherDatabase`
/// so callers can plug in GRDB, SQLCipher.swift, FMDB, or raw `libsqlite3`.
public protocol SQLCipherRotationConnection {
    func execute(_ sql: String) throws
    func queryInt32(_ sql: String) throws -> Int32
    func close() throws
}

/// Emits a power-loss-safe SQLCipher key rotation script using
/// `ATTACH DATABASE` + `sqlcipher_export('rekeyed')` + explicit `user_version` & `application_id`
/// preservation + `DETACH DATABASE` (L33), explicitly avoiding in-place `PRAGMA rekey`.
///
/// Both `userVersion` and `applicationId` are required so callers can never accidentally
/// reset SQLite header markers to `0/0`. For automatic marker extraction and verification,
/// use `sqlCipherCrashSafeRekeyStatements(source:newFilePath:newRaw32ByteKey:)` or
/// `rotateSQLCipherDatabase(...)`.
public func sqlCipherCrashSafeRekeyStatements(
    newFilePath: String,
    newRaw32ByteKey: Data,
    userVersion: Int32,
    applicationId: Int32
) throws -> [String] {
    let validatedPath = try validateSQLCipherFilePath(newFilePath)
    let hex = try validateDEK32(newRaw32ByteKey)
    let escapedPath = validatedPath.replacingOccurrences(of: "'", with: "''")
    return [
        #"ATTACH DATABASE '\#(escapedPath)' AS rekeyed KEY "x'\#(hex)'";"#,
        "SELECT sqlcipher_export('rekeyed');",
        "PRAGMA rekeyed.user_version = \(userVersion);",
        "PRAGMA rekeyed.application_id = \(applicationId);",
        "DETACH DATABASE rekeyed;",
    ]
}

/// Compile-time guard against the ambiguous 2-argument form, which lacked source DB markers
/// and silently reset `user_version` and `application_id` to `0/0` (L33).
@available(
    *,
    unavailable,
    message: "2-argument sqlCipherCrashSafeRekeyStatements omits source PRAGMA user_version and application_id, silently resetting both to 0. Pass explicit userVersion & applicationId, pass markers: SQLCipherDatabaseMarkers, pass source: SQLCipherRotationConnection, or use rotateSQLCipherDatabase(...)."
)
public func sqlCipherCrashSafeRekeyStatements(
    newFilePath: String,
    newRaw32ByteKey: Data
) throws -> [String] {
    fatalError("Unavailable: pass explicit markers, pass source connection, or use rotateSQLCipherDatabase")
}

/// Overload accepting a `SQLCipherDatabaseMarkers` pair.
public func sqlCipherCrashSafeRekeyStatements(
    newFilePath: String,
    newRaw32ByteKey: Data,
    markers: SQLCipherDatabaseMarkers
) throws -> [String] {
    try sqlCipherCrashSafeRekeyStatements(
        newFilePath: newFilePath,
        newRaw32ByteKey: newRaw32ByteKey,
        userVersion: markers.userVersion,
        applicationId: markers.applicationId
    )
}

/// Reads `PRAGMA user_version;` and `PRAGMA application_id;` directly from an open source
/// `SQLCipherRotationConnection` and emits the 5-statement crash-safe re-key script with
/// both header markers preserved (L33).
public func sqlCipherCrashSafeRekeyStatements(
    source: SQLCipherRotationConnection,
    newFilePath: String,
    newRaw32ByteKey: Data
) throws -> [String] {
    let markers = SQLCipherDatabaseMarkers(
        userVersion: try source.queryInt32("PRAGMA user_version;"),
        applicationId: try source.queryInt32("PRAGMA application_id;")
    )
    return try sqlCipherCrashSafeRekeyStatements(
        newFilePath: newFilePath,
        newRaw32ByteKey: newRaw32ByteKey,
        markers: markers
    )
}

/// Convenience wrapper returning the crash-safe `sqlcipher_export` re-key script joined by newlines.
public func sqlCipherCrashSafeRekeySQL(
    newFilePath: String,
    newRaw32ByteKey: Data,
    userVersion: Int32,
    applicationId: Int32
) throws -> String {
    try sqlCipherCrashSafeRekeyStatements(
        newFilePath: newFilePath,
        newRaw32ByteKey: newRaw32ByteKey,
        userVersion: userVersion,
        applicationId: applicationId
    ).joined(separator: "\n")
}

/// Compile-time guard against the ambiguous 2-argument SQL wrapper (L33).
@available(
    *,
    unavailable,
    message: "2-argument sqlCipherCrashSafeRekeySQL omits source PRAGMA user_version and application_id, silently resetting both to 0. Pass explicit userVersion & applicationId, pass markers: SQLCipherDatabaseMarkers, pass source: SQLCipherRotationConnection, or use rotateSQLCipherDatabase(...)."
)
public func sqlCipherCrashSafeRekeySQL(
    newFilePath: String,
    newRaw32ByteKey: Data
) throws -> String {
    fatalError("Unavailable: pass explicit markers, pass source connection, or use rotateSQLCipherDatabase")
}

/// Overload accepting a `SQLCipherDatabaseMarkers` pair and joining statements by newlines.
public func sqlCipherCrashSafeRekeySQL(
    newFilePath: String,
    newRaw32ByteKey: Data,
    markers: SQLCipherDatabaseMarkers
) throws -> String {
    try sqlCipherCrashSafeRekeyStatements(
        newFilePath: newFilePath,
        newRaw32ByteKey: newRaw32ByteKey,
        markers: markers
    ).joined(separator: "\n")
}

/// Reads `PRAGMA user_version;` and `PRAGMA application_id;` from `source` and returns the
/// newline-joined crash-safe re-key script with both header markers preserved (L33).
public func sqlCipherCrashSafeRekeySQL(
    source: SQLCipherRotationConnection,
    newFilePath: String,
    newRaw32ByteKey: Data
) throws -> String {
    try sqlCipherCrashSafeRekeyStatements(
        source: source,
        newFilePath: newFilePath,
        newRaw32ByteKey: newRaw32ByteKey
    ).joined(separator: "\n")
}

/// Verifies that a staged SQLCipher database preserved both `user_version` and `application_id`
/// header markers before promotion (L33). Fails closed on any mismatch.
public func sqlCipherVerifyStagedMarkers(
    expected: SQLCipherDatabaseMarkers,
    actual: SQLCipherDatabaseMarkers
) throws {
    guard actual.userVersion == expected.userVersion, actual.applicationId == expected.applicationId else {
        throw KnuBaseSyncError.sqlCipherVerificationFailed(
            "expected user_version=\(expected.userVersion), application_id=\(expected.applicationId); "
            + "got user_version=\(actual.userVersion), application_id=\(actual.applicationId)"
        )
    }
}

/// Executes a full crash-safe SQLCipher key rotation (L33):
/// 1. Opens `liveURL` via `openSource`, reads `PRAGMA user_version;` and `PRAGMA application_id;`.
/// 2. Runs `ATTACH DATABASE`, `sqlcipher_export('rekeyed')`, `PRAGMA rekeyed.user_version = ...`,
///    `PRAGMA rekeyed.application_id = ...`, and `DETACH DATABASE rekeyed;`, then closes source.
/// 3. Reopens `stagingURL` with `newRaw32ByteKey` via `openStagedForVerification` and verifies
///    BOTH `user_version` and `application_id` match before closing staged.
/// 4. Fails closed without modifying `liveURL` if verification fails; otherwise promotes
///    `stagingURL` into `liveURL` via `atomicSwapSQLiteDatabase`.
@discardableResult
public func rotateSQLCipherDatabase(
    liveURL: URL,
    stagingURL: URL,
    newRaw32ByteKey: Data,
    openSource: (URL) throws -> SQLCipherRotationConnection,
    openStagedForVerification: (URL, Data) throws -> SQLCipherRotationConnection
) throws -> SQLCipherDatabaseMarkers {
    _ = try validateDEK32(newRaw32ByteKey)
    let livePath = try validateSQLCipherFilePath(liveURL.path)
    let stagingPath = try validateSQLCipherFilePath(stagingURL.path)
    guard livePath != stagingPath,
          canonicalSQLCipherPath(liveURL) != canonicalSQLCipherPath(stagingURL) else {
        throw KnuBaseSyncError.invalidSQLCipherPath(
            "stagingURL must not resolve to the same path as liveURL: \(stagingPath)"
        )
    }

    let expected: SQLCipherDatabaseMarkers = try {
        let src = try openSource(liveURL)
        do {
            let userVersion = try src.queryInt32("PRAGMA user_version;")
            let applicationId = try src.queryInt32("PRAGMA application_id;")
            let markers = SQLCipherDatabaseMarkers(
                userVersion: userVersion,
                applicationId: applicationId
            )
            let statements = try sqlCipherCrashSafeRekeyStatements(
                newFilePath: stagingPath,
                newRaw32ByteKey: newRaw32ByteKey,
                markers: markers
            )
            for stmt in statements {
                try src.execute(stmt)
            }
            try src.close()
            return markers
        } catch {
            try? src.close()
            throw error
        }
    }()

    let actual: SQLCipherDatabaseMarkers = try {
        let staged = try openStagedForVerification(stagingURL, newRaw32ByteKey)
        do {
            let stagedUserVersion = try staged.queryInt32("PRAGMA user_version;")
            let stagedApplicationId = try staged.queryInt32("PRAGMA application_id;")
            try staged.close()
            return SQLCipherDatabaseMarkers(
                userVersion: stagedUserVersion,
                applicationId: stagedApplicationId
            )
        } catch {
            try? staged.close()
            throw error
        }
    }()

    try sqlCipherVerifyStagedMarkers(expected: expected, actual: actual)
    try atomicSwapSQLiteDatabase(stagingURL: stagingURL, liveURL: liveURL)
    return expected
}

/// Atomically swaps a freshly built or re-keyed SQLCipher staging database into `liveURL`.
///
/// Callers MUST close all SQLite connections to both files before invoking this helper.
/// Removes stale `-wal` and `-shm` sidecar files ONLY after replacement succeeds so a failed
/// swap never corrupts or removes sidecars of the live database.
public func atomicSwapSQLiteDatabase(stagingURL: URL, liveURL: URL) throws {
    let fm = FileManager.default
    let canonicalStaging = canonicalSQLCipherPath(stagingURL)
    let canonicalLive = canonicalSQLCipherPath(liveURL)
    guard canonicalStaging != canonicalLive else {
        throw KnuBaseSyncError.invalidSQLCipherPath("Staging and live SQLite paths must differ: \(canonicalLive)")
    }
    guard fm.fileExists(atPath: stagingURL.path) else {
        throw KnuBaseSyncError.invalidSQLCipherPath("Staging file does not exist: \(stagingURL.path)")
    }
    let parentDir = liveURL.deletingLastPathComponent()
    try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)

    if fm.fileExists(atPath: liveURL.path) {
        _ = try fm.replaceItemAt(liveURL, withItemAt: stagingURL)
    } else {
        try fm.moveItem(at: stagingURL, to: liveURL)
    }

    let walURL = URL(fileURLWithPath: liveURL.path + "-wal")
    let shmURL = URL(fileURLWithPath: liveURL.path + "-shm")
    try? fm.removeItem(at: walURL)
    try? fm.removeItem(at: shmURL)
}

/// Type-safe JSON value for arbitrary sync payloads without third-party dependencies.
public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let i = try? container.decode(Int64.self) {
            self = .int(i)
        } else if let d = try? container.decode(Double.self) {
            self = .double(d)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null: try container.encodeNil()
        case .bool(let b): try container.encode(b)
        case .int(let i): try container.encode(i)
        case .double(let d): try container.encode(d)
        case .string(let s): try container.encode(s)
        case .array(let arr): try container.encode(arr)
        case .object(let obj): try container.encode(obj)
        }
    }
}

public struct SyncMutation: Codable, Equatable, Sendable {
    public var mutationId: String
    public var table: String
    public var recordId: String
    public var naturalKey: String?
    public var op: String
    public var recordStatus: String?
    public var observedAt: String
    public var eventMonoMs: Int64
    public var deviceSeq: Int64
    public var payload: [String: JSONValue]

    enum CodingKeys: String, CodingKey {
        case mutationId = "mutation_id"
        case table
        case recordId = "record_id"
        case naturalKey = "natural_key"
        case op
        case recordStatus = "record_status"
        case observedAt = "observed_at"
        case eventMonoMs = "event_mono_ms"
        case deviceSeq = "device_seq"
        case payload
    }

    public init(
        mutationId: String,
        table: String,
        recordId: String,
        naturalKey: String? = nil,
        op: String,
        recordStatus: String? = nil,
        observedAt: String = "",
        eventMonoMs: Int64 = 0,
        deviceSeq: Int64 = 0,
        payload: [String: JSONValue] = [:]
    ) {
        self.mutationId = mutationId
        self.table = table
        self.recordId = recordId
        self.naturalKey = naturalKey
        self.op = op
        self.recordStatus = recordStatus
        self.observedAt = observedAt
        self.eventMonoMs = eventMonoMs
        self.deviceSeq = deviceSeq
        self.payload = payload
    }
}

public struct SyncPushRequest: Codable, Equatable, Sendable {
    public var deviceId: String
    public var deviceBootId: String
    public var deviceNow: String
    public var deviceMonoMs: Int64
    public var sameBoot: Bool
    public var mutations: [SyncMutation]

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case deviceBootId = "device_boot_id"
        case deviceNow = "device_now"
        case deviceMonoMs = "device_mono_ms"
        case sameBoot = "same_boot"
        case mutations
    }

    public init(
        deviceId: String,
        deviceBootId: String,
        deviceNow: String,
        deviceMonoMs: Int64,
        sameBoot: Bool,
        mutations: [SyncMutation]
    ) {
        self.deviceId = deviceId
        self.deviceBootId = deviceBootId
        self.deviceNow = deviceNow
        self.deviceMonoMs = deviceMonoMs
        self.sameBoot = sameBoot
        self.mutations = mutations
    }
}

/// Reports whether a `POST /v1/sync/push` status is in the explicit exact-match acceptance
/// allowlist (`"applied"`, `"already_applied"`, `"merged_into_canonical"`).
public func isAcceptedSyncStatus(_ status: String) -> Bool {
    status == "applied" ||
        status == "already_applied" ||
        status == "merged_into_canonical"
}

/// Reports whether a `POST /v1/sync/push` status represents a terminal server-side rejection
/// or conflict (`rejected_constraint`, `rejected_unique_conflict`, `rejected_server_authoritative`,
/// `rejected_deleted`, `stale_event_rejected`, `conflict`).
/// Fail-closed: any status outside `isAcceptedSyncStatus` is treated as rejected.
public func isRejectedSyncStatus(_ status: String) -> Bool {
    if status == "rejected_constraint" || status == "rejected_unique_conflict" {
        return true
    }
    return !isAcceptedSyncStatus(status)
}

private func isDeletedRejectionStatus(_ status: String) -> Bool {
    status.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "rejected_deleted"
}

public struct SyncPushResult: Codable, Equatable, Sendable {
    public var mutationId: String
    public var status: String
    public var canonicalId: String?
    public var revisionId: Int64?
    public var clockSkewCorrected: Bool?
    public var conflictId: String?
    public var errorCode: String?
    public var winningPayload: [String: JSONValue]?
    public var serverPayload: [String: JSONValue]?
    public var detail: String?

    enum CodingKeys: String, CodingKey {
        case mutationId = "mutation_id"
        case status
        case canonicalId = "canonical_id"
        case revisionId = "revision_id"
        case clockSkewCorrected = "clock_skew_corrected"
        case conflictId = "conflict_id"
        case errorCode = "error_code"
        case winningPayload = "winning_payload"
        case serverPayload = "server_payload"
        case detail
    }

    public init(
        mutationId: String,
        status: String,
        canonicalId: String? = nil,
        revisionId: Int64? = nil,
        clockSkewCorrected: Bool? = nil,
        conflictId: String? = nil,
        errorCode: String? = nil,
        winningPayload: [String: JSONValue]? = nil,
        serverPayload: [String: JSONValue]? = nil,
        detail: String? = nil
    ) {
        self.mutationId = mutationId
        self.status = status
        self.canonicalId = canonicalId
        self.revisionId = revisionId
        self.clockSkewCorrected = clockSkewCorrected
        self.conflictId = conflictId
        self.errorCode = errorCode
        self.winningPayload = winningPayload
        self.serverPayload = serverPayload
        self.detail = detail
    }
}

/// Actionable conflict event recorded when a queued local mutation is rejected by the server (L37).
public struct SyncConflictEvent: Equatable, Sendable {
    public var mutation: SyncMutation
    public var result: SyncPushResult
    public var resolution: String // "reverted", "server_payload", "deleted", or "unreverted"
    public var previousRecord: LocalRecord?
    public var currentRecord: LocalRecord?

    public init(
        mutation: SyncMutation,
        result: SyncPushResult,
        resolution: String,
        previousRecord: LocalRecord? = nil,
        currentRecord: LocalRecord? = nil
    ) {
        self.mutation = mutation
        self.result = result
        self.resolution = resolution
        self.previousRecord = previousRecord
        self.currentRecord = currentRecord
    }
}

public struct SyncPushResponse: Codable, Equatable, Sendable {
    public var results: [SyncPushResult]
    public var serverNow: String

    enum CodingKeys: String, CodingKey {
        case results
        case serverNow = "server_now"
    }

    public init(results: [SyncPushResult], serverNow: String) {
        self.results = results
        self.serverNow = serverNow
    }
}

public struct SyncChange: Codable, Equatable, Sendable {
    public var revisionId: Int64
    public var txId: Int64
    public var tableName: String
    public var recordId: String
    public var naturalKey: String?
    public var op: String
    public var recordStatus: String
    public var observedAt: String?
    public var effectiveObservedAt: String?
    public var clockSkewCorrected: Bool?
    public var sourceDeviceId: String?
    public var deviceSeq: Int64?
    public var payload: [String: JSONValue]
    public var createdAt: String?

    enum CodingKeys: String, CodingKey {
        case revisionId = "revision_id"
        case txId = "tx_id"
        case tableName = "table_name"
        case recordId = "record_id"
        case naturalKey = "natural_key"
        case op
        case recordStatus = "record_status"
        case observedAt = "observed_at"
        case effectiveObservedAt = "effective_observed_at"
        case clockSkewCorrected = "clock_skew_corrected"
        case sourceDeviceId = "source_device_id"
        case deviceSeq = "device_seq"
        case payload
        case createdAt = "created_at"
    }

    public init(
        revisionId: Int64,
        txId: Int64,
        tableName: String,
        recordId: String,
        naturalKey: String? = nil,
        op: String,
        recordStatus: String,
        observedAt: String? = nil,
        effectiveObservedAt: String? = nil,
        clockSkewCorrected: Bool? = nil,
        sourceDeviceId: String? = nil,
        deviceSeq: Int64? = nil,
        payload: [String: JSONValue] = [:],
        createdAt: String? = nil
    ) {
        self.revisionId = revisionId
        self.txId = txId
        self.tableName = tableName
        self.recordId = recordId
        self.naturalKey = naturalKey
        self.op = op
        self.recordStatus = recordStatus
        self.observedAt = observedAt
        self.effectiveObservedAt = effectiveObservedAt
        self.clockSkewCorrected = clockSkewCorrected
        self.sourceDeviceId = sourceDeviceId
        self.deviceSeq = deviceSeq
        self.payload = payload
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.revisionId = try c.decode(Int64.self, forKey: .revisionId)
        self.txId = try c.decode(Int64.self, forKey: .txId)
        self.tableName = try c.decode(String.self, forKey: .tableName)
        self.recordId = try c.decode(String.self, forKey: .recordId)
        self.naturalKey = try c.decodeIfPresent(String.self, forKey: .naturalKey)
        let decodedOp = try c.decode(String.self, forKey: .op)
        self.op = decodedOp
        self.recordStatus = try c.decodeIfPresent(String.self, forKey: .recordStatus)
            ?? (decodedOp == "delete" ? "deleted" : "active")
        self.observedAt = try c.decodeIfPresent(String.self, forKey: .observedAt)
        self.effectiveObservedAt = try c.decodeIfPresent(String.self, forKey: .effectiveObservedAt)
        self.clockSkewCorrected = try c.decodeIfPresent(Bool.self, forKey: .clockSkewCorrected)
        self.sourceDeviceId = try c.decodeIfPresent(String.self, forKey: .sourceDeviceId)
        self.deviceSeq = try c.decodeIfPresent(Int64.self, forKey: .deviceSeq)
        self.payload = try c.decodeIfPresent([String: JSONValue].self, forKey: .payload) ?? [:]
        self.createdAt = try c.decodeIfPresent(String.self, forKey: .createdAt)
    }
}

public struct SyncCursor: Codable, Equatable, Sendable {
    public var cursorXID: Int64
    public var cursorRev: Int64
    /// Signed opaque tenant-bound cursor token returned by KnuBase (`GET /v1/sync/pull` or `GET /v1/sync/snapshot`).
    public var cursor: String?

    enum CodingKeys: String, CodingKey {
        case cursorXID = "cursor_xid"
        case cursorRev = "cursor_rev"
        case cursor
    }

    public init(cursorXID: Int64 = 0, cursorRev: Int64 = 0, cursor: String? = nil) {
        self.cursorXID = cursorXID
        self.cursorRev = cursorRev
        let trimmed = cursor?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.cursor = (trimmed?.isEmpty == false) ? trimmed : nil
    }
}

public struct SyncPullOptions: Equatable, Sendable {
    public var cursorXID: Int64
    public var cursorRev: Int64
    /// Signed opaque tenant-bound cursor token returned by a previous pull or snapshot bootstrap.
    public var cursor: String?
    public var table: String?
    public var limit: Int

    public init(
        cursorXID: Int64 = 0,
        cursorRev: Int64 = 0,
        cursor: String? = nil,
        table: String? = nil,
        limit: Int = KnuBaseSyncConstants.defaultSyncPullLimit
    ) {
        self.cursorXID = cursorXID
        self.cursorRev = cursorRev
        let trimmed = cursor?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.cursor = (trimmed?.isEmpty == false) ? trimmed : nil
        self.table = table
        self.limit = limit
    }
}

public struct SyncPullResponse: Codable, Equatable, Sendable {
    public var changes: [SyncChange]
    /// Signed opaque tenant-bound cursor token for the next incremental pull.
    public var cursor: String?
    public var nextCursorXID: Int64
    public var nextCursorRev: Int64
    public var safeXMin: Int64
    public var hasMore: Bool

    enum CodingKeys: String, CodingKey {
        case changes
        case cursor
        case nextCursorXID = "next_cursor_xid"
        case nextCursorRev = "next_cursor_rev"
        case safeXMin = "safe_xmin"
        case hasMore = "has_more"
    }

    public init(
        changes: [SyncChange],
        cursor: String? = nil,
        nextCursorXID: Int64,
        nextCursorRev: Int64,
        safeXMin: Int64,
        hasMore: Bool
    ) {
        self.changes = changes
        self.cursor = cursor
        self.nextCursorXID = nextCursorXID
        self.nextCursorRev = nextCursorRev
        self.safeXMin = safeXMin
        self.hasMore = hasMore
    }
}

public struct SyncSnapshotRow: Codable, Equatable, Sendable {
    public var tableName: String
    public var recordId: String
    public var naturalKey: String?
    public var recordStatus: String
    public var revisionId: Int64
    public var txId: Int64
    public var effectiveObservedAt: String?
    public var sourceDeviceId: String?
    public var deviceSeq: Int64?
    public var payload: [String: JSONValue]
    public var createdAt: String?

    enum CodingKeys: String, CodingKey {
        case tableName = "table_name"
        case recordId = "record_id"
        case naturalKey = "natural_key"
        case recordStatus = "record_status"
        case revisionId = "revision_id"
        case txId = "tx_id"
        case effectiveObservedAt = "effective_observed_at"
        case sourceDeviceId = "source_device_id"
        case deviceSeq = "device_seq"
        case payload
        case createdAt = "created_at"
    }

    public init(
        tableName: String,
        recordId: String,
        naturalKey: String? = nil,
        recordStatus: String = "active",
        revisionId: Int64 = 0,
        txId: Int64 = 0,
        effectiveObservedAt: String? = nil,
        sourceDeviceId: String? = nil,
        deviceSeq: Int64? = nil,
        payload: [String: JSONValue] = [:],
        createdAt: String? = nil
    ) {
        self.tableName = tableName
        self.recordId = recordId
        self.naturalKey = naturalKey
        self.recordStatus = recordStatus
        self.revisionId = revisionId
        self.txId = txId
        self.effectiveObservedAt = effectiveObservedAt
        self.sourceDeviceId = sourceDeviceId
        self.deviceSeq = deviceSeq
        self.payload = payload
        self.createdAt = createdAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tableName = try c.decode(String.self, forKey: .tableName)
        self.recordId = try c.decode(String.self, forKey: .recordId)
        self.naturalKey = try c.decodeIfPresent(String.self, forKey: .naturalKey)
        self.recordStatus = try c.decodeIfPresent(String.self, forKey: .recordStatus) ?? "active"
        self.revisionId = try c.decodeIfPresent(Int64.self, forKey: .revisionId) ?? 0
        self.txId = try c.decodeIfPresent(Int64.self, forKey: .txId) ?? 0
        self.effectiveObservedAt = try c.decodeIfPresent(String.self, forKey: .effectiveObservedAt)
        self.sourceDeviceId = try c.decodeIfPresent(String.self, forKey: .sourceDeviceId)
        self.deviceSeq = try c.decodeIfPresent(Int64.self, forKey: .deviceSeq)
        self.payload = try c.decodeIfPresent([String: JSONValue].self, forKey: .payload) ?? [:]
        self.createdAt = try c.decodeIfPresent(String.self, forKey: .createdAt)
    }
}

public struct SyncSnapshotWatermark: Codable, Equatable, Sendable {
    public var cursorXID: Int64
    public var cursorRev: Int64
    public var safeXMin: Int64

    enum CodingKeys: String, CodingKey {
        case cursorXID = "cursor_xid"
        case cursorRev = "cursor_rev"
        case safeXMin = "safe_xmin"
    }

    public init(cursorXID: Int64, cursorRev: Int64, safeXMin: Int64) {
        self.cursorXID = cursorXID
        self.cursorRev = cursorRev
        self.safeXMin = safeXMin
    }
}

public struct SyncSnapshotResponse: Codable, Equatable, Sendable {
    public var tables: [String]
    public var rows: [SyncSnapshotRow]
    public var cursor: String
    public var watermark: SyncSnapshotWatermark
    public var hasMore: Bool
    public var nextCursor: String?
    public var serverNow: String

    enum CodingKeys: String, CodingKey {
        case tables
        case rows
        case cursor
        case watermark
        case hasMore = "has_more"
        case nextCursor = "next_cursor"
        case serverNow = "server_now"
    }

    public init(
        tables: [String],
        rows: [SyncSnapshotRow],
        cursor: String,
        watermark: SyncSnapshotWatermark,
        hasMore: Bool,
        nextCursor: String? = nil,
        serverNow: String
    ) {
        self.tables = tables
        self.rows = rows
        self.cursor = cursor
        self.watermark = watermark
        self.hasMore = hasMore
        self.nextCursor = nextCursor
        self.serverNow = serverNow
    }
}

public struct SyncSnapshot: Equatable, Sendable {
    public var changes: [SyncChange]
    public var cursor: SyncCursor
    public var stagingDBURL: URL?
    public var liveDBURL: URL?

    public init(
        changes: [SyncChange],
        cursor: SyncCursor,
        stagingDBURL: URL? = nil,
        liveDBURL: URL? = nil
    ) {
        self.changes = changes
        self.cursor = cursor
        self.stagingDBURL = stagingDBURL
        self.liveDBURL = liveDBURL
    }
}

public struct SyncReport: Equatable, Sendable {
    public var pushed: Int = 0
    public var applied: Int = 0
    public var alreadyApplied: Int = 0
    public var merged: Int = 0
    public var rejected: Int = 0
    public var pulled: Int = 0
    public var resynced: Bool = false
    public var safeXMin: Int64 = 0
    public var cursor: SyncCursor = SyncCursor()

    public init(
        pushed: Int = 0,
        applied: Int = 0,
        alreadyApplied: Int = 0,
        merged: Int = 0,
        rejected: Int = 0,
        pulled: Int = 0,
        resynced: Bool = false,
        safeXMin: Int64 = 0,
        cursor: SyncCursor = SyncCursor()
    ) {
        self.pushed = pushed
        self.applied = applied
        self.alreadyApplied = alreadyApplied
        self.merged = merged
        self.rejected = rejected
        self.pulled = pulled
        self.resynced = resynced
        self.safeXMin = safeXMin
        self.cursor = cursor
    }
}

public struct LocalRecord: Equatable, Sendable {
    public var table: String
    public var recordId: String
    public var naturalKey: String?
    public var recordStatus: String
    public var payload: [String: JSONValue]
    public var revisionId: Int64
    public var txId: Int64

    public init(
        table: String,
        recordId: String,
        naturalKey: String? = nil,
        recordStatus: String = "active",
        payload: [String: JSONValue] = [:],
        revisionId: Int64 = 0,
        txId: Int64 = 0
    ) {
        self.table = table
        self.recordId = recordId
        self.naturalKey = naturalKey
        self.recordStatus = recordStatus
        self.payload = payload
        self.revisionId = revisionId
        self.txId = txId
    }
}

/// Canonical cursor scope key for unfiltered multi-table pulls (K14-07).
public let kKnuBaseSyncCursorScopeAll = "*"

/// Computes a deterministic canonical cursor scope key for a table filter (K14-07).
public func normalizeSyncCursorScope(_ table: String?) -> String {
    guard let table = table else { return kKnuBaseSyncCursorScopeAll }
    return normalizeSyncCursorScope([table])
}

/// Computes a deterministic canonical cursor scope key for one or more table filters (K14-07).
public func normalizeSyncCursorScope(_ tables: [String]?) -> String {
    guard let tables = tables, !tables.isEmpty else { return kKnuBaseSyncCursorScopeAll }
    var seen = Set<String>()
    for raw in tables {
        for part in raw.split(separator: ",") {
            let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            if trimmed == kKnuBaseSyncCursorScopeAll { return kKnuBaseSyncCursorScopeAll }
            seen.insert(trimmed)
        }
    }
    if seen.isEmpty { return kKnuBaseSyncCursorScopeAll }
    return seen.sorted().joined(separator: ",")
}

/// Splits a normalized sync cursor scope into its sorted unique table names.
/// Returns an empty array for unfiltered (`"*"`) scopes.
public func parseSyncScopeTables(_ scope: String?) -> [String] {
    let key = normalizeSyncCursorScope(scope)
    if key == kKnuBaseSyncCursorScopeAll { return [] }
    return key.split(separator: ",").map(String.init)
}

/// Persistence abstraction implemented by a SQLCipher-backed GRDB/SQLite store on iOS
/// or `InMemorySyncStore` in tests.
public protocol LocalSyncStore: Sendable {
    func getCursor() async throws -> SyncCursor
    func saveCursor(_ cursor: SyncCursor) async throws
    func getCursor(scope: String) async throws -> SyncCursor
    func saveCursor(_ cursor: SyncCursor, scope: String) async throws
    func enqueueMutation(_ mutation: SyncMutation) async throws
    func pendingMutations(limit: Int) async throws -> [SyncMutation]
    func markApplied(mutationId: String, result: SyncPushResult) async throws
    func revertMutation(mutationId: String, result: SyncPushResult) async throws -> SyncConflictEvent?
    func remapCanonicalId(table: String, oldRecordId: String, canonicalId: String) async throws
    func applyRemoteChanges(_ changes: [SyncChange]) async throws
    func swapShadowSnapshot(_ snapshot: SyncSnapshot) async throws
    func swapShadowSnapshot(_ snapshot: SyncSnapshot, scope: String) async throws
    func nextDeviceSeq(deviceId: String) async throws -> Int64
    func observeDeviceSeq(_ seq: Int64, deviceId: String) async throws
}

public extension LocalSyncStore {
    func getCursor(scope: String) async throws -> SyncCursor {
        try await getCursor()
    }

    func saveCursor(_ cursor: SyncCursor, scope: String) async throws {
        try await saveCursor(cursor)
    }

    func swapShadowSnapshot(_ snapshot: SyncSnapshot, scope: String) async throws {
        try await swapShadowSnapshot(snapshot)
    }

    func revertMutation(mutationId: String, result: SyncPushResult) async throws -> SyncConflictEvent? {
        nil
    }

    func nextDeviceSeq(deviceId: String) async throws -> Int64 {
        let pending = try await pendingMutations(limit: 0)
        let maxSeq = pending.map(\.deviceSeq).max() ?? 0
        return maxSeq + 1
    }

    func observeDeviceSeq(_ seq: Int64, deviceId: String) async throws {
        // Stores that persist per-device sequence high-water marks override this.
    }
}

/// Optional protocol for `LocalSyncStore` implementations that atomically settle a single
/// `POST /v1/sync/push` result (reconciling acceptance, canonical ID remap, or rejection rollback
/// + conflict recording AND removing the outbox entry) in one actor turn or database transaction (L37).
public protocol PushResultSettlingStore: LocalSyncStore {
    func settlePushResult(mutationId: String, result: SyncPushResult) async throws -> SyncConflictEvent?
}

/// Concurrency-safe in-memory reference implementation of `LocalSyncStore` and `PushResultSettlingStore`.
public actor InMemorySyncStore: PushResultSettlingStore {
    private enum BaselineEntry {
        case absent
        case record(LocalRecord)
    }

    private struct OutboxEntryMeta {
        var enqueueBaselineRev: Int64
        var remoteUpdatedAfterEnqueue: Bool
    }

    private var cursor = SyncCursor()
    private var scopedCursors: [String: SyncCursor] = [:]
    private var deviceSeqByDevice: [String: Int64] = [:]
    private var outbox: [SyncMutation] = []
    private var outboxMeta: [String: OutboxEntryMeta] = [:]
    private var applied: [String: SyncPushResult] = [:]
    private var appliedOrder: [String] = []
    private var records: [String: [String: LocalRecord]] = [:]
    private var baselines: [String: BaselineEntry] = [:]
    private var conflictsById: [String: SyncConflictEvent] = [:]
    private var conflictOrder: [String] = []
    private var remaps: [String: String] = [:]
    private let maxConflicts: Int
    private let maxAppliedHistory: Int

    public init(
        maxConflicts: Int = KnuBaseSyncConstants.defaultMaxConflicts,
        maxAppliedHistory: Int = KnuBaseSyncConstants.defaultMaxAppliedHistory
    ) {
        self.maxConflicts = max(1, maxConflicts)
        self.maxAppliedHistory = max(1, maxAppliedHistory)
    }

    private func recordKey(table: String, recordId: String) -> String {
        "\(table.utf8.count):\(table):\(recordId)"
    }

    private func parseSyncRecordKeyTable(_ rk: String) -> String? {
        let utf8 = rk.utf8
        guard let firstColon = utf8.firstIndex(of: UInt8(ascii: ":")) else {
            return nil
        }
        let lenStr = String(decoding: utf8[..<firstColon], as: UTF8.self)
        guard !lenStr.isEmpty, let byteLen = Int(lenStr), byteLen >= 0 else {
            return nil
        }
        let tableStart = utf8.index(after: firstColon)
        guard let tableEnd = utf8.index(tableStart, offsetBy: byteLen, limitedBy: utf8.endIndex),
              tableEnd < utf8.endIndex,
              utf8[tableEnd] == UInt8(ascii: ":") else {
            return nil
        }
        return String(decoding: utf8[tableStart..<tableEnd], as: UTF8.self)
    }

    private func setRecord(_ rec: LocalRecord) {
        var tbl = records[rec.table] ?? [:]
        tbl[rec.recordId] = rec
        records[rec.table] = tbl
    }

    private func deleteRecord(table: String, recordId: String) {
        if var tbl = records[table] {
            tbl.removeValue(forKey: recordId)
            records[table] = tbl
        }
    }

    @discardableResult
    private func applyMutationOverlay(_ mutation: SyncMutation) -> LocalRecord {
        let existing = records[mutation.table]?[mutation.recordId]
        let status = mutation.recordStatus ?? (mutation.op == "delete" ? "deleted" : "active")
        let payload: [String: JSONValue]
        if mutation.op == "delete" && mutation.payload.isEmpty, let existing {
            payload = existing.payload
        } else {
            payload = mutation.payload
        }
        let rec = LocalRecord(
            table: mutation.table,
            recordId: mutation.recordId,
            naturalKey: mutation.naturalKey ?? existing?.naturalKey,
            recordStatus: status,
            payload: payload,
            revisionId: existing?.revisionId ?? 0,
            txId: existing?.txId ?? 0
        )
        setRecord(rec)
        return rec
    }

    private func pendingForRecord(table: String, recordId: String) -> [SyncMutation] {
        outbox.filter { $0.table == table && $0.recordId == recordId }
    }

    private func hasOtherPendingForRecord(table: String, recordId: String, excludingMutationId: String) -> Bool {
        outbox.contains { $0.mutationId != excludingMutationId && $0.table == table && $0.recordId == recordId }
    }

    private func recordApplied(_ mutationId: String, result: SyncPushResult) {
        if applied[mutationId] == nil {
            appliedOrder.append(mutationId)
        }
        applied[mutationId] = result
        while appliedOrder.count > maxAppliedHistory {
            let oldest = appliedOrder.removeFirst()
            applied.removeValue(forKey: oldest)
        }
    }

    private func recordConflict(_ mutationId: String, event: SyncConflictEvent) {
        if conflictsById[mutationId] == nil {
            conflictOrder.append(mutationId)
        }
        conflictsById[mutationId] = event
        while conflictOrder.count > maxConflicts {
            let oldest = conflictOrder.removeFirst()
            conflictsById.removeValue(forKey: oldest)
        }
    }

    private func remapCanonicalIdInternal(table: String, oldRecordId: String, canonicalId: String) {
        guard !oldRecordId.isEmpty, !canonicalId.isEmpty, oldRecordId != canonicalId else { return }
        let oldKey = recordKey(table: table, recordId: oldRecordId)
        let newKey = recordKey(table: table, recordId: canonicalId)
        remaps[oldKey] = canonicalId

        let existingNew = records[table]?[canonicalId]
        if var tbl = records[table], var existingOld = tbl.removeValue(forKey: oldRecordId) {
            if existingNew == nil {
                existingOld.recordId = canonicalId
                tbl[canonicalId] = existingOld
            }
            records[table] = tbl
        }
        if let entry = baselines.removeValue(forKey: oldKey) {
            if baselines[newKey] == nil {
                switch entry {
                case .record(var base):
                    base.recordId = canonicalId
                    baselines[newKey] = .record(base)
                case .absent:
                    if let existingNew {
                        baselines[newKey] = .record(existingNew)
                    } else {
                        baselines[newKey] = .absent
                    }
                }
            }
        }
        for idx in outbox.indices where outbox[idx].table == table && outbox[idx].recordId == oldRecordId {
            outbox[idx].recordId = canonicalId
        }
    }

    private func revertMutationInternal(mutationId: String, result: SyncPushResult) -> SyncConflictEvent? {
        guard let orig = outbox.first(where: { $0.mutationId == mutationId }) else {
            return conflictsById[mutationId]
        }
        let rk = recordKey(table: orig.table, recordId: orig.recordId)
        let previousRecord = records[orig.table]?[orig.recordId]
        let baseline: LocalRecord?
        if case .record(let rec) = baselines[rk] {
            baseline = rec
        } else {
            baseline = nil
        }

        let serverPayload = result.winningPayload ?? result.serverPayload
        let deletedRejection = isDeletedRejectionStatus(result.status)
        let resolution: String
        let currentRecord: LocalRecord?

        if let serverPayload {
            let targetId = (result.canonicalId?.isEmpty == false) ? result.canonicalId! : orig.recordId
            let status: String
            if deletedRejection {
                status = "deleted"
            } else {
                status = baseline?.recordStatus ?? "active"
            }
            let reconciled = LocalRecord(
                table: orig.table,
                recordId: targetId,
                naturalKey: baseline?.naturalKey ?? orig.naturalKey,
                recordStatus: status,
                payload: serverPayload,
                revisionId: (result.revisionId ?? 0) > 0 ? (result.revisionId ?? 0) : (baseline?.revisionId ?? 0),
                txId: baseline?.txId ?? 0
            )
            setRecord(reconciled)
            let targetKey = recordKey(table: orig.table, recordId: targetId)
            if hasOtherPendingForRecord(table: orig.table, recordId: targetId, excludingMutationId: orig.mutationId) {
                baselines[targetKey] = .record(reconciled)
            } else {
                baselines.removeValue(forKey: targetKey)
            }
            if targetId != orig.recordId {
                deleteRecord(table: orig.table, recordId: orig.recordId)
            }
            resolution = "server_payload"
            currentRecord = reconciled
        } else if deletedRejection, let baseline {
            let reconciled = LocalRecord(
                table: baseline.table,
                recordId: baseline.recordId,
                naturalKey: baseline.naturalKey,
                recordStatus: "deleted",
                payload: baseline.payload,
                revisionId: (result.revisionId ?? 0) > 0 ? (result.revisionId ?? 0) : baseline.revisionId,
                txId: baseline.txId
            )
            setRecord(reconciled)
            if hasOtherPendingForRecord(table: orig.table, recordId: orig.recordId, excludingMutationId: orig.mutationId) {
                baselines[rk] = .record(reconciled)
            } else {
                baselines.removeValue(forKey: rk)
            }
            resolution = "deleted"
            currentRecord = reconciled
        } else if let baseline {
            setRecord(baseline)
            resolution = "reverted"
            currentRecord = baseline
        } else {
            // No prior server baseline (rejected insert): remove from active local view.
            deleteRecord(table: orig.table, recordId: orig.recordId)
            resolution = "reverted"
            currentRecord = nil
        }

        let evt = SyncConflictEvent(
            mutation: orig,
            result: result,
            resolution: resolution,
            previousRecord: previousRecord,
            currentRecord: currentRecord
        )
        recordConflict(mutationId, event: evt)
        return evt
    }

    private func settlePushResultInternal(mutationId: String, result: SyncPushResult) -> SyncConflictEvent? {
        guard let orig = outbox.first(where: { $0.mutationId == mutationId }) else {
            return nil
        }
        let meta = outboxMeta[mutationId] ?? OutboxEntryMeta(enqueueBaselineRev: 0, remoteUpdatedAfterEnqueue: false)
        let rejected = isRejectedSyncStatus(result.status)
        let origRecordId = orig.recordId

        if !rejected, let canonical = result.canonicalId, !canonical.isEmpty, origRecordId != canonical {
            remapCanonicalIdInternal(table: orig.table, oldRecordId: origRecordId, canonicalId: canonical)
        }

        var conflictEvt: SyncConflictEvent?
        if rejected {
            if let existing = conflictsById[mutationId] {
                conflictEvt = existing
            } else {
                conflictEvt = revertMutationInternal(mutationId: mutationId, result: result)
            }
        }

        recordApplied(mutationId, result: result)
        outbox.removeAll { $0.mutationId == mutationId }
        outboxMeta.removeValue(forKey: mutationId)

        let origKey = recordKey(table: orig.table, recordId: origRecordId)

        if rejected {
            let remainingOrig = pendingForRecord(table: orig.table, recordId: origRecordId)
            if remainingOrig.isEmpty {
                baselines.removeValue(forKey: origKey)
            } else {
                for pending in remainingOrig {
                    applyMutationOverlay(pending)
                }
            }
            let reconciledId = conflictEvt?.currentRecord?.recordId ?? ((result.canonicalId?.isEmpty == false) ? result.canonicalId : nil)
            if let reconciledId, reconciledId != origRecordId {
                let reconciledKey = recordKey(table: orig.table, recordId: reconciledId)
                let remainingReconciled = pendingForRecord(table: orig.table, recordId: reconciledId)
                if remainingReconciled.isEmpty {
                    baselines.removeValue(forKey: reconciledKey)
                } else {
                    for pending in remainingReconciled {
                        applyMutationOverlay(pending)
                    }
                }
            }
            return conflictEvt
        }

        // Accepted mutation: materialize accepted state and preserve any later pending edits.
        let targetRecordId = (result.canonicalId?.isEmpty == false) ? result.canonicalId! : origRecordId
        let targetKey = recordKey(table: orig.table, recordId: targetRecordId)
        let remaining = pendingForRecord(table: orig.table, recordId: targetRecordId)

        let baseRecord: LocalRecord?
        if let entry = baselines[targetKey] {
            switch entry {
            case .record(let rec): baseRecord = rec
            case .absent: baseRecord = nil
            }
        } else {
            baseRecord = records[orig.table]?[targetRecordId]
        }

        let resRev = result.revisionId ?? 0
        let baselineAdvanced = meta.remoteUpdatedAfterEnqueue ||
            (baseRecord != nil && (baseRecord!.revisionId > 0) && (meta.enqueueBaselineRev == 0 || baseRecord!.revisionId > meta.enqueueBaselineRev))
        let keepBaselineForAlreadyApplied = result.status == "already_applied" &&
            baseRecord != nil &&
            ((resRev > 0 && baseRecord!.revisionId > resRev) || (resRev <= 0 && baselineAdvanced))

        let acceptedRecord: LocalRecord
        if keepBaselineForAlreadyApplied, let baseRecord {
            acceptedRecord = baseRecord
        } else {
            var acceptedMut = orig
            acceptedMut.recordId = targetRecordId
            if let baseRecord {
                setRecord(baseRecord)
            } else {
                deleteRecord(table: orig.table, recordId: targetRecordId)
            }
            var overlaid = applyMutationOverlay(acceptedMut)
            if resRev > 0 {
                overlaid.revisionId = resRev
            }
            acceptedRecord = overlaid
        }
        setRecord(acceptedRecord)
        if targetRecordId != origRecordId {
            deleteRecord(table: orig.table, recordId: origRecordId)
            baselines.removeValue(forKey: origKey)
        }

        if remaining.isEmpty {
            baselines.removeValue(forKey: targetKey)
        } else {
            baselines[targetKey] = .record(acceptedRecord)
            for pending in remaining {
                if !keepBaselineForAlreadyApplied {
                    outboxMeta[pending.mutationId] = OutboxEntryMeta(
                        enqueueBaselineRev: acceptedRecord.revisionId,
                        remoteUpdatedAfterEnqueue: false
                    )
                }
                applyMutationOverlay(pending)
            }
        }
        return nil
    }

    public func getCursor() async throws -> SyncCursor { cursor }

    public func saveCursor(_ cursor: SyncCursor) async throws {
        self.cursor = cursor
        self.scopedCursors[kKnuBaseSyncCursorScopeAll] = cursor
    }

    public func getCursor(scope: String) async throws -> SyncCursor {
        let key = normalizeSyncCursorScope(scope)
        if key == kKnuBaseSyncCursorScopeAll {
            return cursor
        }
        return scopedCursors[key] ?? cursor
    }

    public func saveCursor(_ cursor: SyncCursor, scope: String) async throws {
        let key = normalizeSyncCursorScope(scope)
        if key == kKnuBaseSyncCursorScopeAll {
            self.cursor = cursor
            self.scopedCursors[kKnuBaseSyncCursorScopeAll] = cursor
        } else {
            self.scopedCursors[key] = cursor
        }
    }

    public func nextDeviceSeq(deviceId: String) async throws -> Int64 {
        let outboxMax = outbox.map(\.deviceSeq).max() ?? 0
        let current = max(deviceSeqByDevice[deviceId] ?? 0, outboxMax)
        let next = current + 1
        deviceSeqByDevice[deviceId] = next
        return next
    }

    public func observeDeviceSeq(_ seq: Int64, deviceId: String) async throws {
        if seq > (deviceSeqByDevice[deviceId] ?? 0) {
            deviceSeqByDevice[deviceId] = seq
        }
    }

    public func deviceSeq(deviceId: String) -> Int64 {
        deviceSeqByDevice[deviceId] ?? 0
    }

    public func enqueueMutation(_ mutation: SyncMutation) async throws {
        if applied[mutation.mutationId] != nil { return }
        if outbox.contains(where: { $0.mutationId == mutation.mutationId }) { return }
        outbox.append(mutation)

        let rk = recordKey(table: mutation.table, recordId: mutation.recordId)
        var baseRev: Int64 = 0
        if let existingEntry = baselines[rk] {
            if case .record(let rec) = existingEntry {
                baseRev = rec.revisionId
            }
        } else if let existing = records[mutation.table]?[mutation.recordId] {
            baselines[rk] = .record(existing)
            baseRev = existing.revisionId
        } else {
            baselines[rk] = .absent
        }
        outboxMeta[mutation.mutationId] = OutboxEntryMeta(
            enqueueBaselineRev: baseRev,
            remoteUpdatedAfterEnqueue: false
        )
        applyMutationOverlay(mutation)
    }

    public func pendingMutations(limit: Int) async throws -> [SyncMutation] {
        let count = limit > 0 ? min(limit, outbox.count) : outbox.count
        return Array(outbox.prefix(count))
    }

    public func revertMutation(mutationId: String, result: SyncPushResult) async throws -> SyncConflictEvent? {
        revertMutationInternal(mutationId: mutationId, result: result)
    }

    public func settlePushResult(mutationId: String, result: SyncPushResult) async throws -> SyncConflictEvent? {
        settlePushResultInternal(mutationId: mutationId, result: result)
    }

    public func markApplied(mutationId: String, result: SyncPushResult) async throws {
        _ = settlePushResultInternal(mutationId: mutationId, result: result)
    }

    public func remapCanonicalId(table: String, oldRecordId: String, canonicalId: String) async throws {
        remapCanonicalIdInternal(table: table, oldRecordId: oldRecordId, canonicalId: canonicalId)
    }

    public func applyRemoteChanges(_ changes: [SyncChange]) async throws {
        for ch in changes {
            let rec = LocalRecord(
                table: ch.tableName,
                recordId: ch.recordId,
                naturalKey: ch.naturalKey,
                recordStatus: ch.recordStatus,
                payload: ch.payload,
                revisionId: ch.revisionId,
                txId: ch.txId
            )
            let rk = recordKey(table: ch.tableName, recordId: ch.recordId)
            let pending = pendingForRecord(table: ch.tableName, recordId: ch.recordId)
            if !pending.isEmpty {
                baselines[rk] = .record(rec)
                setRecord(rec)
                for m in pending {
                    var meta = outboxMeta[m.mutationId] ?? OutboxEntryMeta(enqueueBaselineRev: 0, remoteUpdatedAfterEnqueue: false)
                    meta.remoteUpdatedAfterEnqueue = true
                    outboxMeta[m.mutationId] = meta
                    applyMutationOverlay(m)
                }
            } else {
                setRecord(rec)
                baselines.removeValue(forKey: rk)
            }
        }
    }

    public func swapShadowSnapshot(_ snapshot: SyncSnapshot) async throws {
        try await swapShadowSnapshot(snapshot, scope: kKnuBaseSyncCursorScopeAll)
    }

    public func swapShadowSnapshot(_ snapshot: SyncSnapshot, scope: String) async throws {
        let scopeKey = normalizeSyncCursorScope(scope)
        if let staging = snapshot.stagingDBURL, let live = snapshot.liveDBURL {
            try atomicSwapSQLiteDatabase(stagingURL: staging, liveURL: live)
        }
        if scopeKey == kKnuBaseSyncCursorScopeAll {
            var fresh: [String: [String: LocalRecord]] = [:]
            for ch in snapshot.changes {
                guard !ch.tableName.isEmpty, !ch.recordId.isEmpty else { continue }
                var tbl = fresh[ch.tableName] ?? [:]
                tbl[ch.recordId] = LocalRecord(
                    table: ch.tableName,
                    recordId: ch.recordId,
                    naturalKey: ch.naturalKey,
                    recordStatus: ch.recordStatus,
                    payload: ch.payload,
                    revisionId: ch.revisionId,
                    txId: ch.txId
                )
                fresh[ch.tableName] = tbl
            }
            records = fresh
            // L12: Overlay any queued pending outbox entries (insert, update, delete) onto the
            // refreshed snapshot BEFORE exposing it, capturing snapshot baselines for L37 rollback.
            var nextBaselines: [String: BaselineEntry] = [:]
            for m in outbox {
                let rk = recordKey(table: m.table, recordId: m.recordId)
                if nextBaselines[rk] == nil {
                    if let existing = records[m.table]?[m.recordId] {
                        nextBaselines[rk] = .record(existing)
                    } else {
                        nextBaselines[rk] = .absent
                    }
                }
                if case .record(let base) = nextBaselines[rk] {
                    var meta = outboxMeta[m.mutationId] ?? OutboxEntryMeta(enqueueBaselineRev: 0, remoteUpdatedAfterEnqueue: false)
                    if base.revisionId > meta.enqueueBaselineRev || meta.enqueueBaselineRev == 0 {
                        meta.remoteUpdatedAfterEnqueue = true
                        outboxMeta[m.mutationId] = meta
                    }
                }
                applyMutationOverlay(m)
            }
            baselines = nextBaselines
            cursor = snapshot.cursor
            scopedCursors = [kKnuBaseSyncCursorScopeAll: snapshot.cursor]
            return
        }

        // SG-591: Filtered scope swap — replace ONLY target tables' rows & baselines and update
        // ONLY matching scoped cursor(s), keeping unrelated tables, "*", and sibling cursors intact.
        let targetList = parseSyncScopeTables(scopeKey)
        let targetTables = Set(targetList)
        for tableName in targetList {
            records.removeValue(forKey: tableName)
        }
        for ch in snapshot.changes {
            guard !ch.tableName.isEmpty, !ch.recordId.isEmpty, targetTables.contains(ch.tableName) else {
                continue
            }
            var tbl = records[ch.tableName] ?? [:]
            tbl[ch.recordId] = LocalRecord(
                table: ch.tableName,
                recordId: ch.recordId,
                naturalKey: ch.naturalKey,
                recordStatus: ch.recordStatus,
                payload: ch.payload,
                revisionId: ch.revisionId,
                txId: ch.txId
            )
            records[ch.tableName] = tbl
        }
        for (rk, entry) in Array(baselines) {
            let baseTable: String
            switch entry {
            case .record(let rec):
                baseTable = rec.table
            case .absent:
                baseTable = parseSyncRecordKeyTable(rk) ?? ""
            }
            if targetTables.contains(baseTable) {
                baselines.removeValue(forKey: rk)
            }
        }
        for m in outbox where targetTables.contains(m.table) {
            let rk = recordKey(table: m.table, recordId: m.recordId)
            if baselines[rk] == nil {
                if let existing = records[m.table]?[m.recordId] {
                    baselines[rk] = .record(existing)
                } else {
                    baselines[rk] = .absent
                }
            }
            if case .record(let base) = baselines[rk] {
                var meta = outboxMeta[m.mutationId] ?? OutboxEntryMeta(enqueueBaselineRev: 0, remoteUpdatedAfterEnqueue: false)
                if base.revisionId > meta.enqueueBaselineRev || meta.enqueueBaselineRev == 0 {
                    meta.remoteUpdatedAfterEnqueue = true
                    outboxMeta[m.mutationId] = meta
                }
            }
            applyMutationOverlay(m)
        }
        scopedCursors[scopeKey] = snapshot.cursor
        for tableName in targetList {
            scopedCursors[tableName] = snapshot.cursor
        }
    }

    public func record(table: String, recordId: String) -> LocalRecord? {
        records[table]?[recordId]
    }

    public func pendingCount() -> Int { outbox.count }

    public func appliedCount() -> Int { applied.count }

    public func baselineCount() -> Int { baselines.count }

    public func conflictOrderCount() -> Int { conflictOrder.count }

    public func conflicts(table: String? = nil) -> [SyncConflictEvent] {
        conflictOrder.compactMap { id -> SyncConflictEvent? in
            guard let evt = conflictsById[id] else { return nil }
            if let table, evt.mutation.table != table { return nil }
            return evt
        }
    }

    public func dismissConflict(mutationId: String) {
        conflictsById.removeValue(forKey: mutationId)
        conflictOrder.removeAll { $0 == mutationId }
    }
}

public struct KnuBaseSyncConfig: Sendable {
    public var baseURL: URL
    public var tenantId: String
    public var deviceId: String
    public var deviceBootId: String
    public var sameBoot: Bool
    public var table: String?
    public var apiKey: String?
    public var accessToken: String?
    public var tenantSlug: String?
    public var projectSlug: String?
    public var headers: [String: String]
    public var pushBatchSize: Int
    public var pullLimit: Int
    public var requestTimeoutSeconds: TimeInterval
    public var onConflict: (@Sendable (SyncConflictEvent) async -> Void)?

    public init(
        baseURL: URL,
        tenantId: String,
        deviceId: String,
        deviceBootId: String = "boot-1",
        sameBoot: Bool = true,
        table: String? = nil,
        apiKey: String? = nil,
        accessToken: String? = nil,
        tenantSlug: String? = nil,
        projectSlug: String? = nil,
        headers: [String: String] = [:],
        pushBatchSize: Int = KnuBaseSyncConstants.maxSyncPushBatchSize,
        pullLimit: Int = KnuBaseSyncConstants.defaultSyncPullLimit,
        requestTimeoutSeconds: TimeInterval = 30,
        onConflict: (@Sendable (SyncConflictEvent) async -> Void)? = nil
    ) {
        self.baseURL = baseURL
        self.tenantId = tenantId
        self.deviceId = deviceId
        self.deviceBootId = deviceBootId
        self.sameBoot = sameBoot
        self.table = table
        self.apiKey = apiKey
        self.accessToken = accessToken
        self.tenantSlug = tenantSlug
        self.projectSlug = projectSlug
        self.headers = headers
        self.pushBatchSize = pushBatchSize
        self.pullLimit = pullLimit
        self.requestTimeoutSeconds = requestTimeoutSeconds
        self.onConflict = onConflict
    }
}

private struct ErrorEnvelope: Decodable {
    let error: String?
    let detail: String?
    let title: String?
    let minValidCursorXID: Int64?

    enum CodingKeys: String, CodingKey {
        case error
        case detail
        case title
        case minValidCursorXID = "min_valid_cursor_xid"
    }

    var resolvedMessage: String? {
        if let d = detail?.trimmingCharacters(in: .whitespacesAndNewlines), !d.isEmpty { return d }
        if let e = error?.trimmingCharacters(in: .whitespacesAndNewlines), !e.isEmpty { return e }
        if let t = title?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty { return t }
        return nil
    }
}

/// Offline-First KnuBase Sync Client for iOS / macOS (`async/await` `URLSession`).
private final class KnuBaseRedirectBlocker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private func isLoopbackHost(_ host: String?) -> Bool {
    guard let raw = host?.lowercased() else { return false }
    let normalized = raw.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    return normalized == "localhost"
        || normalized == "127.0.0.1"
        || normalized == "::1"
        || normalized.hasSuffix(".localhost")
}

public actor KnuBaseSyncClient {
    private let baseURLString: String
    private let tenantId: String
    private let deviceId: String
    private let deviceBootId: String
    private let sameBoot: Bool
    private let table: String?
    private let apiKey: String?
    private var accessToken: String?
    private let tenantSlug: String?
    private let projectSlug: String?
    private let staticHeaders: [String: String]
    private let pushBatchSize: Int
    private let pullLimit: Int
    private let requestTimeout: TimeInterval
    private let session: URLSession
    private let store: LocalSyncStore
    private let onConflict: (@Sendable (SyncConflictEvent) async -> Void)?
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    private static let redirectBlocker = KnuBaseRedirectBlocker()

    private let startedUptime: TimeInterval = ProcessInfo.processInfo.systemUptime

    public init(
        config: KnuBaseSyncConfig,
        store: LocalSyncStore,
        session: URLSession = .shared
    ) throws {
        guard let scheme = config.baseURL.scheme?.lowercased(), scheme == "http" || scheme == "https" else {
            throw KnuBaseSyncError.invalidConfiguration("Unsupported baseURL protocol: \(config.baseURL.absoluteString)")
        }
        if scheme == "http" && !isLoopbackHost(config.baseURL.host) {
            throw KnuBaseSyncError.invalidConfiguration(
                "Cleartext http:// baseURL is only permitted for loopback hosts (localhost, 127.0.0.1, ::1); use https:// for remote endpoints"
            )
        }
        let trimmedTenant = config.tenantId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTenant.isEmpty else {
            throw KnuBaseSyncError.invalidConfiguration("tenantId must not be empty")
        }
        let trimmedDevice = config.deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedDevice.isEmpty else {
            throw KnuBaseSyncError.invalidConfiguration("deviceId must not be empty")
        }
        if let k = config.apiKey, hasControlChars(k) {
            throw KnuBaseSyncError.invalidConfiguration("apiKey contains control characters")
        }
        if let k = config.apiKey?.trimmingCharacters(in: .whitespacesAndNewlines), k.hasPrefix("kb_sec_") {
            throw KnuBaseSyncError.invalidConfiguration(
                "Secret API keys (kb_sec_*) are forbidden in iOS/Swift clients; use a publishable kb_pub_* key with user session tokens instead"
            )
        }
        if let t = config.accessToken, hasControlChars(t) {
            throw KnuBaseSyncError.invalidConfiguration("accessToken contains control characters")
        }
        if let s = config.tenantSlug, hasControlChars(s) {
            throw KnuBaseSyncError.invalidConfiguration("tenantSlug contains control characters")
        }
        if let p = config.projectSlug, hasControlChars(p) {
            throw KnuBaseSyncError.invalidConfiguration("projectSlug contains control characters")
        }
        for (k, v) in config.headers {
            if hasControlChars(k) || hasControlChars(v) {
                throw KnuBaseSyncError.invalidConfiguration("Header \(k) contains control characters")
            }
        }

        self.baseURLString = config.baseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        self.tenantId = trimmedTenant
        self.deviceId = trimmedDevice
        let trimmedBoot = config.deviceBootId.trimmingCharacters(in: .whitespacesAndNewlines)
        self.deviceBootId = trimmedBoot.isEmpty ? "boot-1" : trimmedBoot
        self.sameBoot = config.sameBoot
        self.table = config.table?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.apiKey = config.apiKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.accessToken = config.accessToken?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.tenantSlug = config.tenantSlug?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.projectSlug = config.projectSlug?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.staticHeaders = config.headers
        self.pushBatchSize = (1...KnuBaseSyncConstants.maxSyncPushBatchSize).contains(config.pushBatchSize)
            ? config.pushBatchSize
            : KnuBaseSyncConstants.maxSyncPushBatchSize
        self.pullLimit = config.pullLimit > 0
            ? min(config.pullLimit, KnuBaseSyncConstants.maxSyncPullLimit)
            : KnuBaseSyncConstants.defaultSyncPullLimit
        self.requestTimeout = config.requestTimeoutSeconds
        self.session = session
        self.store = store
        self.onConflict = config.onConflict
    }

    public func setAccessToken(_ token: String?) throws {
        let trimmed = token?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let trimmed, !trimmed.isEmpty {
            if hasControlChars(trimmed) {
                throw KnuBaseSyncError.invalidConfiguration("accessToken contains control characters")
            }
            self.accessToken = trimmed
        } else {
            self.accessToken = nil
        }
    }

    /// Generates a monotonic RFC 9562 UUIDv7 matching PostgreSQL 18 `uuidv7()`.
    public nonisolated func generateUUIDv7() -> String {
        MonotonicUUIDv7Generator.shared.next()
    }

    private func nowISO8601() -> String {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fmt.string(from: Date())
    }

    private func monoMs() -> Int64 {
        Int64((ProcessInfo.processInfo.systemUptime - startedUptime) * 1000.0)
    }

    public func enqueueLocalMutation(_ mutation: SyncMutation) async throws {
        var full = mutation
        if full.mutationId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            full.mutationId = MonotonicUUIDv7Generator.shared.next()
        }
        if full.recordId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            full.recordId = MonotonicUUIDv7Generator.shared.next()
        }
        if full.observedAt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            full.observedAt = nowISO8601()
        }
        if full.eventMonoMs == 0 {
            full.eventMonoMs = monoMs()
        }
        if full.deviceSeq <= 0 {
            full.deviceSeq = try await store.nextDeviceSeq(deviceId: deviceId)
        } else {
            try await store.observeDeviceSeq(full.deviceSeq, deviceId: deviceId)
        }
        try await store.enqueueMutation(full)
    }

    /// Sends a batch of <= 200 offline mutations to `POST /v1/sync/push`.
    public func push(_ requestBody: SyncPushRequest) async throws -> SyncPushResponse {
        guard requestBody.mutations.count <= KnuBaseSyncConstants.maxSyncPushBatchSize else {
            throw KnuBaseSyncError.invalidConfiguration(
                "Sync push batch exceeds \(KnuBaseSyncConstants.maxSyncPushBatchSize) mutations"
            )
        }
        guard let url = URL(string: "\(baseURLString)/v1/sync/push") else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid push URL")
        }

        var req = URLRequest(url: url, timeoutInterval: requestTimeout)
        req.httpMethod = "POST"
        applyHeaders(to: &req, contentType: "application/json")
        req.httpBody = try encoder.encode(requestBody)

        let (data, response) = try await session.data(for: req, delegate: Self.redirectBlocker)
        guard let http = response as? HTTPURLResponse else {
            throw KnuBaseSyncError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: "Refusing HTTP redirect to protect credentials"
            )
        }
        guard data.count <= KnuBaseSyncConstants.maxPushResponseBytes else {
            throw KnuBaseSyncError.invalidResponse("Push response exceeded max size")
        }
        guard (200...299).contains(http.statusCode) else {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: env?.error ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            )
        }
        return try decoder.decode(SyncPushResponse.self, from: data)
    }

    /// Fetches MVCC-ordered delta changes from `GET /v1/sync/pull`.
    /// Throws `KnuBaseSyncError.resyncRequired(minValidCursorXID:)` on HTTP `410 Gone`.
    public func pull(_ options: SyncPullOptions) async throws -> SyncPullResponse {
        guard var components = URLComponents(string: "\(baseURLString)/v1/sync/pull") else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid pull URL")
        }
        var items: [URLQueryItem] = []
        if let rawCursor = options.cursor?.trimmingCharacters(in: .whitespacesAndNewlines), !rawCursor.isEmpty {
            guard !hasControlChars(rawCursor) else {
                throw KnuBaseSyncError.invalidConfiguration("Sync pull cursor contains control characters")
            }
            items.append(URLQueryItem(name: "cursor", value: rawCursor))
        } else {
            guard options.cursorXID >= 0, options.cursorRev >= 0 else {
                throw KnuBaseSyncError.invalidConfiguration("Sync pull cursor must be non-negative")
            }
            items.append(URLQueryItem(name: "cursor_xid", value: String(options.cursorXID)))
            items.append(URLQueryItem(name: "cursor_rev", value: String(options.cursorRev)))
        }
        if let rawTable = options.table?.trimmingCharacters(in: .whitespacesAndNewlines), !rawTable.isEmpty {
            guard isSafeTableName(rawTable) else {
                throw KnuBaseSyncError.invalidConfiguration("Invalid sync table name: \(rawTable)")
            }
            items.append(URLQueryItem(name: "table", value: rawTable))
        }
        if options.limit > 0 {
            let bounded = min(options.limit, KnuBaseSyncConstants.maxSyncPullLimit)
            items.append(URLQueryItem(name: "limit", value: String(bounded)))
        }
        components.queryItems = items

        guard let url = components.url else {
            throw KnuBaseSyncError.invalidConfiguration("Could not construct pull URL")
        }

        var req = URLRequest(url: url, timeoutInterval: requestTimeout)
        req.httpMethod = "GET"
        applyHeaders(to: &req, contentType: nil)

        let (data, response) = try await session.data(for: req, delegate: Self.redirectBlocker)
        guard let http = response as? HTTPURLResponse else {
            throw KnuBaseSyncError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: "Refusing HTTP redirect to protect credentials"
            )
        }
        guard data.count <= KnuBaseSyncConstants.maxPullResponseBytes else {
            throw KnuBaseSyncError.invalidResponse("Pull response exceeded max size")
        }
        if http.statusCode == 410 {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.resyncRequired(minValidCursorXID: env?.minValidCursorXID ?? 0)
        }
        guard (200...299).contains(http.statusCode) else {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: env?.error ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            )
        }
        return try decoder.decode(SyncPullResponse.self, from: data)
    }

    /// Fetches one page of compacted current record state from `GET /v1/sync/snapshot`
    /// for initial offline client bootstrap.
    public func fetchSyncSnapshot(
        tables: [String]? = nil,
        cursor: String? = nil,
        limit: Int = KnuBaseSyncConstants.defaultSyncPullLimit,
        includeDeleted: Bool = false
    ) async throws -> SyncSnapshotResponse {
        guard var components = URLComponents(string: "\(baseURLString)/v1/sync/snapshot") else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid snapshot URL")
        }
        var items: [URLQueryItem] = []

        let rawTables: [String]
        if let tables, !tables.isEmpty {
            rawTables = tables
        } else if let defaultTable = table, !defaultTable.isEmpty {
            rawTables = [defaultTable]
        } else {
            rawTables = []
        }

        if !rawTables.isEmpty {
            var cleaned: [String] = []
            for raw in rawTables {
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty { continue }
                guard isSafeTableName(trimmed) else {
                    throw KnuBaseSyncError.invalidConfiguration("Invalid sync table name: \(trimmed)")
                }
                cleaned.append(trimmed)
            }
            if !cleaned.isEmpty {
                items.append(URLQueryItem(name: "tables", value: cleaned.joined(separator: ",")))
            }
        }

        if let rawCursor = cursor?.trimmingCharacters(in: .whitespacesAndNewlines), !rawCursor.isEmpty {
            guard !hasControlChars(rawCursor) else {
                throw KnuBaseSyncError.invalidConfiguration("Snapshot cursor contains control characters")
            }
            items.append(URLQueryItem(name: "cursor", value: rawCursor))
        }

        if limit > 0 {
            let bounded = min(limit, KnuBaseSyncConstants.maxSyncPullLimit)
            items.append(URLQueryItem(name: "limit", value: String(bounded)))
        }
        if includeDeleted {
            items.append(URLQueryItem(name: "include_deleted", value: "true"))
        }
        if !items.isEmpty {
            components.queryItems = items
        }

        guard let url = components.url else {
            throw KnuBaseSyncError.invalidConfiguration("Could not construct snapshot URL")
        }

        var req = URLRequest(url: url, timeoutInterval: requestTimeout)
        req.httpMethod = "GET"
        applyHeaders(to: &req, contentType: nil)

        let (data, response) = try await session.data(for: req, delegate: Self.redirectBlocker)
        guard let http = response as? HTTPURLResponse else {
            throw KnuBaseSyncError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: "Refusing HTTP redirect to protect credentials"
            )
        }
        guard data.count <= KnuBaseSyncConstants.maxPullResponseBytes else {
            throw KnuBaseSyncError.invalidResponse("Snapshot response exceeded max size")
        }
        guard (200...299).contains(http.statusCode) else {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: env?.error ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            )
        }
        return try decoder.decode(SyncSnapshotResponse.self, from: data)
    }

    /// Paginates through `GET /v1/sync/snapshot` until `hasMore == false`, then atomically swaps
    /// the compacted rows and MVCC watermark cursor into `store` before switching to incremental `pull`.
    public func bootstrapSnapshot(
        tables: [String]? = nil,
        limit: Int = KnuBaseSyncConstants.defaultSyncPullLimit,
        includeDeleted: Bool = false
    ) async throws -> SyncCursor {
        var allChanges: [SyncChange] = []
        var snapshotPageToken: String? = nil
        var seenSnapshotTokens: Set<String> = []
        var snapshotPages = 0
        var signedPullCursor: String? = nil
        var watermarkXID: Int64 = 0
        var watermarkRev: Int64 = 0

        while true {
            try Task.checkCancellation()
            snapshotPages += 1
            if snapshotPages > KnuBaseSyncConstants.maxSyncPaginationPages {
                throw KnuBaseSyncError.invalidResponse(
                    "Sync snapshot exceeded maximum page limit (\(KnuBaseSyncConstants.maxSyncPaginationPages))"
                )
            }
            let page = try await fetchSyncSnapshot(
                tables: tables,
                cursor: snapshotPageToken,
                limit: limit,
                includeDeleted: includeDeleted
            )
            watermarkXID = page.watermark.cursorXID
            watermarkRev = page.watermark.cursorRev
            let trimmedPullCursor = page.cursor.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedPullCursor.isEmpty {
                signedPullCursor = trimmedPullCursor
            }
            for row in page.rows {
                allChanges.append(
                    SyncChange(
                        revisionId: row.revisionId,
                        txId: row.txId,
                        tableName: row.tableName,
                        recordId: row.recordId,
                        naturalKey: row.naturalKey,
                        op: row.recordStatus == "deleted" ? "delete" : "insert",
                        recordStatus: row.recordStatus,
                        observedAt: row.effectiveObservedAt ?? row.createdAt,
                        effectiveObservedAt: row.effectiveObservedAt,
                        clockSkewCorrected: false,
                        sourceDeviceId: row.sourceDeviceId,
                        deviceSeq: row.deviceSeq,
                        payload: row.payload,
                        createdAt: row.createdAt
                    )
                )
            }
            if !page.hasMore {
                break
            }
            guard let next = page.nextCursor, !next.isEmpty else {
                throw KnuBaseSyncError.invalidResponse("Sync snapshot returned has_more=true without next_cursor")
            }
            if next == snapshotPageToken || !seenSnapshotTokens.insert(next).inserted {
                throw KnuBaseSyncError.invalidResponse("Sync snapshot returned has_more=true with non-advancing next_cursor")
            }
            snapshotPageToken = next
        }

        let watermark = SyncCursor(
            cursorXID: watermarkXID,
            cursorRev: watermarkRev,
            cursor: signedPullCursor
        )
        let effectiveTables: [String]
        if let tables, !tables.isEmpty {
            effectiveTables = tables
        } else if let defaultTable = table, !defaultTable.isEmpty {
            effectiveTables = [defaultTable]
        } else {
            effectiveTables = []
        }
        let scope = normalizeSyncCursorScope(effectiveTables)
        try await store.swapShadowSnapshot(SyncSnapshot(changes: allChanges, cursor: watermark), scope: scope)
        return watermark
    }

    /// Executes one full offline-first sync cycle with `410 Gone` drain-then-swap recovery:
    /// 1. Drains pending local mutations in batches of <= 200 via `POST /v1/sync/push`.
    /// 2. Pulls MVCC-ordered deltas via `GET /v1/sync/pull` until `has_more == false`.
    /// 3. On HTTP `410 Gone`: drains any remaining local outbox FIRST so zero offline scans are
    ///    lost, invokes `onResyncRequired`, and atomically swaps the shadow SQLCipher snapshot.
    public func syncWithResyncRecovery(
        onResyncRequired: (@Sendable (_ minValidCursorXID: Int64) async throws -> SyncSnapshot)? = nil
    ) async throws -> SyncReport {
        var report = SyncReport()

        // Phase 1: Drain local outbox in batches of <= 200.
        try await drainOutbox(report: &report)

        // Phase 2: Pull MVCC-ordered deltas using the cursor scoped to this client's table filter (K14-07).
        let scope = normalizeSyncCursorScope(table)
        var cursor = try await store.getCursor(scope: scope)
        report.cursor = cursor
        var pullPages = 0

        while true {
            try Task.checkCancellation()
            pullPages += 1
            if pullPages > KnuBaseSyncConstants.maxSyncPaginationPages {
                throw KnuBaseSyncError.invalidResponse(
                    "Sync pull exceeded maximum page limit (\(KnuBaseSyncConstants.maxSyncPaginationPages))"
                )
            }
            let previousCursor = cursor
            let pullResp: SyncPullResponse
            do {
                pullResp = try await pull(
                    SyncPullOptions(
                        cursorXID: cursor.cursorXID,
                        cursorRev: cursor.cursorRev,
                        cursor: cursor.cursor,
                        table: table,
                        limit: pullLimit
                    )
                )
            } catch let KnuBaseSyncError.resyncRequired(minValidCursorXID) {
                // Phase 3: 410 Gone — drain remaining local outbox BEFORE replacing local state!
                try await drainOutbox(report: &report)
                guard let callback = onResyncRequired else {
                    throw KnuBaseSyncError.resyncRequired(minValidCursorXID: minValidCursorXID)
                }
                let snapshot = try await callback(minValidCursorXID)
                try await store.swapShadowSnapshot(snapshot, scope: scope)
                report.resynced = true
                report.cursor = snapshot.cursor
                return report
            }

            if !pullResp.changes.isEmpty {
                try await store.applyRemoteChanges(pullResp.changes)
                report.pulled += pullResp.changes.count
            }

            let nextToken: String?
            if let raw = pullResp.cursor?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
                nextToken = raw
            } else if pullResp.nextCursorXID == cursor.cursorXID && pullResp.nextCursorRev == cursor.cursorRev {
                nextToken = cursor.cursor
            } else {
                nextToken = nil
            }
            cursor = SyncCursor(
                cursorXID: pullResp.nextCursorXID,
                cursorRev: pullResp.nextCursorRev,
                cursor: nextToken
            )
            try await store.saveCursor(cursor, scope: scope)
            report.cursor = cursor
            report.safeXMin = pullResp.safeXMin

            if !pullResp.hasMore {
                break
            }
            if cursor == previousCursor {
                throw KnuBaseSyncError.invalidResponse(
                    "Sync pull returned has_more=true without advancing cursor"
                )
            }
        }

        return report
    }

    private func drainOutbox(report: inout SyncReport) async throws {
        while true {
            try Task.checkCancellation()
            let pending = try await store.pendingMutations(limit: pushBatchSize)
            if pending.isEmpty { return }

            let batch = Array(pending.prefix(KnuBaseSyncConstants.maxSyncPushBatchSize))
            var byID = Dictionary(uniqueKeysWithValues: batch.map { ($0.mutationId, $0) })

            let pushResp = try await push(
                SyncPushRequest(
                    deviceId: deviceId,
                    deviceBootId: deviceBootId,
                    deviceNow: nowISO8601(),
                    deviceMonoMs: monoMs(),
                    sameBoot: sameBoot,
                    mutations: batch
                )
            )
            guard !pushResp.results.isEmpty else {
                throw KnuBaseSyncError.invalidResponse("Sync push returned empty results for non-empty batch")
            }

            var settledInBatch = 0
            for res in pushResp.results {
                guard let orig = byID.removeValue(forKey: res.mutationId) else {
                    continue
                }
                settledInBatch += 1
                report.pushed += 1
                let rejected = isRejectedSyncStatus(res.status)
                switch res.status {
                case "applied":
                    report.applied += 1
                case "already_applied":
                    report.alreadyApplied += 1
                case "merged_into_canonical":
                    report.merged += 1
                default:
                    report.rejected += 1
                }

                var conflictEvt: SyncConflictEvent?
                if let settler = store as? PushResultSettlingStore {
                    conflictEvt = try await settler.settlePushResult(mutationId: res.mutationId, result: res)
                } else {
                    if !rejected {
                        if let canonical = res.canonicalId,
                           !canonical.isEmpty,
                           orig.recordId != canonical {
                            try await store.remapCanonicalId(
                                table: orig.table,
                                oldRecordId: orig.recordId,
                                canonicalId: canonical
                            )
                        }
                    } else {
                        let reverted = try await store.revertMutation(mutationId: res.mutationId, result: res)
                        if let reverted {
                            conflictEvt = reverted
                        } else {
                            conflictEvt = SyncConflictEvent(
                                mutation: orig,
                                result: res,
                                resolution: "unreverted"
                            )
                        }
                    }
                    try await store.markApplied(mutationId: res.mutationId, result: res)
                }

                if rejected, let conflictEvt, let onConflict {
                    await onConflict(conflictEvt)
                }
            }
            if settledInBatch == 0 {
                throw KnuBaseSyncError.invalidResponse("Sync push results did not match any pending mutation in batch")
            }
        }
    }

    private func applyHeaders(to request: inout URLRequest, contentType: String?) {
        for (k, v) in staticHeaders {
            request.setValue(v, forHTTPHeaderField: k)
        }
        if let bearer = accessToken ?? apiKey, !bearer.isEmpty {
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        }
        if let apiKey, !apiKey.isEmpty {
            request.setValue(apiKey, forHTTPHeaderField: "X-API-Key")
        }
        if let tenantSlug, !tenantSlug.isEmpty {
            request.setValue(tenantSlug, forHTTPHeaderField: "X-Tenant-Slug")
        }
        if let projectSlug, !projectSlug.isEmpty {
            request.setValue(projectSlug, forHTTPHeaderField: "X-KnuBase-Project")
        }
        if let contentType {
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
    }

    // MARK: - Health & Allowlisted Blueprint RPC (/v1/health, /v1/rpc/{name})

    /// Checks KnuBase server health (`GET /v1/health`).
    public func health() async throws -> [String: JSONValue] {
        guard let url = URL(string: "\(baseURLString)/v1/health") else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid health URL: \(baseURLString)/v1/health")
        }
        var req = URLRequest(url: url, timeoutInterval: requestTimeout)
        req.httpMethod = "GET"
        applyHeaders(to: &req, contentType: nil)

        let (data, response) = try await session.data(for: req, delegate: Self.redirectBlocker)
        guard let http = response as? HTTPURLResponse else {
            throw KnuBaseSyncError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: "Refusing HTTP redirect to protect credentials"
            )
        }
        guard data.count <= KnuBaseSyncConstants.maxPullResponseBytes else {
            throw KnuBaseSyncError.invalidResponse("Health response exceeded max size")
        }
        guard (200...299).contains(http.statusCode) else {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: env?.resolvedMessage ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            )
        }
        if data.isEmpty {
            return [:]
        }
        return try decoder.decode([String: JSONValue].self, from: data)
    }

    /// Invokes an allowlisted KnuBase Blueprint RPC (`POST /v1/rpc/{name}`), forwarding
    /// `X-KnuBase-Project`, `X-Tenant-Slug`, and bearer session/API key credentials.
    public func rpc(
        name: String,
        args: [String: JSONValue] = [:]
    ) async throws -> JSONValue {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains(".."),
              !trimmed.contains("/"),
              !trimmed.contains("\\"),
              isSafeTableName(trimmed) else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid RPC function name: \(name)")
        }
        guard let encodedName = trimmed.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let url = URL(string: "\(baseURLString)/v1/rpc/\(encodedName)") else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid RPC URL for \(name)")
        }
        var req = URLRequest(url: url, timeoutInterval: requestTimeout)
        req.httpMethod = "POST"
        applyHeaders(to: &req, contentType: "application/json")
        req.httpBody = try encoder.encode(args)

        let (data, response) = try await session.data(for: req, delegate: Self.redirectBlocker)
        guard let http = response as? HTTPURLResponse else {
            throw KnuBaseSyncError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: "Refusing HTTP redirect to protect credentials"
            )
        }
        guard data.count <= KnuBaseSyncConstants.maxPullResponseBytes else {
            throw KnuBaseSyncError.invalidResponse("RPC response exceeded max size")
        }
        guard (200...299).contains(http.statusCode) else {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: env?.resolvedMessage ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            )
        }
        if data.isEmpty {
            return .null
        }
        return try decoder.decode(JSONValue.self, from: data)
    }

    // MARK: - Hosted Project End-User Auth (/v1/app/auth/*)

    private func appAuthRequest(
        method: String,
        path: String,
        body: [String: Any]? = nil
    ) async throws -> [String: Any] {
        guard let url = URL(string: "\(baseURLString)\(path)") else {
            throw KnuBaseSyncError.invalidConfiguration("Invalid appAuth URL: \(baseURLString)\(path)")
        }
        var req = URLRequest(url: url, timeoutInterval: requestTimeout)
        req.httpMethod = method
        if let body {
            applyHeaders(to: &req, contentType: "application/json")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        } else {
            applyHeaders(to: &req, contentType: nil)
        }

        let (data, response) = try await session.data(for: req, delegate: Self.redirectBlocker)
        guard let http = response as? HTTPURLResponse else {
            throw KnuBaseSyncError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: "Refusing HTTP redirect to protect credentials"
            )
        }
        guard (200...299).contains(http.statusCode) else {
            let env = try? decoder.decode(ErrorEnvelope.self, from: data)
            throw KnuBaseSyncError.apiError(
                statusCode: http.statusCode,
                message: env?.error ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            )
        }
        if data.isEmpty {
            return [:]
        }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw KnuBaseSyncError.invalidResponse("Expected JSON object from \(path)")
        }
        return obj
    }

    public func appAuthSignUp(
        email: String,
        password: String,
        displayName: String? = nil,
        projectSlug overrideProjectSlug: String? = nil,
        ttlSeconds: Int? = nil
    ) async throws -> [String: Any] {
        var payload: [String: Any] = ["email": email, "password": password]
        if let displayName, !displayName.isEmpty {
            payload["display_name"] = displayName
        }
        if let slug = overrideProjectSlug?.trimmingCharacters(in: .whitespacesAndNewlines) ?? projectSlug, !slug.isEmpty {
            payload["project_slug"] = slug
        }
        if let ttlSeconds {
            payload["ttl_seconds"] = ttlSeconds
        }
        let res = try await appAuthRequest(method: "POST", path: "/v1/app/auth/signup", body: payload)
        if let tok = (res["access_token"] as? String) ?? (res["token"] as? String), !tok.isEmpty {
            try setAccessToken(tok)
        }
        return res
    }

    public func appAuthLogin(
        email: String,
        password: String,
        projectSlug overrideProjectSlug: String? = nil,
        ttlSeconds: Int? = nil
    ) async throws -> [String: Any] {
        var payload: [String: Any] = ["email": email, "password": password]
        if let slug = overrideProjectSlug?.trimmingCharacters(in: .whitespacesAndNewlines) ?? projectSlug, !slug.isEmpty {
            payload["project_slug"] = slug
        }
        if let ttlSeconds {
            payload["ttl_seconds"] = ttlSeconds
        }
        let res = try await appAuthRequest(method: "POST", path: "/v1/app/auth/login", body: payload)
        if let tok = (res["access_token"] as? String) ?? (res["token"] as? String), !tok.isEmpty {
            try setAccessToken(tok)
        }
        return res
    }

    public func appAuthSession() async throws -> [String: Any] {
        try await appAuthRequest(method: "GET", path: "/v1/app/auth/session")
    }

    public func appAuthMe() async throws -> [String: Any] {
        try await appAuthRequest(method: "GET", path: "/v1/app/auth/me")
    }

    public func appAuthRefresh(
        refreshToken: String,
        projectSlug overrideProjectSlug: String? = nil,
        ttlSeconds: Int? = nil
    ) async throws -> [String: Any] {
        let trimmed = refreshToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !hasControlChars(trimmed) else {
            throw KnuBaseSyncError.invalidConfiguration("refreshToken is invalid")
        }
        var payload: [String: Any] = ["refresh_token": trimmed]
        if let slug = overrideProjectSlug?.trimmingCharacters(in: .whitespacesAndNewlines) ?? projectSlug, !slug.isEmpty {
            payload["project_slug"] = slug
        }
        if let ttlSeconds {
            payload["ttl_seconds"] = ttlSeconds
        }
        let res = try await appAuthRequest(method: "POST", path: "/v1/app/auth/refresh", body: payload)
        if let tok = (res["access_token"] as? String) ?? (res["token"] as? String), !tok.isEmpty {
            try setAccessToken(tok)
        }
        return res
    }

    public func appAuthLogout(refreshToken: String? = nil) async throws -> [String: Any] {
        var payload: [String: Any] = [:]
        if let rt = refreshToken?.trimmingCharacters(in: .whitespacesAndNewlines), !rt.isEmpty {
            if hasControlChars(rt) {
                throw KnuBaseSyncError.invalidConfiguration("refreshToken contains control characters")
            }
            payload["refresh_token"] = rt
        }
        defer { accessToken = nil }
        return try await appAuthRequest(method: "POST", path: "/v1/app/auth/logout", body: payload)
    }
}

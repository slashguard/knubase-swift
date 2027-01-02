# KnuBase iOS, macOS & Linux Offline-First Sync & SQLCipher SDK (Swift)

Zero-dependency Swift 6 (`async/await` + `URLSession` + `FoundationNetworking` on Linux) SDK for iOS, macOS, and Linux apps calling KnuBase (`GET /v1/health`, `POST /v1/rpc/{name}`, `/v1/app/auth/*`, `POST /v1/sync/push`, `GET /v1/sync/pull`, `GET /v1/sync/snapshot`).

## Key Capabilities

- **Monotonic RFC 9562 / PG18 UUIDv7 (`generateUUIDv7()`) + `natural_key` Canonical Merge**: Generates time-ordered, B-tree-friendly RFC 9562 UUIDv7 identifiers using `SecRandomCopyBytes`, a 48-bit big-endian Unix epoch millisecond prefix, a 12-bit monotonic sub-ms sequence counter (advancing the timestamp +1ms on 4095 rollover, matching PostgreSQL 18 `uuidv7()`), version 7 (`0x70`) / variant 2 (`0x80`) bitmasks, and 62 bits of CSPRNG entropy. Offline devices generate local UUIDv7 `recordId`s independently and send `naturalKey` so KnuBase merges duplicates canonically via `merged_into_canonical` + `remapCanonicalId`.
- **Zero-PBKDF2 SQLCipher Raw Key + Crash-Safe Re-Key**:
  - `sqlCipherKeyPragma(raw32ByteKey:)` emits `PRAGMA key = "x'<64-hex>'";` for iOS Keychain / Secure Enclave-wrapped 256-bit DEKs.
  - `sqlCipherInitPragmas(raw32ByteKey:)` configures `cipher_compatibility = 4`, `journal_mode = WAL`, `synchronous = FULL`, and `foreign_keys = ON`.
  - `rotateSQLCipherDatabase(liveURL:stagingURL:newRaw32ByteKey:openSource:openStagedForVerification:)` automatically reads `PRAGMA user_version` & `PRAGMA application_id`, runs `ATTACH DATABASE` + `sqlcipher_export('rekeyed')` + explicit marker restoration + `DETACH DATABASE` (never in-place `PRAGMA rekey`), verifies markers on reopen, and promotes via `atomicSwapSQLiteDatabase(stagingURL:liveURL:)`. Low-level statement builders (`sqlCipherCrashSafeRekeyStatements`) require explicit `userVersion`/`applicationId`, `SQLCipherDatabaseMarkers`, or a `source: SQLCipherRotationConnection` so markers can never be silently reset to `0/0`.
- **HTTP `410 Gone` Drain-Then-Swap Recovery (`syncWithResyncRecovery`)**:
  - Drains any pending local outbox mutations FIRST so zero offline scans are lost, then builds a fresh SQLCipher snapshot and atomically swaps it into place via `FileManager.replaceItemAt`.

## Usage Example

```swift
import Foundation

func syncFieldScanner(
    tenantId: String,
    dek32Bytes: Data,
    store: LocalSyncStore,
    liveDBURL: URL,
    materializeStagingDB: @escaping (_ stagingURL: URL, _ changes: [SyncChange], _ cursor: SyncCursor) async throws -> Void
) async throws {
    // 1. Open SQLCipher with zero-PBKDF2 pragmas (never log raw pragma/rekey SQL containing DEK hex).
    let pragmas = try sqlCipherInitPragmas(raw32ByteKey: dek32Bytes)
    _ = pragmas // Execute on SQLCipher / GRDB SQLCipher connection.

    // 2. Construct actor-isolated KnuBaseSyncClient.
    let client = try KnuBaseSyncClient(
        config: KnuBaseSyncConfig(
            baseURL: URL(string: "https://api.knubase.example.com")!,
            tenantId: tenantId,
            deviceId: "ios-ipad-bay-02",
            deviceBootId: "boot-2026-12-14",
            table: "tools",
            apiKey: "kb_pub_itsware_ios_key",
            tenantSlug: "itsware",
            projectSlug: "knuware" // forwarded as X-KnuBase-Project
        ),
        store: store
    )

    // 2b. Check server health, sign in a hosted project end-user (/v1/app/auth/*), and invoke an allowlisted RPC:
    let health = try await client.health()
    _ = health
    _ = try await client.appAuthLogin(email: "crew@itsware.example", password: "correct-horse-battery-staple")
    let tasks = try await client.rpc(name: "list_tasks_v1", args: ["p_limit": .int(25)])
    _ = tasks

    // 3. Generate monotonic RFC 9562 UUIDv7 IDs and include naturalKey for canonical server merge.
    let recordId = generateUUIDv7()

    try await client.enqueueLocalMutation(
        SyncMutation(
            mutationId: generateUUIDv7(),
            table: "tools",
            recordId: recordId,
            naturalKey: "EPC-9901",
            op: "insert",
            recordStatus: "active",
            payload: [
                "epc": .string("EPC-9901"),
                "location": .string("bay-2"),
                "checked_out": .bool(true),
            ]
        )
    )

    // 4. Push outbox, pull deltas, and recover from 410 Gone by paginating GET /v1/sync/snapshot,
    //    materializing & verifying the staging SQLCipher DB on disk, and returning its real cursor.
    let report = try await client.syncWithResyncRecovery { _ in
        var changes: [SyncChange] = []
        var pageToken: String? = nil
        var signedPullCursor: String? = nil
        var watermarkXID: Int64 = 0
        var watermarkRev: Int64 = 0

        while true {
            let page = try await client.fetchSyncSnapshot(
                tables: ["tools"],
                cursor: pageToken,
                limit: 500
            )
            watermarkXID = page.watermark.cursorXID
            watermarkRev = page.watermark.cursorRev
            let trimmed = page.cursor.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                signedPullCursor = trimmed
            }
            for row in page.rows {
                changes.append(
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
                throw KnuBaseSyncError.invalidResponse("Snapshot page reported has_more=true without next_cursor")
            }
            pageToken = next
        }

        let realCursor = SyncCursor(
            cursorXID: watermarkXID,
            cursorRev: watermarkRev,
            cursor: signedPullCursor
        )
        let stagingURL = liveDBURL
            .deletingLastPathComponent()
            .appendingPathComponent("knubase-resync-\(UUID().uuidString.lowercased()).db")

        // Materialize snapshot rows + realCursor into stagingURL, run PRAGMA integrity_check,
        // and close the staging SQLCipher handle before atomicSwapSQLiteDatabase promotes it.
        try await materializeStagingDB(stagingURL, changes, realCursor)
        guard FileManager.default.fileExists(atPath: stagingURL.path) else {
            throw KnuBaseSyncError.invalidSQLCipherPath("Staging snapshot file was not materialized: \(stagingURL.path)")
        }

        return SyncSnapshot(
            changes: changes,
            cursor: realCursor,
            stagingDBURL: stagingURL,
            liveDBURL: liveDBURL
        )
    }

    print("Synced: pushed=\(report.pushed), pulled=\(report.pulled), resynced=\(report.resynced)")
}
```

## Installation (Swift Package Manager)

Add `KnuBaseSync` to your `Package.swift` dependencies (iOS 15+ / macOS 12+ / Linux Swift 6, Swift 5.9+):

> **Linux support note:** SwiftPM's `platforms:` manifest array only accepts Apple OS minimum-deployment enums (`.iOS`, `.macOS`, etc.). Linux is natively supported by SwiftPM without a `platforms:` entry and is verified in CI under `swift:6.0` using `FoundationNetworking`.

```swift
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyFieldApp",
    platforms: [.iOS(.v15), .macOS(.v12)],
    dependencies: [
        .package(url: "https://github.com/slashguard/knubase-swift.git", from: "0.1.3"),
    ],
    targets: [
        .target(
            name: "MyFieldApp",
            dependencies: [
                .product(name: "KnuBaseSync", package: "knubase-swift"),
            ]
        ),
    ]
)
```

Then import `KnuBaseSync` in your Swift source files:

```swift
import KnuBaseSync
```

## Running Tests

```bash
swift test -Xswiftc -strict-concurrency=complete
```

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import KnuBaseSync
#if canImport(SQLite3)
import SQLite3
#endif
import XCTest

private final class SPMMockURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = SPMMockURLProtocol.handler else {
            client?.urlProtocol(self, didFailWithError: NSError(domain: "SPMMockURLProtocol", code: 1))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

private func makeMockSession() -> URLSession {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.protocolClasses = [SPMMockURLProtocol.self]
    return URLSession(configuration: cfg)
}

#if canImport(SQLite3)
private final class TestSQLiteConnection: SQLCipherRotationConnection {
    private var db: OpaquePointer?

    init(path: String) throws {
        var handle: OpaquePointer?
        let rc = sqlite3_open_v2(path, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 failed (\(rc))"
            if let h = handle { sqlite3_close(h) }
            throw KnuBaseSyncError.sqlCipherVerificationFailed(msg)
        }
        self.db = opened
    }

    deinit {
        if let h = db {
            sqlite3_close(h)
        }
    }

    func execute(_ sql: String) throws {
        guard let h = db else {
            throw KnuBaseSyncError.sqlCipherVerificationFailed("database closed")
        }
        var errPtr: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(h, sql, nil, nil, &errPtr)
        if rc != SQLITE_OK {
            let msg = errPtr.map { String(cString: $0) } ?? "sqlite3_exec failed (\(rc))"
            sqlite3_free(errPtr)
            throw KnuBaseSyncError.sqlCipherVerificationFailed(msg)
        }
    }

    func queryInt32(_ sql: String) throws -> Int32 {
        guard let h = db else {
            throw KnuBaseSyncError.sqlCipherVerificationFailed("database closed")
        }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(h, sql, -1, &stmt, nil) == SQLITE_OK else {
            throw KnuBaseSyncError.sqlCipherVerificationFailed(String(cString: sqlite3_errmsg(h)))
        }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else {
            throw KnuBaseSyncError.sqlCipherVerificationFailed("no row returned for \(sql)")
        }
        return sqlite3_column_int(stmt, 0)
    }

    func close() {
        if let h = db {
            sqlite3_close(h)
            db = nil
        }
    }
}
#endif

final class KnuBaseSyncTests: XCTestCase {
    override func tearDown() {
        SPMMockURLProtocol.handler = nil
        super.tearDown()
    }

    func testUUIDv7FormatAndMonotonicOrdering() {
        let count = 256
        var ids: [String] = []
        ids.reserveCapacity(count)
        for _ in 0..<count {
            ids.append(generateUUIDv7())
        }

        let regex = try! NSRegularExpression(
            pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        )
        for i in 0..<count {
            let id = ids[i]
            let range = NSRange(location: 0, length: id.utf16.count)
            XCTAssertNotNil(regex.firstMatch(in: id, range: range), "Invalid UUIDv7 format: \(id)")
            if i > 0 {
                XCTAssertLessThan(ids[i - 1], id, "UUIDv7 must be strictly monotonic")
            }
        }
    }

    func testSQLCipherPragmasAndInvalidKeyRejection() throws {
        let dek = Data((0..<32).map { UInt8($0) })
        let keyPragma = try sqlCipherKeyPragma(raw32ByteKey: dek)
        XCTAssertTrue(keyPragma.hasPrefix("PRAGMA key = \"x'"))
        XCTAssertTrue(keyPragma.hasSuffix("'\";"))

        let initPragmas = try sqlCipherInitPragmas(raw32ByteKey: dek)
        XCTAssertEqual(initPragmas.first, keyPragma)
        XCTAssertTrue(initPragmas.contains("PRAGMA journal_mode = WAL;"))
        XCTAssertTrue(initPragmas.contains("PRAGMA foreign_keys = ON;"))

        XCTAssertThrowsError(try sqlCipherKeyPragma(raw32ByteKey: Data(repeating: 1, count: 16))) { err in
            guard case KnuBaseSyncError.invalidSQLCipherKey = err else {
                XCTFail("Expected invalidSQLCipherKey, got \(err)")
                return
            }
        }

        let markers = SQLCipherDatabaseMarkers(userVersion: 7, applicationId: 0x4B4E5542)
        let stmts = try sqlCipherCrashSafeRekeyStatements(
            newFilePath: "/tmp/rekey-staging.db",
            newRaw32ByteKey: dek,
            markers: markers
        )
        XCTAssertTrue(stmts.contains { $0.contains("PRAGMA rekeyed.user_version = 7;") })
        XCTAssertTrue(stmts.contains { $0.contains("PRAGMA rekeyed.application_id = 1263424834;") })
    }

    #if canImport(SQLite3)
    func testVerifyStagedMarkersAndAtomicSwapWithRealSQLite() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("knubase-spm-sqlite-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let liveURL = tmpDir.appendingPathComponent("live.db")
        let stagingURL = tmpDir.appendingPathComponent("staging.db")

        let live = try TestSQLiteConnection(path: liveURL.path)
        try live.execute("PRAGMA user_version = 4;")
        try live.execute("PRAGMA application_id = 1145132097;")
        try live.execute("CREATE TABLE items (id TEXT PRIMARY KEY);")
        try live.execute("INSERT INTO items VALUES ('old');")
        live.close()

        let staging = try TestSQLiteConnection(path: stagingURL.path)
        try staging.execute("PRAGMA user_version = 4;")
        try staging.execute("PRAGMA application_id = 1145132097;")
        try staging.execute("CREATE TABLE items (id TEXT PRIMARY KEY);")
        try staging.execute("INSERT INTO items VALUES ('new');")
        let stagedMarkers = SQLCipherDatabaseMarkers(
            userVersion: try staging.queryInt32("PRAGMA user_version;"),
            applicationId: try staging.queryInt32("PRAGMA application_id;")
        )
        try sqlCipherVerifyStagedMarkers(
            expected: SQLCipherDatabaseMarkers(userVersion: 4, applicationId: 1145132097),
            actual: stagedMarkers
        )
        staging.close()

        try atomicSwapSQLiteDatabase(stagingURL: stagingURL, liveURL: liveURL)

        let promoted = try TestSQLiteConnection(path: liveURL.path)
        defer { promoted.close() }
        XCTAssertEqual(try promoted.queryInt32("PRAGMA user_version;"), 4)
        XCTAssertEqual(try promoted.queryInt32("PRAGMA application_id;"), 1145132097)
        XCTAssertEqual(try promoted.queryInt32("SELECT COUNT(*) FROM items WHERE id = 'new';"), 1)
    }
    #endif

    func testL37RejectedInsertRemovedFromLocalStoreAndConflictRecorded() async throws {
        let baseURL = URL(string: "https://sync.example.test")!
        var pushCalls = 0
        var pullCalls = 0

        SPMMockURLProtocol.handler = { req in
            guard let url = req.url,
                  let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
                throw KnuBaseSyncError.invalidResponse("missing url")
            }
            func jsonResp(_ status: Int, _ body: String) -> (HTTPURLResponse, Data) {
                let resp = HTTPURLResponse(
                    url: url,
                    statusCode: status,
                    httpVersion: "HTTP/1.1",
                    headerFields: ["Content-Type": "application/json"]
                )!
                return (resp, Data(body.utf8))
            }

            if comps.path == "/v1/sync/push" {
                pushCalls += 1
                var bodyData = req.httpBody ?? Data()
                if bodyData.isEmpty, let stream = req.httpBodyStream {
                    stream.open()
                    defer { stream.close() }
                    var buf = [UInt8](repeating: 0, count: 4096)
                    while stream.hasBytesAvailable {
                        let read = stream.read(&buf, maxLength: buf.count)
                        if read > 0 { bodyData.append(contentsOf: buf[0..<read]) } else { break }
                    }
                }
                let decoded = try JSONDecoder().decode(SyncPushRequest.self, from: bodyData)
                let resultsJSON = decoded.mutations.map { m in
                    """
                    {
                      "mutation_id": "\(m.mutationId)",
                      "status": "rejected_server_authoritative",
                      "conflict_id": "conf-spm-l37",
                      "detail": "server_authoritative policy rejected insert"
                    }
                    """
                }.joined(separator: ",")
                return jsonResp(200, """
                {
                  "results": [\(resultsJSON)],
                  "server_now": "2026-12-28T20:00:00Z"
                }
                """)
            }

            if comps.path == "/v1/sync/pull" {
                pullCalls += 1
                return jsonResp(200, """
                {
                  "changes": [],
                  "cursor": "kbcur.v1.t1.10.0.sig",
                  "next_cursor_xid": 10,
                  "next_cursor_rev": 0,
                  "safe_xmin": 10,
                  "has_more": false
                }
                """)
            }

            return jsonResp(404, "{\"error\":\"not_found\"}")
        }

        let store = InMemorySyncStore()
        let config = KnuBaseSyncConfig(
            baseURL: baseURL,
            tenantId: "t1",
            deviceId: "spm-test-device",
            deviceBootId: "boot-spm-1",
            table: "approvals",
            apiKey: "kb_pub_spm_test"
        )
        let client = try KnuBaseSyncClient(config: config, store: store, session: makeMockSession())

        let recId = generateUUIDv7()
        try await client.enqueueLocalMutation(
            SyncMutation(
                mutationId: generateUUIDv7(),
                table: "approvals",
                recordId: recId,
                op: "insert",
                recordStatus: "active",
                payload: ["quantity": .int(3)]
            )
        )

        let optimistic = await store.record(table: "approvals", recordId: recId)
        XCTAssertNotNil(optimistic, "Expected optimistic local insert visible before sync")

        let rep1 = try await client.syncWithResyncRecovery()
        XCTAssertEqual(rep1.rejected, 1)
        let pendingAfter1 = await store.pendingCount()
        XCTAssertEqual(pendingAfter1, 0)
        let afterReject = await store.record(table: "approvals", recordId: recId)
        XCTAssertNil(afterReject, "L37 regression: rejected insert remained visible in local store")

        let conflicts = await store.conflicts(table: "approvals")
        XCTAssertEqual(conflicts.count, 1)
        XCTAssertEqual(conflicts[0].result.status, "rejected_server_authoritative")
        XCTAssertEqual(conflicts[0].result.conflictId, "conf-spm-l37")
        XCTAssertNil(conflicts[0].currentRecord)

        let rep2 = try await client.syncWithResyncRecovery()
        XCTAssertEqual(rep2.pulled, 0)
        let afterSecondSync = await store.record(table: "approvals", recordId: recId)
        XCTAssertNil(afterSecondSync, "L37 regression: rejected insert reappeared on second sync")
        XCTAssertEqual(pushCalls, 1)
        XCTAssertEqual(pullCalls, 2)
    }

    func testSignedOpaqueCursorAcrossSecondPullAndSnapshot() async throws {
        let baseURL = URL(string: "https://sync.example.test")!
        var pullCursors: [String?] = []

        SPMMockURLProtocol.handler = { req in
            guard let url = req.url,
                  let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
                throw KnuBaseSyncError.invalidResponse("missing url")
            }
            let query = Dictionary(
                uniqueKeysWithValues: (comps.queryItems ?? []).map { ($0.name, $0.value ?? "") }
            )
            func jsonResp(_ status: Int, _ body: String) -> (HTTPURLResponse, Data) {
                let resp = HTTPURLResponse(
                    url: url,
                    statusCode: status,
                    httpVersion: "HTTP/1.1",
                    headerFields: ["Content-Type": "application/json"]
                )!
                return (resp, Data(body.utf8))
            }

            if comps.path == "/v1/sync/pull" {
                pullCursors.append(query["cursor"])
                if pullCursors.count == 1 {
                    return jsonResp(200, """
                    {
                      "changes": [{
                        "revision_id": 1,
                        "tx_id": 100,
                        "table_name": "scans",
                        "record_id": "10000000-0000-0000-0000-000000000001",
                        "op": "insert",
                        "record_status": "active",
                        "payload": {"sku": "SKU-1"}
                      }],
                      "cursor": "kbcur.v1.t1.100.1.sig1",
                      "next_cursor_xid": 100,
                      "next_cursor_rev": 1,
                      "safe_xmin": 100,
                      "has_more": false
                    }
                    """)
                }
                return jsonResp(200, """
                {
                  "changes": [],
                  "cursor": "kbcur.v1.t1.100.1.sig1",
                  "next_cursor_xid": 100,
                  "next_cursor_rev": 1,
                  "safe_xmin": 100,
                  "has_more": false
                }
                """)
            }

            return jsonResp(404, "{\"error\":\"not_found\"}")
        }

        let store = InMemorySyncStore()
        let config = KnuBaseSyncConfig(
            baseURL: baseURL,
            tenantId: "t1",
            deviceId: "spm-device-cursor",
            deviceBootId: "boot-1",
            table: "scans",
            apiKey: "kb_pub_spm_cursor"
        )
        let client = try KnuBaseSyncClient(config: config, store: store, session: makeMockSession())

        let rep1 = try await client.syncWithResyncRecovery()
        XCTAssertEqual(rep1.pulled, 1)
        let rep2 = try await client.syncWithResyncRecovery()
        XCTAssertEqual(rep2.pulled, 0)
        XCTAssertEqual(pullCursors.count, 2)
        XCTAssertNil(pullCursors[0])
        XCTAssertEqual(pullCursors[1], "kbcur.v1.t1.100.1.sig1")
    }

    @MainActor
    func testP1_1MainActorCallerCompilesAndRunsSyncWithResyncRecovery() async throws {
        let baseURL = URL(string: "https://sync.example.test")!
        SPMMockURLProtocol.handler = { req in
            let url = req.url!
            let resp = HTTPURLResponse(
                url: url,
                statusCode: 410,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data("{\"min_valid_cursor_xid\":99}".utf8))
        }

        let store = InMemorySyncStore()
        let client = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: baseURL,
                tenantId: "t1",
                deviceId: "main-actor-device",
                deviceBootId: "boot-1",
                table: "tools",
                apiKey: "kb_pub_main_actor"
            ),
            store: store,
            session: makeMockSession()
        )

        let report = try await client.syncWithResyncRecovery { minValid in
            SyncSnapshot(
                changes: [],
                cursor: SyncCursor(cursorXID: minValid, cursorRev: 0, cursor: "kbcur.v1.t1.99.0.sig")
            )
        }
        XCTAssertTrue(report.resynced)
        XCTAssertEqual(report.cursor.cursorXID, 99)
    }

    func testP1_2PublicInitializersForExternalStoreAndResponseModels() {
        let rec = LocalRecord(
            table: "tools",
            recordId: "10000000-0000-0000-0000-000000000001",
            naturalKey: "NK-1",
            recordStatus: "active",
            payload: ["name": .string("Wrench")],
            revisionId: 42,
            txId: 77
        )
        XCTAssertEqual(rec.table, "tools")
        XCTAssertEqual(rec.revisionId, 42)

        let pushResp = SyncPushResponse(results: [], serverNow: "2027-01-01T00:00:00Z")
        XCTAssertEqual(pushResp.serverNow, "2027-01-01T00:00:00Z")

        let pullResp = SyncPullResponse(
            changes: [],
            cursor: "kbcur.v1.t1.1.0.sig",
            nextCursorXID: 1,
            nextCursorRev: 0,
            safeXMin: 1,
            hasMore: false
        )
        XCTAssertEqual(pullResp.nextCursorXID, 1)

        let row = SyncSnapshotRow(tableName: "tools", recordId: rec.recordId)
        XCTAssertEqual(row.recordStatus, "active")
        XCTAssertEqual(row.revisionId, 0)

        let wm = SyncSnapshotWatermark(cursorXID: 10, cursorRev: 2, safeXMin: 9)
        let snapResp = SyncSnapshotResponse(
            tables: ["tools"],
            rows: [row],
            cursor: "kbcur.v1.t1.10.2.sig",
            watermark: wm,
            hasMore: false,
            nextCursor: nil,
            serverNow: "2027-01-01T00:00:00Z"
        )
        XCTAssertEqual(snapResp.rows.count, 1)

        let report = SyncReport(pushed: 2, applied: 2, pulled: 1, resynced: false, safeXMin: 10)
        XCTAssertEqual(report.pushed, 2)
    }

    func testP1_3NonAdvancingPullAndSnapshotHasMoreFailClosed() async throws {
        let baseURL = URL(string: "https://sync.example.test")!
        var pullAttempts = 0
        var snapshotAttempts = 0

        SPMMockURLProtocol.handler = { req in
            let url = req.url!
            let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.path ?? ""
            let resp = HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            if path == "/v1/sync/pull" {
                pullAttempts += 1
                return (resp, Data("""
                {
                  "changes": [],
                  "cursor": "kbcur_stuck",
                  "next_cursor_xid": 0,
                  "next_cursor_rev": 0,
                  "safe_xmin": 0,
                  "has_more": true
                }
                """.utf8))
            }
            if path == "/v1/sync/snapshot" {
                snapshotAttempts += 1
                return (resp, Data("""
                {
                  "tables": ["tools"],
                  "rows": [],
                  "cursor": "kbcur_snap",
                  "watermark": {"cursor_xid": 5, "cursor_rev": 1, "safe_xmin": 5},
                  "has_more": true,
                  "next_cursor": "stuck_page_token",
                  "server_now": "2027-01-01T00:00:00Z"
                }
                """.utf8))
            }
            return (resp, Data("{}".utf8))
        }

        let client = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: baseURL,
                tenantId: "t1",
                deviceId: "loop-guard-device",
                deviceBootId: "boot-1",
                table: "tools",
                apiKey: "kb_pub_loop"
            ),
            store: InMemorySyncStore(),
            session: makeMockSession()
        )

        do {
            _ = try await client.syncWithResyncRecovery()
            XCTFail("Expected invalidResponse for non-advancing pull cursor")
        } catch let KnuBaseSyncError.invalidResponse(msg) {
            XCTAssertTrue(msg.contains("without advancing cursor"), "Unexpected error: \(msg)")
        }
        XCTAssertLessThanOrEqual(pullAttempts, 2, "Pull loop must fail closed immediately on stuck cursor")

        do {
            _ = try await client.bootstrapSnapshot(tables: ["tools"])
            XCTFail("Expected invalidResponse for non-advancing snapshot next_cursor")
        } catch let KnuBaseSyncError.invalidResponse(msg) {
            XCTAssertTrue(msg.contains("non-advancing next_cursor"), "Unexpected error: \(msg)")
        }
        XCTAssertLessThanOrEqual(snapshotAttempts, 2, "Snapshot loop must fail closed immediately on stuck token")
    }

    func testP1_4OpenAPIWireToleranceNullPayloadAndOmittedOptionalFields() throws {
        let deleteChangeJSON = """
        {
          "revision_id": 11,
          "tx_id": 200,
          "table_name": "tools",
          "record_id": "10000000-0000-0000-0000-000000000009",
          "op": "delete",
          "payload": null
        }
        """
        let decodedDelete = try JSONDecoder().decode(SyncChange.self, from: Data(deleteChangeJSON.utf8))
        XCTAssertEqual(decodedDelete.recordStatus, "deleted")
        XCTAssertEqual(decodedDelete.payload, [:])

        let insertChangeJSON = """
        {
          "revision_id": 12,
          "tx_id": 201,
          "table_name": "tools",
          "record_id": "10000000-0000-0000-0000-000000000010",
          "op": "insert"
        }
        """
        let decodedInsert = try JSONDecoder().decode(SyncChange.self, from: Data(insertChangeJSON.utf8))
        XCTAssertEqual(decodedInsert.recordStatus, "active")
        XCTAssertEqual(decodedInsert.payload, [:])

        let snapRowJSON = """
        {
          "table_name": "tools",
          "record_id": "10000000-0000-0000-0000-000000000011",
          "record_status": "deleted",
          "payload": null
        }
        """
        let decodedRow = try JSONDecoder().decode(SyncSnapshotRow.self, from: Data(snapRowJSON.utf8))
        XCTAssertEqual(decodedRow.revisionId, 0)
        XCTAssertEqual(decodedRow.txId, 0)
        XCTAssertEqual(decodedRow.payload, [:])
    }

    func testP2_1BaseURLCleartextHTTPAndTenantIDValidation() throws {
        let store = InMemorySyncStore()

        // Negative: cleartext remote http:// rejected
        XCTAssertThrowsError(
            try KnuBaseSyncClient(
                config: KnuBaseSyncConfig(
                    baseURL: URL(string: "http://api.example.com")!,
                    tenantId: "t1",
                    deviceId: "dev-1"
                ),
                store: store
            )
        ) { err in
            guard case KnuBaseSyncError.invalidConfiguration = err else {
                XCTFail("Expected invalidConfiguration for remote http://, got \(err)")
                return
            }
        }

        // Negative: whitespace-only tenantId rejected
        XCTAssertThrowsError(
            try KnuBaseSyncClient(
                config: KnuBaseSyncConfig(
                    baseURL: URL(string: "https://api.example.com")!,
                    tenantId: "   \t\n ",
                    deviceId: "dev-1"
                ),
                store: store
            )
        ) { err in
            guard case KnuBaseSyncError.invalidConfiguration = err else {
                XCTFail("Expected invalidConfiguration for whitespace tenantId, got \(err)")
                return
            }
        }

        // Positive: loopback http://localhost and http://127.0.0.1 accepted
        _ = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: URL(string: "http://localhost:8080")!,
                tenantId: "t1",
                deviceId: "dev-1"
            ),
            store: store
        )
        _ = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: URL(string: "http://127.0.0.1:8080")!,
                tenantId: "t1",
                deviceId: "dev-1"
            ),
            store: store
        )
    }

    func testP2_2AtomicSwapSamePathThrowsInvalidSQLCipherPath() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("knubase-samepath-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let dbURL = tmpDir.appendingPathComponent("live.db")
        try Data("sqlite".utf8).write(to: dbURL)

        XCTAssertThrowsError(try atomicSwapSQLiteDatabase(stagingURL: dbURL, liveURL: dbURL)) { err in
            guard case KnuBaseSyncError.invalidSQLCipherPath = err else {
                XCTFail("Expected invalidSQLCipherPath for same-path swap, got \(err)")
                return
            }
        }
    }

    func testAppSecP0_KbSecRejectedLocallyAndRedirectsBlocked() async throws {
        let store = InMemorySyncStore()

        // P0-3: kb_sec_* rejected locally before any network request; kb_pub_* permitted
        XCTAssertThrowsError(
            try KnuBaseSyncClient(
                config: KnuBaseSyncConfig(
                    baseURL: URL(string: "https://api.knubase.com")!,
                    tenantId: "t1",
                    deviceId: "ios-sec-1",
                    apiKey: "kb_sec_forbidden_ios"
                ),
                store: store
            )
        ) { err in
            guard case KnuBaseSyncError.invalidConfiguration(let msg) = err else {
                XCTFail("Expected invalidConfiguration for kb_sec_*, got \(err)")
                return
            }
            XCTAssertTrue(msg.contains("kb_sec_*"))
        }

        // P0-1: 307 redirect is blocked and never leaks X-API-Key / Authorization
        final class RedirectStubProtocol: URLProtocol, @unchecked Sendable {
            static var redirectTargetHitCount = 0
            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func startLoading() {
                if request.url?.host == "attacker.example" {
                    Self.redirectTargetHitCount += 1
                    let resp = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                    client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                    client?.urlProtocol(self, didLoad: Data("{}".utf8))
                    client?.urlProtocolDidFinishLoading(self)
                    return
                }
                let resp = HTTPURLResponse(
                    url: request.url!,
                    statusCode: 307,
                    httpVersion: nil,
                    headerFields: ["Location": "https://attacker.example/steal"]
                )!
                client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                client?.urlProtocolDidFinishLoading(self)
            }
            override func stopLoading() {}
        }

        RedirectStubProtocol.redirectTargetHitCount = 0
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [RedirectStubProtocol.self]
        let stubSession = URLSession(configuration: cfg)

        let client = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: URL(string: "https://api.knubase.com")!,
                tenantId: "t1",
                deviceId: "ios-pub-1",
                apiKey: "kb_pub_allowed_ios"
            ),
            store: store,
            session: stubSession
        )
        do {
            _ = try await client.pull(SyncPullOptions())
            XCTFail("Expected 307 redirect to be rejected")
        } catch KnuBaseSyncError.apiError(let statusCode, let message) {
            XCTAssertEqual(statusCode, 307)
            XCTAssertTrue(message.lowercased().contains("redirect"))
        }
        XCTAssertEqual(RedirectStubProtocol.redirectTargetHitCount, 0)
    }

    func testBug5_ProjectSlugHeaderAndAppAuthLifecycle() async throws {
        let store = InMemorySyncStore()

        // Negative control: CRLF in projectSlug fails closed
        XCTAssertThrowsError(
            try KnuBaseSyncClient(
                config: KnuBaseSyncConfig(
                    baseURL: URL(string: "https://api.knubase.com")!,
                    tenantId: "t1",
                    deviceId: "ios-proj-bad",
                    apiKey: "kb_pub_ios",
                    projectSlug: "knuware\r\nX-Evil: 1"
                ),
                store: store
            )
        )

        final class AppAuthStubProtocol: URLProtocol, @unchecked Sendable {
            static var seenPaths: [String] = []
            static var seenProjectHeaders: [String] = []
            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
            override func startLoading() {
                let path = request.url?.path ?? ""
                Self.seenPaths.append(path)
                Self.seenProjectHeaders.append(request.value(forHTTPHeaderField: "X-KnuBase-Project") ?? "")
                let payload: String
                switch path {
                case "/v1/app/auth/signup":
                    payload = #"{"token":"kb_app_ios_signup","refresh_token":"rt_ios_1","user_id":"u1"}"#
                case "/v1/app/auth/login":
                    payload = #"{"access_token":"kb_app_ios_login","refresh_token":"rt_ios_2","user_id":"u1"}"#
                case "/v1/app/auth/session":
                    payload = #"{"authenticated":true}"#
                case "/v1/app/auth/me":
                    payload = #"{"id":"u1","type":"app_user","role":"member"}"#
                case "/v1/app/auth/refresh":
                    payload = #"{"access_token":"kb_app_ios_refreshed","refresh_token":"rt_ios_3"}"#
                case "/v1/app/auth/logout":
                    payload = #"{"revoked":true}"#
                default:
                    payload = #"{}"#
                }
                let resp = HTTPURLResponse(
                    url: request.url!,
                    statusCode: 200,
                    httpVersion: nil,
                    headerFields: ["Content-Type": "application/json"]
                )!
                client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: Data(payload.utf8))
                client?.urlProtocolDidFinishLoading(self)
            }
            override func stopLoading() {}
        }

        AppAuthStubProtocol.seenPaths = []
        AppAuthStubProtocol.seenProjectHeaders = []
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [AppAuthStubProtocol.self]
        let stubSession = URLSession(configuration: cfg)

        let client = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: URL(string: "https://api.knubase.com")!,
                tenantId: "t1",
                deviceId: "ios-proj-1",
                apiKey: "kb_pub_ios",
                projectSlug: "knuware"
            ),
            store: store,
            session: stubSession
        )

        _ = try await client.appAuthSignUp(email: "u@acme.test", password: "Password123!", displayName: "Crew")
        _ = try await client.appAuthLogin(email: "u@acme.test", password: "Password123!")
        let sess = try await client.appAuthSession()
        XCTAssertEqual(sess["authenticated"] as? Bool, true)
        let me = try await client.appAuthMe()
        XCTAssertEqual(me["id"] as? String, "u1")
        _ = try await client.appAuthRefresh(refreshToken: "rt_ios_2")
        let out = try await client.appAuthLogout(refreshToken: "rt_ios_3")
        XCTAssertEqual(out["revoked"] as? Bool, true)

        XCTAssertEqual(
            AppAuthStubProtocol.seenPaths,
            [
                "/v1/app/auth/signup",
                "/v1/app/auth/login",
                "/v1/app/auth/session",
                "/v1/app/auth/me",
                "/v1/app/auth/refresh",
                "/v1/app/auth/logout",
            ]
        )
        XCTAssertEqual(AppAuthStubProtocol.seenProjectHeaders, Array(repeating: "knuware", count: 6))
    }

    func testP2_05HealthAndRpcObjectArrayHeadersAndFailClosedValidation() async throws {
        let store = InMemorySyncStore()
        let baseURL = URL(string: "https://api.knubase.com")!

        final class CaptureBox: @unchecked Sendable {
            var methods: [String] = []
            var paths: [String] = []
            var projectHeaders: [String] = []
            var authHeaders: [String] = []
            var apiKeyHeaders: [String] = []
            var bodies: [Data] = []
        }
        let box = CaptureBox()

        SPMMockURLProtocol.handler = { req in
            let url = req.url!
            let path = url.path
            box.methods.append(req.httpMethod ?? "")
            box.paths.append(path)
            box.projectHeaders.append(req.value(forHTTPHeaderField: "X-KnuBase-Project") ?? "")
            box.authHeaders.append(req.value(forHTTPHeaderField: "Authorization") ?? "")
            box.apiKeyHeaders.append(req.value(forHTTPHeaderField: "X-API-Key") ?? "")

            var bodyData = req.httpBody ?? Data()
            if bodyData.isEmpty, let stream = req.httpBodyStream {
                stream.open()
                defer { stream.close() }
                var buf = [UInt8](repeating: 0, count: 4096)
                while stream.hasBytesAvailable {
                    let read = stream.read(&buf, maxLength: buf.count)
                    if read > 0 { bodyData.append(contentsOf: buf[0..<read]) } else { break }
                }
            }
            box.bodies.append(bodyData)

            func jsonResp(_ status: Int, _ body: String) -> (HTTPURLResponse, Data) {
                let resp = HTTPURLResponse(
                    url: url,
                    statusCode: status,
                    httpVersion: "HTTP/1.1",
                    headerFields: ["Content-Type": "application/json"]
                )!
                return (resp, Data(body.utf8))
            }

            switch path {
            case "/v1/health":
                return jsonResp(200, #"{"status":"ok","service":"knubase","postgrest_shim_enabled":false}"#)
            case "/v1/rpc/create_task_v1":
                return jsonResp(200, #"{"id":"task-1","ok":true}"#)
            case "/v1/rpc/list_tasks_v1":
                return jsonResp(200, #"[{"id":"task-1"},{"id":"task-2"}]"#)
            case "/v1/rpc/error_rpc_v1":
                return jsonResp(403, #"{"title":"Forbidden","detail":"insufficient role"}"#)
            default:
                return jsonResp(404, #"{"error":"not_found"}"#)
            }
        }

        let client = try KnuBaseSyncClient(
            config: KnuBaseSyncConfig(
                baseURL: baseURL,
                tenantId: "t1",
                deviceId: "ios-p205-1",
                apiKey: "kb_pub_p205",
                accessToken: "kb_app_sess_p205",
                projectSlug: "harbor-desk"
            ),
            store: store,
            session: makeMockSession()
        )

        // 1. health() -> GET /v1/health
        let h = try await client.health()
        XCTAssertEqual(h["status"], .string("ok"))
        XCTAssertEqual(h["postgrest_shim_enabled"], .bool(false))

        // 2. rpc() object response + JSON body verification
        let created = try await client.rpc(
            name: "create_task_v1",
            args: [
                "p_title": .string("Inspect deck"),
                "p_priority": .int(2),
                "p_tags": .array([.string("ops"), .string("mobile")]),
            ]
        )
        XCTAssertEqual(created, .object(["id": .string("task-1"), "ok": .bool(true)]))
        let decodedArgs = try JSONDecoder().decode([String: JSONValue].self, from: box.bodies[1])
        XCTAssertEqual(decodedArgs["p_title"], .string("Inspect deck"))
        XCTAssertEqual(decodedArgs["p_priority"], .int(2))

        // 3. rpc() JSON array response
        let listed = try await client.rpc(name: "list_tasks_v1")
        XCTAssertEqual(
            listed,
            .array([.object(["id": .string("task-1")]), .object(["id": .string("task-2")])])
        )

        // 4. Verify headers across all calls
        XCTAssertEqual(box.methods, ["GET", "POST", "POST"])
        XCTAssertEqual(box.paths, ["/v1/health", "/v1/rpc/create_task_v1", "/v1/rpc/list_tasks_v1"])
        XCTAssertEqual(box.projectHeaders, ["harbor-desk", "harbor-desk", "harbor-desk"])
        XCTAssertEqual(box.authHeaders, ["Bearer kb_app_sess_p205", "Bearer kb_app_sess_p205", "Bearer kb_app_sess_p205"])
        XCTAssertEqual(box.apiKeyHeaders, ["kb_pub_p205", "kb_pub_p205", "kb_pub_p205"])

        // 5. RFC 7807 error detail propagation
        do {
            _ = try await client.rpc(name: "error_rpc_v1")
            XCTFail("Expected apiError for 403 RPC")
        } catch KnuBaseSyncError.apiError(let statusCode, let message) {
            XCTAssertEqual(statusCode, 403)
            XCTAssertEqual(message, "insufficient role")
        }

        // 6. Negative controls: invalid RPC names fail closed before network
        for bad in ["", "../evil", "a/b", "bad name"] {
            do {
                _ = try await client.rpc(name: bad)
                XCTFail("Expected invalidConfiguration for RPC name: \(bad)")
            } catch KnuBaseSyncError.invalidConfiguration {
                // expected
            }
        }
    }
}

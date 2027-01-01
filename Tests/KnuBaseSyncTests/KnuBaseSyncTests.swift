import Foundation
import KnuBaseSync
import SQLite3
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
}

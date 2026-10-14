import XCTest
@testable import AuthdogMCP

/// Runs the pure-function vectors in ../conformance/pure.
final class ConformancePureTests: XCTestCase {
    private func loadVectors() throws -> [[String: Any]] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("conformance/pure")
        var all: [[String: Any]] = []
        for file in try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            where file.pathExtension == "json" {
            let doc = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as! [String: Any]
            all += doc["vectors"] as! [[String: Any]]
        }
        return all
    }

    /// Top-level object keys of a JSON text, in document order.
    private func topLevelKeys(_ json: String) -> [String] {
        var keys: [String] = [], depth = 0, inString = false, escaped = false
        var current = "", stringStart = false
        var lastString = ""
        for ch in json {
            if inString {
                if escaped { current.append(ch); escaped = false }
                else if ch == "\\" { escaped = true; current.append(ch) }
                else if ch == "\"" { inString = false; lastString = current }
                else { current.append(ch) }
                continue
            }
            switch ch {
            case "\"": inString = true; current = ""; stringStart = true
            case "{", "[": depth += 1
            case "}", "]": depth -= 1
            case ":": if depth == 1 && stringStart { keys.append(lastString) }
            default: break
            }
        }
        return keys
    }

    func testVectors() throws {
        let vectors = try loadVectors()
        XCTAssertFalse(vectors.isEmpty)
        // Key order from the contract (the vectors' documents follow it).
        let contractOrder = ["resource", "authorization_servers", "scopes_supported",
                             "bearer_methods_supported", "resource_name"]

        for v in vectors {
            let id = v["id"] as! String
            let op = v["op"] as! String
            let input = v["input"] as! [String: Any]
            let want = v["expect"] as! [String: Any]

            switch op {
            case "requireScopes":
                let granted = input["granted"] as! [String], required = input["required"] as! [String]
                do {
                    try requireScopes(granted, required)
                    XCTAssertNil(want["error"], "\(id): expected an error")
                } catch AuthdogError.insufficientScope(let missing, _) {
                    XCTAssertEqual(want["error"] as? String, "insufficient_scope", id)
                    XCTAssertEqual(missing, want["missing"] as? [String], id)
                } catch {
                    XCTFail("\(id): unexpected \(error)")
                }
            case "challenge":
                do {
                    let c = try buildChallenge(kind: input["kind"] as! String,
                                               scopes: input["scopes"] as? [String] ?? [],
                                               resourceMetadataURL: input["resourceMetadataUrl"] as? String)
                    XCTAssertNil(want["error"], "\(id): expected an error")
                    XCTAssertEqual(c.status, want["status"] as? Int, id)
                    XCTAssertEqual(c.header, want["header"] as? String, id)
                } catch is AuthdogInvalidArgument {
                    XCTAssertEqual(want["error"] as? String, "invalid_argument", id)
                } catch {
                    XCTFail("\(id): unexpected \(error)")
                }
            case "resourceMetadata":
                do {
                    let m = try buildProtectedResourceMetadata(
                        resource: input["resource"] as! String,
                        authorizationServers: input["authorizationServers"] as? [String] ?? [],
                        scopesSupported: input["scopesSupported"] as? [String] ?? [],
                        resourceName: input["resourceName"] as? String)
                    XCTAssertNil(want["error"], "\(id): expected an error")
                    let text = m.json()
                    let doc = try JSONSerialization.jsonObject(with: Data(text.utf8)) as! NSDictionary
                    let expected = want["document"] as! [String: Any]
                    XCTAssertEqual(doc, expected as NSDictionary, id)
                    let expectedOrder = contractOrder.filter { expected.keys.contains($0) }
                    XCTAssertEqual(topLevelKeys(text), expectedOrder, "\(id): key order")
                    XCTAssertEqual(m.keys, expectedOrder, id)
                } catch is AuthdogInvalidArgument {
                    XCTAssertEqual(want["error"] as? String, "invalid_argument", id)
                }
            default:
                XCTFail("unknown op \(op)")
            }
        }
    }
}

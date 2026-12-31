import Foundation
import CryptoKit
import UIKit

enum MobileRunError: Error { case missingResource, inconsistentBundle }

struct MobileRunner {
    static func resource(_ name: String, _ ext: String) throws -> Data {
        guard let url = Bundle.main.url(forResource: name, withExtension: ext) else {
            throw MobileRunError.missingResource
        }
        let data = try Data(contentsOf: url)
        guard data.count <= 1024*1024 else { throw MobileRunError.inconsistentBundle }
        return data
    }
    static func run() throws -> Data {
        let bytes = try resource("vectors", "tsv")
        guard let meta = try JSONSerialization.jsonObject(with: resource("manifest", "json")) as? [String: Any],
              let total = meta["total"] as? Int, let version = meta["version"] as? String,
              let text = String(data: bytes, encoding: .ascii) else { throw MobileRunError.inconsistentBundle }
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        guard meta["fixture_sha256"] as? String == digest else { throw MobileRunError.inconsistentBundle }
        var lines = text.components(separatedBy: "\n")
        guard lines.last == "", lines.count == total + 1 else { throw MobileRunError.inconsistentBundle }
        lines.removeLast()
        var ids = Set<String>(), results = [[String: String]]()
        var passed = 0, failed = 0, errors = 0
        for line in lines {
            let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard let id = fields.first, ids.insert(id).inserted else { throw MobileRunError.inconsistentBundle }
            let status: String
            do {
                if try verify(fields) { status = "pass"; passed += 1 }
                else { status = "fail"; failed += 1 }
            } catch { status = "error"; errors += 1 }
            results.append(["id": id, "status": status])
        }
        #if targetEnvironment(simulator)
        let environment = "simulator"
        #else
        let environment = "device-reported"
        #endif
        let result: [String: Any] = [
            "schema": "pst-mobile-report-v1", "version": version, "fixture_sha256": digest,
            "platform": "ios", "environment": environment,
            "os_version": ProcessInfo.processInfo.operatingSystemVersionString, "provider": "Apple CryptoKit",
            "total": total, "passed": passed, "failed": failed, "errors": errors, "results": results
        ]
        return try JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted, .sortedKeys])
    }
}

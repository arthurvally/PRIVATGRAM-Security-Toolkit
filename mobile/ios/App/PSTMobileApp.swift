import SwiftUI
import UIKit

@main
struct PSTMobileApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

struct ContentView: View {
    @State private var status = "Offline synthetic AES-GCM / HKDF tests. No personal data or network access."
    @State private var running = false
    @State private var report: URL?
    @State private var started = false

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text("PRIVATGRAM Security Toolkit").font(.title.bold())
            Text(status).font(.body)
            Button("Run 292 tests", action: execute)
                .buttonStyle(.borderedProminent).disabled(running)
            if let report {
                ShareLink(item: report) { Label("Share JSON report", systemImage: "square.and.arrow.up") }
            }
            Spacer()
        }
        .padding(28)
        .onAppear {
            if !started && ProcessInfo.processInfo.arguments.contains("--autorun") {
                started = true
                execute()
            }
        }
    }

    private func execute() {
        running = true
        report = nil
        status = "Running tests…"
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let directory = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask,
                                                            appropriateFor: nil, create: true)
                let output = directory.appendingPathComponent("pst-mobile-report.json")
                if FileManager.default.fileExists(atPath: output.path) {
                    try FileManager.default.removeItem(at: output)
                }
                let data = try MobileRunner.run()
                try data.write(to: output, options: .atomic)
                guard let result = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let passed = result["passed"] as? Int, let total = result["total"] as? Int,
                      let failed = result["failed"] as? Int, let errors = result["errors"] as? Int,
                      let environment = result["environment"] as? String else {
                    throw MobileRunError.inconsistentBundle
                }
                DispatchQueue.main.async {
                    status = "\(passed)/\(total) passed • \(failed) mismatches • \(errors) errors\nApple CryptoKit • \(environment)"
                    report = output
                    running = false
                }
            } catch {
                DispatchQueue.main.async {
                    status = "Test execution error: \(type(of: error))"
                    running = false
                }
            }
        }
    }
}

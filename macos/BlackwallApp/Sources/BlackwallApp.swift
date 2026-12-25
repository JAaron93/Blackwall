import AppKit
import SwiftUI
import UserNotifications

/// Lightweight macOS menu bar client for the Blackwall MCP Gateway (FR-11).
/// It polls the protected status/event files written by `blackwall tray status`
/// and the gateway bridge; it never imports the Python runtime, keeping idle
/// memory well below the 25MB budget.
@main
struct BlackwallMenuBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = TrayModel()
    private static let menuBarIcon = loadMenuBarTemplateImage()

    var body: some Scene {
        MenuBarExtra {
            MenuContent(model: model)
        } label: {
            if let icon = Self.menuBarIcon {
                Image(nsImage: icon)
            } else {
                Image(systemName: model.iconName)
                    .renderingMode(.template)
            }
        }
        .menuBarExtraStyle(.menu)
    }

    private static func loadMenuBarTemplateImage() -> NSImage? {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent("MenuBarIconTemplate.png"),
              let image = NSImage(contentsOf: url)
        else {
            return nil
        }
        image.isTemplate = true
        let targetHeight: CGFloat = 18
        let aspect = image.size.height > 0 ? image.size.width / image.size.height : 1.0
        image.size = NSSize(width: targetHeight * aspect, height: targetHeight)
        return image
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}

@MainActor
final class TrayModel: ObservableObject {
    @Published private(set) var state = "offline"
    @Published private(set) var signatureCount = 0
    @Published private(set) var incidents: [String] = []

    private var executablePath = ""
    private var cliPrefix: [String] = []
    private let home = FileManager.default.homeDirectoryForCurrentUser
    private var lastEventID: String?
    private var didSeedEvents = false
    private var timer: Timer?

    private var statusURL: URL {
        home.appendingPathComponent(".blackwall/tray_status.json")
    }

    private var eventsURL: URL {
        home.appendingPathComponent(".blackwall/tray_events.jsonl")
    }

    init() {
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    deinit {
        timer?.invalidate()
    }

    var iconName: String {
        switch state {
        case "blocked": return "shield.fill"
        case "quarantine": return "shield.exclamation"
        case "protected": return "shield.checkered"
        default: return "shield.slash"
        }
    }

    var statusLabel: String {
        switch state {
        case "blocked": return "Threat Blocked"
        case "quarantine": return "Quarantine"
        case "protected": return "Protected"
        default: return "Stopped"
        }
    }

    func refresh() {
        if let data = try? Data(contentsOf: statusURL),
           let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            state = json["state"] as? String ?? state
            signatureCount = json["signature_count"] as? Int ?? signatureCount
            incidents = json["recent_incidents"] as? [String] ?? incidents
            executablePath = json["executable_path"] as? String ?? executablePath
            cliPrefix = json["cli_prefix"] as? [String] ?? cliPrefix
        }

        guard let text = try? String(contentsOf: eventsURL, encoding: .utf8) else { return }
        let lines = text.split(separator: "\n").suffix(50)
        let events = lines.compactMap { line -> [String: Any]? in
            guard let data = line.data(using: .utf8) else { return nil }
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        }
        guard didSeedEvents, let marker = lastEventID else {
            didSeedEvents = true
            lastEventID = events.last?["id"] as? String
            return
        }
        guard let index = events.firstIndex(where: { ($0["id"] as? String) == marker }) else {
            lastEventID = events.last?["id"] as? String
            return
        }
        for event in events[(index + 1)...] {
            guard let identifier = event["id"] as? String else { continue }
            lastEventID = identifier
            deliver(event)
        }
    }

    private func deliver(_ event: [String: Any]) {
        let content = UNMutableNotificationContent()
        content.title = event["title"] as? String ?? "Blackwall"
        content.body = event["body"] as? String ?? ""
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }

    func register(_ tool: String) {
        let process = Process()
        // cliPrefix comes from blackwall.gateway.service.resolve_executable():
        // either ["blackwall"] or ["python", "-m", "blackwall.cli"].
        let bundledCLI = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/blackwall")
        if !cliPrefix.isEmpty {
            process.executableURL = URL(fileURLWithPath: cliPrefix[0])
            process.arguments = Array(cliPrefix.dropFirst()) + ["tray", "register", "--tool", tool]
        } else if FileManager.default.isExecutableFile(atPath: bundledCLI.path) {
            process.executableURL = bundledCLI
            process.arguments = ["tray", "register", "--tool", tool]
        } else {
            process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            process.arguments = ["blackwall", "tray", "register", "--tool", tool]
        }
        do {
            try process.run()
            process.waitUntilExit()
            if process.terminationStatus != 0 {
                showError("Registration failed for \(tool) (exit \(process.terminationStatus)).")
            }
        } catch {
            showError("Could not launch Blackwall for \(tool): \(error.localizedDescription)")
        }
    }

    private func showError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "Blackwall"
        alert.informativeText = message
        alert.runModal()
    }
}

struct MenuContent: View {
    @ObservedObject var model: TrayModel

    var body: some View {
        Label(model.statusLabel, systemImage: model.iconName)
        Text("Service: \(model.state == "offline" ? "Stopped" : "Running")")
        Text("Threat signatures: \(model.signatureCount)")
        ForEach(Array(model.incidents.prefix(3)), id: \.self) { incident in
            Text("Recent: \(incident)")
        }
        Divider()
        Button("Register in Claude Desktop") { model.register("claude-desktop") }
        Button("Register in Cursor") { model.register("cursor") }
        Button("Register in Warp Terminal") { model.register("warp") }
        Button("Register in Google Antigravity") { model.register("antigravity") }
        Divider()
        Button("Quit Blackwall") { NSApp.terminate(nil) }
    }
}

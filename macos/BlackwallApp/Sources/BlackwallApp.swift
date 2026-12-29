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
    private static let menuBarIcon = loadMenuBarTemplateImage()

    var body: some Scene {
        MenuBarExtra {
            MenuContent(
                model: appDelegate.model,
                headerIcon: Self.menuBarIcon,
                onShowAbout: { appDelegate.showAboutWindow() }
            )
        } label: {
            if let icon = Self.menuBarIcon {
                Image(nsImage: icon)
            } else {
                Image(systemName: appDelegate.model.iconName)
                    .renderingMode(.template)
            }
        }
        .menuBarExtraStyle(.window)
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

final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate, NSWindowDelegate {
    static let onboardingCompletedKey = "hasCompletedOnboarding"

    @MainActor lazy var model = TrayModel()
    @MainActor private var aboutWindow: NSWindow?
    @MainActor private var onboardingWindow: NSWindow?

    func applicationDidFinishLaunching(_ notification: Notification) {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }

        Task { @MainActor [weak self] in
            guard let self else { return }
            if !UserDefaults.standard.bool(forKey: Self.onboardingCompletedKey) {
                self.showOnboardingWindow()
            }
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    @MainActor
    func showAboutWindow() {
        if let existing = aboutWindow {
            NSApp.activate(ignoringOtherApps: true)
            existing.makeKeyAndOrderFront(nil)
            return
        }

        let hostingController = NSHostingController(
            rootView: AboutView(onShowOnboarding: { [weak self] in
                self?.showOnboardingWindow()
            })
        )
        let window = NSWindow(contentViewController: hostingController)
        window.title = "About Blackwall"
        window.styleMask = [.titled, .closable, .fullSizeContentView]
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.backgroundColor = .clear
        window.setContentSize(NSSize(width: 340, height: 376))
        window.center()
        aboutWindow = window

        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    @MainActor
    func showOnboardingWindow() {
        if let existing = onboardingWindow {
            model.refresh()
            NSApp.activate(ignoringOtherApps: true)
            existing.makeKeyAndOrderFront(nil)
            return
        }

        let view = OnboardingView(
            model: model,
            onComplete: { [weak self] in
                UserDefaults.standard.set(true, forKey: Self.onboardingCompletedKey)
                self?.onboardingWindow?.close()
            }
        )
        let hostingController = NSHostingController(rootView: view)
        let window = NSWindow(contentViewController: hostingController)
        window.title = "Welcome to Blackwall"
        window.styleMask = [.titled, .closable, .fullSizeContentView]
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.isReleasedWhenClosed = false
        window.backgroundColor = .clear
        window.setContentSize(NSSize(width: 420, height: 500))
        window.center()
        window.delegate = self
        onboardingWindow = window

        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        guard let closedWindow = notification.object as? NSWindow else { return }
        MainActor.assumeIsolated {
            if closedWindow === onboardingWindow {
                UserDefaults.standard.set(true, forKey: Self.onboardingCompletedKey)
            }
        }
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

    var statusSubtitle: String {
        switch state {
        case "blocked": return "Threat intercepted at gateway"
        case "quarantine": return "Action held for review"
        case "protected": return "Monitoring local MCP traffic"
        default: return "Gateway daemon is offline"
        }
    }

    var statusTint: Color {
        switch state {
        case "blocked": return .red
        case "quarantine": return .orange
        case "protected": return Color(red: 0.13, green: 0.63, blue: 0.42)
        default: return .secondary
        }
    }

    var isRunning: Bool {
        state != "offline"
    }

    var appVersion: String {
        guard let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String,
              !short.isEmpty
        else {
            return "dev"
        }
        return "v\(short)"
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
        var stagedAttachmentURL: URL?
        if let (attachment, tempURL) = makeNotificationAttachment(for: event) {
            content.attachments = [attachment]
            stagedAttachmentURL = tempURL
        }
        let request = UNNotificationRequest(
            identifier: UUID().uuidString,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { error in
            if let url = stagedAttachmentURL {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    private func makeNotificationAttachment(
        for event: [String: Any]
    ) -> (UNNotificationAttachment, URL)? {
        let rawState = (event["state"] as? String)?.lowercased()
        let rawTitle = (event["title"] as? String)?.lowercased() ?? ""
        let filename: String
        if rawState == "blocked" || (rawState == nil && rawTitle.contains("blocked")) {
            filename = "NotifyBlocked.png"
        } else if rawState == "quarantine" || (rawState == nil && rawTitle.contains("quarantine")) {
            filename = "NotifyQuarantine.png"
        } else {
            return nil
        }

        guard let sourceURL = Bundle.main.resourceURL?.appendingPathComponent(filename),
              FileManager.default.fileExists(atPath: sourceURL.path)
        else {
            return nil
        }

        // UNNotificationAttachment moves the URL it receives into the system
        // attachment store; always stage a temporary copy so Contents/Resources
        // remains intact and code-signature valid.
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(UUID().uuidString)-\(filename)")
        do {
            try FileManager.default.copyItem(at: sourceURL, to: tempURL)
            let attachment = try UNNotificationAttachment(
                identifier: UUID().uuidString,
                url: tempURL,
                options: nil
            )
            return (attachment, tempURL)
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
            return nil
        }
    }

    func register(_ tool: String) {
        let cliPrefix = self.cliPrefix
        let bundledCLI = Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/blackwall")
        // Run the CLI subprocess off the MainActor so polling, menu rendering and
        // popover interaction stay responsive while registration is in flight.
        Task.detached(priority: .userInitiated) {
            if case .failed(let message) = TrayModel.runRegistration(
                tool: tool,
                cliPrefix: cliPrefix,
                bundledCLI: bundledCLI
            ) {
                await MainActor.run {
                    TrayModel.showError(message)
                }
            }
        }
    }

    private enum RegistrationResult {
        case success
        case failed(String)
    }

    private nonisolated static func runRegistration(
        tool: String,
        cliPrefix: [String],
        bundledCLI: URL
    ) -> RegistrationResult {
        let process = Process()
        // cliPrefix comes from blackwall.gateway.service.resolve_executable():
        // either ["blackwall"] or ["python", "-m", "blackwall.cli"].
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
                return .failed("Registration failed for \(tool) (exit \(process.terminationStatus)).")
            }
            return .success
        } catch {
            return .failed("Could not launch Blackwall for \(tool): \(error.localizedDescription)")
        }
    }

    private static func showError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "Blackwall"
        alert.informativeText = message
        alert.runModal()
    }
}

struct MenuContent: View {
    @ObservedObject var model: TrayModel
    var headerIcon: NSImage? = nil
    var onShowAbout: () -> Void = {}

    private let columns = [
        GridItem(.flexible(), spacing: 8),
        GridItem(.flexible(), spacing: 8),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection
            statusCard
            statsRow
            incidentsSection
            quickRegisterSection
            Divider()
                .opacity(0.5)
            footerRow
        }
        .padding(14)
        .frame(width: 320)
        .background(.ultraThinMaterial)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var headerSection: some View {
        ZStack {
            // Subtle sweeping orbital hairline echoing Flared Variant 1.
            Ellipse()
                .stroke(Color.primary.opacity(0.07), lineWidth: 1)
                .frame(width: 240, height: 52)
                .rotationEffect(.degrees(-12))
                .offset(x: 42, y: 2)
            Ellipse()
                .stroke(Color.primary.opacity(0.045), lineWidth: 0.8)
                .frame(width: 256, height: 60)
                .rotationEffect(.degrees(-12))
                .offset(x: 42, y: 2)

            HStack(spacing: 10) {
                Group {
                    if let icon = headerIcon {
                        Image(nsImage: icon)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 26, height: 22)
                    } else {
                        Image(systemName: "shield.checkered")
                            .font(.system(size: 16, weight: .semibold))
                            .frame(width: 26, height: 22)
                    }
                }
                .foregroundStyle(.primary)

                VStack(alignment: .leading, spacing: 1) {
                    Text("BLACKWALL")
                        .font(.system(size: 12.5, weight: .semibold))
                        .tracking(2.6)
                        .foregroundStyle(.primary)
                    Text("MCP Gateway")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Text(model.appVersion)
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(
                        Capsule()
                            .fill(Color.primary.opacity(0.06))
                    )
                    .overlay(
                        Capsule()
                            .stroke(Color.primary.opacity(0.10), lineWidth: 0.75)
                    )
            }
        }
        .clipped()
    }

    private var statusCard: some View {
        HStack(spacing: 11) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(model.statusTint.opacity(0.15))
                    .frame(width: 38, height: 38)
                Image(systemName: model.iconName)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(model.statusTint)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(model.statusLabel)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.primary)
                Text(model.statusSubtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            HStack(spacing: 5) {
                Circle()
                    .fill(model.statusTint)
                    .frame(width: 6.5, height: 6.5)
                Text(model.isRunning ? "On" : "Off")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(model.statusTint)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                Capsule()
                    .fill(model.statusTint.opacity(0.12))
            )
            .accessibilityLabel("Service: \(model.isRunning ? "Running" : "Stopped")")
        }
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(Color.primary.opacity(0.04))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(model.statusTint.opacity(0.24), lineWidth: 1)
        )
    }

    private var statsRow: some View {
        HStack(spacing: 8) {
            StatTile(
                title: "Threat Signatures",
                value: "\(model.signatureCount)",
                systemImage: "waveform.path.ecg"
            )
            StatTile(
                title: "Recent Alerts",
                value: "\(model.incidents.count)",
                systemImage: "bell.badge"
            )
        }
    }

    private var incidentsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("RECENT ACTIVITY")
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(1.1)
                .foregroundStyle(.secondary)

            if model.incidents.isEmpty {
                HStack(spacing: 7) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Text("No recent incidents")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(Color.primary.opacity(0.03))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .stroke(Color.primary.opacity(0.06), lineWidth: 0.75)
                )
            } else {
                VStack(spacing: 5) {
                    ForEach(Array(model.incidents.prefix(3).enumerated()), id: \.offset) { _, incident in
                        HStack(alignment: .top, spacing: 7) {
                            Image(systemName: "exclamationmark.triangle")
                                .font(.system(size: 10.5, weight: .semibold))
                                .foregroundStyle(model.statusTint)
                                .padding(.top, 1.5)
                            Text(incident)
                                .font(.system(size: 11))
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 6)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(Color.primary.opacity(0.035))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .stroke(Color.primary.opacity(0.06), lineWidth: 0.75)
                        )
                    }
                }
            }
        }
    }

    private var quickRegisterSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("QUICK CONNECT")
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(1.1)
                .foregroundStyle(.secondary)

            LazyVGrid(columns: columns, spacing: 8) {
                ToolRegisterButton(title: "Claude Desktop", systemImage: "bubble.left.and.text.bubble.right") {
                    model.register("claude-desktop")
                }
                ToolRegisterButton(title: "Cursor", systemImage: "cursorarrow.rays") {
                    model.register("cursor")
                }
                ToolRegisterButton(title: "Warp Terminal", systemImage: "terminal") {
                    model.register("warp")
                }
                ToolRegisterButton(title: "Antigravity", systemImage: "sparkles") {
                    model.register("antigravity")
                }
            }
        }
    }

    private var footerRow: some View {
        HStack(spacing: 12) {
            Button {
                model.refresh()
            } label: {
                Label("Refresh", systemImage: "arrow.clockwise")
                    .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)

            Button {
                onShowAbout()
            } label: {
                Label("About", systemImage: "info.circle")
                    .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)

            Spacer()

            Button {
                NSApp.terminate(nil)
            } label: {
                Label("Quit Blackwall", systemImage: "power")
                    .font(.system(size: 11, weight: .medium))
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
        }
    }
}

private struct StatTile: View {
    let title: String
    let value: String
    let systemImage: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 1) {
                Text(value)
                    .font(.system(size: 14, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(.primary)
                Text(title)
                    .font(.system(size: 9.5, weight: .medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(Color.primary.opacity(0.035))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .stroke(Color.primary.opacity(0.07), lineWidth: 0.75)
        )
    }
}

private struct ToolRegisterButton: View {
    let title: String
    let systemImage: String
    let action: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.secondary)
                    .frame(width: 14)
                Text(title)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(Color.primary.opacity(isHovered ? 0.10 : 0.045))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .stroke(Color.primary.opacity(isHovered ? 0.22 : 0.09), lineWidth: 0.75)
            )
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
    }
}

struct AboutView: View {
    var onShowOnboarding: () -> Void = {}

    private static let repoURL = URL(string: "https://github.com/JAaron93/Blackwall")!
    private static let releasesURL = URL(string: "https://github.com/JAaron93/Blackwall/releases")!
    private static let changelogURL = URL(
        string: "https://github.com/JAaron93/Blackwall/blob/main/CHANGELOG.md"
    )!

    private var appIcon: NSImage? {
        if let url = Bundle.main.resourceURL?.appendingPathComponent("AppIcon-1024.png"),
           let image = NSImage(contentsOf: url) {
            return image
        }
        return NSApp.applicationIconImage
    }

    private var versionDescription: String {
        let info = Bundle.main.infoDictionary
        let short = info?["CFBundleShortVersionString"] as? String
        let build = info?["CFBundleVersion"] as? String
        if let short, !short.isEmpty {
            if let build, !build.isEmpty, build != short {
                return "Version \(short) (Build \(build))"
            }
            return "Version \(short)"
        }
        return "Development Build"
    }

    var body: some View {
        ZStack {
            // Subtle orbital hairline rings echoing Flared Variant 1.
            Ellipse()
                .stroke(Color.primary.opacity(0.065), lineWidth: 1.2)
                .frame(width: 390, height: 112)
                .rotationEffect(.degrees(-18))
                .offset(x: 6, y: -62)
            Ellipse()
                .stroke(Color.primary.opacity(0.04), lineWidth: 0.9)
                .frame(width: 416, height: 128)
                .rotationEffect(.degrees(-18))
                .offset(x: 6, y: -62)

            VStack(spacing: 14) {
                Spacer(minLength: 10)

                Group {
                    if let icon = appIcon {
                        Image(nsImage: icon)
                            .resizable()
                            .scaledToFit()
                    } else {
                        Image(systemName: "shield.checkered")
                            .resizable()
                            .scaledToFit()
                            .padding(18)
                    }
                }
                .frame(width: 96, height: 96)
                .shadow(color: Color.black.opacity(0.18), radius: 14, x: 0, y: 6)

                VStack(spacing: 3) {
                    Text("BLACKWALL")
                        .font(.system(size: 18, weight: .semibold))
                        .tracking(4.2)
                        .foregroundStyle(.primary)
                    Text("Agentic Security Firewall")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                }

                Text(versionDescription)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 11)
                    .padding(.vertical, 4)
                    .background(
                        Capsule()
                            .fill(Color.primary.opacity(0.06))
                    )
                    .overlay(
                        Capsule()
                            .stroke(Color.primary.opacity(0.10), lineWidth: 0.75)
                    )

                VStack(spacing: 3) {
                    Text("macOS MCP Gateway • Single-Host Core")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                    Text("Apache-2.0 License")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary.opacity(0.85))
                }
                .padding(.top, 2)

                HStack(spacing: 8) {
                    AboutLinkButton(title: "GitHub", systemImage: "chevron.left.forwardslash.chevron.right") {
                        NSWorkspace.shared.open(Self.repoURL)
                    }
                    AboutLinkButton(title: "Releases", systemImage: "shippingbox") {
                        NSWorkspace.shared.open(Self.releasesURL)
                    }
                    AboutLinkButton(title: "Changelog", systemImage: "doc.text") {
                        NSWorkspace.shared.open(Self.changelogURL)
                    }
                    AboutLinkButton(title: "Setup", systemImage: "sparkles") {
                        onShowOnboarding()
                    }
                }
                .padding(.top, 4)

                Spacer(minLength: 4)

                Text("© 2026 Blackwall Contributors")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary.opacity(0.75))
            }
            .padding(.horizontal, 22)
            .padding(.vertical, 20)
        }
        .frame(width: 340, height: 376)
        .background(.ultraThinMaterial)
    }
}

private struct AboutLinkButton: View {
    let title: String
    let systemImage: String
    let action: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: systemImage)
                    .font(.system(size: 10, weight: .medium))
                Text(title)
                    .font(.system(size: 11, weight: .medium))
            }
            .foregroundStyle(.primary)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(Color.primary.opacity(isHovered ? 0.11 : 0.05))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(Color.primary.opacity(isHovered ? 0.24 : 0.10), lineWidth: 0.75)
            )
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
    }
}

struct OnboardingView: View {
    @ObservedObject var model: TrayModel
    var onComplete: () -> Void = {}
    @State private var copiedCommand = false

    private let setupCommand = "blackwall init && blackwall service install"
    private let columns = [
        GridItem(.flexible(), spacing: 8),
        GridItem(.flexible(), spacing: 8),
    ]

    private var appIcon: NSImage? {
        if let url = Bundle.main.resourceURL?.appendingPathComponent("AppIcon-1024.png"),
           let image = NSImage(contentsOf: url) {
            return image
        }
        return NSApp.applicationIconImage
    }

    var body: some View {
        ZStack {
            // Subtle sweeping orbital hairline rings echoing Flared Variant 1.
            Ellipse()
                .stroke(Color.primary.opacity(0.065), lineWidth: 1.2)
                .frame(width: 470, height: 128)
                .rotationEffect(.degrees(-16))
                .offset(x: 8, y: -156)
            Ellipse()
                .stroke(Color.primary.opacity(0.04), lineWidth: 0.9)
                .frame(width: 500, height: 148)
                .rotationEffect(.degrees(-16))
                .offset(x: 8, y: -156)

            VStack(alignment: .leading, spacing: 16) {
                // Header
                VStack(spacing: 8) {
                    Group {
                        if let icon = appIcon {
                            Image(nsImage: icon)
                                .resizable()
                                .scaledToFit()
                        } else {
                            Image(systemName: "shield.checkered")
                                .resizable()
                                .scaledToFit()
                                .padding(14)
                        }
                    }
                    .frame(width: 68, height: 68)
                    .shadow(color: Color.black.opacity(0.16), radius: 10, x: 0, y: 4)

                    VStack(spacing: 2) {
                        Text("Welcome to Blackwall")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundStyle(.primary)
                        Text("Local MCP Security Gateway")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.top, 8)

                // Step 1: Gateway daemon status
                VStack(alignment: .leading, spacing: 8) {
                    Text("1. GATEWAY DAEMON")
                        .font(.system(size: 9.5, weight: .semibold))
                        .tracking(1.1)
                        .foregroundStyle(.secondary)

                    HStack(spacing: 10) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                .fill(model.statusTint.opacity(0.15))
                                .frame(width: 34, height: 34)
                            Image(systemName: model.iconName)
                                .font(.system(size: 16, weight: .semibold))
                                .foregroundStyle(model.statusTint)
                        }
                        VStack(alignment: .leading, spacing: 1) {
                            Text(model.statusLabel)
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(.primary)
                            Text(model.isRunning
                                 ? "Listening for local MCP traffic"
                                 : "Run setup below to start protection")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            model.refresh()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(.secondary)
                                .padding(6)
                                .background(Circle().fill(Color.primary.opacity(0.06)))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Refresh gateway status")
                    }

                    if !model.isRunning {
                        HStack(spacing: 8) {
                            Text(setupCommand)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(setupCommand, forType: .string)
                                copiedCommand = true
                            } label: {
                                Text(copiedCommand ? "Copied" : "Copy")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(.primary)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3.5)
                                    .background(
                                        Capsule().fill(Color.primary.opacity(0.08))
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(Color.primary.opacity(0.04))
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .stroke(Color.primary.opacity(0.08), lineWidth: 0.75)
                        )
                    }
                }
                .padding(12)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(Color.primary.opacity(0.035))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(model.statusTint.opacity(0.20), lineWidth: 0.9)
                )

                // Step 2: Connect AI tools
                VStack(alignment: .leading, spacing: 8) {
                    Text("2. CONNECT YOUR AI TOOLS")
                        .font(.system(size: 9.5, weight: .semibold))
                        .tracking(1.1)
                        .foregroundStyle(.secondary)

                    LazyVGrid(columns: columns, spacing: 8) {
                        ToolRegisterButton(
                            title: "Claude Desktop",
                            systemImage: "bubble.left.and.text.bubble.right"
                        ) {
                            model.register("claude-desktop")
                        }
                        ToolRegisterButton(title: "Cursor", systemImage: "cursorarrow.rays") {
                            model.register("cursor")
                        }
                        ToolRegisterButton(title: "Warp Terminal", systemImage: "terminal") {
                            model.register("warp")
                        }
                        ToolRegisterButton(title: "Antigravity", systemImage: "sparkles") {
                            model.register("antigravity")
                        }
                    }
                }

                // Menu bar tip
                HStack(spacing: 8) {
                    Image(systemName: "menubar.arrow.up.rectangle")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                    Text("Blackwall stays quietly in your top-right menu bar. Click the BW icon anytime for status or alerts.")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 2)

                Spacer(minLength: 0)

                // Footer CTAs
                HStack {
                    Button {
                        onComplete()
                    } label: {
                        Text("Skip for now")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)

                    Spacer()

                    Button {
                        onComplete()
                    } label: {
                        Text("Get Started")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(Color(nsColor: .windowBackgroundColor))
                            .padding(.horizontal, 16)
                            .padding(.vertical, 7)
                            .background(
                                RoundedRectangle(cornerRadius: 9, style: .continuous)
                                    .fill(Color.primary.opacity(0.86))
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 22)
            .padding(.vertical, 20)
        }
        .frame(width: 420, height: 500)
        .background(.ultraThinMaterial)
    }
}

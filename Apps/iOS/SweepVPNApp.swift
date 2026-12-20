import SwiftUI
import SweepVPNCore
import SweepVPNKit
import SweepVPNUI

@main
struct SweepVPNApp: App {
    @StateObject private var model = VPNViewModel(
        configurator: VPNConfigurator(bundleIdentifier: AppConfig.tunnelBundleID),
        appGroup: AppConfig.appGroup)
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                // HomeView draws its own header; a navigation title repeated it.
                HomeView(model: model)
                    .toolbar(.hidden, for: .navigationBar)
            }
            .task { await refreshConfiguration() }
            .onAppear { model.onAppear(); model.attachWarp() }
            .onDisappear { model.onDisappear() }
            // Not in a background launch (a widget or Control Center tap).
            .task { if UIApplication.shared.applicationState != .background { await model.connectOnOpen() } }
            .onChange(of: scenePhase) { _, phase in
                guard phase == .active else { return }
                // Picks up a change made from the widget; keeps a failure on screen.
                if !model.warpState.isFailed { model.attachWarp() }
                Task { await model.connectOnOpen(); await refreshConfiguration() }
            }
        }
    }

    /// Servers only ever come from the verified bundle — never straight off the
    /// network, never from UserDefaults.
    private func refreshConfiguration() async {
        // The WARP build has no signed server list to fetch; trying reported
        // configurationInvalid ("traffic blocked") on every launch.
        guard !model.proxyOnly else { return }
        guard let store = try? AppConfig.makeConfigStore() else {
            model.noteConfigurationFailure("No signing key is pinned in this build.")
            return
        }
        let fetcher = ConfigFetcher(url: AppConfig.configURL, store: store)
        if let bundle = fetcher.current() {
            model.load(servers: bundle.servers)
            model.noteConfigurationLoaded(version: bundle.version, servers: bundle.servers.count)
        }
        do {
            let refreshed = try await fetcher.refresh()
            model.load(servers: refreshed.servers)
            model.noteConfigurationLoaded(version: refreshed.version, servers: refreshed.servers.count)
        } catch {
            model.noteConfigurationFailure("Could not load a verified server list: \(error)")
        }
    }
}

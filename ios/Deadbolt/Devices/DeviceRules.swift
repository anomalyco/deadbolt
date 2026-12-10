import UIKit

/// How a device reads in the list, the desktop's rules (`devices.rs`).
enum DeviceLabel {
    /// Its name, or the first 8 characters of its id when it has none.
    static func name(_ device: MobileDeviceInfo) -> String {
        if let name = device.name, !name.isEmpty { return name }
        return String(device.id.prefix(8))
    }

    /// This device is what it is, whatever it's called; another device is
    /// what its name suggests.
    @MainActor static func symbol(_ device: MobileDeviceInfo) -> String {
        guard device.isThisDevice else { return symbol(forName: name(device)) }
        return UIDevice.current.userInterfaceIdiom == .pad ? "ipad" : "iphone"
    }

    /// What kind of device the name suggests: a phone, a tablet, a browser,
    /// a desktop, or (by default) a laptop.
    static func symbol(forName name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("ipad") || lower.contains("tablet") { return "ipad" }
        if ["iphone", "android", "phone", "pixel", "galaxy"].contains(where: lower.contains) { return "iphone" }
        if ["chrome", "brave", "arc", "edge", "chromium", "helium", "browser"].contains(where: lower.contains) { return "globe" }
        if ["mini", "studio", "desktop", "imac"].contains(where: lower.contains) { return "desktopcomputer" }
        return "laptopcomputer"
    }
}

/// Which devices answered the last direct sync (`syncPeers`), the only
/// honest reachability this device has: a device not tried, or that failed,
/// wasn't reachable then.
enum DeviceReach {
    static func reached(_ device: MobileDeviceInfo, in results: [MobilePeerSyncResult]) -> Bool {
        results.contains { $0.deviceId == device.id && $0.error == nil }
    }

    /// "2 of 3 devices reachable", this one included, once a direct sync
    /// has run and the vault has other devices.
    static func summary(_ devices: [MobileDeviceInfo], results: [MobilePeerSyncResult]) -> String? {
        let others = devices.filter { !$0.isThisDevice }
        guard !others.isEmpty, !results.isEmpty else { return nil }
        let reached = others.filter { reached($0, in: results) }.count
        return String(localized: "\(reached + 1) of \(others.count + 1) devices reachable")
    }
}
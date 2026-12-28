import Foundation

/// Only for IcliKit's private, temporary Payload. IcliKit copies just the app
/// and removes the entire stage on both success and failure.
enum GuestInstallExtensions {
    /// The iPhone signer visits every nested Info.plist and then scans loose
    /// Mach-Os. Set aside the entire paired Watch app, including its stubs.
    static func setAsideWatchCompanions(in stagedApp: URL) throws -> [String] {
        let watch = stagedApp.appendingPathComponent("Watch")
        guard isDirectory(watch), let main = info(stagedApp),
              main["CFBundleSupportedPlatforms"] as? [String] == ["iPhoneOS"],
              let owner = main["CFBundleIdentifier"] as? String, !owner.isEmpty else { return [] }

        let files = FileManager.default
        var skipped: [String] = []
        for child in try files.contentsOfDirectory(at: watch, includingPropertiesForKeys: nil)
            where child.pathExtension == "app" {
            guard isDirectory(child), let metadata = info(child),
                  metadata["CFBundlePackageType"] as? String == "APPL",
                  metadata["CFBundleSupportedPlatforms"] as? [String] == ["WatchOS"],
                  metadata["WKCompanionAppBundleIdentifier"] as? String == owner,
                  metadata["WKWatchKitApp"] as? Bool == true else { continue }
            try setAside(child, in: stagedApp)
            skipped.append(child.lastPathComponent)
        }
        return skipped.sorted()
    }

    private static let optionalExtensionPoints: Set<String> = [
        "com.apple.usernotifications.service",
        "com.apple.widgetkit-extension",
        "com.apple.share-services",
    ]

    /// Only omit known auxiliary extensions that would share their owner's container.
    static func setAsideConflictingExtensions(in stagedApp: URL) throws -> [String] {
        let files = FileManager.default
        let plugIns = stagedApp.appendingPathComponent("PlugIns")
        guard isDirectory(plugIns), let owner = info(stagedApp)?["CFBundleIdentifier"] as? String,
              !owner.isEmpty else { return [] }

        var skipped: [String] = []
        let children = try files.contentsOfDirectory(at: plugIns, includingPropertiesForKeys: nil)
        for child in children where child.pathExtension == "appex" {
            guard isDirectory(child), let metadata = info(child),
                  metadata["CFBundlePackageType"] as? String == "XPC!",
                  metadata["CFBundleIdentifier"] as? String == owner,
                  let point = metadata["NSExtension"] as? [String: Any],
                  let kind = point["NSExtensionPointIdentifier"] as? String,
                  optionalExtensionPoints.contains(kind)
            else { continue }

            try setAside(child, in: stagedApp)
            skipped.append(child.lastPathComponent)
        }
        return skipped.sorted()
    }

    private static func setAside(_ child: URL, in stagedApp: URL) throws {
        let destination = stagedApp.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        try FileManager.default.moveItem(at: child, to: destination)
    }

    private static func isDirectory(_ url: URL) -> Bool {
        let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        return values?.isDirectory == true && values?.isSymbolicLink == false
    }

    private static func info(_ bundle: URL) -> [String: Any]? {
        let url = bundle.appendingPathComponent("Info.plist")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
    }
}

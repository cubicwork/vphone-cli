import Foundation

/// Only for IcliKit's private, temporary Payload. A notification service sharing
/// its owner's identifier would also share its container. Leave it out of the
/// staged app before signing; IcliKit still validates every remaining plug-in.
enum GuestInstallExtensions {
    static func setAsideConflictingNotificationServices(in stagedApp: URL) throws -> [String] {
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
                  point["NSExtensionPointIdentifier"] as? String == "com.apple.usernotifications.service"
            else { continue }

            // IcliKit copies just the .app and removes the entire stage on both success and failure.
            let destination = stagedApp.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
            try files.moveItem(at: child, to: destination)
            skipped.append(child.lastPathComponent)
        }
        return skipped.sorted()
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

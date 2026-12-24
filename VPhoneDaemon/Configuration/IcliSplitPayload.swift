
// Appended to IcliKit's Installation.swift by PrepareIcliOverlay.zsh.
// A split uni-app export leaves the native app and its configured manifest in
// UNI*.app, but writes the matching web files to an empty-plist HBuilder.app.
private func stagedAppPath(_ payload: String, bundles: [String], allowSplitPayload: Bool) throws -> String {
    if bundles.count == 1 { return payload + "/" + bundles[0] }
    guard allowSplitPayload, bundles.count == 2, bundles.contains("HBuilder.app"),
          let name = bundles.first(where: { $0.hasPrefix("UNI") && $0.hasSuffix(".app") })
    else { throw IcliError.failed("IPA must contain exactly one Payload/*.app") }

    let files = FileManager.default
    let invalid = IcliError.failed("Invalid split HBuilder payload")
    let app = payload + "/" + name
    let stub = payload + "/HBuilder.app"
    let executable = String(name.dropLast(4))
    let id = "__UNI__" + executable.dropFirst(3)
    func type(_ path: String) throws -> FileAttributeType? {
        try files.attributesOfItem(atPath: path)[.type] as? FileAttributeType
    }
    func manifest(_ root: String) throws -> [String: Any] {
        var path = root
        for part in ["Pandora", "apps", id, "www"] {
            path += "/" + part
            guard try type(path) == .typeDirectory else { throw invalid }
        }
        let file = path + "/manifest.json"
        guard try type(file) == .typeRegular,
              let json = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: file))) as? [String: Any],
              json["id"] as? String == id else { throw invalid }
        return json
    }
    guard try type(payload) == .typeDirectory, try type(stub) == .typeDirectory, try type(app) == .typeDirectory,
          try type(stub + "/Info.plist") == .typeRegular, NSDictionary(contentsOfFile: stub + "/Info.plist")?.count == 0,
          try Set(files.contentsOfDirectory(atPath: stub)).isSubset(of: ["Info.plist", "Pandora", "_CodeSignature", "embedded.mobileprovision"]),
          try type(app + "/Info.plist") == .typeRegular, try type(app + "/" + executable) == .typeRegular,
          NSDictionary(contentsOfFile: app + "/Info.plist")?["CFBundleExecutable"] as? String == executable
    else { throw invalid }
    let main = try manifest(app)
    let resources = try manifest(stub)
    guard let title = main["name"] as? String, !title.isEmpty, resources["name"] as? String == title,
          let version = main["version"] as? NSDictionary, version.count > 0,
          let other = resources["version"] as? NSDictionary, version == other else { throw invalid }

    // Require the same directory skeleton. Never follow links, overwrite
    // the configured manifest or import signing metadata or native bundles.
    let suffix = "/Pandora/apps/" + id + "/www"
    let source = stub + suffix
    let target = app + suffix
    let allowed: Set<String> = ["js", "css", "html", "json", "png", "jpg", "svg", "ttf"]
    var directories = Set<String>()
    for path in try files.subpathsOfDirectory(atPath: target) where path != "manifest.json" {
        guard try type(target + "/" + path) == .typeDirectory else { throw invalid }
        directories.insert(path)
    }
    var assets: [String] = []
    for path in try files.subpathsOfDirectory(atPath: source) where path != "manifest.json" {
        if try type(source + "/" + path) == .typeDirectory {
            guard directories.remove(path) != nil else { throw invalid }
        } else {
            guard try type(source + "/" + path) == .typeRegular,
                  allowed.contains((path as NSString).pathExtension) else { throw invalid }
            assets.append(path)
        }
    }
    guard directories.isEmpty, assets.contains("app-service.js") else { throw invalid }
    for path in assets {
        try files.moveItem(atPath: source + "/" + path, toPath: target + "/" + path)
    }
    return app
}

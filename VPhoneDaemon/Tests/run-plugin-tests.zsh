#!/bin/zsh
set -euo pipefail

# Run after resolving vphoned's packages. Use the exact generated functions
# with local fixtures, without the guest-only registration and container APIs.
daemon="${0:a:h:h}"
temporary="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/vphone-plugins.XXXXXX")"
trap '/bin/rm -rf "$temporary"' EXIT
/bin/zsh "$daemon/Configuration/PrepareIcliOverlay.zsh" "$daemon/../.build/XcodeDaemon" "$temporary"
{
    print 'import Foundation'
    print 'enum IcliError: Error { case failed(String) }'
    /usr/bin/sed -n '/^private struct PlugIn {/,/^}/p; /^private func appPlugIns(/,/^}/p' "$temporary/ContainerInstallation.swift"
    /usr/bin/sed -n '/^private func stagedAppPath(/,/^}/p' "$temporary/Installation.swift"
    /usr/bin/sed -n '/^private func removeMissingBuildExtensions(/,/^}/p; /^func validateBundleID(/,/^}/p' "$temporary/Installation.swift"
    print 'func checkLinks(_ source: String, userInstall: Bool) throws {'
    print '    let manager = FileManager.default, payload = URL(fileURLWithPath: source).deletingLastPathComponent().path'
    /usr/bin/sed -n '/if userInstall { try removeMissingBuildExtensions/,/return StagedIPA(/{ /return StagedIPA(/!p; }' "$temporary/Installation.swift"
    print '}'
    cat <<'SWIFT'
let app = URL(fileURLWithPath: CommandLine.arguments[1])
let owner = "test.app"
func add(_ name: String, _ id: String, extensionPoint: Bool, executable: Bool = true) throws {
    let folder = app.appendingPathComponent("PlugIns/" + name)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    var info: [String: Any] = ["CFBundleIdentifier": id, "CFBundleExecutable": "Binary"]
    if extensionPoint { info["NSExtension"] = ["NSExtensionPointIdentifier": "test.point"] }
    try PropertyListSerialization.data(fromPropertyList: info, format: .binary, options: 0)
        .write(to: folder.appendingPathComponent("Info.plist"))
    if executable { try Data().write(to: folder.appendingPathComponent("Binary")) }
}
try add("Module.bundle", "other.module", extensionPoint: false)
try add("Runner.xctest", "test", extensionPoint: false)
try add("Plain.appex", "other.plain", extensionPoint: false)
try add("Real.appex", owner + ".widget", extensionPoint: true)
let listed = try appPlugIns(of: app.path, owner: owner).map(\.bundleID)
precondition(listed == [owner + ".widget"])
for id in [owner, "test.application.widget", "other.widget"] {
    try add("Invalid.appex", id, extensionPoint: true, executable: id != owner)
    do {
        _ = try appPlugIns(of: app.path, owner: owner)
        fatalError("Accepted mismatched extension \(id)")
    } catch IcliError.failed(let message) {
        precondition(message.contains("does not extend the app identifier"))
    }
}
print("IcliKit plug-in checks passed")

let files = FileManager.default
let payload = app.deletingLastPathComponent().appendingPathComponent("Payload")
let names = ["HBuilder.app", "UNI123.app"]
let stub = payload.appendingPathComponent(names[0])
let phone = payload.appendingPathComponent(names[1])
let web = "Pandora/apps/__UNI__123/www"
let from = stub.appendingPathComponent(web)
let to = phone.appendingPathComponent(web)
func writePlist(_ info: [String: String], to root: URL) throws {
    try PropertyListSerialization.data(fromPropertyList: info, format: .binary, options: 0)
        .write(to: root.appendingPathComponent("Info.plist"))
}
func reject(_ bundles: [String], enabled: Bool = true) throws {
    do {
        _ = try stagedAppPath(payload.path, bundles: bundles, allowSplitPayload: enabled)
        fatalError("Accepted invalid payload \(bundles)")
    } catch IcliError.failed {}
}
let normal = try stagedAppPath(payload.path, bundles: ["Normal.app"], allowSplitPayload: false)
precondition(normal == payload.path + "/Normal.app")
try reject([])
try reject(["First.app", "Second.app"])
try reject(names + ["Third.app"])
try reject(names, enabled: false)
for folder in [from, to] {
    try files.createDirectory(at: folder.appendingPathComponent("pages"), withIntermediateDirectories: true)
}
let manifest = #"{"name":"Example","id":"__UNI__123","version":{"name":"1"}}"#
let configured = Data((manifest + "\n").utf8)
try configured.write(to: to.appendingPathComponent("manifest.json"))
try writePlist(["CFBundleExecutable": "UNI123"], to: phone)
try Data().write(to: phone.appendingPathComponent("UNI123"))
try writePlist(["CFBundleExecutable": "Other"], to: stub)
let script = from.appendingPathComponent("app-service.js")
try Data("script".utf8).write(to: script)
try Data().write(to: from.appendingPathComponent("pages/main.css"))
let sourceManifest = from.appendingPathComponent("manifest.json")
try Data(manifest.utf8).write(to: sourceManifest)
try reject(names)
try writePlist([:], to: stub)
try Data(manifest.replacingOccurrences(of: "123", with: "456").utf8).write(to: sourceManifest)
try reject(names)
try Data(manifest.utf8).write(to: sourceManifest)
let alias = from.appendingPathComponent("extra.js")
try files.createSymbolicLink(at: alias, withDestinationURL: script)
try reject(names)
try files.removeItem(at: alias)
for file in [from.appendingPathComponent("native.dylib"), to.appendingPathComponent("app-service.js")] {
    try Data().write(to: file)
    try reject(names)
    try files.removeItem(at: file)
}
let selected = try stagedAppPath(payload.path, bundles: names.reversed(), allowSplitPayload: true)
precondition(selected == phone.path)
let kept = try Data(contentsOf: to.appendingPathComponent("manifest.json"))
let restored = try Data(contentsOf: to.appendingPathComponent("app-service.js"))
precondition(kept == configured && restored == Data("script".utf8))
precondition(files.fileExists(atPath: to.appendingPathComponent("pages/main.css").path))
print("IcliKit split payload checks passed")

try validateBundleID("com.airwheel.aftersale_app")
for id in ["_root", "app_x/../a", "app_x\n", "app_x ", "app\\x", String(repeating: "a_", count: 101)] {
    do {
        try validateBundleID(id)
        fatalError("Accepted unsafe bundle identifier")
    } catch IcliError.failed {}
}

let plugins = phone.appendingPathComponent("PlugIns")
let extensionName = "ScreenShareExtension.appex"
let link = plugins.appendingPathComponent(extensionName)
let buildRoot = payload.appendingPathComponent("IntermediateBuildFilesPath")
let products = buildRoot.appendingPathComponent("UninstalledProducts/iphoneos")
let prefix = "../../IntermediateBuildFilesPath/UninstalledProducts/iphoneos/"
try files.createDirectory(at: plugins, withIntermediateDirectories: true)
let real = plugins.appendingPathComponent("Real.appex")
try files.createDirectory(at: real, withIntermediateDirectories: false)
func makeLink(_ target: String) throws {
    try files.createSymbolicLink(atPath: link.path, withDestinationPath: target)
}
func expectRejected(_ target: String) throws {
    try makeLink(target)
    do {
        try checkLinks(phone.path, userInstall: true)
        fatalError("Outside link accepted: \(target)")
    } catch IcliError.failed(let message) {
        precondition(message.contains("symlink outside"))
    }
    let kept = try files.destinationOfSymbolicLink(atPath: link.path)
    precondition(kept == target)
    try files.removeItem(at: link)
}
try files.createDirectory(at: products.appendingPathComponent(extensionName), withIntermediateDirectories: true)
try expectRejected(prefix + extensionName)
try expectRejected(products.appendingPathComponent(extensionName).path)
try files.removeItem(at: buildRoot)
try files.createSymbolicLink(atPath: buildRoot.path, withDestinationPath: "absent")
try makeLink(prefix + extensionName)
try removeMissingBuildExtensions(payload: payload.path, app: phone.path)
let untouched = try files.destinationOfSymbolicLink(atPath: link.path)
precondition(untouched == prefix + extensionName)
try files.removeItem(at: buildRoot)
_ = try? checkLinks(phone.path, userInstall: false)
let systemLink = try files.destinationOfSymbolicLink(atPath: link.path)
precondition(systemLink == prefix + extensionName)
try checkLinks(phone.path, userInstall: true)
let remaining = try files.contentsOfDirectory(atPath: plugins.path)
precondition(remaining == ["Real.appex"])
for target in [prefix + "Other.appex", "../Real.appex", "../../other.appex"] {
    try makeLink(target)
    try removeMissingBuildExtensions(payload: payload.path, app: phone.path)
    let kept = try files.destinationOfSymbolicLink(atPath: link.path)
    precondition(kept == target)
    try files.removeItem(at: link)
}
let outside = payload.appendingPathComponent("Outside")
try files.moveItem(at: plugins, to: outside)
try files.createSymbolicLink(at: plugins, withDestinationURL: outside)
try makeLink(prefix + extensionName)
try removeMissingBuildExtensions(payload: payload.path, app: phone.path)
let outsideLink = try files.destinationOfSymbolicLink(atPath: link.path)
precondition(outsideLink == prefix + extensionName)
print("IcliKit staged extension and bundle identifier checks passed")
SWIFT
} > "$temporary/main.swift"
/usr/bin/xcrun --sdk macosx swift -module-cache-path "$temporary/cache" "$temporary/main.swift" "$temporary/Test.app"

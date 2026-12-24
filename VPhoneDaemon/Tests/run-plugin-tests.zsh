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
SWIFT
} > "$temporary/main.swift"
/usr/bin/xcrun --sdk macosx swift -module-cache-path "$temporary/cache" "$temporary/main.swift" "$temporary/Test.app"

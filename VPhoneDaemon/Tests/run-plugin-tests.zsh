#!/bin/zsh
set -euo pipefail

# Run after resolving vphoned's packages. Use the exact generated function
# with local fixtures, without the guest-only registration and container APIs.
daemon="${0:a:h:h}"
temporary="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/vphone-plugins.XXXXXX")"
trap '/bin/rm -rf "$temporary"' EXIT
/bin/zsh "$daemon/Configuration/PrepareIcliOverlay.zsh" "$daemon/../.build/XcodeDaemon" "$temporary"
{
    print 'import Foundation'
    print 'enum IcliError: Error { case failed(String) }'
    /usr/bin/sed -n '/^private struct PlugIn {/,/^}/p; /^private func appPlugIns(/,/^}/p' "$temporary/ContainerInstallation.swift"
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
SWIFT
} > "$temporary/main.swift"
/usr/bin/xcrun --sdk macosx swift "$temporary/main.swift" "$temporary/Test.app"

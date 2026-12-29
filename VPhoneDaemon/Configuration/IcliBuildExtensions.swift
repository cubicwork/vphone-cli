
// Some Xcode archives contain an uninstalled product link rather than
// an embedded extension. Only discard that exact placeholder in staging.
private func removeMissingBuildExtensions(payload: String, app: String) throws {
    let files = FileManager.default
    let plugins = app + "/PlugIns"
    var info = stat()
    // Never follow a link while selecting the directory to modify. Even a
    // dangling symlink at the build root must go through normal validation.
    for path in [payload, app, plugins] {
        guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else { return }
    }
    guard lstat(payload + "/IntermediateBuildFilesPath", &info) != 0, errno == ENOENT else { return }
    let prefix = "../../IntermediateBuildFilesPath/UninstalledProducts/iphoneos/"
    for name in try files.contentsOfDirectory(atPath: plugins) where name.hasSuffix(".appex") && name.count > 6 {
        let path = plugins + "/" + name
        guard lstat(path, &info) == 0, (info.st_mode & S_IFMT) == S_IFLNK,
              try files.destinationOfSymbolicLink(atPath: path) == prefix + name else { continue }
        guard unlink(path) == 0 else { throw IcliError.failed("Cannot remove missing build extension link") }
        NSLog("vphoned: skipped missing Xcode extension in staged IPA: %@", name)
    }
}

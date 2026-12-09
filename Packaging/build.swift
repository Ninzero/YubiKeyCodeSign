#!/usr/bin/env swift
import Darwin
import Foundation

let files = FileManager.default
let project = URL(fileURLWithPath: #filePath).resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent()
let name = "YubiKeyCodeSign"

struct BuildError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

@discardableResult
func run(_ program: String, _ arguments: [String], capture: Bool = false) throws -> String {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: program)
    task.arguments = arguments
    task.currentDirectoryURL = project
    let pipe = Pipe()
    if capture { task.standardOutput = pipe }
    try task.run()
    let result = capture ? pipe.fileHandleForReading.readDataToEndOfFile() : Data()
    task.waitUntilExit()
    guard task.terminationStatus == 0 else { throw BuildError("\(program) exited with \(task.terminationStatus).") }
    return String(decoding: result, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

func info(_ app: URL) throws -> [String: Any] {
    let data = try Data(contentsOf: app.appendingPathComponent("Contents/Info.plist"))
    guard let dict = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
        throw BuildError("Invalid application property list.")
    }
    return dict
}

func publish(_ app: URL, to output: URL) throws {
    if renamex_np(app.path, output.path, UInt32(RENAME_EXCL)) == 0 { return }
    let error = errno
    guard error == EEXIST else { throw POSIXError(POSIXErrorCode(rawValue: error) ?? .EIO) }
    let attributes = try output.resourceValues(forKeys: [.isSymbolicLinkKey])
    guard attributes.isSymbolicLink != true, try info(output)["CFBundleIdentifier"] as? String == "io.ninzero.YubiKeyCodeSign" else {
        throw BuildError("Output already contains a different item at \(output.path).")
    }
    guard renamex_np(app.path, output.path, UInt32(RENAME_SWAP)) == 0 else { throw POSIXError(.EIO) }
}

func build() throws {
    let args = CommandLine.arguments.dropFirst()
    let paths = args.filter { $0 != "--dmg" }
    guard paths.count <= 1, !paths.contains(where: { $0.hasPrefix("-") }) else {
        throw BuildError("Usage: ./build.sh [--dmg] [output-directory]")
    }
    let output = paths.first.map { URL(fileURLWithPath: $0, isDirectory: true).standardizedFileURL } ?? project.appendingPathComponent("build")
    let resources = project.appendingPathComponent("Resources")
    let icon = try Data(contentsOf: resources.appendingPathComponent("AppIcon.icns"))
    guard icon.starts(with: "icns".utf8) else { throw BuildError("The app icon requires Git LFS. Run git lfs pull.") }
    let scratch = project.appendingPathComponent(".build")
    let flags = ["swift", "build", "-c", "release", "--scratch-path", scratch.path, "--disable-automatic-resolution"]
    for product in [name, "git-ssh-sign", "yksign-agent"] {
        try run("/usr/bin/xcrun", flags + ["--product", product])
    }
    let bins = URL(fileURLWithPath: try run("/usr/bin/xcrun", flags + ["--show-bin-path"], capture: true))
    try files.createDirectory(at: output, withIntermediateDirectories: true)
    let temporary = output.appendingPathComponent(".yksign-" + UUID().uuidString)
    let image = temporary.appendingPathComponent("image")
    let app = image.appendingPathComponent(name + ".app")
    let contents = app.appendingPathComponent("Contents")
    let macos = contents.appendingPathComponent("MacOS")
    let packaged = contents.appendingPathComponent("Resources")
    let licenses = packaged.appendingPathComponent("Licenses")
    try files.createDirectory(at: macos, withIntermediateDirectories: true)
    defer { try? files.removeItem(at: temporary) }
    try files.createDirectory(at: licenses, withIntermediateDirectories: true)
    try files.copyItem(at: resources.appendingPathComponent("Info.plist"), to: contents.appendingPathComponent("Info.plist"))
    for file in ["AppIcon.icns", "yubico-root.pem", "yubico-intermediate.pem", "git-signing.inc"] {
        try files.copyItem(at: resources.appendingPathComponent(file), to: packaged.appendingPathComponent(file))
    }
    try files.copyItem(at: project.appendingPathComponent("LICENSE"), to: licenses.appendingPathComponent(name + ".txt"))
    for dependency in ["yubikit-swift", "swift-log"] {
        let checkout = scratch.appendingPathComponent("checkouts/" + dependency)
        let notices = try files.contentsOfDirectory(atPath: checkout.path).filter {
            $0.uppercased().hasPrefix("LICENSE") || $0.uppercased().hasPrefix("NOTICE")
        }
        guard !notices.isEmpty else { throw BuildError("Missing license for \(dependency).") }
        for file in notices {
            try files.copyItem(at: checkout.appendingPathComponent(file), to: licenses.appendingPathComponent(dependency + "-" + file))
        }
    }
    for product in ["git-ssh-sign", "yksign-agent", name] {
        let executable = macos.appendingPathComponent(product)
        try files.copyItem(at: bins.appendingPathComponent(product), to: executable)
        try run("/usr/bin/strip", ["-S", executable.path])
        var signing = ["--force", "--sign", "-", "--timestamp=none"]
        if product == "yksign-agent" {
            signing += ["--entitlements", project.appendingPathComponent("Packaging/Service.entitlements").path]
        }
        try run("/usr/bin/codesign", signing + [executable.path])
    }
    try run("/usr/bin/codesign", ["--force", "--sign", "-", "--timestamp=none", app.path])
    try run("/usr/bin/codesign", ["--verify", "--strict", "--deep", app.path])
    try run(macos.appendingPathComponent("yksign-agent").path, ["--bundle-check"])
    if args.contains("--dmg") {
        try files.createSymbolicLink(atPath: image.appendingPathComponent("Applications").path, withDestinationPath: "/Applications")
        guard let version = try info(app)["CFBundleShortVersionString"] as? String else { throw BuildError("Missing version.") }
        let arch = try run("/usr/bin/lipo", ["-archs", macos.appendingPathComponent(name).path], capture: true)
        let dmg = temporary.appendingPathComponent("\(name)-\(version)-\(arch).dmg")
        try run("/usr/bin/hdiutil", ["create", "-volname", name, "-srcfolder", image.path, "-fs", "HFS+", "-format", "UDZO", dmg.path])
        try run("/usr/bin/hdiutil", ["verify", "-quiet", dmg.path])
        let final = output.appendingPathComponent(dmg.lastPathComponent)
        guard rename(dmg.path, final.path) == 0 else { throw POSIXError(.EIO) }
        print(final.path)
    }
    let final = output.appendingPathComponent(app.lastPathComponent)
    try publish(app, to: final)
    print(final.path)
}

do { try build() }
catch {
    FileHandle.standardError.write(Data(("Build failed: " + error.localizedDescription + "\n").utf8))
    exit(1)
}

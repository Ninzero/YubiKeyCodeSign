import AppKit
import Darwin
import SigningShared
import SwiftUI
import XCTest
@testable import Menu

final class HistoryTests: XCTestCase {
    func testHistoryOnlyPads24HourTimesInRowsAndDetails() throws {
        let clock24 = Locale(identifier: "zh_CN@hours=h23")
        let clock12 = Locale(identifier: "zh_CN@hours=h12")
        for (hour, expected) in [(0, "00:10:18"), (7, "07:10:18"), (19, "19:10:18")] {
            let components = DateComponents(year: 2026, month: 12, day: 29, hour: hour, minute: 10, second: 18)
            let time = try XCTUnwrap(Calendar.current.date(from: components))
            XCTAssertEqual(Date.FormatStyle.historyTime(locale: clock24).format(time), expected)
            XCTAssertTrue(Date.FormatStyle.historyTime(locale: clock24, date: .abbreviated).format(time).contains(expected))
            for date in [Date.FormatStyle.DateStyle.omitted, .abbreviated] {
                XCTAssertEqual(Date.FormatStyle.historyTime(locale: clock12, date: date).format(time),
                               Date.FormatStyle(date: date, time: .standard, locale: clock12).format(time))
            }
        }
    }

    @MainActor
    func testHistoryFitsPopoverAndDetachedWindowInBothHourCycles() throws {
        _ = NSApplication.shared
        let time = Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 29, hour: 10, minute: 55))!
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        var login = LoginHistory(store: store)
        for index in 0..<20 {
            login.record(.failed, target: "deploy@build-server.internal.example.com", at: time.addingTimeInterval(Double(index)))
        }
        let items = login.recent.map(HistoryItem.init(login:))
        for width: CGFloat in [318, 384] {
            for cycle in ["h12", "h23"] {
                func size(_ count: Int, fillsWindow: Bool = false) -> CGSize {
                    let view = HistoryList(items: Array(items.prefix(count)), fillsWindow: fillsWindow)
                        .environment(\.locale, Locale(identifier: "zh_CN@hours=" + cycle))
                        .frame(width: width).fixedSize(horizontal: false, vertical: true)
                    return NSHostingView(rootView: view).fittingSize
                }
                let single = size(1), several = size(5), full = size(20)
                XCTAssertEqual(single.width, width)
                XCTAssertLessThan(single.height, 80)
                XCTAssertLessThan(single.height, several.height)
                XCTAssertLessThan(several.height, full.height)
                XCTAssertEqual(full.height, 256)
                XCTAssertGreaterThan(size(20, fillsWindow: true).height, full.height)
            }
        }
    }

    @MainActor
    func testHistoryHeaderStaysAtTopWhileWaitingForHostResize() throws {
        _ = NSApplication.shared
        let model = SigningModel()
        let status = ServiceStatus("ready", message: "", login: LoginStatus())
        model.update(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
        for surface in [MenuSurface.popover, .fallbackWindow, .sectionWindow] {
            let width = surface.initialWidth
            let page = PanelPageView(model: model, page: .sshHistory, surface: surface, navigation: nil)
            let host = NSHostingView(rootView: page)
            host.sizingOptions = [.intrinsicContentSize]
            let height = host.fittingSize.height
            func headerOffset(at height: CGFloat) -> CGFloat {
                host.setFrameSize(NSSize(width: width, height: height))
                host.layoutSubtreeIfNeeded()
                return host.firstBaselineOffsetFromTop
            }

            // During expansion or collapse the host still has the previous height.
            let baseline = headerOffset(at: height)
            XCTAssertGreaterThan(baseline, 0)
            XCTAssertEqual(headerOffset(at: height - 48), baseline, accuracy: 0.5)
            XCTAssertEqual(headerOffset(at: height + 48), baseline, accuracy: 0.5)
        }
    }

    @MainActor
    func testGitHistoryUsesRecordedItemsForFirstMeasurement() throws {
        _ = NSApplication.shared
        for width: CGFloat in [318, 384] {
            let directory = try TestDirectory()
            let store = SigningHistory(home: directory.url, runtime: directory.url)
            defer { withExtendedLifetime(directory) {} }
            func initialHeight() -> CGFloat {
                let page = VStack { GitHistoryView(store: store) }
                    .frame(width: width).fixedSize(horizontal: false, vertical: true)
                let host = NSHostingView(rootView: page)
                host.sizingOptions = [.intrinsicContentSize]
                return host.fittingSize.height
            }

            let empty = initialHeight()
            for _ in 0..<3 { store.record(.signed, requested: nil, active: nil) }
            let few = initialHeight()
            for _ in 3..<20 { store.record(.signed, requested: nil, active: nil) }
            let full = initialHeight()
            XCTAssertLessThan(empty, few)
            XCTAssertLessThan(few, full)
            XCTAssertGreaterThan(full, 256)
        }
    }

    @MainActor
    func testGitSigningAppReplacesTheActionInASingleRow() throws {
        _ = NSApplication.shared
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        store.record(.signed, requested: nil, active: nil)
        store.record(.signed, requested: nil, active: nil, application: "Orca Agents")
        let items = store.recent().map(HistoryItem.init(git:))
        let legacy = try XCTUnwrap(items.first)
        let named = try XCTUnwrap(items.last)
        XCTAssertEqual(legacy.title, SigningReason.signed.action)
        XCTAssertNil(legacy.iconLabel)
        XCTAssertEqual(named.title, "Orca Agents")
        XCTAssertEqual(named.iconLabel, SigningReason.signed.action)
        XCTAssertNil(named.status)
        XCTAssertNil(named.reason)
        XCTAssertNil(named.note)

        func height(_ item: HistoryItem) -> CGFloat {
            let view = HistoryList(items: [item]).frame(width: 318).fixedSize(horizontal: false, vertical: true)
            return NSHostingView(rootView: view).fittingSize.height
        }
        XCTAssertEqual(height(named), height(legacy), accuracy: 0.5)
    }

    func testGitSummaryKeepsDiagnosticsOutOfSuccessfulRows() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        let first = LoginSettings.fingerprint(Data([1]))
        let second = LoginSettings.fingerprint(Data([2]))
        store.record(.signed, requested: first, active: first)
        store.record(.keyMismatch, requested: second, active: first)
        store.record(.hardwareFailed, requested: first, active: first)
        let events = store.recent()
        let items = events.reversed().map(HistoryItem.init(git:))
        XCTAssertEqual(items.map(\.outcome), [.failed, .fallback, .signed])
        let signed = try XCTUnwrap(items.last)
        XCTAssertEqual(signed.title, "YubiKey 已签名")
        XCTAssertNil(signed.reason)
        XCTAssertNil(signed.note)
        XCTAssertEqual(signed.fingerprints.map(\.value), [first])
        let diagnostic = try XCTUnwrap(events.first).description
        XCTAssertTrue(diagnostic.contains("Git  " + first))
        XCTAssertTrue(diagnostic.contains("PIV  " + first))

        let mismatch = try XCTUnwrap(items.first { $0.outcome == .fallback })
        XCTAssertTrue(mismatch.reason?.contains("不匹配") == true)
        XCTAssertEqual(mismatch.fingerprints.map(\.value), [second, first])
        XCTAssertEqual(mismatch.fingerprints.map(\.label), ["Git 请求的公钥指纹", "YubiKey 公钥指纹"])
        XCTAssertTrue(mismatch.note?.contains("未知") == true)
        XCTAssertTrue(items.first?.note?.contains("没有转交") == true)
    }

    func testGitPartialFingerprintsAndFailedFallback() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        let key = LoginSettings.fingerprint(Data([3]))
        store.record(.noSession, requested: key, active: nil)
        store.record(.unreadableKey, requested: nil, active: key)
        store.record(.fallbackUnavailable, requested: nil, active: nil)
        let items = store.recent().map(HistoryItem.init(git:))
        XCTAssertEqual(items.map(\.outcome), [.fallback, .fallback, .failed])
        XCTAssertEqual(items.compactMap { $0.fingerprints.first?.label }, ["Git 请求的公钥指纹", "YubiKey 公钥指纹"])
        XCTAssertTrue(items.allSatisfy { $0.reason != nil })
        XCTAssertTrue(items.last?.fingerprints.isEmpty == true)
    }

    func testGitMigrationMergesOverlappingVersionsAndKeepsLatestTwenty() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        let old = directory.url.appendingPathComponent("routes.json")
        let file = store.directory.appendingPathComponent("git-history.json")
        let events = (0..<25).map { index in
            #"{"time":\#(index).5,"reason":"keyMismatch","requested":"git","active":"piv"}"#
        }
        func snapshot(_ range: Range<Int>) -> Data {
            Data(("[" + events[range].joined(separator: ",") + "]").utf8)
        }
        try snapshot(0..<12).write(to: old)
        store.migrateGit()
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        let first = try JSONDecoder().decode([SigningEvent].self, from: Data(contentsOf: file))
        XCTAssertEqual(first, try JSONDecoder().decode([SigningEvent].self, from: snapshot(0..<12)))

        // A still-running old version appended to its earlier snapshot.
        try snapshot(5..<25).write(to: old)
        let expected = try JSONDecoder().decode([SigningEvent].self, from: snapshot(5..<25))
        XCTAssertEqual(store.recent(), expected)
        try snapshot(0..<12).write(to: old)
        XCTAssertEqual(store.recent(), expected)
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        XCTAssertEqual(store.recent(), expected)
    }

    func testFirstGitWriteMigratesAndPreservesLegacyWhenDestinationUnavailable() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        let old = directory.url.appendingPathComponent("routes.json")
        let snapshot = Data(#"[{"time":123.5,"reason":"noSession"}]"#.utf8)
        try snapshot.write(to: old)
        let fm = FileManager.default
        try fm.createDirectory(at: store.directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let file = store.directory.appendingPathComponent("git-history.json")
        let unknown = Data("unsupported format".utf8)
        try unknown.write(to: file)
        store.migrateGit()
        XCTAssertEqual(try Data(contentsOf: old), snapshot)
        XCTAssertEqual(try Data(contentsOf: file), unknown)
        try fm.removeItem(at: file)
        store.record(.signed, requested: nil, active: nil)
        XCTAssertFalse(fm.fileExists(atPath: old.path))
        XCTAssertEqual(store.recent().map(\.reason), [.noSession, .signed])
    }

    func testRecentShowsBothFilesWhileOldHelperIsWritingThenRetriesMigration() throws {
        let box = try GitSandbox()
        let old = box.runtime.appendingPathComponent("routes.json")
        try Data(#"[{"time":1,"reason":"noSession"}]"#.utf8).write(to: old)
        let fd = open(box.runtime.appendingPathComponent("routes.lock").path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX), 0)
        box.history.record(.signed, requested: nil, active: nil)
        XCTAssertEqual(box.history.recent().map(\.reason), [.noSession, .signed])
        XCTAssertTrue(FileManager.default.fileExists(atPath: old.path))
        XCTAssertEqual(flock(fd, LOCK_UN), 0)

        let output = try runCommand(box.helper.path, ["--recent"], in: box.root, env: box.env)
        let lines = String(decoding: output, as: UTF8.self).split(separator: "\n")
        XCTAssertEqual(lines.count, 2)
        XCTAssertTrue(lines.first?.contains(SigningReason.signed.action) == true)
        XCTAssertTrue(lines.last?.contains(SigningReason.noSession.explanation) == true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: old.path))
        XCTAssertEqual(box.history.recent().map(\.reason), [.noSession, .signed])
    }

    func testHistoryRejectsSymlinksAndSharedDirectories() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        let fm = FileManager.default
        let old = directory.url.appendingPathComponent("routes.json")
        let other = directory.url.appendingPathComponent("other.json")
        try Data(#"[{"time":1,"reason":"signed"}]"#.utf8).write(to: other)
        try fm.createSymbolicLink(at: old, withDestinationURL: other)
        XCTAssertTrue(store.recent().isEmpty)
        XCTAssertTrue(fm.fileExists(atPath: old.path))
        try fm.createDirectory(at: store.directory, withIntermediateDirectories: true)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: store.directory.path)
        store.record(.signed, requested: nil, active: nil)
        var login = LoginHistory(store: store)
        login.record(.failed, target: "user@example")
        XCTAssertEqual(login.recent.count, 1)
        XCTAssertTrue(store.recentLogins().isEmpty)
        XCTAssertTrue(try fm.contentsOfDirectory(atPath: store.directory.path).isEmpty)
    }

    func testSSHHistoryPreservesOlderRecordsWithoutFingerprints() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        try FileManager.default.createDirectory(at: store.directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let legacy = Data(#"[{"time":1,"outcome":"signed","target":"user@example"}]"#.utf8)
        try legacy.write(to: store.directory.appendingPathComponent("ssh-history.json"))

        var login = LoginHistory(store: store)
        let key = LoginSettings.fingerprint(Data([1]))
        login.record(.signed, target: "user@example", fingerprint: key)
        let events = store.recentLogins()
        XCTAssertEqual(events.map(\.fingerprint), [key, nil])
        let old = try XCTUnwrap(events.last)
        XCTAssertTrue(HistoryItem(login: old).fingerprints.isEmpty)
    }

    func testAllHostsHistoryDistinguishesServerAndLoginKeysWithoutInventingAnAlias() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        let server = LoginSettings.fingerprint(Data([1]))
        let key = LoginSettings.fingerprint(Data([2]))
        var login = LoginHistory(store: store)
        login.record(.signed, target: "deploy", fingerprint: key, hostFingerprint: server)
        login.record(.fallback, target: "")
        let events = store.recentLogins()
        XCTAssertEqual(events, login.recent)
        let fallback = HistoryItem(login: try XCTUnwrap(events.first))
        XCTAssertEqual(fallback.title, "全部主机")
        XCTAssertNil(fallback.loginTarget)
        XCTAssertTrue(fallback.fingerprints.isEmpty)
        let signed = HistoryItem(login: try XCTUnwrap(events.last))
        XCTAssertTrue(signed.title.hasPrefix("deploy"))
        XCTAssertNil(signed.loginTarget)
        XCTAssertEqual(signed.fingerprints, [
            .init(label: "服务器主机密钥指纹", value: server),
            .init(label: "签名公钥指纹", value: key)
        ])
    }

    func testSSHHistorySurvivesNewSessionAndRestartWithRawDatesAndLimit() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let store = SigningHistory(home: directory.url, runtime: directory.url)
        var login = LoginHistory(store: store)
        let start = Date(timeIntervalSinceReferenceDate: 123.5)
        let target = "user@long-name.example.com"
        let first = LoginSettings.fingerprint(Data([1]))
        let second = LoginSettings.fingerprint(Data([2]))
        for index in 0..<19 {
            login.record(.signed, target: target, fingerprint: first, at: start.addingTimeInterval(Double(index)))
        }
        login.record(.failed, target: target, fingerprint: second, at: start.addingTimeInterval(19))
        login.record(.fallback, target: "build-box", at: start.addingTimeInterval(20))
        var status = LoginStatus()
        status.recent = LoginHistory(store: store).recent
        XCTAssertEqual(status.recent, login.recent)
        let sent = ServiceStatus("ready", message: "", login: status)
        let received = try JSONDecoder().decode(ServiceStatus.self, from: JSONEncoder().encode(sent))
        let items = try XCTUnwrap(received.login).recent.map(HistoryItem.init(login:))
        XCTAssertEqual(items.count, 20)
        XCTAssertEqual(items.first?.time, start.addingTimeInterval(20))
        XCTAssertEqual(items.last?.time, start.addingTimeInterval(1))
        XCTAssertEqual(items.prefix(3).map(\.title), ["build-box", target, target])
        XCTAssertEqual(items.prefix(3).map(\.status), ["未接管", "签名失败", "已签名"])
        XCTAssertEqual(items.compactMap(\.reason), ["预检未通过，沿用原 SSH 配置"])
        XCTAssertNil(status.recent.first?.fingerprint)
        XCTAssertEqual(items.prefix(3).map(\.fingerprints), [
            [],
            [.init(label: "请求的公钥指纹", value: second)],
            [.init(label: "签名公钥指纹", value: first)]
        ])
        let path = store.directory.appendingPathComponent("ssh-history.json").path
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o600)
        XCTAssertTrue(SigningHistory.isPrivateDirectory(store.directory))
        store.record(.signed, requested: nil, active: nil)
        XCTAssertEqual(store.recentLogins(), login.recent)
        XCTAssertEqual(store.recent().map(\.reason), [.signed])
    }
}

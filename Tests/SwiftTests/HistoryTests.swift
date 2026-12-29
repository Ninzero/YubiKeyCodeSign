import AppKit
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
    func testHistoryFitsPopoverAndDetachedWindowInBothHourCycles() {
        _ = NSApplication.shared
        let time = Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 29, hour: 10, minute: 55))!
        var login = LoginStatus()
        for index in 0..<20 {
            login.record(.failed, target: "deploy@build-server.internal.example.com", at: time.addingTimeInterval(Double(index)))
        }
        let items = login.recent.map(HistoryItem.init(login:))
        for width: CGFloat in [318, 384] {
            for cycle in ["h12", "h23"] {
                func size(_ count: Int) -> CGSize {
                    let view = HistoryList(items: Array(items.prefix(count)))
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
            }
        }
    }

    @MainActor
    func testGitHistoryUsesRecordedItemsForFirstMeasurement() throws {
        _ = NSApplication.shared
        for width: CGFloat in [318, 384] {
            let directory = try TestDirectory()
            func initialHeight() -> CGFloat {
                let page = VStack { GitHistoryView(directory: directory.url) }
                    .frame(width: width).fixedSize(horizontal: false, vertical: true)
                let host = NSHostingView(rootView: page)
                host.sizingOptions = [.intrinsicContentSize]
                return host.fittingSize.height
            }

            let empty = initialHeight()
            for _ in 0..<3 { SigningHistory.record(.signed, requested: nil, active: nil, in: directory.url) }
            let few = initialHeight()
            for _ in 3..<20 { SigningHistory.record(.signed, requested: nil, active: nil, in: directory.url) }
            let full = initialHeight()
            XCTAssertLessThan(empty, few)
            XCTAssertLessThan(few, full)
            XCTAssertGreaterThan(full, 256)
        }
    }

    func testGitSummaryKeepsDiagnosticsOutOfSuccessfulRows() throws {
        let directory = try TestDirectory()
        defer { withExtendedLifetime(directory) {} }
        let first = LoginSettings.fingerprint(Data([1]))
        let second = LoginSettings.fingerprint(Data([2]))
        SigningHistory.record(.signed, requested: first, active: first, in: directory.url)
        SigningHistory.record(.keyMismatch, requested: second, active: first, in: directory.url)
        SigningHistory.record(.hardwareFailed, requested: first, active: first, in: directory.url)
        let events = SigningHistory.recent(in: directory.url)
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
        let key = LoginSettings.fingerprint(Data([3]))
        SigningHistory.record(.noSession, requested: key, active: nil, in: directory.url)
        SigningHistory.record(.unreadableKey, requested: nil, active: key, in: directory.url)
        SigningHistory.record(.fallbackUnavailable, requested: nil, active: nil, in: directory.url)
        let items = SigningHistory.recent(in: directory.url).map(HistoryItem.init(git:))
        XCTAssertEqual(items.map(\.outcome), [.fallback, .fallback, .failed])
        XCTAssertEqual(items.compactMap { $0.fingerprints.first?.label }, ["Git 请求的公钥指纹", "YubiKey 公钥指纹"])
        XCTAssertTrue(items.allSatisfy { $0.reason != nil })
        XCTAssertTrue(items.last?.fingerprints.isEmpty == true)
    }

    func testSSHResultsRoundTripWithRawDatesAndSessionLimit() throws {
        var login = LoginStatus()
        let start = Date(timeIntervalSinceReferenceDate: 123.5)
        let target = "user@long-name.example.com"
        for index in 0..<19 {
            login.record(.signed, target: target, at: start.addingTimeInterval(Double(index)))
        }
        login.record(.failed, target: target, at: start.addingTimeInterval(19))
        login.record(.fallback, target: "build-box", at: start.addingTimeInterval(20))
        let sent = ServiceStatus("ready", message: "", login: login)
        let received = try JSONDecoder().decode(ServiceStatus.self, from: JSONEncoder().encode(sent))
        let items = try XCTUnwrap(received.login).recent.map(HistoryItem.init(login:))
        XCTAssertEqual(items.count, 20)
        XCTAssertEqual(items.first?.time, start.addingTimeInterval(20))
        XCTAssertEqual(items.last?.time, start.addingTimeInterval(1))
        XCTAssertEqual(items.prefix(3).map(\.title), ["build-box", target, target])
        XCTAssertEqual(items.prefix(3).map(\.status), ["未接管", "签名失败", "已签名"])
        XCTAssertEqual(items.compactMap(\.reason), ["预检未通过，沿用原 SSH 配置"])
        XCTAssertTrue(items.allSatisfy { $0.fingerprints.isEmpty })
        XCTAssertTrue(LoginStatus().recent.isEmpty)
    }
}

import Foundation

package enum GitAppEdit: Codable, Sendable {
    case enable(Bool)
    /// Only newly selected apps need a path, keyed by the displayed bundle identifier.
    case update(removing: Set<String>, adding: [String: String])
}

/// The menu displays names and identifiers. Only the service manages signing requirements.
package struct GitAppStatus: Codable, Equatable, Sendable {
    package struct App: Codable, Equatable, Identifiable, Sendable {
        package let id: String
        package let name: String

        package init(id: String, name: String) {
            self.id = id
            self.name = name
        }

        package init?(bundle: Bundle) {
            let name = bundle.bundleURL.deletingPathExtension().lastPathComponent
            guard let id = bundle.bundleIdentifier, !id.isEmpty, !name.isEmpty,
                  id.utf8.count <= 255, name.utf8.count <= 255,
                  (id + name).rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
            self.init(id: id, name: name)
        }
    }

    package let enabled: Bool
    package let apps: [App]
    package let error: String?
    package let requestID: UUID?

    package init(enabled: Bool, apps: [App], error: String? = nil, requestID: UUID? = nil) {
        self.enabled = enabled
        self.apps = apps
        self.error = error
        self.requestID = requestID
    }
}

/// Private response to git-ssh-sign's identities probe when filtering is on.
/// The system ssh-keygen child continues to speak the standard agent protocol.
package struct GitAppProbe: Codable {
    package let application: String?
    package let key: Data?

    package init(application: String?, key: Data?) {
        self.application = application
        self.key = key
    }
}

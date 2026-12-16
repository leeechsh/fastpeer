import Foundation
import Security

/// The app and the extension share a device-only Keychain group. No secrets
/// enter the VPN preferences, NSGo view, provider messages or filesystem.
struct Membership: Codable {
    enum Failure: Error { case invalid, keychain(OSStatus) }
    let code: String
    let deviceID: String

    static var group: String {
        Bundle.main.object(forInfoDictionaryKey: "FastPeerKeychainGroup") as? String ?? ""
    }

    private static var query: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "fastpeer.membership.v1",
         kSecAttrAccount: "current", kSecAttrAccessGroup: group, kSecAttrSynchronizable: false]
    }

    static func valid(_ code: String) -> Bool {
        code.utf8.count == 16 && code.first != "0" && code.utf8.allSatisfy { (48...57).contains($0) }
    }

    static func load() throws -> Self? {
        guard !group.isEmpty else { throw Failure.invalid }
        var match = query
        match[kSecReturnData] = true
        var value: CFTypeRef?
        let rc = SecItemCopyMatching(match as CFDictionary, &value)
        if rc == errSecItemNotFound { return nil }
        guard rc == errSecSuccess, let data = value as? Data else { throw Failure.keychain(rc) }
        let item = try JSONDecoder().decode(Self.self, from: data)
        guard valid(item.code), item.deviceID.utf8.count == 32,
              item.deviceID.allSatisfy({ $0.isHexDigit }) else { throw Failure.invalid }
        return item
    }

    static func save(_ code: String) throws {
        guard valid(code) else { throw Failure.invalid }
        let existing = try load()
        let id = existing?.deviceID ?? UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let data = try JSONEncoder().encode(Self(code: code, deviceID: id))
        let values: [CFString: Any] = [kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let rc = existing == nil ? SecItemAdd(query.merging(values) { _, v in v } as CFDictionary, nil)
            : SecItemUpdate(query as CFDictionary, values as CFDictionary)
        if rc != errSecSuccess { throw Failure.keychain(rc) }
    }
}

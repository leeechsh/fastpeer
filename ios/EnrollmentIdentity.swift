import CryptoKit
import FastPeerCore
import Security
import Foundation

/// Run on the core owner before start. The access group must be shared by
/// the signed app and its extension. Only hashes are used as account names.
enum EnrollmentIdentity {
    enum Failure: Error { case invalid, keychain(OSStatus), core(Int32) }

    static func install(on client: OpaquePointer, gateway: String,
                        account: String, accessGroup: String) throws {
        guard !gateway.isEmpty, !account.isEmpty, !accessGroup.isEmpty else { throw Failure.invalid }
        let scope = Data(SHA256.hash(data: try JSONEncoder().encode([gateway, account])))
        let match: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: "fastpeer.enrollment.v1",
            kSecAttrAccount: scope.base64EncodedString(), kSecAttrAccessGroup: accessGroup,
            kSecAttrSynchronizable: false
        ]
        for _ in 0..<2 {
            var stored: CFTypeRef?
            var query = match
            query[kSecReturnData] = true
            let status = SecItemCopyMatching(query as CFDictionary, &stored)
            var seed: Data
            if status == errSecItemNotFound {
                seed = Curve25519.Signing.PrivateKey().rawRepresentation
            } else if status == errSecSuccess, let value = stored as? Data {
                seed = value
            } else {
                throw Failure.keychain(status)
            }
            defer { seed.resetBytes(in: 0..<seed.count) }
            guard seed.count == 32 else { throw Failure.invalid }
            if status == errSecItemNotFound {
                var item = match
                item[kSecValueData] = seed
                item[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                let add = SecItemAdd(item as CFDictionary, nil)
                if add == errSecDuplicateItem { continue }
                guard add == errSecSuccess else { throw Failure.keychain(add) }
            }
            let result = seed.withUnsafeBytes {
                fastp2p_client_set_enrollment_seed(client, $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
            }
            guard result == 0 else { throw Failure.core(result) }
            return
        }
        throw Failure.keychain(errSecDuplicateItem)
    }
}

// Refresh token storage in the Keychain, bound to this device.
// Controls: STOR-01, STOR-02, STOR-08.
//
// kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly lets background refresh
// work after the first unlock, and keeps the item out of backups and iCloud
// Keychain. Use WhenUnlockedThisDeviceOnly if you never refresh in background.
import Foundation
import Security

enum TokenStoreError: Error {
    case unexpectedStatus(OSStatus)
}

struct TokenStore {
    private let service = "com.example.bank.auth"
    private let account = "refresh_token"

    func save(_ token: String) throws {
        let data = Data(token.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            let add = query.merging(attributes) { $1 }
            let addStatus = SecItemAdd(add as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw TokenStoreError.unexpectedStatus(addStatus) }
        } else if status != errSecSuccess {
            throw TokenStoreError.unexpectedStatus(status)
        }
    }

    func load() throws -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw TokenStoreError.unexpectedStatus(status)
        }
        return String(data: data, encoding: .utf8)
    }

    /// Call on sign out after revoking the token on the server (STOR-08).
    func clear() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

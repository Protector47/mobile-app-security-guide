# 02. Data storage on the device

Assume the sandbox will be read. Rooted devices, backups, forensic tools and file provider bugs all get there. The question is what they find.

## Where things should live

| Data | Android | iOS |
|---|---|---|
| Refresh token, long lived keys | Ciphertext in prefs, key in Android Keystore | Keychain, ThisDeviceOnly class |
| Access token | Memory only | Memory only |
| PIN or password | Never stored. Server verifies, or derive a key and keep only a wrapped key | Same |
| Cached statements, account data | Encrypted DB or app private storage, cleared on sign out | Data Protection class Complete, cleared on sign out |
| Exports the user asked for | App private, shared via FileProvider on demand | App container, shared via share sheet on demand |
| Feature flags, UI state | SharedPreferences | UserDefaults |

See [examples/android/TokenStore.kt](../examples/android/TokenStore.kt) and [examples/ios/TokenStore.swift](../examples/ios/TokenStore.swift).

## Backups

Android backs up app files by default. Either turn it off or write extraction rules. On Android 12+ you need `dataExtractionRules`; older versions read `fullBackupContent`. Ship both if your minSdk is below 31. Example: [examples/android/data_extraction_rules.xml](../examples/android/data_extraction_rules.xml).

iOS Keychain items with a ThisDeviceOnly class do not migrate. Files get iOS Data Protection; mark sensitive files `NSFileProtectionComplete` and exclude cache files from iCloud backup with `isExcludedFromBackup`.

## Leaks people miss

- Logs. Strip debug logs from release with R8 `-assumenosideeffects` for `android.util.Log`. On iOS use `os_log` with `%{private}` for anything user related.
- App switcher snapshots. FLAG_SECURE on Android, privacy overlay on iOS.
- Keyboard caches on fields not marked secure.
- WebView caches and cookies after sign out.
- Crash reports that include request bodies or screen text.
- Push notification content on the lock screen. Send "You have a new message", not the OTP.

## Checks

```bash
# Android debug build on a test device
adb shell run-as com.example.bank ls -R
adb shell run-as com.example.bank cat shared_prefs/token_store.xml

# Search a pulled sandbox for a known test token
grep -R "test-refresh-token-value" ./sandbox-dump
```

Use a debug build of your own app for these. Release builds are not debuggable (REL-02), which is the point.

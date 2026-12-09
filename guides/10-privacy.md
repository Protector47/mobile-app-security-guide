# 10. Privacy

Privacy failures in mobile apps usually come from SDKs and permissions nobody reviewed.

## Permissions

- Request at the moment of use, with a clear reason. (PRIV-01)
- Prefer the photo picker over storage permissions, approximate location over precise.
- Check the merged manifest. SDKs add permissions you did not ask for. Remove them with `tools:node="remove"` if the feature does not need them.
- iOS usage strings (`NS*UsageDescription`) should say what the feature does, in plain words.

## Identifiers

Do not use IMEI, serial number or MAC address. Both platforms restrict them anyway. Use a random install ID stored in Keystore or Keychain. Advertising IDs only with consent where the platform requires it. (PRIV-03)

## Store labels

Google Play Data safety and App Store privacy labels are public statements your company makes. They must match what the app and its SDKs collect. Update them from the SDK register whenever SDKs or data collection change. Keep `PrivacyInfo.xcprivacy` current, including required reason APIs. (PRIV-02)

## Data minimization in the API

The API should return what the screen shows. Full objects returned "for later" end up in caches, logs and crash reports. See [07-backend-api-for-mobile.md](07-backend-api-for-mobile.md).

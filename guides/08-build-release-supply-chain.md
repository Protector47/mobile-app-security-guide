# 08. Build, release and supply chain

## Version policy

Set it, write it down, review it twice a year. (CODE-01)

| Setting | Suggested floor | Why |
|---|---|---|
| Android `targetSdkVersion` | What Google Play currently requires | Store requirement, newer platform defaults |
| Android `minSdkVersion` | 26 or higher for regulated apps | Keystore and TLS behaviour you can rely on |
| iOS deployment target | Current major minus two | App Attest, CryptoKit, Keychain behaviour |

Adjust for your user base. Record the reason when you go lower.

## Signing

- Android: enroll in Play App Signing. Keep the upload key in a secrets manager, injected into CI only for release jobs. (REL-01)
- iOS: distribution certificates and provisioning profiles only in the release pipeline (fastlane match with an encrypted repo, or the CI provider's secure storage).
- Never commit `*.jks`, `*.keystore`, `*.p12`, `*.mobileprovision`. Add them to `.gitignore` and to secret scanning.

## Release builds

- `debuggable` is set by the build type, never in the manifest. (REL-02)
- R8 full mode, resource shrinking, log stripping. (RES-03, STOR-03)
- iOS release config without `get-task-allow`. Symbols stripped, dSYMs uploaded to crash reporting only.
- Build in CI from a protected branch or tag with pinned toolchains. (REL-03)

## Dependencies and SDKs

- Lockfiles committed: `gradle.lockfile` or version catalogs with exact versions, `Podfile.lock`, `Package.resolved`.
- Dependency scanning on every PR and on the release commit. (CODE-02)
- Every SDK in [templates/third-party-sdk-register.csv](../templates/third-party-sdk-register.csv) with an owner, purpose and data collected. (CODE-03)
- New SDK means a short review: what data, what permissions, own network stack, does it load remote code.

## CI checks

A working example is in [examples/ci/mobile-security.yml](../examples/ci/mobile-security.yml). It runs mobsec on config files and uploads SARIF. Add Android Lint security checks and your SAST tool alongside it. (CODE-05)

## Before each release

Use [templates/release-security-checklist.md](../templates/release-security-checklist.md). (REL-04)

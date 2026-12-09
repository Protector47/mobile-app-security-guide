<p align="center"><img src="assets/banner.svg" alt="Mobile App Security Guide" width="100%"></p>

# Mobile App Security Guide

Security controls, review guides and a small config checker for teams that build Android and iOS apps. Written from the point of view of the AppSec engineer who has to sign off a release.

[![ci](https://github.com/Protector47/mobile-app-security-guide/actions/workflows/ci.yml/badge.svg)](https://github.com/Protector47/mobile-app-security-guide/actions/workflows/ci.yml)
![license](https://img.shields.io/badge/license-MIT-blue)

## What is here

- **48 controls** in [controls/controls.yaml](controls/controls.yaml). Each has a rationale, how to implement it, and a verify step you can run against your own app. Mapped to OWASP MASVS v2.
- **10 guides** covering threat model, storage, crypto, auth, network, IPC and WebViews, the backend API, build and release, attestation, and privacy.
- **mobsec**, a standard library Python checker for `AndroidManifest.xml`, Android network security config and iOS `Info.plist`. 24 rules, text, JSON or SARIF output.
- **Hardened baselines**: manifest, network security config, backup rules, Info.plist and entitlements that pass the checker.
- **Reference code** for token storage in Android Keystore and iOS Keychain.
- **Templates** for feature reviews, the SDK register and the release checklist.

## Controls by family

| Family | Count | Covers |
|---|---|---|
| ARC | 4 | Untrusted client, secrets in binary, threat modeling, build sunset |
| STOR | 8 | Keystore and Keychain, logs, backups, snapshots, sign out |
| CRYP | 3 | Platform crypto, hardware keys, CSPRNG |
| AUTH | 6 | PKCE, token rotation, biometric binding, step up, passkeys |
| NET | 5 | Cleartext, TLS, user CAs, pinning, trust overrides |
| PLAT | 6 | Exported components, providers, deep links, WebViews, intents, overlays |
| CODE | 5 | OS floors, dependency scanning, SDK inventory, input validation, SAST |
| RES | 3 | Attestation, root signals as risk input, obfuscation |
| PRIV | 3 | Permissions, store labels, identifiers |
| REL | 5 | Signing keys, non debuggable builds, CI builds, release testing, monitoring |

Severity split: 6 critical, 20 high, 17 medium, 5 low.

## Running mobsec

```bash
git clone https://github.com/Protector47/mobile-app-security-guide
cd mobile-app-security-guide

# a single file, or a whole app repo
python -m mobsec path/to/app/src/main/AndroidManifest.xml
python -m mobsec path/to/your-app-repo

# CI friendly
python -m mobsec --format sarif --fail-on high path/to/your-app-repo > mobsec.sarif
```

Directories are walked for `AndroidManifest.xml`, network security config files under `res/xml`, and `Info.plist`. Exit code is 1 when a finding is at or above `--fail-on` (default `high`) or a file could not be parsed.

Point it at the merged release manifest too. Libraries add exported components and permissions that are not in your source manifest:

```bash
./gradlew :app:processReleaseManifest
python -m mobsec app/build/intermediates/merged_manifests/release/
```

Sample output on the bad fixtures:

```
CRITICAL AND-DEBUGGABLE       REL-02   tests/fixtures/bad_manifest.xml [application]
         android:debuggable is true. Let the build type set it and never ship it on.
HIGH     NSC-USER-CA          NET-03   tests/fixtures/bad_nsc.xml [base-config]
         User installed CAs trusted in base-config. Move this to debug-overrides.
MEDIUM   NSC-PIN-BACKUP       NET-04   tests/fixtures/bad_nsc.xml [api.bad.example.com]
         pin-set for api.bad.example.com has 1 pin. Add a backup pin or a key rotation will break every installed app.
```

### Rules

| Rule | Control | What it flags |
|---|---|---|
| AND-DEBUGGABLE, AND-TESTONLY | REL-02 | Debug flags set in the manifest |
| AND-BACKUP | STOR-04 | Backup on with no extraction rules |
| AND-CLEARTEXT, AND-NO-NSC | NET-01 | Cleartext allowed app wide or by old defaults |
| AND-EXPORTED, AND-WEAK-PERM | PLAT-01, PLAT-02 | Exported components with no or non signature permission |
| AND-PROVIDER-GRANT | PLAT-02 | Exported provider with URI grants |
| AND-APPLINK, AND-DEEPLINK-ENTRY | PLAT-03 | Unverified http links, deep link entry points to review |
| NSC-CLEARTEXT | NET-01 | cleartextTrafficPermitted in base or domain config |
| NSC-USER-CA | NET-03 | User CAs trusted outside debug-overrides |
| NSC-PIN-* | NET-04 | Single pin, missing, expired or malformed expiration |
| IOS-ATS-ARBITRARY, IOS-ATS-SCOPED, IOS-ATS-HTTP, IOS-ATS-LOCAL | NET-01 | ATS disabled or loosened |
| IOS-ATS-TLS, IOS-ATS-PFS | NET-02 | TLS floor lowered, forward secrecy off |
| IOS-URL-SCHEME | PLAT-03 | Custom URL schemes registered |
| IOS-FILE-SHARING | STOR-05 | Documents folder exposed through Files and Finder |

The XML parser refuses files with a DOCTYPE or entity declarations. Android config files never need one.

### What it does not do

mobsec reads configuration. It does not decompile binaries, run the app, or find logic bugs. Most controls in the catalog need code review or a manual test, and the verify steps say how. Use it next to Android Lint, your SAST tool and a MASTG based test pass, not instead of them.

## Using the catalog

Pick the controls that match your app's risk. A banking or health app should meet every critical and high control. A content app with no account data can skip most of AUTH-03, NET-04 and RES-01.

Quick release gate, in order:

1. mobsec clean at `--fail-on high` on merged manifest, network config and Info.plist. (NET-01, NET-03, PLAT-01, REL-02)
2. No live secrets in the repo or the unpacked artifact. (ARC-02)
3. Sandbox dump after sign in and sign out has no tokens. (STOR-01, STOR-08)
4. Release build fails behind a proxy with a user CA. (NET-03)
5. Every business rule shown in the app is rejected when sent directly to the API. (ARC-01)
6. Deep links with unexpected parameters go nowhere. (PLAT-03)
7. Sensitive endpoints reject requests without a valid attestation. (RES-01)

The full list is in [templates/release-security-checklist.md](templates/release-security-checklist.md).

## Guides

1. [Threat model](guides/01-threat-model.md)
2. [Data storage](guides/02-data-storage.md)
3. [Crypto and keys](guides/03-crypto-and-keys.md)
4. [Auth and sessions](guides/04-auth-and-sessions.md)
5. [Network](guides/05-network.md)
6. [IPC, deep links and WebViews](guides/06-platform-ipc-webviews-deeplinks.md)
7. [The backend API](guides/07-backend-api-for-mobile.md)
8. [Build, release and supply chain](guides/08-build-release-supply-chain.md)
9. [Resilience and attestation](guides/09-resilience-and-attestation.md)
10. [Privacy](guides/10-privacy.md)

## Repo layout

```
controls/controls.yaml   control catalog (48 controls, MASVS v2 refs)
guides/                  10 guides
mobsec/                  config checker, standard library only
tests/                   pytest suite and fixtures
examples/android/        hardened manifest, network config, backup rules, TokenStore.kt
examples/ios/            Info.plist, entitlements, TokenStore.swift
examples/ci/             GitHub Actions workflow for your app repo
templates/               feature review, SDK register, release checklist
scripts/                 catalog validator, link checker
```

## Scope

For teams securing apps they build or are responsible for. Verify steps are meant for your own builds and your own staging backend. This is not a substitute for OWASP MASVS and MASTG; use it alongside them.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under [MIT](LICENSE).

---

Maintained by [Protector47](https://github.com/Protector47) · https://www.protector47.com/

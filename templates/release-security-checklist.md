# Release security checklist

Release: ______  Platform: ______  Build: ______  Date: ______

## Automated (link the CI run)

- [ ] mobsec clean at `--fail-on high` on merged manifest, network security config and Info.plist
- [ ] Dependency scan on the release commit, no open criticals (CODE-02)
- [ ] Secret scan on repo and unpacked artifact (ARC-02)
- [ ] Android Lint security checks pass (PLAT-05)
- [ ] Release built in CI from a protected tag (REL-03)

## Manual

- [ ] Release APK not debuggable (`aapt dump badging`), IPA without `get-task-allow` (REL-02)
- [ ] Proxy test with a user CA fails on release build (NET-03)
- [ ] Sign in, transact, sign out. Sandbox dump has no tokens or account data (STOR-01, STOR-08)
- [ ] Logcat / Console capture during the same flow has no tokens, OTPs or account numbers (STOR-03)
- [ ] App switcher snapshot of sensitive screens is covered (STOR-06)
- [ ] New or changed deep links tested with unexpected parameters (PLAT-03)
- [ ] Pins valid for at least two more releases, backup pin present (NET-04)
- [ ] SDK register and store privacy labels match the build (CODE-03, PRIV-02)
- [ ] Minimum supported version on the server updated if this release fixes a security issue (ARC-04)

## Sign off

| Role | Name | Date |
|---|---|---|
| Mobile lead | | |
| AppSec | | |

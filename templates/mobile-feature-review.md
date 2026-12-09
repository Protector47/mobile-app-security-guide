# Mobile feature security review

| Field | Value |
|---|---|
| Feature | |
| Platforms | Android / iOS / both |
| Owner | |
| Reviewer | |
| Review date | |
| Target release | |

## What it does

One paragraph. What the user does, what data moves, what changes on the server.

## Entry points

- [ ] In app navigation only
- [ ] Deep link or App Link / Universal Link (list paths):
- [ ] Push notification
- [ ] Widget, shortcut, share extension
- [ ] Exported Android component (name, permission):

## Data on device

| Data | Where stored | Protection | Cleared on sign out |
|---|---|---|---|
| | | | |

## Server side enforcement

| Rule | Enforced on server? | Test that proves it |
|---|---|---|
| | yes / no | |

## Controls checked

- [ ] ARC-01 server enforces every business rule above
- [ ] STOR-01 / STOR-03 no tokens or personal data in plain files or logs
- [ ] PLAT-03 deep link parameters validated, confirmation before state change
- [ ] PLAT-04 WebView origins restricted (if any)
- [ ] AUTH-04 step up required where the action is sensitive
- [ ] RES-01 attestation on the endpoint (if high risk)
- [ ] CODE-03 / PRIV-02 new SDKs or data types recorded

## Open risks

| Risk | Severity | Owner | Due | Decision |
|---|---|---|---|---|
| | | | | fix / accept / defer |

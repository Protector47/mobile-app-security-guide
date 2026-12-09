# 01. Threat model for mobile apps

Start every review from who can touch the app and from where. Most mobile findings fall into one of five attacker positions.

| Attacker | What they have | Typical impact |
|---|---|---|
| Network on path | Same Wi-Fi, rogue AP, hostile proxy | Read or change traffic if TLS is weak or bypassed |
| Malicious app on the same device | Normal app permissions, can send intents and open URLs | Hits exported components, hijacks custom schemes, reads shared storage |
| Holder of a lost or shared device | Physical access, maybe unlocked | Reads cached data, uses a live session, abuses weak re-lock |
| Reverser of your binary | Your APK or IPA, a rooted device, Frida | Pulls secrets, patches client checks, scripts your API |
| Account takeover actor | Phished credentials or SIM swap | Uses the app as the legitimate user, adds payees, changes contact details |

## Questions per feature

Ask these for any feature that moves money, changes identity data or exposes personal data.

1. What does the server enforce, and what does only the app enforce? Anything only the app enforces is broken by the reverser. (ARC-01)
2. Where does the feature store data on the device, and for how long? (STOR-01 to STOR-08)
3. How does a user reach this screen from outside the app? Deep link, push, widget, shortcut? (PLAT-03)
4. What happens if the request is replayed, reordered or sent from a script? (RES-01, AUTH-04)
5. What does the support team need to see in logs, and what must never be logged? (STOR-03)
6. Does this add an SDK, permission or new data type to the privacy label? (CODE-03, PRIV-01, PRIV-02)

## Trust boundaries to draw

- Device to backend API (TLS, auth, attestation)
- App to other apps on the device (intents, URL schemes, pasteboard, files)
- App to embedded web content (WebView bridges)
- App to third party SDKs running in your process (they get the same permissions you do)
- Build pipeline to store (signing keys, provenance)

The SDK boundary is the one people forget. An analytics or ads SDK runs with full app privileges and network access. Treat adding one as a design change.

## Output

Record the result in [templates/mobile-feature-review.md](../templates/mobile-feature-review.md). Each open risk needs an owner and a date. A threat model nobody follows up on is a diagram, not a control.

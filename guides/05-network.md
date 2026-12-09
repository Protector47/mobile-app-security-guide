# 05. Network security

## Baseline

- HTTPS only. On Android, `usesCleartextTraffic="false"` and a network security config with `cleartextTrafficPermitted="false"`. On iOS, ATS on with no arbitrary loads. (NET-01)
- TLS 1.2 or later with forward secrecy on every host the app talks to, including CDNs and third party APIs. (NET-02)
- No user installed CAs outside `debug-overrides`. (NET-03)
- No custom trust code that weakens validation. (NET-05)

The mobsec checker covers the config side:

```bash
python -m mobsec app/src/main/AndroidManifest.xml app/src/main/res/xml ios/App/Info.plist
```

## Pinning: decide, then do it properly

Pinning stops interception by a CA you did not choose. It also breaks the app if you rotate certificates carelessly. Pin when your threat model includes compromised or coerced CAs or hostile enterprise proxies, typically banking, health and government apps.

If you pin (NET-04):

1. Pin the SPKI hash of an intermediate or root you control the choice of, not the leaf.
2. Always ship at least two pins, from different CAs.
3. Set an expiration on Android so builds older than the expiry stop pinning rather than stop working.
4. Put pin rotation in the release calendar, at least two releases before the old key is retired.
5. Report pin failures to a backend endpoint so you see breakage before users call.

Example: [examples/android/network_security_config.xml](../examples/android/network_security_config.xml).

## Things that bypass your config

- OkHttp `CertificatePinner` in code overriding or contradicting the XML. Pick one place.
- WebViews with `onReceivedSslError { handler.proceed() }`.
- Third party SDKs with their own HTTP stack. Check them during SDK review.
- React Native, Flutter and other cross platform stacks that do not read the platform config. Verify with a proxy test, not by reading the XML.

## Proxy test

Install your test CA as a user CA on a test device. Run the release build through your intercepting proxy. Every request should fail. If anything succeeds, find the stack that is not following the config.

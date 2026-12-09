# 04. Authentication and sessions

## Login

Use OAuth 2.0 authorization code with PKCE, in the system browser (Custom Tabs, ASWebAuthenticationSession). AppAuth handles most of it. (AUTH-01)

Why not a native login form posting to a token endpoint? You lose phishing resistant flows (passkeys, federated SSO with device trust), and you train users that typing passwords into in-app screens is normal.

Redirect URIs: use an HTTPS App Link or Universal Link you have verified. Custom schemes can be claimed by any app, and PKCE is what saves you if one is. Use both.

## Tokens

| Token | Lifetime | Storage | Notes |
|---|---|---|---|
| Access token | 5 to 15 minutes | Memory | Never persisted |
| Refresh token | Days to weeks, sliding | Keystore or Keychain | Rotates on every use |
| ID token | Use once at login | Not stored | Validate iss, aud, exp, nonce |

Refresh token reuse detection: if a refresh token that was already exchanged comes back, revoke the whole token family and force sign in. This catches a stolen token being used in parallel with the real app. (AUTH-02)

For high risk apps, bind tokens to a device key. DPoP (RFC 9449) with a hardware key, or include an App Attest or Play Integrity assertion in the refresh call.

## Biometrics

Biometrics unlock a local key. They are not an authentication factor the server can see unless the key signs something the server checks. See [03-crypto-and-keys.md](03-crypto-and-keys.md). A pattern like `if (biometricSuccess) showHome()` is a client side boolean and gets hooked. (AUTH-03)

## Step up

List the actions that need fresh proof of the user: new payee, raise limit, change phone or email, device enrollment, export of statements. The server decides when step up is needed and validates the proof. The app only shows the prompt. (AUTH-04)

## Sign out and revocation

Sign out means: revoke refresh token server side, clear Keychain or Keystore items, clear local DB and WebView cookies. Offer a device list in settings so the user can kill a lost phone's session from another device. (AUTH-05, STOR-08)

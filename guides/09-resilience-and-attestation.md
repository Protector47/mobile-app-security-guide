# 09. Resilience and app attestation

Client side protections (root detection, anti debug, obfuscation) slow a reverser down. They do not stop one. Server side attestation tells your backend whether a request likely came from your genuine app on a genuine device. Build on attestation; treat the rest as friction.

## Attestation flow

1. App asks your server for a nonce tied to the action (for example a hash of the transfer request and a random value).
2. App requests an attestation:
   - Android: Play Integrity API standard request with the `requestHash`.
   - iOS: App Attest `generateAssertion` over the client data hash, after a one time `attestKey`.
3. App sends the token or assertion with the API request.
4. Server verifies:
   - Play Integrity: decode the token through Google's server API, check `requestHash`, package name, certificate digest, `appRecognitionVerdict`, `deviceRecognitionVerdict`, and timestamp freshness.
   - App Attest: verify the attestation chain once at enrollment and store the public key. For each assertion, verify the signature, the counter increases, and the client data hash matches.
5. Server decides. Allow, step up, lower limits or block, per your policy. (RES-01)

The app never decides. If the app decides, the reverser patches the decision.

## Policy, not a wall

Map verdicts to actions in a table your fraud and product teams sign off on:

| Signal | Example response |
|---|---|
| Genuine app, genuine device | Normal |
| Genuine app, device fails integrity | Allow read only, step up for money movement |
| Unrecognized app | Block sensitive endpoints, allow login to show an update message |
| No token, endpoint requires one | Reject |

Log verdicts and watch the failure rate per build. A spike after release usually means a bug, not an attack. (RES-02, REL-05)

## Root and jailbreak detection

Send the signal to the server as one input. Do not hard block in the client. It gets bypassed by the people you are worried about and blocks the legitimate users who root for other reasons. (RES-02)

## Obfuscation

R8 full mode on Android. Strip symbols on iOS. Commercial protectors add string encryption and anti hooking. They raise cost; they are not a substitute for ARC-01 and ARC-02. (RES-03)

# 07. The backend API is the real security boundary

The app is a client you shipped to people you do not control. Most serious mobile findings are API findings reached through the app.

## Rules

1. Authorization on every endpoint, per object. The app hiding a button is not access control. (ARC-01)
2. Limits, prices, eligibility and state transitions live on the server.
3. Version every request (`X-App-Version`, `X-App-Build`). Enforce a minimum supported build. (ARC-04)
4. Rate limit by account, device and IP. Watch for API use without the usual app call pattern.
5. Return the minimum data the screen needs. Mobile APIs often return the whole object and let the app pick fields, which leaks data to anyone with a proxy.
6. Treat push payloads as hints. Fetch the real content with an authenticated call.

## Test it like a script would

For each endpoint the app calls:

- Call it with another user's object ID. Expect 403 or 404.
- Call it with a missing or expired token. Expect 401.
- Send values the UI never allows (negative amounts, other currencies, extra fields). Expect a validation error.
- Replay it. For money movement, expect an idempotent response, not a second transfer.
- Call it from curl without attestation (if the endpoint requires it). Expect rejection. (RES-01)

Run these against your own staging environment. The goal is to confirm the server holds up when the app is removed from the picture.

## Config and feature flags

Remote config that turns security features on or off (pinning, attestation, step up) is a single point of failure. Sign it, serve it over the pinned channel, and fail closed for security relevant flags.

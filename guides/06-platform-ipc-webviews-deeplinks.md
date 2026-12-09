# 06. Platform interaction: IPC, deep links and WebViews

## Android components

Every exported component is a public API on the device. Any installed app can send it any intent with any extras.

- Default to `android:exported="false"`. Android 12+ forces you to declare it; choose deliberately.
- For components your other apps call, define a permission with `protectionLevel="signature"` and require it.
- Content providers: use `FileProvider`, unexported, with narrow paths. Grant per URI.
- Use explicit intents internally. Create `PendingIntent` with `FLAG_IMMUTABLE`. (PLAT-01, PLAT-02, PLAT-05)

Run mobsec against the merged release manifest, not just `src/main`. Libraries add components you never wrote:

```bash
python -m mobsec app/build/intermediates/merged_manifests/release/AndroidManifest.xml
```

## Deep links

Custom URL schemes (`mybank://`) and unverified `http` intent filters can be claimed by another app. If your OAuth redirect or a password reset link goes there, that app gets the code. (PLAT-03)

- Use Android App Links (`android:autoVerify="true"`, `/.well-known/assetlinks.json`) and iOS Universal Links (`applinks:` entitlement, `apple-app-site-association`).
- Parse every parameter against an allow list. Unknown paths go to the home screen.
- Never take a URL from a deep link and load it in a WebView.
- Any link that changes state (approve payment, link device) opens a confirmation screen showing what will happen.

Test with:

```bash
adb shell am start -a android.intent.action.VIEW -d "https://app.example.com/open?next=https://evil.example"
xcrun simctl openurl booted "https://app.example.com/open?next=https://evil.example"
```

The app should ignore `next` or restrict it to your own paths.

## WebViews

A WebView with a JavaScript bridge is a remote API into native code. (PLAT-04)

- Load only your HTTPS origins. Open everything else in the browser.
- Android: `setAllowFileAccess(false)`, `setAllowContentAccess(false)`, never `setAllowUniversalAccessFromFileURLs(true)`. Check the origin before handling bridge messages. Prefer `WebViewCompat.addWebMessageListener` with an allowed origin list over `addJavascriptInterface`.
- iOS: WKWebView only. In `WKScriptMessageHandler`, check `message.frameInfo.securityOrigin` and `isMainFrame`.
- No session tokens injected into pages from origins you do not control.

## Overlays and screen capture

FLAG_SECURE and `setHideOverlayWindows(true)` on approve screens. Privacy overlay on iOS. (STOR-06, PLAT-06)

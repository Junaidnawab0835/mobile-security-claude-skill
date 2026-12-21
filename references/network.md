# Network and entry points: HTTP, WebViews, deep links and pinning

**What this check finds.** `/mobsec:network` reads the Android manifest, the network security config, `Info.plist`, `capacitor.config.*`, `app.json` and your WebView and deep-link code. It reports plain HTTP allowed in release, certificate checking turned off, user-installed certificate authorities trusted in release, WebViews that load remote or user-controlled pages while exposing native functions or file access, login and payment results that arrive through a custom URL scheme any app can claim, `https` deep links without verified App Links or Universal Links, and missing certificate pinning on login and payment calls. It reads code and config only. It never connects to your server.

## Severity at a glance

| Finding | Default severity | Raised by profile |
|---|---|---|
| Certificate checking disabled (`trustAllCerts`, `badCertificateCallback` returning true) | critical | |
| Cleartext HTTP allowed in release | high | |
| User CAs trusted in release | high | |
| WebView with native bridge loading remote or user-controlled pages | high | |
| Capacitor `server.allowNavigation` with a wildcard or `server.url` set in release | critical | |
| Login or payment token arriving via custom scheme without PKCE or state check | high | |
| `https` deep link without `autoVerify` or Universal Links | medium | |
| Pinning missing on login or payment calls | medium | high in `payments` |
| AI provider called directly from the app | high | critical in `ai` |

## Cleartext HTTP allowed

**Why it matters.** Over plain HTTP, anyone on the same Wi-Fi, the hotel router, or the mobile carrier can read and change traffic: tokens, passwords, the JSON that says whether the user is premium. Android has blocked cleartext by default since Android 9 (API 28), and iOS App Transport Security has blocked it since iOS 9. A flag that allows it almost always means someone "fixed" a connection error during development by turning security off, and the flag shipped.

**How mobsec detects it.**
- Android manifest: `android:usesCleartextTraffic="true"` on `<application>`.
- `res/xml/network_security_config.xml`: `cleartextTrafficPermitted="true"` in `<base-config>`, or in a `<domain-config>` for a domain that is not a local development address. A domain config for `10.0.2.2` or `localhost` in the **release** source set is still reported, as low, because it points at a debug habit.
- Expo: `expo-build-properties` with `android.usesCleartextTraffic: true`.
- Capacitor: `server.cleartext: true`, `server.androidScheme: "http"`, or `android.allowMixedContent: true`.
- iOS `Info.plist`: `NSAppTransportSecurity` with `NSAllowsArbitraryLoads` true, or `NSAllowsArbitraryLoadsInWebContent` true, or an `NSExceptionDomains` entry with `NSExceptionAllowsInsecureHTTPLoads` for a non-local domain.
- Source: `http://` URLs that are not `localhost`, `127.0.0.1` or `10.0.2.2`.

**Fix.** Serve everything over HTTPS and remove the flags. If a development server needs HTTP, allow it in the debug build only.
- Native Android (Kotlin): remove `android:usesCleartextTraffic`. Put a debug-only config in `app/src/debug/res/xml/network_security_config.xml` and reference it from a debug manifest:
  ```xml
  <network-security-config>
      <domain-config cleartextTrafficPermitted="true">
          <domain includeSubdomains="true">10.0.2.2</domain>
          <domain includeSubdomains="true">localhost</domain>
      </domain-config>
  </network-security-config>
  ```
  The release build then has no config and uses the secure defaults.
- React Native / Expo: remove `usesCleartextTraffic` from `expo-build-properties`. Metro's development server works without it because Expo's debug manifest already allows cleartext in debug builds. For an API, use HTTPS even in development (a free tunnel or a certificate from your hosting provider).
- Flutter: edit `android/app/src/main/AndroidManifest.xml` and `ios/Runner/Info.plist` as above. Flutter's debug template already allows localhost.
- Capacitor: remove `server.cleartext`, `server.url` and `allowMixedContent` from the production config. Keep a separate `capacitor.config.dev.ts` for live reload and select it with an environment variable, never by editing the production file.
- iOS: delete `NSAllowsArbitraryLoads`. If one legacy domain truly needs HTTP, add only that domain under `NSExceptionDomains` and plan to remove it.

**Retest.** `/mobsec:network`, then `/mobsec:reverse <build file>` to confirm the flag is gone from the built manifest.

## Certificate checking disabled

**Why it matters.** Code that accepts any certificate turns HTTPS into HTTP with extra steps. It is usually added to make a self-signed development server work, and it is the most dangerous network finding because it looks secure.

**How mobsec detects it.** `TrustManager` implementations with empty `checkServerTrusted`, `HostnameVerifier { _, _ -> true }`, OkHttp `.hostnameVerifier { _, _ -> true }`, Dart `badCertificateCallback = (cert, host, port) => true`, `HttpOverrides.global`, `NSURLSession` delegates that call the completion handler with `.useCredential` for every challenge, `ALLOW_ALL_HOSTNAME_VERIFIER`, `rejectUnauthorized: false`, and React Native builds with network inspection libraries that disable verification.

**Fix.** Delete the override. For a development server with a self-signed certificate, add the certificate to the debug network security config (`<certificates src="@raw/dev_ca" />` inside a `<debug-overrides>` block) or trust it on the emulator. Never ship the override. Critical until removed.

**Retest.** `/mobsec:network`.

## User-installed certificate authorities trusted in release

**Why it matters.** Since Android 7 (API 24) apps do not trust CAs that the user installed, which is what makes a proxy like Charles or Burp useless against a release app on a normal phone. A `<trust-anchors>` block with `<certificates src="user" />` in the release config turns that protection off, so anyone who can get a CA onto the phone can read all traffic.

**How mobsec detects it.** `<certificates src="user" />` in a `<base-config>` or `<domain-config>` of the release network security config. Inside `<debug-overrides>` it is fine and not reported.

**Fix.** Move the block into `<debug-overrides>`, which Android applies only when the app is debuggable:
```xml
<network-security-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
```
Same file for every framework that builds an Android app. iOS has no equivalent setting; user-installed profiles are trusted system-wide once the user enables them, which is one more reason to pin in high-value apps.

**Retest.** `/mobsec:network`.

## WebView that exposes native functions to remote or user-controlled pages

**Why it matters.** A WebView bridge (`addJavascriptInterface`, a `JavaScriptChannel`, `onMessage`, a `WKScriptMessageHandler`, or the whole Capacitor plugin bridge) gives the page inside the WebView a way to call native code. That is fine for your own bundled pages. It is dangerous when the WebView can load a remote page, follow a link the user tapped, or open a URL that came from a push notification or deep link. Any such page can call your native functions, read files if file access is on, and steal whatever the bridge can reach.

**How mobsec detects it.**
- Native Android: `addJavascriptInterface` or `setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `setAllowFileAccessFromFileURLs(true)` on a WebView whose `loadUrl` argument is not a bundled `file:///android_asset/` path or a fixed `https://` URL of your own domain, or with no `shouldOverrideUrlLoading` that limits navigation.
- React Native / Expo: `react-native-webview` with `onMessage` or `injectedJavaScript` and a `source.uri` that is a variable, plus `originWhitelist={['*']}`.
- Flutter: `webview_flutter` with `addJavaScriptChannel` and a variable URL, or `NavigationDelegate` without `onNavigationRequest`.
- Capacitor: `server.allowNavigation` containing `*` or a domain you do not own, or `server.url` set in the production config. Both let remote pages load inside the app WebView with full bridge access. Critical.
- iOS: `WKUserContentController.add(_:name:)` with a WebView that loads a variable URL, or `WKWebView` configured with `allowFileAccessFromFileURLs`.

**Fix.** Keep the bridge and the remote content apart. Bridged WebViews load only bundled files or a fixed URL on your domain, and block navigation elsewhere. Remote and user-controlled pages open in a WebView with no bridge, or better in the system browser (Chrome Custom Tabs, `SFSafariViewController`, `expo-web-browser`, `url_launcher`, `@capacitor/browser`).
- Native Android (Kotlin):
  ```kotlin
  webView.settings.allowFileAccess = false
  webView.settings.allowContentAccess = false
  webView.webViewClient = object : WebViewClient() {
      override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
          val host = request.url.host ?: return true
          if (host == "app.example.com") return false
          CustomTabsIntent.Builder().build().launchUrl(view.context, request.url)
          return true
      }
  }
  ```
  Only add `addJavascriptInterface` to this locked-down WebView, and mark bridge methods with `@JavascriptInterface` and check `request.url` inside them if they do anything sensitive.
- React Native / Expo: set `originWhitelist={['https://app.example.com']}` and `onShouldStartLoadWithRequest` to open other hosts with `expo-web-browser`. Treat every `onMessage` payload as untrusted input: check `event.nativeEvent.url` before acting.
- Flutter: `NavigationDelegate(onNavigationRequest: (r) => r.url.startsWith('https://app.example.com/') ? NavigationDecision.navigate : NavigationDecision.prevent)` and open everything else with `url_launcher`.
- Capacitor: remove `server.url` from the production config and list only your own hosts in `server.allowNavigation`. Open external links with `@capacitor/browser`. Never allow `*`.
- iOS: implement `webView(_:decidePolicyFor:decisionHandler:)` to allow your host and hand the rest to `SFSafariViewController`. Register script message handlers only on that WebView.

**Retest.** `/mobsec:network`.

## Login or payment results through a custom URL scheme

**Why it matters.** `myapp://auth/callback?code=...` is a custom scheme. Any app can register the same scheme. On Android the user sees a chooser or the other app wins silently depending on version; on iOS the result is undefined. A malicious app that registers your scheme receives the login code or payment result. OAuth and magic-link flows from Supabase, Firebase, Auth0 and payment providers all redirect back to the app, so this matters for most apps with social login.

Two things make a custom scheme acceptable: PKCE, so the code is useless without the verifier your app kept in memory, and a `state` value you generated and check on return. Without them the finding is high. A session token (not a code) in the URL is high regardless.

**How mobsec detects it.** An intent filter or `CFBundleURLSchemes` entry for a non-`https` scheme, together with auth or payment code that reads `code`, `token`, `access_token`, `session` or `payment_intent` from the incoming URL. It checks for PKCE: Supabase `flowType: 'pkce'` (supabase-js v2 defaults to the implicit flow unless set), `expo-auth-session` (PKCE by default), AppAuth libraries, `code_verifier` in the code. It checks that `state` is compared.

**Fix.** Prefer verified `https` links (next section). If you keep a custom scheme, use PKCE and check `state`.
- Native Android (Kotlin): use AppAuth-Android, which does PKCE and state. Receive the redirect in an activity that is exported only for that intent filter.
- React Native / Expo: `expo-auth-session` with `useAuthRequest` uses PKCE. For Supabase:
  ```ts
  const supabase = createClient(url, publishableKey, {
    auth: { flowType: 'pkce', storage: secureStorageAdapter, detectSessionInUrl: false },
  });
  // on redirect: const { data } = await supabase.auth.exchangeCodeForSession(code);
  ```
- Flutter: `flutter_appauth` for OAuth; `supabase_flutter` uses PKCE by default and handles the deep link.
- Capacitor: `@capacitor/app` `appUrlOpen` gives you the URL; exchange the code with PKCE as above. Never read a token from the URL.
- iOS: `ASWebAuthenticationSession` with a PKCE-capable library (AppAuth-iOS). It also stops other apps from seeing the callback on iOS 17.4 and later when you use an `https` callback.

**Retest.** `/mobsec:network`.

## `https` deep link without App Links or Universal Links

**Why it matters.** An `https://example.com/...` intent filter without verification behaves like a custom scheme: other apps can claim the same URL and the system asks the user to choose. With verification, the OS checks a file on your domain and routes the link only to your app. Since Android 12, unverified `https` links open in the browser rather than your app at all, so verification is also a functional fix.

**How mobsec detects it.** An intent filter with `android:scheme="https"` and no `android:autoVerify="true"`, or `autoVerify` without `/.well-known/assetlinks.json` checkable in the repo or docs; on iOS, an `applinks:` associated domain missing while `https` callbacks are used. Medium.

**Fix.**
- Native Android (Kotlin):
  ```xml
  <intent-filter android:autoVerify="true">
      <action android:name="android.intent.action.VIEW" />
      <category android:name="android.intent.category.DEFAULT" />
      <category android:name="android.intent.category.BROWSABLE" />
      <data android:scheme="https" android:host="example.com" android:pathPrefix="/app" />
  </intent-filter>
  ```
  Host `https://example.com/.well-known/assetlinks.json` with your package name and the SHA-256 of your **upload and Play App Signing** certificates. Test with `adb shell pm verify-app-links --re-verify <package>` and `adb shell pm get-app-links <package>`.
- React Native / Expo: in `app.json`, `android.intentFilters` with `"autoVerify": true`, and `ios.associatedDomains: ["applinks:example.com"]`. Expo generates the manifest and entitlement.
- Flutter: edit the manifest as above and add the Associated Domains capability in Xcode. Use the `app_links` package to receive links.
- Capacitor: edit the Android manifest and add Associated Domains in Xcode. `@capacitor/app` receives the link.
- iOS: Associated Domains entitlement `applinks:example.com` and `https://example.com/.well-known/apple-app-site-association` listing your Team ID and bundle id and the paths.

**Retest.** `/mobsec:network`.

## Certificate pinning missing on login and payment calls

**Why it matters.** Pinning makes the app accept only your server's certificate or public key, so even a CA that was tricked into issuing a certificate for your domain, or a user-installed CA on an old device, cannot read the traffic. It protects against a narrow set of attacks and it has a real cost: when your certificate changes and the app has no matching pin, every user is locked out until they update.

When it is worth it: apps that move money or hold health records, where a reader on the network path is a realistic risk, and where you control certificate rotation. For most apps in this audience the report says "medium, optional" and explains the trade-off. The `payments` profile raises it to high. Pinning does not stop an attacker who controls the phone; tools exist to remove pins at runtime, which is why the server, not the pin, must enforce every rule.

**How mobsec detects it.** For hosts used by login and payment calls, it looks for OkHttp `CertificatePinner`, a `<pin-set>` in the network security config, `react-native-ssl-public-key-pinning` or `react-native-ssl-pinning`, Dart `SecurityContext` with a bundled certificate or `http_certificate_pinning`, TrustKit or a `URLSessionDelegate` that compares public key hashes. Missing: medium.

**Fix.** Pin the public key (SPKI hash), not the leaf certificate, and always include a backup pin for a key you hold offline. Set an expiry so a forgotten pin fails open rather than bricking the app.
- Native Android (Kotlin), also Flutter and Capacitor on Android: `res/xml/network_security_config.xml`, which also covers WebView traffic.
  ```xml
  <domain-config>
      <domain includeSubdomains="true">api.example.com</domain>
      <pin-set expiration="2027-12-31">
          <pin digest="SHA-256">BASE64_SPKI_HASH_OF_CURRENT_KEY=</pin>
          <pin digest="SHA-256">BASE64_SPKI_HASH_OF_BACKUP_KEY=</pin>
      </pin-set>
  </domain-config>
  ```
  Or in OkHttp: `CertificatePinner.Builder().add("api.example.com", "sha256/BASE64_SPKI_HASH=").build()`.
- React Native / Expo: `react-native-ssl-public-key-pinning` has an Expo config plugin and uses the same SPKI hashes on both platforms.
- Flutter: on Android, use the network security config above (it applies to Dart's `HttpClient` too). On iOS and for a single code path, `http_certificate_pinning`, or Dio with a `SecurityContext` that trusts only your bundled certificate. Never pair pinning with a `badCertificateCallback` that returns true.
- Capacitor: Android via network security config. On iOS, the WebView's requests cannot be pinned from JavaScript; use `CapacitorHttp` with a native pinning plugin, or accept that pinning covers Android only and say so.
- iOS: TrustKit, or a `URLSessionDelegate` that hashes `SecTrustCopyKey(serverTrust)` and compares with your pins.

Get the hash of the current key with `openssl s_client -connect api.example.com:443 | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.

**Retest.** `/mobsec:network`.

## AI provider called directly from the app

**Why it matters.** A request to `api.openai.com`, `api.anthropic.com` or `generativelanguage.googleapis.com` from the app means the key is in the app. See `keys.md` and `backend.md`, "AI calls made from the app". Listed here because the network scan is where the host name shows up.

**How mobsec detects it.** Provider host names or the official client SDKs (`openai`, `@anthropic-ai/sdk`, `@google/generative-ai`, `dart_openai`, `google_generative_ai`) in app code rather than in a `server/`, `api/`, `functions/` or `supabase/functions/` folder. High; critical in the `ai` profile. Firebase AI Logic with App Check is the exception and is reported as info.

**Fix.** Move the call to your server. Snippets are in `backend.md`.

**Retest.** `/mobsec:network` and `/mobsec:keys`.

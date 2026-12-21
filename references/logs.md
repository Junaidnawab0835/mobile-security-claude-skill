# Logs: private data that your app writes where others can read it

**What this check finds.** `/mobsec:logs` reads your code for log calls that print passwords, tokens, one-time codes, card numbers, emails, whole user objects, request dumps, health data and location. It also finds network loggers that print every request and response, and analytics or crash tools that are handed personal data. Then, with a phone connected, it clears the log, records it while you log in with the canary values from the plan, and searches the recording for those values and for the login token the server returned. The detectors live in `rules/logs.json`. A finding needs a log call and a sensitive term in the same statement, and it is only scored when the call is not behind a debug guard.

## Who can read logs

| Platform | Who sees the log | Notes |
|---|---|---|
| Android `Log.*`, `println`, `console.log`, Flutter `print` | Anyone with `adb logcat` over USB. Pre-installed apps that hold the `READ_LOGS` permission. Crash tools that attach logcat to reports | Since Android 4.1, a normal third-party app cannot read other apps' logs. USB and carrier or OEM apps still can |
| iOS `NSLog`, `os_log`, `Logger` | Anyone with the phone plugged into a Mac running Console.app. Sysdiagnose files users send to support | `Logger` redacts interpolated values as `<private>` by default. `%{public}@` or `privacy: .public` turns that off |
| iOS `print` | Not written to the unified log in a release build, but still compiled in and visible when a debugger is attached | Low risk alone. Still remove it |
| Hermes `console.log` | Goes to logcat on Android as `ReactNativeJS` and to the unified log on iOS | Same exposure as native logs |

A log line lives longer than you think. Users paste logcat into bug reports. Crash tools store breadcrumbs for 90 days. Analytics tools store events for years.

## Severity by what was logged

| Term id | Example | Severity | Raised by profile |
|---|---|---|---|
| `card` | `console.log("card", cardNumber, cvv)` | critical | |
| `password` | `Log.d("Login", "pw=$password")` | high | |
| `token` | `print(session.accessToken)` | high | |
| `otp` | `Log.d(TAG, "otp $code")` | high | |
| `secret` | `console.log(apiKey)` | high | |
| `health` | `print("diagnosis: $diagnosis")` | high | critical in `health` |
| `email`, `phone` | `console.log("email", email)` | medium | |
| `user-object` | `console.log(JSON.stringify(user))` | medium | |
| `request-dump` | `console.log(res.headers)` | medium | |
| `location` | `Log.d(TAG, "lat=$lat lng=$lng")` | medium | high in `social` and `kids` |

A finding becomes "Confirmed" when the canary test sees the value in the live log. Code-only findings are "Likely".

## Passwords, tokens, one-time codes and card numbers in log calls

**Why it matters.** A password or login token in the log gives account access to anyone with USB access or a copy of the log. A one-time code lets an attacker finish a login they started on their own phone. A card number plus CVV in a log is a PCI breach, and card schemes fine for it. Even `console.log(response)` on the login call prints the token, because the token is in the response.

**How mobsec detects it.** For each language, a log call pattern from `log_calls` on the same statement as a sensitive term from `sensitive_terms`. Statements that are inside a debug guard (`__DEV__`, `kDebugMode`, `BuildConfig.DEBUG`, `#if DEBUG`, `process.env.NODE_ENV !== 'production'`) are reported as low with the note "debug only". Live: the canary password `Canary7f3a!Pw`, its base64, URL-encoded and JSON-escaped forms, and the login token from the server's response are searched in the logcat recording.

**Fix.** Delete the line. Do not replace it with a masked version; log the event, not the value (`Log.d(TAG, "login ok")`). Then strip logging from release builds so the next line someone adds is harmless. See "Log calls still active in release" below.

**Retest.** `/mobsec:logs`, with a phone attached for the canary test.

## Whole user, session or response objects in logs

**Why it matters.** `console.log(user)` prints the email, name, phone, address and often the token. `print(response.body)` prints everything the server sent. Vibe-coded apps do this on almost every network call, because it was useful while debugging.

**How mobsec detects it.** A log call whose argument is a bare identifier named `user`, `profile`, `account`, `session`, `auth`, `response`, `res`, `data`, or `JSON.stringify(...)` of one of these. Live: the canary email `canary7f3a@example.com` and note `Canary Note 7f3a` in the recording.

**Fix.** Same as above. If you need to see a shape while developing, log `Object.keys(user)` behind `__DEV__`.

**Retest.** `/mobsec:logs`.

## Network loggers that print requests and headers

**Why it matters.** A logging interceptor prints the `Authorization` header and the full body of every request and response. That is every token and every piece of user data, on every call, forever.

**How mobsec detects it.** Patterns from `network_loggers`:

| Id | Library | Severity |
|---|---|---|
| `http-logging-interceptor` | OkHttp `HttpLoggingInterceptor`, especially `Level.BODY` or `Level.HEADERS` | high |
| `dio-log` | Dio `LogInterceptor`, `PrettyDioLogger`, `requestBody: true` | high |
| `axios-logger` | `axios-logger`, `axios-debug-log`, or an interceptor that calls `console.log` | high |
| `alamofire-logger` | `NetworkLogger`, `EventMonitor` subclasses | medium |
| `reactotron` | Reactotron client | medium |
| `flipper-network` | Flipper network plugin | low, debug builds only in normal setups |

Reported as low when the line is inside a debug guard.

**Fix.**
- Native Android (Kotlin):
  ```kotlin
  val client = OkHttpClient.Builder().apply {
      if (BuildConfig.DEBUG) {
          addInterceptor(HttpLoggingInterceptor().apply { level = HttpLoggingInterceptor.Level.BASIC })
      }
  }.build()
  ```
  Use `BASIC`, not `BODY` or `HEADERS`, even in debug, if the app has real test data.
- React Native / Expo: remove `axios-logger`. If you keep an interceptor for development, wrap it in `if (__DEV__)`. Reactotron is configured in a file that is imported only under `__DEV__` in the default template; check that the import is guarded.
- Flutter:
  ```dart
  if (kDebugMode) {
    dio.interceptors.add(LogInterceptor(requestHeader: false, responseBody: false));
  }
  ```
- Capacitor: same as React Native for Axios and fetch wrappers. `CapacitorHttp` has no logger of its own.
- iOS: wrap Alamofire `EventMonitor` registration in `#if DEBUG`. Never log `URLRequest.allHTTPHeaderFields`.

**Retest.** `/mobsec:logs`.

## Personal data sent to analytics and crash tools

**Why it matters.** Analytics and crash tools are third parties. Sending an email, name or phone number to them makes them a data processor you must list in your privacy policy, and a breach at the vendor becomes your breach. The `health`, `social` and `kids` profiles make this more serious: health data to analytics is a critical finding, and the stores forbid it for kids' apps.

**How mobsec detects it.** `analytics-pii`: a call to `identify`, `setUserId`, `setUserProperties`, `logEvent`, `track` or `capture` with `email`, `phone`, `name` or `address` in its arguments (medium). `crash-user-data`: `Sentry.setUser`, `crashlytics().setUserId`, `setCustomKey`, `Bugsnag.setUser` with the same terms (low, because crash tools are usually locked down, but still a disclosure).

**Fix.** Identify users to these tools by an opaque id, your database's user id or a hash, never by email.
- Native Android (Kotlin): `FirebaseCrashlytics.getInstance().setUserId(user.id)`. Never `setCustomKey("email", ...)`.
- React Native / Expo: `Sentry.setUser({ id: user.id })`. Keep `sendDefaultPii` off (the default). Add a `beforeSend` hook that deletes `request.headers` and `user.email`.
- Flutter: `FirebaseCrashlytics.instance.setUserIdentifier(user.id)`; `Sentry.configureScope((s) => s.setUser(SentryUser(id: user.id)))`.
- Capacitor: same as React Native. Capacitor plugins for Firebase Analytics expose `setUserId`; pass an id, not an email.
- iOS: `Crashlytics.crashlytics().setUserID(user.id)`; `SentrySDK.setUser(User(userId: user.id))`.

**Retest.** `/mobsec:logs`.

## Log calls still active in the release build

**Why it matters.** Deleting the lines you found today does not stop the lines added tomorrow. Stripping log calls from release builds means a mistake stays on developers' phones.

**How mobsec detects it.** It checks the release configuration for the strip mechanism in `release_log_strip`. For Android it looks for an `-assumenosideeffects` rule on `android.util.Log` in `proguard-rules.pro` and for `isMinifyEnabled = true`, because R8 only applies the rule when minification is on. For React Native it looks for `babel-plugin-transform-remove-console` in `babel.config.js`. For Flutter it checks that `print` and `debugPrint` calls are behind `kDebugMode`. For iOS it checks for `#if DEBUG` around log helpers. Missing: medium. In the build, it also scans the string table for log tags and format strings from your source as proof that the calls survived.

**Fix.**
- Native Android (Kotlin): in `proguard-rules.pro`, with R8 on:
  ```text
  -assumenosideeffects class android.util.Log {
      public static boolean isLoggable(java.lang.String, int);
      public static int v(...);
      public static int d(...);
      public static int i(...);
      public static int w(...);
      public static int e(...);
      public static int wtf(...);
  }
  ```
  Kotlin `println` compiles to `kotlin.io.ConsoleKt.println`; add a second rule for `kotlin.io.ConsoleKt` if you use it. For Timber, plant `Timber.DebugTree()` only when `BuildConfig.DEBUG` is true, and plant a tree that reports to Crashlytics without messages in release.
- React Native / Expo:
  ```bash
  npm install --save-dev babel-plugin-transform-remove-console
  ```
  `babel.config.js`:
  ```js
  module.exports = function (api) {
    api.cache(true);
    const plugins = [];
    if (process.env.NODE_ENV === 'production') {
      plugins.push(['transform-remove-console', { exclude: ['error', 'warn'] }]);
    }
    return { presets: ['babel-preset-expo'], plugins };
  };
  ```
  Metro sets `NODE_ENV=production` for release bundles. Drop the `exclude` option if `console.error` is ever handed a response object. Clear the Metro cache after changing Babel config (`npx expo start -c`).
- Flutter: Dart has no release log stripping. `debugPrint` still prints in release. Wrap every call:
  ```dart
  if (kDebugMode) {
    print('login response: $body');
  }
  ```
  Or use a logger package and set its level to `Level.off` when `kReleaseMode` is true. `assert(() { print(...); return true; }())` also disappears in release.
- Capacitor: the same Babel plugin if your web build uses Babel. With Vite, use `esbuild: { drop: ['console', 'debugger'] }` in `vite.config.ts` for production builds. With Angular, set `"optimization": true` and remove `console` calls with a small build script or the `terser` option `drop_console`.
- iOS: define one logging function and compile it away:
  ```swift
  @inline(__always) func debugLog(_ message: @autoclosure () -> String) {
      #if DEBUG
      print(message())
      #endif
  }
  ```
  For `Logger`, keep interpolated values private (the default) and never use `privacy: .public` for user data.

**Retest.** `/mobsec:logs` on the source, then `/mobsec:reverse <build file>` to confirm the format strings are gone from the build.

## Live logs that contain the canary values or the login token

**Why it matters.** This is the proof. The code scan finds lines that might leak. The live test shows a value you typed into the app appearing in the phone's log, which means a real user's value appears there too. The login token in the log is the worst case, because it works until it expires.

**How mobsec detects it.** `adb_check.py` runs `adb logcat -c`, then `adb logcat -v threadtime` to a file in `.mobsec/tmp/` for a bounded time while you log in and use the main screens. It searches the file for `Canary7f3a!Pw`, `canary7f3a@example.com`, `Canary Note 7f3a`, their base64, URL-encoded and JSON-escaped forms, and for any JWT or bearer token that appeared in the app's network response during the session. Matches are masked to a type and fingerprint before they are printed (rule 4). Lines from other apps are filtered by your app's PID. A hit confirms the matching code finding or creates a new one at the location "live log".

The test cannot see a value the app hashed or encrypted before logging it. On a normal phone it also cannot see the app's private files, so a clean result proves the logs and shared storage are clean, nothing more. The report says so.

**Fix.** Find the source line from the log tag (the report includes the tag and the log level, never the value) and apply the fixes above.

**Retest.** `/mobsec:logs` with the phone attached. Use a fresh test account each time, because the old canary values may already be in a crash tool.

## What this check does not cover

- Logs on the server. Check your hosting provider's log settings for request bodies and `Authorization` headers.
- Screenshots and screen recordings. See `device.md`.
- Data that the app stores in files rather than logs. See `device.md`, "Tokens in plain storage".

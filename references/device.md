# Device exposure: what the phone gives away

**What this check finds.** `/mobsec:device` reads the Android manifest inside your release build, then connects to a test phone or emulator over `adb` to confirm what someone with a USB cable, or another app on the same phone, can reach. It reports a debuggable build, `allowBackup` on an app that targets Android 11 or lower, WebView remote debugging left on, sensitive files in shared storage, screens, services, receivers and content providers that any app can open, login tokens kept in plain storage instead of Keystore or Keychain, and sensitive screens that allow screenshots and screen recording. USB debugging itself is a phone setting; the app cannot turn it off. The question is how much the app hands over once it is on.

## What adb can and cannot see on a release build

| Action | Normal phone, release build | Emulator without Google Play, after `adb root` | Debuggable build, any device |
|---|---|---|---|
| Install, uninstall, start the app | Yes | Yes | Yes |
| Read the system log (`adb logcat`) | Yes | Yes | Yes |
| Take a screenshot (`adb shell screencap`) | Yes, black where `FLAG_SECURE` is set | Yes | Yes |
| Read shared storage (`/sdcard`) | Yes | Yes | Yes |
| Start any exported activity, send to any exported receiver, query any exported provider | Yes | Yes | Yes |
| List components and permissions (`dumpsys package`) | Yes | Yes | Yes |
| Read the app's private files (`/data/data/<package>/`) | No | Yes | Yes, with `run-as` |
| `adb backup` of app data | Only if `allowBackup` is true and `targetSdk` is 30 or lower | Same | Yes |
| Attach a debugger or Chrome DevTools | No, unless WebView debugging is on | No, unless WebView debugging is on | Yes |
| Read Keystore or Keychain secrets | No | No. Keys never leave the hardware. Root can use them while the app runs, not export them | No |

Two facts drive the severities in this check:

- On a normal phone, the sandbox protects a release app's private files. Findings about private files are high only when the data is a login token, password, payment detail or health record (plan, section 6). Otherwise they are medium.
- A rooted phone, or an emulator after `adb root`, sees everything. mobsec labels those findings "rooted device" and never raises them above medium on that basis alone (rule 11).

## Private files readable because the app is debuggable

**Why it matters.** `adb shell run-as <package>` works on any debuggable app and drops into the app's private folder: SharedPreferences, databases, cached responses, tokens. No root needed. This is the single worst flag to leave on.

**How mobsec detects it.** `android:debuggable="true"` in the build's manifest. Confirmed on the phone with `adb shell run-as <package> ls files`, which fails with "package not debuggable" on a correct release build. The finding is reported under `reverse`, and `device` adds the confirmation line.

**Fix.** See `reverse-engineering.md`, "Debuggable build". The short version: never add `debuggable true` to the release build type, and upload the file that `bundleRelease`, `eas build --profile production` or `flutter build appbundle` produced.

**Retest.** `/mobsec:device` with the new build installed.

## `allowBackup` on an app that targets Android 11 or lower

**Why it matters.** `adb backup -f out.ab <package>` copies the app's private files to a computer. It needs no root, only an unlocked phone and a tap on "Back up my data". The backup includes SharedPreferences and databases, so it includes tokens stored there. `allowBackup` defaults to true.

What changed by version:

| App's `targetSdk` | `adb backup` behaviour |
|---|---|
| 30 (Android 11) or lower | Includes app data when `allowBackup` is true. Finding: high |
| 31 (Android 12) or higher | Excludes app data unless the app is debuggable. Finding: low, because cloud backup and device-to-device transfer still copy the data to the user's Google account and to a new phone |

Google Play requires a recent `targetSdk` for new uploads (see `production.md`), so most apps already target 31 or higher. The finding then exists to make you decide what goes into cloud backup.

**How mobsec detects it.** `android:allowBackup` missing or true in the manifest, combined with `targetSdkVersion`. With a phone attached it reads the `ALLOW_BACKUP` flag and `targetSdk` from `dumpsys package` for the installed build. It never runs `adb backup` and never copies app data.

**Fix.** Either turn backup off, or keep it and exclude the files that hold tokens.
- Native Android (Kotlin): in `AndroidManifest.xml`:
  ```xml
  <application
      android:allowBackup="true"
      android:fullBackupContent="@xml/backup_rules"
      android:dataExtractionRules="@xml/data_extraction_rules">
  ```
  `res/xml/data_extraction_rules.xml` (used from Android 12):
  ```xml
  <?xml version="1.0" encoding="utf-8"?>
  <data-extraction-rules>
      <cloud-backup>
          <exclude domain="sharedpref" path="auth.xml" />
          <exclude domain="database" path="app.db" />
      </cloud-backup>
      <device-transfer>
          <exclude domain="sharedpref" path="auth.xml" />
      </device-transfer>
  </data-extraction-rules>
  ```
  `res/xml/backup_rules.xml` (used on Android 11 and lower) has the same `<exclude>` lines inside `<full-backup-content>`. Or set `android:allowBackup="false"` if the app can re-download everything after reinstall.
- React Native / Expo: in `app.json`, `"android": { "allowBackup": false }`. For exclusion rules instead, use a config plugin or edit the manifest in a bare project.
- Flutter: edit `android/app/src/main/AndroidManifest.xml` as above.
- Capacitor: same file, same edit. `npx cap sync` does not overwrite the manifest.
- iOS: Keychain items with `kSecAttrAccessible...ThisDeviceOnly` are never restored to another device. Mark files that hold tokens with `isExcludedFromBackup = true` on their `URLResourceValues`.

**Retest.** `/mobsec:device`.

## WebView remote debugging on in release

**Why it matters.** With `setWebContentsDebuggingEnabled(true)`, anyone who plugs the phone into a computer and opens `chrome://inspect` gets DevTools on your app's WebView: cookies, `localStorage`, the DOM, every network request, and a JavaScript console. In a Capacitor app the console can call every native plugin through the bridge. Tokens in `localStorage` are one click away.

**How mobsec detects it.** Source: `WebView.setWebContentsDebuggingEnabled(true)` not inside a `BuildConfig.DEBUG` check; Capacitor `android.webContentsDebuggingEnabled: true` or `ios.webContentsDebuggingEnabled: true` in `capacitor.config.*`; `react-native-webview` with `webContentsDebuggingEnabled={true}`; `webview_flutter` with `AndroidWebViewController.enableDebugging(true)`. Phone: while the app is open, `adb shell cat /proc/net/unix | grep webview_devtools_remote` shows a socket for the app's PID. High if confirmed.

**Fix.**
- Native Android (Kotlin):
  ```kotlin
  if (BuildConfig.DEBUG) {
      WebView.setWebContentsDebuggingEnabled(true)
  }
  ```
- React Native / Expo: remove the `webContentsDebuggingEnabled` prop or set it to `__DEV__`.
- Flutter: `if (kDebugMode) AndroidWebViewController.enableDebugging(true);`
- Capacitor: in `capacitor.config.ts`, remove `webContentsDebuggingEnabled` or set it from an environment check:
  ```ts
  android: { webContentsDebuggingEnabled: process.env.NODE_ENV !== 'production' },
  ios: { webContentsDebuggingEnabled: process.env.NODE_ENV !== 'production' },
  ```
  Capacitor's default is to allow inspection only in debug builds, so the finding means someone set it explicitly.
- iOS: `WKWebView.isInspectable` (iOS 16.4 and later) must not be true in release. Wrap it in `#if DEBUG`.

**Retest.** `/mobsec:device`.

## Sensitive files written to shared storage

**Why it matters.** Files on `/sdcard` (the Downloads folder, `Pictures`, or `Android/data/<package>/`) can be read with `adb pull`, over USB file transfer, and on older Android versions by any app with storage permission. Exported PDFs, cached images of ID documents, database exports and debug dumps often end up there.

**How mobsec detects it.** Source: `getExternalStorageDirectory`, `getExternalStoragePublicDirectory`, `getExternalFilesDir`, `Environment.DIRECTORY_DOWNLOADS`, `MediaStore` writes, `RNFS.ExternalStorageDirectoryPath`, `expo-file-system` with `StorageAccessFramework`, Flutter `getExternalStorageDirectory()`, near words like token, export, backup, report, receipt. Phone: after the canary session, it searches `/sdcard` for files changed during the session and for the canary values inside them.

**Fix.** Write to internal storage (`filesDir`, `getApplicationDocumentsDirectory()`, `FileSystem.documentDirectory`, `Directory.Data`) and share files through a `FileProvider` or the system share sheet, which grants one-time access to one app. Delete exports after sharing.

**Retest.** `/mobsec:device` with the canary session.

## Exported components without a permission

**Why it matters.** An exported activity can be started by any app, or by `adb shell am start`, skipping your login screen. An exported service or broadcast receiver takes commands from any app. An exported content provider hands out your database. Since Android 12 (`targetSdk` 31) the build fails unless every component with an intent filter declares `android:exported` explicitly, so most leaks are now deliberate `true` values copied from a tutorial, plus components without intent filters that were exported in old code.

Needed exports: the launcher activity, activities with deep links (`network.md`), and receivers for system broadcasts such as `BOOT_COMPLETED`. Everything else should be `false`.

**How mobsec detects it.** Manifest: `android:exported="true"` on a component without `android:permission`, or with a permission whose `protectionLevel` is `normal`. Components whose name matches `sensitive_screen_words` (payment, card, wallet, profile, settings) are high; others medium. Phone: `adb shell dumpsys package <package>` to list components, then `adb shell am start -n <package>/<activity>` on the suspicious one. If it opens without the app being logged in, the finding is confirmed.

**Fix.**
- Native Android (Kotlin): set `android:exported="false"` on every component that other apps do not need.
  ```xml
  <activity android:name=".PaymentActivity" android:exported="false" />
  <service android:name=".SyncService" android:exported="false" />
  <receiver android:name=".AlarmReceiver" android:exported="false" />
  <provider android:name=".DataProvider" android:authorities="${applicationId}.data" android:exported="false" />
  ```
  If another app of yours must call it, declare a `signature` permission and require it:
  ```xml
  <permission android:name="${applicationId}.permission.INTERNAL" android:protectionLevel="signature" />
  <service android:name=".SyncService" android:exported="true" android:permission="${applicationId}.permission.INTERNAL" />
  ```
- React Native / Expo: a single-activity app rarely needs more than the launcher activity exported. Check library-added components in the merged manifest (`android/app/build/intermediates/merged_manifests/release/AndroidManifest.xml`). Override one with `tools:node="merge"` and `android:exported="false"` in your own manifest, or in Expo with a config plugin.
- Flutter: same. Flutter apps have one `FlutterActivity`. Plugins add receivers and services; check the merged manifest.
- Capacitor: same. Capacitor's `MainActivity` is the only exported component in the template.
- iOS: no equivalent. Custom URL schemes are the nearest thing; see `network.md`.

**Retest.** `/mobsec:device`.

## Tokens in plain storage

**Why it matters.** A login token in `SharedPreferences`, `AsyncStorage`, SQLite or `UserDefaults` sits in a plain file. On a normal phone the sandbox protects it. In a backup, on a rooted phone, on a phone that is later debuggable, or through an exported provider, it is readable. Keystore and Keychain keep the key material in hardware so a copied file is useless. Severity: high for tokens and passwords, raised to critical in the `payments` profile and high in `health`.

**How mobsec detects it.** Source: writes to `SharedPreferences`, `AsyncStorage.setItem`, `UserDefaults`, `shared_preferences`, `@capacitor/preferences`, `localStorage` with keys named token, access_token, refresh_token, session, password, pin. Also known SDK defaults: Supabase JS with `storage: AsyncStorage`, Firebase Auth with `getReactNativePersistence(AsyncStorage)`. Phone: on a rooted emulator it searches `/data/data/<package>/` for the login token from the canary session, labelled "rooted device". On a normal phone this is not tested.

**Fix.** Store the token, or a key that encrypts it, in the platform's secure store.
- Native Android (Kotlin): `EncryptedSharedPreferences` from `androidx.security:security-crypto` still works but was deprecated in 2025. For new code, generate an AES key in the `AndroidKeyStore` and encrypt the token before writing it, or use a maintained wrapper (Tink's Android integration). Never store the token in plain `SharedPreferences`.
- React Native / Expo: `expo-secure-store` or `react-native-keychain`.
  ```ts
  import * as SecureStore from 'expo-secure-store';
  await SecureStore.setItemAsync('access_token', token, {
    keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
  });
  ```
  SecureStore warns above 2048 bytes per value. A Supabase session can exceed that. Supabase's docs show a "LargeSecureStore" adapter: encrypt the session with a random AES key, store the ciphertext in AsyncStorage and the key in SecureStore. Pass the adapter as `auth.storage` when you create the client.
- Flutter: `flutter_secure_storage`.
  ```dart
  const storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
  );
  await storage.write(key: 'access_token', value: token);
  ```
- Capacitor: `@capacitor/preferences` is plain storage. Use a Keychain and Keystore plugin such as `@aparajita/capacitor-secure-storage` or `capacitor-secure-storage-plugin`. Keep tokens out of `localStorage`, which a WebView debugging session can read.
- iOS: Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, or a small wrapper such as `KeychainAccess`. Never `UserDefaults`, which is a plist that ships in unencrypted backups.

**Retest.** `/mobsec:device` on a rooted emulator to see the private files, and `/mobsec:logs` because token storage code often logs the token too.

## Sensitive screens that allow screenshots and screen recording

**Why it matters.** Screenshots of a card number, a balance, a one-time code, a medical record or a private chat end up in the photo library, in cloud photo backup, and in the "recent apps" switcher where anyone glancing at the phone sees them. Screen recording apps and screen mirroring see the same thing. Android has a flag that blocks all of this; iOS does not.

The default list of sensitive screens is login, payment, card, wallet, balance, profile, settings, OTP, verify and PIN screens. The `video`, `payments`, `health` and `social` profiles add their own.

**How mobsec detects it.** Source: for each screen whose file or route name matches `sensitive_screen_words`, it looks for `FLAG_SECURE`, `preventScreenCaptureAsync`, `usePreventScreenCapture`, `FlutterWindowManager.addFlags`, `ScreenProtector`, `PrivacyScreen`, or on iOS `isCaptured` and `userDidTakeScreenshotNotification`. Phone: it opens the screen and runs `adb shell screencap -p`, which returns a black image when the flag is set. Medium by default; profiles raise it.

**Fix.**
- Native Android (Kotlin): in the activity that shows the content, before `setContentView`:
  ```kotlin
  window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
  ```
  To set it for one Compose screen only, add and clear the flag in a `DisposableEffect` using `(LocalContext.current as Activity).window`. `FLAG_SECURE` also hides the screen in the recent-apps switcher and shows black on a mirrored display.
- React Native / Expo:
  ```bash
  npx expo install expo-screen-capture
  ```
  ```tsx
  import { usePreventScreenCapture } from 'expo-screen-capture';
  export function CardScreen() {
    usePreventScreenCapture();
    // ...
  }
  ```
  Or `await ScreenCapture.preventScreenCaptureAsync()` and `allowScreenCaptureAsync()` around the screen. On Android this sets `FLAG_SECURE`. On iOS it works around the missing API by rendering the content inside a secure text field layer; test it on your iOS version, and still use `addScreenshotListener` to react after the fact.
- Flutter: `flutter_windowmanager` sets the Android flag:
  ```dart
  await FlutterWindowManager.addFlags(FlutterWindowManager.FLAG_SECURE);
  ```
  `screen_protector` covers Android and uses the same iOS workaround as above. Clear the flag when leaving the screen.
- Capacitor: `@capacitor-community/privacy-screen` sets `FLAG_SECURE` on Android and blurs the app in the iOS switcher. It cannot block iOS screenshots.
- iOS: there is no API to block a screenshot. Detect recording and hide the content, and react to screenshots after they happen:
  ```swift
  NotificationCenter.default.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main) { _ in
      contentView.isHidden = UIScreen.main.isCaptured
  }
  NotificationCenter.default.addObserver(forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: .main) { _ in
      // Tell the server, warn the user, or clear the one-time code
  }
  ```
  Check `UIScreen.main.isCaptured` when the screen appears too, because recording may already be running. For paid video, DRM protects the stream itself; see `profiles/video.md`.

**Retest.** `/mobsec:device`. The phone test needs the screen open when the plugin asks.

## What this check does not cover

- USB debugging being on is the user's choice. The app cannot detect it reliably and should not try to.
- Malware with root on the user's phone sees everything. Keep the valuable decisions on the server (`backend.md`).
- iPhone device checks are not in version 1. The iOS items above are checked in code only.

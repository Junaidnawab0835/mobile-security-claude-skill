# Production readiness: will the store accept it, and will it hurt you after launch?

**What this check finds.** The production readiness part of `/mobsec:release` reads your build config, store-related files and dependency lockfiles. It reports a missing privacy policy URL, a missing account deletion path when the app has sign-up, permissions declared but never used, missing iOS permission purpose strings, a missing Apple privacy manifest, a `targetSdk` below Google Play's current minimum, missing or unchanged `versionCode`, missing 64-bit libraries, a release signed with the wrong key, dependencies with known vulnerabilities, crash reporting that is off or that collects personal data, and staging URLs, mock flags or demo accounts left in the release configuration. Most of these are not security holes. They are the reasons a store rejects an upload or a launch goes wrong on day one, and they are cheap to fix before you press publish.

## Severity at a glance

| Finding | Severity | Who enforces it |
|---|---|---|
| Staging or local URL in release config | high | Your users, the first time they open the app |
| Demo account or hardcoded password in release | high | Anyone who unzips the app |
| Known-vulnerable dependency (high or critical advisory) | high | Attackers; Play's pre-launch report flags some |
| Crash tool collects emails or user content | medium | Privacy law and store data-safety forms |
| Missing privacy policy URL | medium, blocks release | Apple Guideline 5.1.1, Google Play User Data policy |
| Missing in-app account deletion with sign-up | medium, blocks release | Apple since June 30, 2022; Google Play since December 2023 |
| Missing `Info.plist` purpose string | medium, blocks upload | Apple, error ITMS-90683 at upload |
| Missing privacy manifest for a listed SDK or API | medium, blocks upload | Apple since May 1, 2024 |
| `targetSdk` below the Play minimum | medium, blocks upload | Google Play, deadline each 31 August |
| `versionCode` not above the published one | low, blocks upload | Google Play |
| No `arm64-v8a` library | low, blocks upload | Google Play since August 2019 |
| Permission declared but never used | low; high in `kids` | Store review and users |
| Crash reporting absent | low | You, when the first crash report never arrives |

## Privacy policy URL

**Why it matters.** Both stores require a privacy policy for every app that collects any data, and almost every app does (an email at sign-up, a crash report, an analytics id). Apple requires the link in App Store Connect and inside the app. Google Play requires it on the store listing and inside the app for apps that handle personal or sensitive data. The store data-safety forms must match what the policy says.

**How mobsec detects it.** A URL containing `privacy` in the source (a settings screen link, an `about` screen), or a `privacyPolicyUrl` style field in `app.json`, `pubspec.yaml` or a constants file. Missing: medium, with the note that the store will ask for it.

**Fix.** Publish the policy on a page you control. Link it from a settings or about screen in the app, and paste the same URL into Play Console (Store listing, Privacy policy) and App Store Connect (App Privacy). State which SDKs receive data (crash tool, analytics, payment provider, AI provider) and how a user deletes their account.

**Retest.** `/mobsec:release <build file>`.

## Account deletion inside the app

**Why it matters.** If users can create an account in the app, they must be able to delete it in the app, without emailing support. Apple has required this since June 30, 2022 (Guideline 5.1.1(v)). Google Play has required an in-app deletion path and a web link in the Data safety form since December 2023. The deletion must remove the account and associated data, not only sign the user out.

**How mobsec detects it.** Auth SDK present (Supabase Auth, Firebase Auth, Clerk, Auth0, Cognito, a `/signup` route) and no deletion call in app code: `supabase.auth.admin.deleteUser` via a server function, `user.delete()` (Firebase), `DELETE /account`, or a screen named delete, close or remove account. Missing: medium.

**Fix.** Add a "Delete account" item under settings that asks for confirmation (and re-authentication for recent-login requirements), calls a **server** endpoint, and signs out.
- Supabase: the client cannot delete its own auth user. Write an Edge Function that verifies the caller (see `backend.md`) and calls `supabase.auth.admin.deleteUser(user.id)` with the secret key. Give user tables `references auth.users(id) on delete cascade`, and delete the user's storage objects in the same function.
- Firebase: `currentUser.delete()` works from the client after recent login; use the "Delete User Data" Firebase Extension or a Cloud Function trigger on `auth.user().onDelete` to remove Firestore and Storage data.
- Your own API: `DELETE /api/account` behind auth, deleting rows by the token's user id. Also cancel subscriptions or tell the user how to.
- Every framework: the UI is a button and a confirm dialog; the work is on the server.

**Retest.** `/mobsec:release <build file>`.

## Permissions declared but never used

**Why it matters.** A `CAMERA` or `ACCESS_FINE_LOCATION` permission that nothing uses makes reviewers ask questions, makes users distrust the app, and widens what a bug can reach. Some permissions trigger Play's declaration forms (`READ_SMS`, `QUERY_ALL_PACKAGES`, `MANAGE_EXTERNAL_STORAGE`, background location) and a rejection if the use case does not fit. Libraries add permissions through manifest merging without telling you.

**How mobsec detects it.** Each `<uses-permission>` in the merged manifest of the build is matched against API calls in source (and, for libraries, against the library that declared it). Unused: low. High in the `kids` profile, where Play's Families policy restricts permissions.

**Fix.**
- Native Android (Kotlin), Flutter, Capacitor: remove the line from your manifest. For a library-added permission you do not need, add to your manifest:
  ```xml
  <uses-permission android:name="android.permission.READ_PHONE_STATE" tools:node="remove" />
  ```
  with `xmlns:tools="http://schemas.android.com/tools"` on the root element.
- React Native / Expo: in `app.json`, `android.blockedPermissions: ["android.permission.READ_PHONE_STATE"]`. Expo also lists `android.permissions` for the ones you keep.
- iOS: remove the matching `NS*UsageDescription` only after removing the API use. An unused purpose string is harmless; an unused entitlement (push, HealthKit) may be questioned.

**Retest.** `/mobsec:release <build file>`.

## Permission purpose strings in `Info.plist`

**Why it matters.** iOS shows your text when it asks the user for camera, photos, location, microphone, contacts, Bluetooth, tracking or Face ID access. If the key is missing, the app crashes at the moment of the request, and App Store Connect rejects the upload with ITMS-90683. Generic text like "This app needs camera access" is also a review rejection reason; say what the feature does with it.

**How mobsec detects it.** API use in source or in a dependency that implies a key (`AVCaptureDevice`, `expo-camera`, `image_picker`, `@capacitor/camera`, `CLLocationManager`, `expo-location`, `geolocator`, `HealthKit`, `ATTrackingManager`) without the matching key in `Info.plist`, `app.json` `ios.infoPlist`, or a plugin option that sets it.

| API | Key |
|---|---|
| Camera | `NSCameraUsageDescription` |
| Photo library read | `NSPhotoLibraryUsageDescription` |
| Save to photos | `NSPhotoLibraryAddUsageDescription` |
| Microphone | `NSMicrophoneUsageDescription` |
| Location in use | `NSLocationWhenInUseUsageDescription` |
| Location always | `NSLocationAlwaysAndWhenInUseUsageDescription` |
| Contacts | `NSContactsUsageDescription` |
| Face ID | `NSFaceIDUsageDescription` |
| Bluetooth | `NSBluetoothAlwaysUsageDescription` |
| Tracking (ATT) | `NSUserTrackingUsageDescription` |
| HealthKit read and write | `NSHealthShareUsageDescription`, `NSHealthUpdateUsageDescription` |

**Fix.**
- React Native / Expo: most Expo modules take the text as a plugin option (`["expo-camera", { "cameraPermission": "Take a photo of your receipt to add it to the expense." }]`). Anything else goes in `ios.infoPlist`.
- Flutter: `ios/Runner/Info.plist`. Plugins such as `image_picker` document the keys they need.
- Capacitor: `ios/App/App/Info.plist`.
- iOS: the Info tab of the target in Xcode, or the plist directly.

**Retest.** `/mobsec:release <build file>`.

## Apple privacy manifest

**Why it matters.** Since May 1, 2024, App Store Connect rejects uploads that use a "required reason API" (reading `UserDefaults`, file timestamps, system boot time, disk space, active keyboards) without a `PrivacyInfo.xcprivacy` file that declares the reason, and uploads that include a third-party SDK from Apple's list without that SDK's own privacy manifest and signature. The manifest also feeds the App Privacy labels.

**How mobsec detects it.** No `PrivacyInfo.xcprivacy` in the iOS project or inside `Payload/*.app/`, or one without `NSPrivacyAccessedAPITypes` while the app or its pods use the APIs. SDKs from Apple's list in `Podfile.lock` or `Package.resolved` are checked for a bundled manifest in the IPA.

**Fix.** Add `PrivacyInfo.xcprivacy` to the app target with the APIs you use. `UserDefaults` for app settings is reason `CA92.1`; file timestamps for your own files are `C617.1`.
```xml
<key>NSPrivacyAccessedAPITypes</key>
<array>
  <dict>
    <key>NSPrivacyAccessedAPIType</key>
    <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
    <key>NSPrivacyAccessedAPITypeReasons</key>
    <array><string>CA92.1</string></array>
  </dict>
</array>
```
- React Native / Expo: Expo SDK 50 and later generates the file from `ios.privacyManifests` in `app.json`; React Native 0.74 and later includes a template. Update third-party pods to versions that ship their own manifest.
- Flutter: Flutter 3.19 and later includes a manifest in the engine and in first-party plugins. Update plugins.
- Capacitor: Capacitor 6 and its official plugins ship manifests. Add the app-level file for your own API use.
- iOS: File, New, App Privacy in Xcode 15 or later.

**Retest.** `/mobsec:release <build file>`.

## Target SDK below the Google Play minimum

**Why it matters.** Google Play refuses new apps and updates that target an old Android API level. The rule is "within one year of the latest Android release", with the deadline each 31 August. In 2025 the minimum became API 35 (Android 15); from 31 August 2026 it is API 36 (Android 16). Apple has a parallel rule: from April each year, uploads must be built with the current Xcode and iOS SDK.

**How mobsec detects it.** `targetSdk` in `app/build.gradle(.kts)` (or `compileSdkVersion` for Expo, from `expo-build-properties`), compared with the current Play minimum stored in the plugin. Also `targetSdkVersion` in the built manifest, which is the final word.

**Fix.**
- Native Android (Kotlin): `targetSdk = 36` and `compileSdk = 36` in `app/build.gradle.kts`, then test. Each level changes behaviour (Android 12: explicit `exported`; Android 13: notification permission; Android 14: foreground service types; Android 15: edge-to-edge by default).
- React Native / Expo: update the Expo SDK; each SDK release targets the current level. For bare projects, `expo-build-properties` `android.targetSdkVersion`.
- Flutter: `flutter upgrade`, then `targetSdk = flutter.targetSdkVersion` in Gradle, which follows the Flutter release.
- Capacitor: `npm i @capacitor/android@latest` and update `variables.gradle`.
- iOS: build with the current Xcode.

**Retest.** `/mobsec:release <build file>`.

## `versionCode`, 64-bit libraries and the upload key

**Why it matters.** Play rejects an upload whose `versionCode` is not higher than the current one, and users cannot update if the signing key differs. Since August 2019 Play requires 64-bit (`arm64-v8a`) native libraries when any native code ships. Since August 2021 new apps must upload an AAB and use Play App Signing, so the key you hold is the **upload key**; losing it is recoverable through support, but losing the signing key before App Signing was not.

**How mobsec detects it.** `versionCode` and `versionName` present in Gradle, `app.json` (`android.versionCode`, `ios.buildNumber`) or `pubspec.yaml` (`version: 1.2.0+7`, where 7 is the build number). In the build: `lib/arm64-v8a/` present whenever `lib/armeabi-v7a/` is; the signing certificate is not "Android Debug" and matches the one recorded in `.mobsec.json` from the last release, if any.

**Fix.**
- Native Android (Kotlin): bump `versionCode` on every upload. Remove `ndk { abiFilters("armeabi-v7a") }` lines that exclude 64-bit. Use the `keystore.properties` signing config from `keys.md`.
- React Native / Expo: set `"autoIncrement": true` in the production profile of `eas.json`, or bump `android.versionCode` and `ios.buildNumber` by hand. EAS Build includes both ABIs and manages the upload key.
- Flutter: bump the `+N` in `pubspec.yaml`. Flutter builds both ABIs by default; do not pass `--target-platform` with only 32-bit.
- Capacitor: `android/app/build.gradle` `versionCode`, and `ios/App/App.xcodeproj` build number (`CURRENT_PROJECT_VERSION`).
- iOS: increment `CFBundleVersion` for every upload to the same version; App Store Connect rejects a repeat.

**Retest.** `/mobsec:release <build file>`.

## Dependencies with known vulnerabilities

**Why it matters.** A library with a published vulnerability is a hole that attackers already have the recipe for. Mobile apps update slowly, so a vulnerable version ships for months.

**How mobsec detects it.** It runs the tool that exists on your machine and reads its output: `npm audit --omit=dev --json` (or `pnpm audit`, `yarn npm audit`) for React Native, Expo and Capacitor; `osv-scanner --lockfile pubspec.lock` for Flutter; `osv-scanner --lockfile gradle.lockfile` or `--lockfile Podfile.lock` where those exist. Without a tool it reports "not tested" with the install command, and still lists dependencies that are more than one major version behind. High or critical advisories: high. Version 1 does not go further than this (plan, section 1).

**Fix.** Update the package. When an update is impossible, check whether the vulnerable code path is reachable from a mobile app (many Node advisories concern server-only features) and record the decision as an accepted finding with an `until` date.
- React Native / Expo: `npx expo install --fix` keeps versions compatible with your SDK. Do not add `overrides` to silence `npm audit` without reading the advisory.
- Flutter: `flutter pub upgrade --major-versions`, then test.
- Native Android (Kotlin): bump versions in the version catalog; enable Gradle lockfiles (`dependencyLocking { lockAllConfigurations() }`) so the scan has something to read.
- iOS: `pod update <Pod>` or update the Swift package.

**Retest.** `/mobsec:release <build file>`.

## Crash reporting on, with personal data scrubbed

**Why it matters.** Without crash reporting you learn about crashes from one-star reviews. With it configured carelessly you ship every user's email, name or message text to a third party, which must then appear in your privacy policy and data-safety form. Sentry's screenshot and session replay features capture whole screens, including card forms.

**How mobsec detects it.** Presence of Crashlytics, Sentry or Bugsnag in dependencies (missing: low). Then: `sendDefaultPii: true`, `setUser` with an email (also reported by `/mobsec:logs`), `attachScreenshot: true`, session replay without `maskAllText`, breadcrumbs that include request bodies, and collection enabled in debug builds.

**Fix.**
- React Native / Expo (`@sentry/react-native`):
  ```ts
  Sentry.init({
    dsn: SENTRY_DSN,
    sendDefaultPii: false,
    attachScreenshot: false,
    beforeSend(event) { delete event.user?.email; delete event.request?.headers; return event; },
    integrations: [Sentry.mobileReplayIntegration({ maskAllText: true, maskAllImages: true })],
  });
  Sentry.setUser({ id: user.id });
  ```
- Native Android (Kotlin): `FirebaseCrashlytics.getInstance().setUserId(user.id)` only. In `AndroidManifest.xml` set `firebase_crashlytics_collection_enabled` to `false` and enable it at runtime when `!BuildConfig.DEBUG`.
- Flutter: `FirebaseCrashlytics.instance.setCrashlyticsCollectionEnabled(!kDebugMode)`; never pass health, location or message text to `setCustomKey`.
- Capacitor: `@sentry/capacitor` with the same options as the React Native snippet.
- iOS: same Crashlytics or Sentry settings; `SentrySDK.start { $0.sendDefaultPii = false }`.

**Retest.** `/mobsec:release <build file>` and `/mobsec:logs`.

## Staging URLs, mock flags and demo accounts in the release config

**Why it matters.** `http://10.0.2.2:3000`, an `ngrok` tunnel, `staging.example.com`, `USE_MOCK_API = true` or `demo@example.com / password123` in the release build means real users hit a server that may not exist, see fake data, or log in as your demo account. A hardcoded password is also a credential leak.

**How mobsec detects it.** In source and in the strings of the build: `localhost`, `127.0.0.1`, `10.0.2.2`, `*.ngrok*`, `*.trycloudflare.com`, `*.loca.lt`, hosts starting with `staging.`, `dev.`, `test.`; flags named `mock`, `demo`, `fake`, `stub`, `useLocal`; `password` assignments with a literal value; Capacitor `server.url`; a Flutter `String.fromEnvironment` default that points at a local address. Confirmed when the string is in the build. High.

**Fix.** Keep one configuration per build type and let the build pick it. Never edit a constant by hand before release.
- Native Android (Kotlin):
  ```kotlin
  buildTypes {
      debug { buildConfigField("String", "API_URL", "\"http://10.0.2.2:3000\"") }
      release { buildConfigField("String", "API_URL", "\"https://api.example.com\"") }
  }
  ```
- React Native / Expo: `eas.json` sets `env` per profile (`"production": { "env": { "EXPO_PUBLIC_API_URL": "https://api.example.com" } }`). Give `EXPO_PUBLIC_API_URL` no fallback in code, so a missing value fails the build instead of pointing at localhost.
- Flutter: `flutter build appbundle --dart-define-from-file=env.prod.json`, and `String.fromEnvironment('API_URL')` with no `defaultValue`.
- Capacitor: `capacitor.config.ts` for production has no `server.url`; a separate dev config is selected by `CAPACITOR_CONFIG` or a script. Web env files per mode (`.env.production`).
- iOS: `Debug.xcconfig` and `Release.xcconfig` with `API_URL`, read through `Bundle.main.infoDictionary`.

Delete demo accounts from the production database, or move them behind a server-side feature flag for reviewers (Apple's review needs a demo login; put it in App Store Connect review notes, not in the app).

**Retest.** `/mobsec:release <build file>`.

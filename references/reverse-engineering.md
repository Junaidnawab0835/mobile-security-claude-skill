# Reverse engineering: what a stranger can read in your built app

**What this check finds.** `/mobsec:reverse` unpacks the APK, AAB or IPA you are about to upload and looks at it the way a stranger would. Anyone can download your app from a store, unzip it and read what is inside. This check reports a build that is still debuggable, a build signed with the debug certificate, code that was never minified or obfuscated, files that should not have shipped (`.env`, databases, certificates), premium or admin checks that run only on the phone, and Expo over-the-air updates without code signing. The goal is not to make the app unreadable. That is impossible. The goal is to make sure there is nothing worth reading.

## How a stranger reads an app

| Framework | What is inside the build | Tools a stranger uses | What stays readable after the fix |
|---|---|---|---|
| Native Android | DEX files (compiled Java and Kotlin) | `jadx`, `apktool` | Every string: URLs, key names, labels like `isPremium` |
| React Native / Expo | `index.android.bundle` (Hermes bytecode or plain JS), `main.jsbundle` on iOS | `unzip`, Hermes decompilers | Every string in the bundle |
| Flutter | `libapp.so` (compiled Dart) | `strings`, Flutter snapshot tools | Strings, and class names unless obfuscated |
| Capacitor | `assets/public/` (plain HTML, CSS, JS) | `unzip`, a text editor | Everything. Web code cannot be hidden |
| Native iOS | Mach-O binary, `Info.plist`, assets | `otool`, `strings`, `class-dump` | Strings and Objective-C class names; Swift names are mangled but readable |

One rule follows from this table: **anything that must stay secret belongs on your server, not in the app.** Obfuscation raises the cost of reading your code. It never makes a secret safe.

## Debuggable build

**Why it matters.** A debuggable app lets anyone with a USB cable read the app's private files with `adb run-as`, attach a debugger, and change values while the app runs. On Android this also turns `adb backup` back on for the app, whatever the target SDK. On iOS the `get-task-allow` entitlement allows a debugger to attach and marks the build as a development build that the App Store would reject anyway.

**How mobsec detects it.** Android: the binary `AndroidManifest.xml` inside the APK, or the protobuf manifest inside the AAB, has `android:debuggable="true"`. iOS: the `embedded.mobileprovision` inside the `.app` folder has `get-task-allow` set to true, or is a Development profile with a device list. (You can see the same with `codesign -d --entitlements :- Payload/App.app`.) Confirmed on the phone when `adb shell run-as <package> ls` succeeds.

**Fix.**
- Native Android (Kotlin): in `app/build.gradle.kts`, the `release` build type must not set `isDebuggable = true`. The default is false. Remove any `debuggable true` line that a tutorial added.
  ```kotlin
  buildTypes {
      release {
          isDebuggable = false
          isMinifyEnabled = true
          proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
      }
  }
  ```
- React Native / Expo: build with `eas build --profile production` or `./gradlew bundleRelease`. A `developmentClient: true` EAS profile produces a debuggable build by design. Never upload one.
- Flutter: `flutter build appbundle --release`. `flutter build apk` without `--release` still defaults to release, but `flutter run` installs a debug build. Check the manifest, not your memory.
- Capacitor: `npx cap sync android`, then build the release variant in Android Studio or with `./gradlew bundleRelease`.
- iOS: archive with a Distribution provisioning profile (App Store or Ad Hoc). Xcode sets `get-task-allow` to false for these. A Development profile sets it to true.

**Retest.** `/mobsec:reverse <build file>` and `/mobsec:device` with the new build installed.

## Debug signing certificate

**Why it matters.** The default debug keystore has a known password and the same certificate name on every machine, "Android Debug". Google Play rejects it. If it reaches users another way, anyone can build an update that the phone accepts as the same app.

**How mobsec detects it.** It reads the signing block of the APK or AAB you built. With `apksigner` installed it runs `apksigner verify --print-certs` and confirms. Without it, it parses the signature block itself and marks the result "unconfirmed". It never checks an APK that `bundletool` produced from your AAB, because that one is test-signed on purpose.

**Fix.**
- Native Android (Kotlin): add a release `signingConfig` that reads from a gitignored `keystore.properties` file. See `production.md` for the full snippet.
- React Native / Expo: EAS Build manages the upload key for you. For a bare build, add the signing config to `android/app/build.gradle` and keep the passwords in `~/.gradle/gradle.properties`, not in the repo.
- Flutter: follow the `key.properties` pattern from the Flutter docs. The file is gitignored by the default template.
- Capacitor: same as native Android. The Android project is a normal Gradle project.
- iOS: not applicable. Xcode signs with your distribution certificate.

**Retest.** `/mobsec:reverse <build file>`.

## Readable code

**Why it matters.** Readable class and method names let a stranger find `checkSubscription()` or `isAdmin` in seconds, see how your API is called, and build a modified copy. Minification is not security, but it removes the easy path and makes premium bypasses harder to publish as a recipe.

**How mobsec detects it.** Per framework:

| Framework | Signal in the build |
|---|---|
| Native Android | No R8 marker string (`~~R8{...}`) in `classes.dex`, and class names like `com/yourapp/billing/SubscriptionManager` readable |
| React Native / Expo | `index.android.bundle` starts with JavaScript text instead of the Hermes magic bytes, or a `.map` file ships in `assets/` |
| Flutter | `libapp.so` contains Dart library and class names such as `package:yourapp/billing.dart` |
| Capacitor | `.map` files in `assets/public/`, or unminified JS with comments |
| iOS | Not scored. Swift names are always present in the binary. Secrets and strings are what matter |

Hermes bytecode is reported as information only. It is compiled, so it is harder to read, but every string in the string table is still plain text.

**Fix.**
- Native Android (Kotlin): turn R8 on for release.
  ```kotlin
  release {
      isMinifyEnabled = true
      isShrinkResources = true
      proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
  }
  ```
  Test the release build after turning this on. Libraries that use reflection (Gson, Retrofit models) need `-keep` rules in `proguard-rules.pro`.
- React Native / Expo: Hermes is the default since React Native 0.70 and in Expo SDK 47 and later. If `hermesEnabled=false` is in `android/gradle.properties` or `"jsEngine": "jsc"` is in `app.json`, remove it. Do not ship source maps: EAS and the React Native Gradle plugin keep them out of the app by default, so a `.map` in `assets/` means a custom build step copied it. Also enable R8 for the native side with `expo-build-properties`:
  ```json
  { "plugins": [["expo-build-properties", { "android": { "enableMinifyInReleaseBuilds": true } }]] }
  ```
  Older SDKs call the key `enableProguardInReleaseBuilds`.
- Flutter: build with obfuscation and keep the symbol folder out of the app and out of git.
  ```bash
  flutter build appbundle --obfuscate --split-debug-info=build/symbols
  flutter build ipa --obfuscate --split-debug-info=build/symbols
  ```
  Keep `build/symbols` somewhere private. You need it to read stack traces from crash reports.
- Capacitor: web code is always readable. Build the web app in production mode (`vite build`, `ng build --configuration production`) so it is minified, set `sourcemap: false` for release, and treat every string in `dist/` as public.
- iOS: nothing to turn on. Keep secrets out of the binary. Swift's `-O` release optimisation is on by default.

**Retest.** `/mobsec:reverse <build file>`.

## Files left in the app

**Why it matters.** A `.env` file, a SQLite database with seed data, a `.p12` certificate, a service account JSON or a test fixture full of real-looking users is one `unzip` away from anyone. These files often hold the keys that `/mobsec:keys` reports, and sometimes real customer data.

**How mobsec detects it.** It lists every file inside the build and matches names against `secret_file_names` in `rules/keys.json` (`.env*`, `serviceAccountKey.json`, `*.jks`, `*.keystore`, `*.p12`, `*.pem`, `id_rsa`, `*.mobileprovision` outside the normal iOS location) plus `*.db`, `*.sqlite`, `*.realm`, and large JSON files under `assets/`, `assets/public/` or `Payload/*.app/`. Any key inside is reported once, under `keys`.

**Fix.**
- Native Android (Kotlin): do not put secrets in `src/main/assets/` or `res/raw/`. Load configuration from `BuildConfig` fields that come from a gitignored `local.properties` or CI, and only for public values.
- React Native / Expo: the Metro bundler includes any file you `require()` or `import`. A `.env` file never ships unless a plugin copies it, but `require('../config/secrets.json')` does ship it. Move server values to the server. Add `.env*` to `.easignore` as well as `.gitignore`.
- Flutter: check the `assets:` list in `pubspec.yaml`. A line like `- .env` ships the file to every user. `flutter_dotenv` works exactly this way, so it is only for public values.
- Capacitor: everything in the web `dist/` or `www/` folder ships. Check for `.env`, `.map`, test data and backup copies of config files.
- iOS: check the "Copy Bundle Resources" build phase in Xcode. Remove `.env`, `.p12`, `.pem` and service account files.

**Retest.** `/mobsec:reverse <build file>` and `/mobsec:keys <build file>`.

## Premium, admin or usage checks only on the phone

**Why it matters.** If `if (user.isPremium)` is the only thing between a free user and paid content, a stranger can change one byte in the build, or edit a stored flag, and unlock everything. The same applies to admin flags, daily usage counters and price values read from the app. The app and the phone belong to the attacker. Only the server can decide what a user may do.

**How mobsec detects it.** It searches the build's strings and the source for words like `isPremium`, `isPro`, `isAdmin`, `hasSubscription`, `trialDaysLeft`, `remainingCredits`, `price`, `discount`, and checks whether the value is stored in local storage, hardcoded, or read from a purchase SDK on the device. It then looks for a server-side path (a purchase verification endpoint, a webhook handler, a database column set by the server). If none exists, the finding is "Likely". If the paid feature's data is downloadable without a server check, it is "Confirmed". The `video` profile raises this to critical.

**Fix.** The pattern is the same in every framework: the app asks the server "what may this user do?", and the server answers from a record it wrote itself after verifying a receipt or webhook.
- Native Android (Kotlin): after `BillingClient` reports a purchase, send the purchase token to your server. The server calls the Google Play Developer API and stores the entitlement. Content endpoints check that record.
- React Native / Expo: with RevenueCat, read entitlements from `Purchases.getCustomerInfo()` for UI only, and gate content on the server using RevenueCat webhooks or the REST API. With `react-native-iap`, send the receipt to your server for verification.
- Flutter: same as above with `purchases_flutter` or `in_app_purchase`. The server-side verification is identical.
- Capacitor: same, with `@revenuecat/purchases-capacitor` or `cordova-plugin-purchase`.
- iOS: use the App Store Server API or StoreKit 2 transaction verification on your server. `Transaction.currentEntitlements` on the device is fine for UI, not for access.
See `backend.md`, section "Purchases trusted from the app", for server snippets.

**Retest.** `/mobsec:reverse <build file>` and `/mobsec:backend`.

## Expo over-the-air updates without code signing

**Why it matters.** `expo-updates` downloads new JavaScript from your update server and runs it. If updates are not signed, anyone who can intercept the download, or anyone who gets your Expo access token, can push code to every installed copy of your app. Reported as low because EAS Update serves over HTTPS and the token is the real risk, which `/mobsec:keys` covers.

**How mobsec detects it.** `expo-updates` is a dependency and `app.json` has an `updates.url` but no `updates.codeSigningCertificate`.

**Fix.**
- React Native / Expo only:
  ```bash
  npx expo-updates codesigning:generate --key-output-directory keys --certificate-output-directory certs --certificate-validity-duration-years 10 --certificate-common-name "Your App"
  npx expo-updates codesigning:configure --certificate-input-directory certs --key-input-directory keys
  ```
  This adds `codeSigningCertificate` and `codeSigningMetadata` to `app.json`. Keep the `keys` folder out of git. Pass the private key to `eas update --private-key-path`.
- Other frameworks: not applicable. Capacitor's live update services (Capgo, Ionic Appflow) have their own signing options; check their docs.

**Retest.** `/mobsec:reverse <build file>`.

## App Store IPAs are partly encrypted

Apple encrypts the compiled binary of apps downloaded from the App Store. mobsec reads `LC_ENCRYPTION_INFO` in the Mach-O header; `cryptid 1` means encrypted. In that case it still scans `Info.plist`, `main.jsbundle`, Capacitor web files, asset catalogs and any bundled config, so key checks work on a store IPA. Checks that need the binary (debuggable, strings in Swift code) are listed as not tested with the reason "encrypted binary; export an IPA from Xcode instead".

## What this check cannot do

- It cannot stop reverse engineering. It can only confirm there is nothing valuable to find.
- Anti-tamper and anti-debugging tools (DexGuard, iXGuard, root detection) slow down an attacker. They are not required for a pass, and the report says so.
- It does not run the app or test the server. For that, run `/mobsec:backend`.

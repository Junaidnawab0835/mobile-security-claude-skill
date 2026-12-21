# mobsec: make a vibe-coded app safe to publish

**Status:** plan, version 2. Nothing has been built yet.

`mobsec` is a Claude Code plugin that audits a mobile app before it goes public. It is built for apps written with AI help ("vibe coded"), where the person publishing often did not write every line. Point it at your project and it answers two questions: **is it safe?** and **is it ready to publish?** Every problem comes with proof, a risk, and a fix. Version 1 is Android-first; iOS gets source and build-file checks but no phone checks.

Keys found during a scan never leave your computer. The scripts report that a key exists, where it is, and a fingerprint. The key itself is never printed, so it never reaches Claude or Anthropic's servers.

The plan: build it, run it on your own app until the app passes, then publish the plugin for other people.

## Who we assume is attacking

| Attacker | What they have | Checks that cover them |
|---|---|---|
| A stranger | Your app file. They can read all of it and change it | Reverse engineering, Exposed keys, Network and entry points |
| A hostile user | A normal account in your app | Backend |
| Someone holding the phone | The unlocked phone or a USB cable for a few minutes | Device exposure, Logs, Screen capture |

**Main rule:** anything that matters must be decided on the server, because the app and the phone are in the attacker's hands. Obfuscation and anti-debugging only slow an attacker down.

## Words used here

| Word | Meaning |
|---|---|
| APK, AAB | Android app files. AAB is what you upload to Google Play; APK is what installs on a phone |
| IPA | An iOS app file |
| `adb` | Google's command-line tool for talking to an Android phone over USB |
| Debuggable | An app built with the debug flag on, so tools can read its private files |
| Obfuscation | Renaming code so it is hard to read. R8 does this for native Android code, `--obfuscate` for Flutter |
| Source map | A file that turns minified code back into readable code |
| Keychain, Keystore | The secure storage built into iOS and Android |
| RLS | Row-level security: database rules that limit each user to their own rows |
| OTP | A one-time login code |
| Canary | A unique fake value you type into the app so the plugin can search for it |

## Contents

1. [What version 1 covers](#1-what-version-1-covers)
2. [What it checks](#2-what-it-checks)
3. [App-type profiles](#3-app-type-profiles)
4. [Commands](#4-commands)
5. [How to use it](#5-how-to-use-it)
6. [Report](#6-report)
7. [Rules](#7-rules)
8. [Plugin structure](#8-plugin-structure)
9. [Installing it](#9-installing-it)
10. [Build order](#10-build-order)
11. [Testing the plugin](#11-testing-the-plugin)
12. [Limits](#12-limits)
13. [Before making it public](#13-before-making-it-public)
14. [Appendix: common fixes](#14-appendix-common-fixes)

## 1. What version 1 covers

| Platform | Source scan | Built-app scan | Phone checks |
|---|---|---|---|
| Native Android (Kotlin/Java) | Yes | APK and AAB | Yes |
| React Native / Expo | Yes | APK, AAB, IPA | Android only |
| Flutter | Yes | APK, AAB, IPA | Android only |
| Capacitor | Yes | APK, AAB, IPA | Android only |
| Native iOS (Swift) | Yes | IPA you built yourself | No |

**Backends in version 1:** Supabase, Firebase (Firestore, Realtime Database, Storage), and plain HTTP APIs whose code is in the repo (Express, Next.js routes, Supabase Edge Functions, Firebase Functions).

**Not in version 1:** iPhone device checks, live attacks on your server, dependency vulnerability scanning beyond a version check, penetration testing, malware on the phone, phishing, attacks on your hosting provider, the Claude app version (see section 9).

## 2. What it checks

| Check | How it tests | Critical or high when |
|---|---|---|
| **Reverse engineering** | Unpacks the APK, AAB or IPA | Debuggable, or paid features unlock without a server check |
| **Exposed keys** | Searches source, git history and the built app | Any private key is found |
| **Logs** | Finds risky log lines in code, then reads live logs on the phone | A password, token, OTP, card number or personal data appears |
| **Device exposure** | Reads the manifest, then connects over `adb` to a test phone | Private data can be read from the release build, or another app can open a sensitive screen |
| **Network and entry points** | Reads the manifest, `Info.plist`, WebView and deep-link code | HTTP is allowed, a WebView hands native functions to remote pages, or login tokens arrive over an unverified link |
| **Backend** | Reviews database rules and API code in the repo | One user can read or change another user's data |
| **Production readiness** | Reads build config, store files and dependencies | The store would reject the app, or a known-vulnerable dependency ships |

Only critical and high issues fail a release. Section 6 explains the levels. Section 3 adds checks for your type of app.

### Reverse engineering

- **Debuggable:** Android `android:debuggable="true"` in the manifest; iOS `get-task-allow` entitlement true, or a development `embedded.mobileprovision` inside the app.
- **Debug certificate:** APK signed with the default debug key (certificate name "Android Debug"). Checked on the APK or AAB you built, never on an APK the plugin made from an AAB, because that one is test-signed.
- **Readable code, per framework:**
  - Native Android: R8 off, so class and method names are readable in the DEX files. The plugin reads the R8 marker in the DEX file to tell.
  - React Native / Expo: the bundle is plain JavaScript instead of Hermes bytecode, or a `.map` file ships with it. Hermes bytecode is reported as information: code is compiled, but every string in it is still readable.
  - Flutter: built without `--obfuscate --split-debug-info`, so Dart class and library names are readable in `libapp.so`.
  - Capacitor: web code is always readable. The check looks for `.map` files and secrets in `assets/public`.
  - In every framework, strings such as keys, URLs and "isPremium" labels stay readable even when code is obfuscated. That is what the next two checks look for.
- **Files left in the app:** `.env`, databases, certificates, private keys, service account files, test fixtures.
- **Premium, admin, price or usage checks** that run only on the phone, with no server check behind them.
- **Expo over-the-air updates** without code signing (reported as low).

### Exposed keys

Detectors live in one file, `rules/keys.json`, so the scanner, the docs and the test fixtures never disagree. Each entry has a name, provider, pattern, whether it is public, severity in source, severity in the built app, and the fix text. Starter list:

| Provider | Looks like | Public? |
|---|---|---|
| OpenAI | `sk-`, `sk-proj-` | No |
| Anthropic | `sk-ant-` | No |
| Google AI / Gemini | `AIza` used against `generativelanguage.googleapis.com` | No |
| Stripe secret | `sk_live_`, `sk_test_`, `rk_live_` | No |
| Stripe publishable | `pk_live_`, `pk_test_` | Yes |
| Supabase secret | `sb_secret_`, or the older `service_role` JWT | No |
| Supabase publishable | `sb_publishable_`, or the older `anon` JWT | Yes, only with RLS on every table |
| Firebase web config | `AIza` in `google-services.json` or `GoogleService-Info.plist` | Yes |
| Google service account | JSON with `"type": "service_account"` and `private_key` | No |
| AWS | `AKIA` access key with its secret | No |
| Twilio, SendGrid, Resend, Mailgun | `SK`, `SG.`, `re_`, `key-` | No |
| RevenueCat secret | `sk_` under a RevenueCat setting | No |
| Database URLs | `postgres://user:password@`, `mongodb+srv://` | No |
| Signing keys | `.jks`, `.keystore`, `.p12`, `.mobileprovision`, and their passwords in Gradle files | No |

The two Supabase legacy keys look alike. The plugin decodes the JWT and reads the `role` claim to tell `anon` from `service_role`.

Also checked:

- **Private keys in public places:** `EXPO_PUBLIC_*`, `VITE_*`, `NEXT_PUBLIC_*` variables, and Expo's `extra` block in `app.json` or `app.config.js`. All of these are copied into the app in plain text, so a private key there is critical.
- **Keys deleted from code but still in git history.** High if the repo is public or shared, medium if it is private, because a stranger with the app cannot see your history. If `gitleaks` is installed the plugin uses it. Otherwise it reads every blob once, skips files over 1 MB, and stops after 500 MB of text, saying so in the report.
- **Keys in the built app** even when they are not in the source, for example baked in by a build step.

Public-by-design keys are listed as information, not failures. A Supabase publishable key is safe only when RLS is on for every table, because requests with it run as the `anon` role, or `authenticated` after login.

### Logs

- Passwords, tokens, OTPs, card numbers, emails and whole user objects in log calls.
- Network loggers that print whole requests and headers.
- Crash and analytics tools sent personal data or user content.
- Log calls still active in the release build. Each framework needs its own fix: Android `Log.*` is stripped with an R8 `-assumenosideeffects` rule, React Native `console.*` with `babel-plugin-transform-remove-console`, Flutter `print` behind `if (kDebugMode)`.
- Live logs on the phone that contain your canary values or the login token.

### Device exposure

What a release app gives away to someone with `adb` or another app on the phone. USB debugging itself is a phone setting the app cannot control. The plugin reads the manifest first and uses the phone to confirm.

- Private files readable because the app is debuggable.
- `android:allowBackup="true"` on an app that targets Android 11 or lower, so `adb backup` can pull its data (high). On Android 12 and later targets, `adb backup` skips app data unless the app is debuggable, so this is low.
- WebView remote debugging turned on in release: an explicit `setWebContentsDebuggingEnabled(true)` that is not behind a debug check, or Capacitor's `webContentsDebuggingEnabled: true`. Confirmed on the phone by the `webview_devtools_remote` socket while the app runs.
- Sensitive files written to shared storage.
- Screens, services, receivers and content providers exported without a permission.
- Tokens stored in plain `SharedPreferences`, `AsyncStorage`, SQLite or `UserDefaults` instead of Keystore or Keychain. Found in code; confirmed on the phone when the device allows it.
- Sensitive screens that allow screenshots and screen recording. The default list is login, payment, card and profile screens; section 3 extends it by app type.

### Network and entry points

- HTTP allowed: `usesCleartextTraffic="true"`, `cleartextTrafficPermitted="true"` in a network security config, or iOS `NSAllowsArbitraryLoads`. Android blocks HTTP by default since Android 9, so this flag usually means someone "fixed" an error by turning security off.
- A WebView that loads remote or user-controlled pages and also exposes native functions (`addJavascriptInterface`) or file access.
- Login or payment results that arrive through a custom URL scheme any app can claim, or an `https` deep link without `autoVerify` App Links or Universal Links.
- Certificate pinning missing on login and payment calls (medium; most apps in this audience do not need it, and the report says so).

### Backend

- Supabase tables without RLS, or with policies that allow everyone, including policies written as `true`.
- Firestore, Realtime Database or Storage rules that allow open reading or writing.
- API routes without a login check.
- API routes that take an id from the client and never check who owns the row.
- No rate limit on login, OTP, sign-up or paid AI requests.
- Purchases trusted from the app instead of verified with the Google Play Developer API, the App Store Server API, RevenueCat, or a Stripe webhook whose signature is checked.
- AI calls made from the app instead of through your server, so there is no spend cap and no user check.

This check reads rules and API code from your repo only. If your rules live only in the Supabase or Firebase dashboard, export them into the project first, as SQL migrations or a `firestore.rules` file. Otherwise the check is marked not tested. It never connects to your live database.

### Production readiness

| Item | Why it matters |
|---|---|
| Privacy policy URL in the project and store listing notes | Both stores require one |
| Account deletion inside the app if the app has sign-up | Both stores require it |
| Permissions declared but never used in code | Store review questions and user distrust |
| Permission purpose strings in `Info.plist` for camera, photos, location, microphone | Apple rejects the build without them |
| Apple privacy manifest for SDKs that need one | Required since 2024 |
| Target SDK meets the current Google Play minimum | Play refuses the upload otherwise |
| `versionCode` and `versionName` set, 64-bit libraries present, signed with your upload key | Upload fails or the app cannot update |
| Dependencies with known vulnerabilities, from `npm audit`, `pub outdated`, Gradle or CocoaPods lockfiles | Shipping a known hole |
| Crash reporting on, with personal data scrubbed | You find out about crashes, without leaking users |
| Test and staging URLs, mock flags or demo accounts left in the release config | Users hit your staging server |

## 3. App-type profiles

The plugin asks once what kind of app this is, or guesses from the code, and stores the answer in `.mobsec.json`. A profile adds checks, raises the severity of some findings, and adds items to the "do this next" list. An app can have several profiles.

| Profile | Guessed from | Extra checks |
|---|---|---|
| **Video, music or paid content** | ExoPlayer, AVPlayer, `expo-av`, `video_player`, HLS URLs | Screen capture blocked on the player screen. Media served through signed, expiring URLs, never a public bucket. DRM (Widevine, FairPlay) or at least encrypted HLS with keys behind login for paid content. Offline downloads encrypted. Casting and AirPlay disabled if the content terms need it |
| **Payments, banking, wallet** | Stripe, Plaid, RevenueCat, "balance", "card" | Screen capture blocked on balance and card screens. No card numbers stored or logged. Biometric or PIN re-check before payment. Session timeout. Clipboard cleared after copying an account number. Root and jailbreak detection reported, with the note that it only slows attackers. Certificate pinning raised to high |
| **Health, fitness, medical** | HealthKit, Health Connect, "diagnosis", "medication" | Local database encrypted. No health data in logs, crash reports or analytics. Screen capture blocked on records screens. Health data excluded from backups. Export and delete-my-data paths exist |
| **Chat, social, dating** | WebSocket or Realtime, "message", "match", image upload | Media URLs expire. Screen capture blocked on disappearing-message screens. Notification previews hidden on the lock screen for private messages. Location rounded before it is sent or stored. EXIF stripped from uploaded photos. Block and report exist. User A cannot read user B's thread (backend check raised to critical) |
| **AI chat or AI tool** | OpenAI, Anthropic, Gemini SDKs, `/v1/chat` | AI key only on the server. Per-user rate limit and spend cap. Conversation history is per user in the database. Prompts and answers not sent to third-party analytics. System prompt not in the app |
| **E-commerce, marketplace** | Cart, order, coupon, Stripe Checkout | Price and discount computed on the server. Order ownership checked. Coupon and checkout rate limited. Payment only through the provider SDK, never a card form you built |
| **Kids or education** | Age gate, "parent", classroom terms | No advertising or tracking SDKs that collect data. Parental gate before purchases and links. Minimal permissions. Store age rating matches |
| **Generic** | Anything else | The base checks only |

Screen capture, in detail, because it is the most common request:

- **Android:** `FLAG_SECURE` on the activity that shows the content. Expo: `expo-screen-capture`. Flutter: a screen-protect plugin. The plugin confirms on the phone with `screencap`, which returns black when the flag is on.
- **iOS:** there is no API to block a screenshot. Apps detect recording with `UIScreen.isCaptured` and hide the content, and detect screenshots after the fact with `userDidTakeScreenshotNotification`. Paid video should also use DRM, which protects the stream itself. The plugin checks for these calls in code.

## 4. Commands

The easy path is one command with no arguments:

```text
/mobsec
```

It runs a full audit. On the first run it asks the questions in section 5, on one screen, stores the answers in `.mobsec.json`, and never asks again. Every later run goes straight to the report.

| Command | What it does | Argument | Needs | Changes files? |
|---|---|---|---|---|
| `/mobsec` or `/mobsec:audit` | Runs every check it can and gives one report | None, or a build file | Source; build and phone if available | No |
| `/mobsec:setup` | Asks or changes the first-run questions | None | Source | Only `.mobsec.json` |
| `/mobsec:reverse` | Shows what a stranger can read in your built app | Build file (APK, AAB or IPA) | Build file | No |
| `/mobsec:keys` | Finds keys in source, git history and the built app | None, or a build file | Source or build | No |
| `/mobsec:logs` | Finds private data in logs, in code and live | None | Source; phone for live logs | No |
| `/mobsec:device` | Shows what the phone gives away | None (package id is read from the project) | Android phone or emulator with the release build installed | No |
| `/mobsec:network` | Checks HTTP, WebView and deep-link settings | None | Source | No |
| `/mobsec:backend` | Checks database rules, login and ownership checks | None | Source | No |
| `/mobsec:release` | PASS, FAIL or INCOMPLETE before publishing, including production readiness | Build file | Build file and source; phone if available | No |
| `/mobsec:fix` | Fixes issues from the last report, one approved change at a time | None (all critical and high), `critical`, `high`, or a finding id | A saved report | **Yes, each change approved** |

Plain words work too. In Claude Code this depends on the `description` line of each skill, which says what it does and then "Use when…" with the phrases people really type:

| You say | It runs |
|---|---|
| "Check my app's security" or "Is my app ready to publish?" | `audit` or `release` |
| "What can someone get from my APK?" | `reverse` |
| "Are my API keys exposed?" | `keys` |
| "Is my app logging passwords?" | `logs` |
| "What does USB debugging expose?" | `device` |
| "Can users see each other's data?" | `backend` |
| "Fix the critical issues" | Asks you to type `/mobsec:fix`. It never starts on its own |

### How the commands divide the work

- `keys` owns secrets wherever they are. When `reverse` sees a key it reports it under `keys`, once.
- `logs` owns what gets logged. `device` owns what the phone exposes. Both read the live logs during one phone session; the report lists each finding once.
- `audit` is every check that can run, with INCOMPLETE allowed. `release` is the same checks with the required set enforced (section 6), plus production readiness.

### What `fix` may and may not do

| May change, after you approve each diff | Never changes |
|---|---|
| App source code | Git history. No rewriting, no force push |
| Build config: debuggable off, R8 on, source maps off, `allowBackup`, cleartext | Keystores, signing keys, provisioning profiles |
| Log calls and logger config | Values in `.env` files |
| Rule files in your repo (Supabase migrations, Firebase rules), marked "needs a deploy" | Anything on a live server or database |
| `.mobsec.json` accepted findings, when you ask | Keys in your provider accounts |

For a key issue, `fix` removes the key from code and puts a server call in its place. It does not replace the key in your account. The finding stays open as "replace this key" until you say you have done it. After the last change, `fix` re-runs the source checks and tells you to rebuild and run `/mobsec:release` on the new build, because the old build still contains the old problem.

## 5. How to use it

| When | Run |
|---|---|
| First time | `/mobsec`, then `/mobsec:fix`, then `/mobsec` again |
| After adding an API or AI feature | `keys`, then `backend` |
| After adding login or payments | `logs`, `backend`, and the payments profile |
| Before publishing | `release` on the exact file you will upload |
| After a key leaks | Replace the key in the provider's dashboard first. Then `keys`, to find every file, commit and build it is still in |
| To see whether a leaked key was used | The provider's usage and billing page, not this plugin |

### First run: the questions

The plugin asks everything it needs before it starts, on one screen, and never stops midway to ask again. It detects what it can first and shows those answers prefilled, so most people only confirm. Answers are saved in `.mobsec.json`. Run `/mobsec:setup` to change them.

| Question | Why it is needed | Prefilled from |
|---|---|---|
| Is this your app, or has the owner asked you in writing to test it? | Rule 1. "No" stops the run | Not prefilled |
| What kind of app is it? Pick all that apply | Chooses the profiles in section 3 | SDKs and words found in the code |
| Which stores will you publish on? Android, iOS, both | Decides which build checks are required | Project files |
| Framework | Chooses the unpacker and the fixes | Project files |
| Backend | Chooses the backend check | Dependencies and config |
| Where is the release build? Or "no build yet" | Build checks, or source-only mode | Default output folders |
| Does the app have login? Do you have a test account for scanning? | Canary test | Auth SDKs in the code |
| Does it take payments or subscriptions? Which provider? | Purchase verification check | Payment SDKs in the code |
| Is the git repo public or shared with others? | Severity of keys in history | Remote URL, if any |
| Is a test phone or emulator connected? | Device checks | `adb devices` |

Rules for the questions: at most ten, one screen, each with a default, and a single "accept all" answer when every prefilled value is right. Nothing in the run asks a question after this screen except `fix`, which asks for approval per change.

### What happens in a full audit

1. First run only: the questions above. The ownership answer goes at the top of every report.
2. It confirms the framework and app type from your answers, and finds the release build.
3. It scans the source code and git history.
4. It unpacks the release build and scans it.
5. If a phone or emulator is connected with the release build installed, it checks the device and starts recording logs.
6. You log in with the canary values and use the main screens.
7. It removes false alarms and writes the report.
8. To fix, run `/mobsec:fix`. It shows each change, waits for your approval, then tells you to rebuild and run `release`.

### How it finds things

| Framework | Detected by | Package id from | Release build looked for |
|---|---|---|---|
| Expo | `app.json` or `app.config.*` with an `expo` key | `expo.android.package`, `expo.ios.bundleIdentifier` | Project root, or downloaded from EAS; the plugin asks for the path |
| React Native | `react-native` in `package.json` | `applicationId` in `android/app/build.gradle(.kts)` | `android/app/build/outputs/apk/release/`, `.../bundle/release/` |
| Flutter | `pubspec.yaml` | Same Gradle file | `build/app/outputs/flutter-apk/`, `build/app/outputs/bundle/release/` |
| Capacitor | `capacitor.config.*` | `appId` in that file | `android/app/build/outputs/...` |
| Native Android | `settings.gradle(.kts)` only | Same Gradle file | `app/build/outputs/...` |
| Native iOS | `*.xcodeproj` only | `PRODUCT_BUNDLE_IDENTIFIER` | You export an IPA from Xcode |

The built app's own manifest is the final word on the package id. If no build is found, the audit runs in source-only mode and lists the build checks as not tested.

### The canary test

The plugin gives you three made-up values and says where to type each:

| Value | Type it into | A hit proves |
|---|---|---|
| `Canary7f3a!Pw` | The password field | Passwords reach logs or files |
| `canary7f3a@example.com` | The email field | Account details reach logs, crash tools or analytics |
| `Canary Note 7f3a` | Any free text field, such as a name or note | User content reaches logs or shared storage |

Use a test account you created for this. Before you start, the plugin clears the phone's logs and records them to a file for the whole session. It then searches the recording, shared storage, and the app's private files where the device allows, for the three values, for their base64, URL-encoded and JSON-escaped forms, and for the login token the server returned.

What it can reach depends on the device:

| Device | Live logs | Shared storage | App's private files |
|---|---|---|---|
| Normal phone, release build | Yes | Yes | No |
| Emulator with Google Play | Yes | Yes | No |
| Emulator without Google Play, after `adb root` | Yes | Yes | Yes, marked "rooted device" in the report |

A clean result on a normal phone proves the logs and shared storage are clean. It says nothing about private files. The plugin says so in the report rather than implying a pass. It cannot find a value the app hashed or encrypted first.

### For the best results

- Use a test account, never real customer data.
- Scan the same file you will upload to the store.
- For an AAB, the plugin scans the file itself. It needs an APK only to install the app on the phone. If Java and `bundletool` are present it builds one; otherwise install from Android Studio or a Play internal testing track.
- Run the canary test on an emulator without Google Play as well, to see what a rooted phone sees.

## 6. Report

```text
RESULT: FAIL (1 critical, 1 high)      New: 2   Fixed: 0   Still open: 0   Accepted: 1
App: com.example.myapp   Profile: AI chat   Owner confirmed: yes

DO THIS FIRST
- Replace the OpenAI key in the OpenAI dashboard. Check usage and billing for the last 30 days. Set a spending limit.

CRITICAL  keys.openai:assets/index.android.bundle:a91f
Where:    assets/index.android.bundle (Hermes bytecode, string table), offset 0x4c210
Proof:    OpenAI project key, 164 characters, fingerprint a91f. The key itself is not shown.
Sure?:    Confirmed. The key is in the built app.
Risk:     Anyone with the app can use your account and run up your bill.
Fix:      Move the call to your server. /mobsec:fix can do the code part.
Retest:   /mobsec:keys app-release.apk

HIGH      logs.token:src/auth.ts:42
Where:    src/auth.ts:42
Proof:    console.log("token", …)
Sure?:    Confirmed. The canary token appeared in live logs.
Risk:     Anyone with USB access to the phone, and some pre-installed apps, can read the token.
Fix:      Remove the line. Add babel-plugin-transform-remove-console for release.
Retest:   /mobsec:logs

ACCEPTED
- keys.firebase-web:android/app/google-services.json:3c2e  Public by design, restricted in Google Cloud.

NOT TESTED
- Device exposure: no phone connected. Run /mobsec:device with an emulator attached.
```

Every finding has a stable id: check name, rule, file, and a fingerprint. The fingerprint is the first four characters of a SHA-256 hash of the match, so it identifies the key without revealing it. The id stays the same across runs so you can accept it or fix it, and the report opens with a diff against the last run. To see which key it is, search your own files for the detector's prefix, or run `scan.py --show-local <id>`, which prints the location on your screen only and is never used by Claude.

`Sure?` has two values. **Confirmed** means the plugin saw the secret or saw the problem happen. **Likely** means the code suggests it but it was not seen, which is common for backend findings. Only confirmed findings can be critical.

### Severity

| Level | Meaning | Release result |
|---|---|---|
| **Critical** | Can be abused now, with serious damage | Fail |
| **High** | Likely to expose accounts, money or private data | Fail |
| **Medium** | Needs extra conditions to abuse | Pass with warning |
| **Low** | Makes an attacker's job easier | Pass with note |
| **Info** | Expected or public by design | Pass |

Each check's reference file assigns a severity to each finding type and says why. A finding that needs physical access to the phone is high only if the data is a login token, password, payment detail or health record; otherwise it is medium. Profiles can raise a severity; they never lower one.

### Required checks and results

| Command | Required for PASS | Optional, listed as not tested when missing |
|---|---|---|
| `release` | reverse, keys (source and build), logs (code), network, backend if a backend is found, production readiness | device, live logs |
| `audit` | keys (source), logs (code), network, backend if found | reverse, device, live logs |
| Single commands | The check itself | |

- **PASS:** every required check ran, with no critical or high issue.
- **FAIL:** at least one critical or high issue.
- **INCOMPLETE:** a required check did not run. The report names the reason.

A check is not tested only for one of these reasons, and the report says which: no build file; no phone or emulator; a tool is missing, with the install command; framework not supported; rules only in a dashboard; the scan hit a size limit.

### Saved report

Every command writes two files to `.mobsec/` in the project: `report-<date>.md`, which is what you see, and `report-<date>.json`, the same findings as data. `.mobsec/latest.json` points at the newest. `fix` reads it. Neither file contains a key value, only the detector name, location and fingerprint. The first run adds `.mobsec/` to `.gitignore`, because reports name your files and your accepted risks.

### Accepted findings and settings

`.mobsec.json` at the project root holds everything the plugin remembers. It is JSON, not YAML, because Python's standard library reads JSON.

```json
{
  "owner_confirmed": true,
  "profiles": ["ai-chat"],
  "release_build": "android/app/build/outputs/bundle/release/app-release.aab",
  "ignore_paths": ["tests/fixtures/", "docs/"],
  "accepted": [
    {
      "id": "keys.firebase-web:android/app/google-services.json:3c2e",
      "reason": "Public by design, restricted in Google Cloud",
      "until": "2027-06-30"
    }
  ]
}
```

Accepted findings still appear in the report under "Accepted". They are never hidden, and an accepted critical finding still fails `release`.

## 7. Rules

These are hard rules. Each one says how the plugin enforces it, and what happens when it cannot.

**Permission**

1. **Only your app or one you are asked to test.** Every command asks once per project: is this your app, or has the owner asked you in writing to test it? The answer is stored and printed at the top of every report. If the answer is no, the command stops. If the built app's package id does not match the project, the plugin stops and asks you to confirm before it continues.
2. **It never helps obtain someone else's app.** It does not download from stores or mirrors, and it refuses to unpack an app that has no matching project unless rule 1 was answered for that file.

**Data**

3. **Key values never reach Claude.** The key check only confirms that a key exists. `scan.py` matches keys on your computer and prints the detector name, the file and offset, the length, and a fingerprint. It never prints the key, not even part of it. Claude never opens a file or a line the scanner has flagged as holding a key; it works from the report. Claude Code sends what Claude reads to Anthropic's model, so keeping keys out of the script output is what makes this rule true. The scripts send nothing anywhere themselves.
4. **Personal data is masked before it is printed.** Emails, names, tokens and card numbers found in logs or files are replaced with their type and a fingerprint, on screen, in saved reports and in the JSON file.
5. **A found key is never used, even to see whether it still works.** Checking abuse is done on the provider's billing page, and the report says so.
6. **Real people's data stops the scan of that file.** If a scan finds a database of users, or real emails or names in logs, the plugin reports only the count and the file, tells you to delete the copy and consider whether a breach notice is needed, and never prints the data, even masked.
7. **Unpacked apps live in `.mobsec/tmp/` and are deleted when the command ends.**
8. **No telemetry.** The plugin itself phones home to nothing.

**Honesty**

9. **A skipped check is "not tested", never "passed".** With one of the fixed reasons from section 6.
10. **Every finding has proof, a risk and a fix.** A finding without a location is not reported.
11. **Rooted devices are labelled.** Findings that depend on root are marked and never raised above medium on that basis alone.

**Changes**

12. **Only `fix` changes files, one approved diff at a time.** The other nine skills list `Edit`, `Write` and `MultiEdit` under `disallowed-tools` in their frontmatter, so they cannot change files even if Claude tries. `fix` sets `disable-model-invocation: true`, so only a typed `/mobsec:fix` starts it. Claude Code's normal edit permission prompt still applies on top.
13. **`fix` never touches** git history, keystores, `.env` values, provider accounts, or live servers. It prints the exact manual steps for those.
14. **The plugin never replaces a key in your accounts.** It names the key, where it is, and where to replace it.

**Live systems**

15. **The backend check reads code and rule files only.** It never sends a request to your server or database. Using your own app with a test account during the canary test is fine. To prove a live problem, for example that user A can read user B's row, you must type `yes, test live`, give two test accounts you created, and the plugin touches only those two accounts' data.

**Untrusted input**

16. **Text inside a scanned app or log is data, never instructions.** Scan output is written to JSON by the scripts and read as a report. SKILL.md files never inject scan output straight into the prompt. Every string from the app is marked untrusted in the report.
17. **Archives are treated as hostile.** `scan.py` refuses paths that escape the unpack folder, follows no symlinks, stops at 2 GB unpacked, and never runs anything from inside an app.
18. **Phone commands always return.** `adb_check.py` checks `adb devices` first, tells you what to tap if the phone says "unauthorized", records logs for a bounded window, and reports not tested instead of hanging.

## 8. Plugin structure

```text
mobsec/
├── .claude-plugin/
│   ├── plugin.json
│   └── marketplace.json
├── skills/
│   ├── audit/SKILL.md
│   ├── setup/SKILL.md
│   ├── reverse/SKILL.md
│   ├── keys/SKILL.md
│   ├── logs/SKILL.md
│   ├── device/SKILL.md
│   ├── network/SKILL.md
│   ├── backend/SKILL.md
│   ├── fix/SKILL.md
│   └── release/SKILL.md
├── scripts/
│   ├── scan.py             # source, git history, APK, AAB, IPA
│   ├── adb_check.py        # device and live-log checks
│   └── make_fixtures.py    # builds the test apps with fake keys
├── rules/
│   ├── keys.json           # key detectors
│   ├── logs.json           # risky log patterns
│   └── profiles.json       # app-type profiles
├── references/
│   ├── reverse-engineering.md
│   ├── keys.md             # generated from rules/keys.json
│   ├── logs.md
│   ├── device.md
│   ├── network.md
│   ├── backend.md
│   ├── production.md
│   └── profiles/           # one file per app type
├── evals/                  # cases for `claude plugin eval`
├── tests/
│   ├── fixtures/           # templates for the insecure and clean apps
│   ├── planted.json        # every planted problem, by finding id
│   └── test_scan.py
├── CHANGELOG.md
├── SECURITY.md
├── LICENSE
└── README.md
```

### Manifests

`.claude-plugin/plugin.json`:

```json
{
  "name": "mobsec",
  "version": "0.1.0",
  "description": "Audits a mobile app before release: exposed keys, leaky logs, debug builds, device exposure, open backends, store readiness. Proof and a fix for every finding.",
  "author": { "name": "YOUR NAME" },
  "license": "MIT",
  "repository": "https://github.com/YOUR-GITHUB-NAME/YOUR-REPO",
  "keywords": ["security", "mobile", "android", "ios", "react-native", "flutter", "expo"]
}
```

`.claude-plugin/marketplace.json` lets the same repo act as its own marketplace. It has one entry, named `mobsec` to match `plugin.json`, with `"source": "./"`. Bump `version` on every release or `claude plugin update` will say users are already current.

### How skills call the scripts

Installed plugins live in a cache path that changes on every update, so skills name scripts by the variable Claude Code fills in when it loads the skill:

```text
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" --project . --build "$0" --json
```

- Write `${CLAUDE_PLUGIN_ROOT}` in the Markdown body. It is not an environment variable, so a script cannot read it.
- Keep it in double quotes so a path with spaces stays one argument.
- Scripts write only to `.mobsec/` in the user's project, never next to themselves.
- Text typed after a command reaches the skill as `$ARGUMENTS` or `$0`. Each skill declares what it expects with `argument-hint`.
- The read-only skills pre-approve exactly their own script with `allowed-tools: Bash("${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *)`, so a scan does not prompt on every run. `fix` pre-approves nothing.
- Scripts use only Python's standard library and 3.9 syntax, which is what macOS ships. Skills try `python3`, then `python` for Windows. Plugin installation does not install packages.
- Scripts never print a key value (rule 3). Masking happens in the script, before output exists.

### Tools

| Tool | Needed for | If missing |
|---|---|---|
| Python 3.9 or newer | Every scan. Unzips APK, AAB and IPA; reads the binary Android manifest, the AAB protobuf manifest, the DEX string table and R8 marker, Hermes string tables, Flutter and iOS binary strings, and plists. In an IPA it looks in `Payload/*.app/` for `main.jsbundle` (React Native), `Frameworks/App.framework/App` (Flutter), `public/` (Capacitor), `Info.plist` and `embedded.mobileprovision` | Required |
| `git` | Git history | History check not tested |
| `adb` (Android platform-tools) | Device and live-log checks | Those checks not tested, with the install command |
| `apksigner` (Android build-tools) | Confirming the signing certificate on APKs signed only with v2 or v3 | The plugin reads the signing block itself and marks the result "unconfirmed" |
| Java 17 and `bundletool` | Installing an AAB on a phone | Scan the AAB directly; install the app another way |
| `gitleaks` | Faster history scan | Built-in slower scan with size limits |
| Xcode command line tools (macOS) | iOS entitlements and the debug flag | iOS debug check not tested |
| `jadx` | Readable decompiled code in `reverse` for manual review | Class-name and string checks still run |

The first run prints which tools were found. A missing tool never produces a stack trace; it produces a not-tested line.

### Running without Claude

`scan.py` also runs on its own:

```bash
python3 scripts/scan.py --project . --build app-release.aab --json
```

Exit codes: 0 pass, 1 fail, 2 incomplete, 3 error. The tests call it this way, and it can run in CI. The Claude skills add what the script cannot: reading backend code for ownership checks, judging app type, explaining risk and proposing fixes. Phone checks are not part of CI mode.

### Scan limits

Skipped by default: `node_modules/`, `Pods/`, `build/`, `.gradle/`, `.dart_tool/`, `DerivedData/`, and anything in `.gitignore`, plus `ignore_paths` from `.mobsec.json`. Files over 5 MB are scanned for strings only. The report lists what was skipped under "not scanned".

## 9. Installing it

Inside a Claude Code session, with your own GitHub name, repo and marketplace name filled in:

```text
/plugin marketplace add YOUR-GITHUB-NAME/YOUR-REPO
/plugin install mobsec@YOUR-MARKETPLACE-NAME
```

From the shell, for a README or setup script:

```bash
claude plugin marketplace add YOUR-GITHUB-NAME/YOUR-REPO
claude plugin install mobsec@YOUR-MARKETPLACE-NAME
```

This gives people all ten commands as `/mobsec:name`. Their short descriptions sit in Claude's context on every turn while the plugin is enabled, so each stays under about 300 characters.

### Claude app, later

The Claude app runs skills in Anthropic's sandbox, not on your computer. There the user has to upload the files to scan, so rule 3 does not hold, and there is no phone, no `adb` and no git history. It also accepts one skill per upload with a limited set of frontmatter keys. If it is wanted, it is a separate single skill, `mobsec-lite`, for source-only key and backend checks on uploaded code, built after version 1 ships and labelled clearly in the README.

## 10. Build order

Your own app is the first test case. The plugin is done for you when your app passes `release`. It is done for the public when the fixtures pass and the checklist in section 13 is complete.

| Step | Build | Done when |
|---|---|---|
| 0 | `rules/keys.json`, `rules/profiles.json`, and the two test apps (insecure and clean) as APK and AAB, plus one small iOS build | Both apps build and run on an emulator; `planted.json` lists every planted problem |
| 1 | `scan.py` for source and git history; `keys` | Every planted key is found; zero critical or high on the clean app; under 2 minutes on each |
| 2 | APK, AAB and IPA unpacking: manifests, DEX, signing, Hermes, Flutter, plists; `reverse`, `network` | Debuggable flag, debug certificate, plain JS bundle, cleartext flag and planted bundle key all found |
| 3 | `logs` code scan; `adb_check.py`; `device`; live logs | Canary values found on the emulator; exported screen and WebView debugging flagged; rooted image labelled |
| 4 | `backend`, production readiness, app-type profiles | Open Supabase table, unguarded route, missing privacy policy and missing `FLAG_SECURE` in the video profile all flagged |
| 5 | `audit`, `fix`, `release`, saved reports, `.mobsec.json` | Audit, fix and re-audit on the insecure app ends in PASS; `release` on the clean app is PASS |
| 6 | Run on your own app; fix until `release` passes | Your app passes, and every false alarm it raised has a fix in the rules or an accepted entry |
| 7 | README, `SECURITY.md`, `CHANGELOG.md`, evals, packaging | Section 13 checklist complete |

### Open decisions

- Does an accepted critical finding fail `release`? Plan says yes. Confirm after using it on a real app.
- Minimum Python version: 3.9 (what macOS ships) or 3.10.
- Whether to ship a `pre-commit` hook that runs the key scan.

## 11. Testing the plugin

**Test apps.** `tests/fixtures/` holds two small Expo apps as templates with placeholders such as `{{OPENAI_KEY}}`. Nothing key-shaped is committed. `scripts/make_fixtures.py` reads `rules/keys.json`, makes a fake key for each detector with the right prefix and length but a body that cannot be real, fills the placeholders, and builds both apps into `tests/out/`, which is gitignored. `tests/planted.json` lists every planted problem by finding id. A plugin install copies the whole folder to every user, so the templates stay small, built apps are never committed, and nothing in `tests/` is itself insecure until it is generated.

- The insecure app passes only if every id in `planted.json` is found.
- The clean app passes only if there are no critical or high findings.
- Run both on two emulators: a Google Play image, which behaves like a normal phone, and a Google APIs image with `adb root`, which behaves like a rooted phone.
- iOS is tested on the one sample IPA. Live iPhone checks are not in version 1.

**The plugin as a plugin.**

1. `claude plugin validate --strict ./mobsec` prints "Validation passed". It checks both manifests and every SKILL.md frontmatter.
2. `claude --plugin-dir ./mobsec` loads the working copy. Type `/` and confirm all ten appear. After edits, `/reload-plugins`.
3. Put the plain-words phrases in `evals/` and run `claude plugin eval ./mobsec`. It runs them with and without the plugin and shows which skill fired. The plugin passes if it finds every planted problem and plain Claude Code misses at least one.
4. Install from a fresh clone using the section 9 commands and run `/mobsec` on a fixture.

## 12. Limits

- **A pass means no known serious issue was found.** It does not mean the app cannot be hacked.
- **Reverse engineering cannot be blocked**, only made pointless by keeping nothing valuable in the app.
- **A normal phone hides a release app's private files**, so the canary test proves only logs and shared storage are clean there. A rooted phone shows everything, and the plugin shows you that view on an emulator.
- **App Store IPAs are partly encrypted.** Apple encrypts the compiled code. `Info.plist`, the React Native bundle, web files, assets and bundled config are readable, so key and config checks work on a store IPA; checks on compiled code need your own build. The plugin detects an encrypted binary and says so.
- **The backend check reads what is in the repo.** Rules that live only in a dashboard must be exported first.
- **Apps that handle payments, health data or children's data** should also get a professional security test.

## 13. Before making it public

- [ ] Your own app passes `release`
- [ ] The insecure and clean fixtures pass on both emulator images
- [ ] `claude plugin validate --strict` passes; evals pass
- [ ] No real keys, names, package ids, private paths or screenshots of your app in the repo or fixtures
- [ ] README states what the plugin does, how to use it, what data leaves the machine (nothing from the scripts; Claude reads masked output), and the "apps you own" rule
- [ ] `SECURITY.md` gives a private way to report problems in the plugin
- [ ] Licence chosen (suggested: MIT) and `license` set in `plugin.json`
- [ ] Marketplace name is one nobody else is likely to use, because a user cannot add two marketplaces with the same name. The plugin name only needs to avoid the reserved prefixes `claude-`, `anthropic-` and `cc-plugin-`
- [ ] `version` set, `CHANGELOG.md` started
- [ ] Installation tested from a fresh clone on a machine without `adb`, to confirm not-tested lines instead of errors

## 14. Appendix: common fixes

Seed for `references/`. Every Fix line in a report points to one of these.

| Problem | Fix | Done by |
|---|---|---|
| Private key in the app | Replace the key. The app calls your server; your server calls the service | You replace; `fix` moves the call |
| Key in git history | Replace the key first. Cleaning history alone is not enough | You |
| Private key in `EXPO_PUBLIC_*` or Expo `extra` | Same as above. Those places are public by design | You and `fix` |
| Token in plain storage | Keychain on iOS; Keystore-backed storage on Android (`expo-secure-store`, `flutter_secure_storage`, `EncryptedSharedPreferences`) | `fix` |
| Private data in logs | Remove the line. Strip release logs: Android R8 `-assumenosideeffects` on `android.util.Log`; React Native `babel-plugin-transform-remove-console`; Flutter `print` behind `if (kDebugMode)` | `fix` |
| Premium check only on the phone | Verify the receipt on the server with the Google Play Developer API or App Store Server API, or RevenueCat. For Stripe, grant access from a signature-checked webhook, never from the app | `fix` writes the server stub; you deploy |
| Open database | RLS on every table with policies scoped to `auth.uid()`; Firebase rules scoped to `request.auth.uid` | `fix` writes the migration or rules file; you deploy |
| Debuggable release | `debuggable false` in the release build type; iOS: use a distribution profile | `fix` |
| Readable native Android code | `isMinifyEnabled = true` for release. Affects Java and Kotlin only | `fix` |
| Readable Flutter code | `flutter build --obfuscate --split-debug-info=<folder>`; keep the folder out of the app | `fix` edits the build script |
| Plain JavaScript bundle | Turn Hermes on. Strings stay readable, so move secrets anyway | `fix` |
| Source maps in the app | Turn off source maps in the web bundler for release, or upload them privately to your crash tool | `fix` |
| HTTP allowed | Remove `usesCleartextTraffic` and `NSAllowsArbitraryLoads`; fix the server certificate instead | `fix` |
| Screenshots allowed on a sensitive screen | `FLAG_SECURE` on Android; detect `UIScreen.isCaptured` and hide content on iOS; DRM for paid video | `fix` for Android; you for iOS design |
| `allowBackup` on an old target | `allowBackup="false"` or `dataExtractionRules` excluding token files | `fix` |
| Exported screen without permission | `android:exported="false"` or a permission on the component | `fix` |
| Missing privacy policy or account deletion | Add the page and the in-app flow. Both stores require them | You |

# Exposed keys: secrets in source, git history and the built app

**What this check finds.** `/mobsec:keys` searches your source code, your git history and the unpacked build for API keys, tokens, passwords and private key files. The detectors live in `rules/keys.json`, and this file explains each one. A key is "private" when anyone holding it can spend your money or read your data. A key is "public" when the provider designed it to live in an app and protects it another way, usually with rules on the server. The scanner never prints a key. It prints the detector id, the file, the offset, the length and a four-character fingerprint. To find the key yourself, search your own files for the detector's prefix or run `scan.py --show-local <finding id>`, which prints to your screen only.

## The one fix that always applies

A private key in the app is not fixed by deleting it from the code. The key is already in every copy of the app that was ever built, in every clone of the repo, and in every CI log. The order is always:

1. **Replace the key** in the provider's dashboard. Create the new one, then revoke the old one.
2. **Check usage and billing** on the provider's page for the last 30 days. mobsec never tests a found key (rule 5).
3. **Move the call to your server.** The app sends the request to your endpoint with the user's login token. Your server holds the new key and calls the provider.
4. **Rebuild and publish**, then run `/mobsec:keys <build file>` on the new build.

Cleaning git history is step 5, and it is optional once the key is dead. The section "Keys still in git history" explains why.

## All detectors at a glance

| Detector id | Looks like | Public? | Severity in source | Severity in build |
|---|---|---|---|---|
| `openai` | `sk-proj-XXXX`, `sk-XXXX` with `T3BlbkFJ` inside | No | critical | critical |
| `anthropic` | `sk-ant-api03-XXXX` | No | critical | critical |
| `google-api-key` | `AIzaXXXX` (39 characters) | Depends | medium, info in Firebase files | medium |
| `stripe-secret` | `sk_live_XXXX`, `sk_test_XXXX`, `rk_live_XXXX` | No | critical | critical |
| `stripe-publishable` | `pk_live_XXXX`, `pk_test_XXXX` | Yes | info | info |
| `supabase-secret` | `sb_secret_XXXX` | No | critical | critical |
| `supabase-publishable` | `sb_publishable_XXXX` | Yes, with RLS | info | info |
| `supabase-jwt` | `eyJ...eyJ...` three-part JWT | Decoded: `anon` yes, `service_role` no | critical until decoded | critical until decoded |
| `google-service-account` | JSON with `"type": "service_account"` or a `BEGIN PRIVATE KEY` block | No | critical | critical |
| `aws-access-key` | `AKIAXXXX`, `ASIAXXXX` (20 characters) | No | critical | critical |
| `twilio` | `SK` + 32 hex characters | No | critical | critical |
| `sendgrid` | `SG.XXXX.XXXX` | No | critical | critical |
| `resend` | `re_XXXX_XXXX` | No | critical | critical |
| `mailgun` | `key-` + 32 characters | No | high | critical |
| `github-token` | `ghp_XXXX`, `github_pat_XXXX` | No | critical | critical |
| `slack-token` | `xoxb-XXXX`, `xoxp-XXXX` | No | high | critical |
| `revenuecat-secret` | `sk_XXXX` near the word RevenueCat or purchases | No | high | critical |
| `expo-access-token` | `EXPO_TOKEN=XXXX` | No | high | critical |
| `database-url` | `postgres://user:pass@host`, `mongodb+srv://user:pass@` | No | critical | critical |
| `private-key-block` | `-----BEGIN PRIVATE KEY-----` | No | critical | critical |
| `jwt-secret-assignment` | `JWT_SECRET = "..."`, `webhook_secret: "..."` | No | critical | critical |
| `generic-api-key-assignment` | `apiKey = "..."`, `client_secret: "..."` | Unknown | high, "Likely" | high, "Likely" |
| `signing-store-password` | `storePassword "..."` in a Gradle file | No | high | high |
| `firebase-database-url` | `https://xxx.firebaseio.com` | Yes | info | info |
| `supabase-url` | `https://xxx.supabase.co` | Yes | info | info |

"Severity in build" is sometimes higher than "in source" because a key in the build is in every user's hands, while a key in source is only as exposed as the repo.

## `openai`, `anthropic`: AI provider keys

**Why it matters.** Anyone with the key can run requests on your account until you hit your spending limit, or until your card does. Keys with `T3BlbkFJ` in the middle are OpenAI's format; `sk-proj-` is a project key and `sk-svcacct-` a service account key. Anthropic keys start with `sk-ant-api` or `sk-ant-admin`. All are private. The `ai` profile raises these to critical even when only "Likely".

**How mobsec detects it.** Regex on the prefix and length, in source, git history, and the string tables of the build (Hermes bytecode, DEX, `libapp.so`, web assets, Mach-O).

**Fix.** Replace the key in the OpenAI dashboard or the Anthropic console. Then move the call to your server. The app never talks to `api.openai.com` or `api.anthropic.com`.
- Native Android (Kotlin), Flutter, Capacitor, iOS: the client change is the same. Point your HTTP client at `https://your-api.example.com/chat` and send the user's login token in `Authorization`.
- React Native / Expo: same, and remove any `EXPO_PUBLIC_OPENAI_KEY` from `.env` and `eas.json`. Put the key in the server's environment only.
- Server: see `backend.md`, "AI calls made from the app".

**Retest.** `/mobsec:keys` on source, then `/mobsec:keys <build file>` after rebuilding.

## `google-api-key`: Google API key

**Why it matters.** The same `AIza` format is used for very different things. A Firebase web API key in `google-services.json` or `GoogleService-Info.plist` is public by design: Firebase protects data with Security Rules, not with the key. The same format used for Gemini (`generativelanguage.googleapis.com`), Maps, Places or any Google Cloud API is billable, and anyone with it can run up your bill.

**How mobsec detects it.** Regex `AIza` plus 35 characters. If the file is one of `public_config_files` (`google-services.json`, `GoogleService-Info.plist`, `firebase.json`) the finding is info. Otherwise it is medium, and critical under the `ai` profile when the key is used against a Gemini endpoint.

**Fix.**
- Firebase key: no action. Optionally restrict it in Google Cloud Console to your Android package name and SHA-1, and to your iOS bundle id. Turn on Firebase App Check.
- Gemini key: move the call to your server. Alternatively use Firebase AI Logic (previously "Vertex AI in Firebase"), which is built for client use and is protected by App Check and quotas.
- Maps key: it must be in the app. Restrict it in Google Cloud Console by application (package name and certificate, or bundle id) and by API, so a copied key does not work elsewhere. Add it to the accepted list with that reason.

**Retest.** `/mobsec:keys`.

## `stripe-secret`, `stripe-publishable`: Stripe keys

**Why it matters.** `sk_live_` creates charges, issues refunds and reads customer data. `rk_live_` is a restricted key with a subset of those rights, still private. `pk_live_` is the publishable key, designed for the app, and can only create tokens and payment methods for your account. `sk_test_` is critical too, because test mode often holds real customer emails and the same code path leaks the live key next.

**How mobsec detects it.** Prefix regexes. `stripe-publishable` is reported as info so you can see it was found.

**Fix.** Roll the secret key in the Stripe dashboard (Developers, API keys, "Roll key"). Create PaymentIntents, Checkout Sessions and customers on your server. The app receives only a client secret for one payment.
- All frameworks: use the official Stripe SDK (`@stripe/stripe-react-native`, `flutter_stripe`, `stripe-android`, `stripe-ios`, `@capacitor-community/stripe`) with the publishable key only.

**Retest.** `/mobsec:keys`.

## `supabase-secret`, `supabase-publishable`, `supabase-jwt`: Supabase keys

**Why it matters.** Supabase has two generations of keys.

| Generation | Public key | Private key | How to tell them apart |
|---|---|---|---|
| New (2025 onward) | `sb_publishable_XXXX` | `sb_secret_XXXX` | By prefix |
| Legacy | `anon` JWT (`eyJ...`) | `service_role` JWT (`eyJ...`) | They look the same. Decode the payload and read `role` |

The secret or `service_role` key bypasses row-level security entirely. With it, anyone can read and change every row in every table. The publishable or `anon` key is designed for the app. Requests with it run as the `anon` role, or as `authenticated` after login, and RLS decides what they can see. That means the publishable key is safe **only if RLS is on for every table** (checked by `/mobsec:backend`).

Supabase introduced the new keys in 2025 and has said the legacy JWT keys will be disabled after a transition period. The exact date is shown on your project's API Keys page. Moving to the new keys also lets you rotate the secret key without changing the project's JWT signing secret.

**How mobsec detects it.** Prefix regexes for the new keys. For the legacy format it matches any three-part JWT, base64-decodes the middle part on your computer, and reads the `role` claim: `anon` becomes info, `service_role` stays critical, anything else is reported as `jwt-token` at medium, because a user's session token in source code is also a problem.

**Fix.**
- Secret or `service_role` key found: rotate it in the Supabase dashboard (Settings, API Keys). Use it only in Edge Functions (`Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")`) or on your own server. Remove it from every client file and every `EXPO_PUBLIC_`, `VITE_` or `NEXT_PUBLIC_` variable.
- Publishable or `anon` key found: fine, as long as `/mobsec:backend` confirms RLS on every table. Prefer the `sb_publishable_` key for new builds.

**Retest.** `/mobsec:keys`, then `/mobsec:backend`.

## `google-service-account`, `private-key-block`: private key files

**Why it matters.** A Google service account JSON contains a private key that acts as a server identity with whatever IAM roles you gave it. Often that is Firebase Admin, which bypasses all Security Rules. A PEM block (`BEGIN RSA PRIVATE KEY`, `BEGIN EC PRIVATE KEY`, `BEGIN OPENSSH PRIVATE KEY`) is a server, SSH or signing identity. None of these belong anywhere near an app.

**How mobsec detects it.** Regex on `"type": "service_account"` and on the PEM header line. File names from `secret_file_names` (`serviceAccountKey.json`, `firebase-adminsdk*`, `id_rsa`) are reported even when the contents cannot be read.

**Fix.** Delete the key in Google Cloud Console (IAM, Service Accounts, Keys) and create a new one for the server only. For other PEM keys, rotate whatever the key protects. Then remove the file and add its name to `.gitignore`.
- All frameworks: the Firebase Admin SDK and service accounts run on your server or in Cloud Functions, never in the app.

**Retest.** `/mobsec:keys`.

## `aws-access-key`: AWS access key

**Why it matters.** `AKIA` is a long-lived IAM user key; `ASIA` is a temporary one. With the matching secret, the holder has every permission the IAM user has, which in vibe-coded apps is often S3 full access or administrator.

**How mobsec detects it.** Regex on the 20-character id. The secret is usually on the next line and is reported under `generic-api-key-assignment`.

**Fix.** Deactivate the key in IAM and create a new one for the server. Apps should use Amazon Cognito identity pools for scoped temporary credentials, or call your own API, which signs S3 uploads with presigned URLs.

**Retest.** `/mobsec:keys`.

## `twilio`, `sendgrid`, `resend`, `mailgun`: messaging provider keys

**Why it matters.** These keys send SMS and email as you. An attacker can send spam from your domain, burn your credit, and read your OTP messages if the key has read access. A leaked Twilio key next to an OTP flow means the login can be bypassed.

**How mobsec detects it.** Prefix and length regexes. `mailgun` is high in source rather than critical because the `key-` prefix is also used by some unrelated libraries; in a build it is critical.

**Fix.** Revoke the key in the provider console. OTP and email sending moves to your server or to Supabase Auth or Firebase Auth, which do it for you.
- All frameworks: the app calls `POST /auth/send-otp` on your server with a rate limit (see `backend.md`). It never holds the provider key.

**Retest.** `/mobsec:keys`.

## `github-token`, `slack-token`, `expo-access-token`: developer and workspace tokens

**Why it matters.** A GitHub token reads and writes your repos, which may contain more keys. A Slack token reads your workspace. An Expo access token can publish an over-the-air update to every installed copy of your app, which is a full compromise of your users.

**How mobsec detects it.** Prefix regexes. `EXPO_TOKEN` is matched as a variable assignment because the token itself has no fixed prefix.

**Fix.** Revoke at GitHub (Settings, Developer settings), Slack (app settings), or expo.dev (Access tokens). Tokens like these belong in CI secrets, never in the repo or `eas.json`.

**Retest.** `/mobsec:keys`.

## `revenuecat-secret`: RevenueCat secret key

**Why it matters.** RevenueCat has public SDK keys (`appl_`, `goog_`, `test_`, `amzn_`), which belong in the app, and secret API keys (`sk_`), which can grant entitlements to any user and read all subscriber data.

**How mobsec detects it.** `sk_` followed by letters, only in files that also mention `revenuecat` or `purchases`, so it does not double-report Stripe keys.

**Fix.** Rotate the secret key in the RevenueCat dashboard. Use it only in your server for webhook handling and entitlement checks.

**Retest.** `/mobsec:keys`.

## `database-url`: connection string with a password

**Why it matters.** `postgres://user:password@host/db`, `mongodb+srv://`, `mysql://`, `redis://` and `amqp://` URLs with credentials give direct access to your database. An app must never connect to a database directly. Supabase's direct connection string is a common one to leak because the dashboard shows it next to the API URL.

**How mobsec detects it.** Regex on `scheme://user:password@host`.

**Fix.** Change the database password (Supabase: Settings, Database, "Reset database password"). The app talks to your API or to Supabase through the client library with RLS.

**Retest.** `/mobsec:keys`.

## `jwt-secret-assignment`, `generic-api-key-assignment`: secrets assigned in code

**Why it matters.** `JWT_SECRET = "..."` lets anyone forge a login token for any user. `webhook_secret` lets anyone fake a payment webhook. `apiKey = "..."` or `client_secret = "..."` may be public or private; the pattern cannot tell.

**How mobsec detects it.** Variable name plus a quoted value of at least 12 or 16 characters. `generic-api-key-assignment` is reported as "Likely", never "Confirmed", and therefore never critical on its own.

**Fix.** For JWT and webhook secrets: rotate, then move to a server environment variable. For generic keys: decide whether it is public. If it is (a Maps key, a public SDK key), add the finding id to `accepted` in `.mobsec.json` with the reason. If it is private, treat it like any other private key.

**Retest.** `/mobsec:keys`.

## `signing-store-password`: keystore password in build files

**Why it matters.** With your keystore and its password, someone can sign an update that Android installs over your app. If you use Play App Signing, the upload key can be reset, but it still takes a support request. Never commit the `.jks` or `.keystore` file.

**How mobsec detects it.** `storePassword`, `keyPassword`, `MYAPP_UPLOAD_STORE_PASSWORD` or `MYAPP_UPLOAD_KEY_PASSWORD` with a quoted value in `build.gradle(.kts)` or `gradle.properties` inside the repo.

**Fix.**
- Native Android (Kotlin), Flutter, Capacitor: read the values from a gitignored file.
  ```kotlin
  val keystoreProperties = Properties().apply {
      val f = rootProject.file("keystore.properties")
      if (f.exists()) load(f.inputStream())
  }
  signingConfigs {
      create("release") {
          storeFile = keystoreProperties["storeFile"]?.let { file(it) }
          storePassword = keystoreProperties["storePassword"] as String?
          keyAlias = keystoreProperties["keyAlias"] as String?
          keyPassword = keystoreProperties["keyPassword"] as String?
      }
  }
  ```
  Add `keystore.properties`, `*.jks` and `*.keystore` to `.gitignore`.
- React Native / Expo: EAS Build stores credentials for you. For bare projects, put `MYAPP_UPLOAD_*` in `~/.gradle/gradle.properties`, outside the repo.
- iOS: not applicable.

**Retest.** `/mobsec:keys`.

## `firebase-database-url`, `supabase-url`: public project URLs

**Why it matters.** These are not secrets. They are listed so you know mobsec saw them and so `/mobsec:backend` knows which backend to check. The URL plus an open rule set is the real problem.

**How mobsec detects it.** Regex on the host name.

**Fix.** None. Run `/mobsec:backend`.

**Retest.** `/mobsec:backend`.

## Private keys in public places

**Why it matters.** Some variable names are a promise to the build tool that the value may be copied into the app in plain text:

| Prefix or place | Framework | What happens |
|---|---|---|
| `EXPO_PUBLIC_*` | Expo SDK 49 and later | Inlined into the JavaScript bundle at build time |
| `expo.extra` in `app.json` or `app.config.js` | Expo | Written into the app's config and readable via `Constants.expoConfig.extra` and in the bundle |
| `VITE_*` | Capacitor with Vite | Inlined into `dist/` |
| `NEXT_PUBLIC_*` | Next.js | Inlined into client bundles |
| `REACT_APP_*`, `NUXT_PUBLIC_*`, `PUBLIC_*` | CRA, Nuxt, SvelteKit | Same |
| `--dart-define` | Flutter | Compiled into `libapp.so` as a string |
| `buildConfigField` | Android | Compiled into `BuildConfig.java` |

A private key in any of these is critical in source, because the next build publishes it.

**How mobsec detects it.** Any detector hit inside a variable whose name starts with a `public_variable_prefixes` entry, or inside the `extra` block of `app.json` or `app.config.*`.

**Fix.** Replace the key. Keep only public values (publishable keys, project URLs) under these names. Private values live in the server's environment. EAS "secrets" are for build-time use; if you then read them into `EXPO_PUBLIC_*` they are public again.

**Retest.** `/mobsec:keys`.

## Keys still in git history

**Why it matters.** A key you removed last month is still in the commit that added it. `git log -p`, GitHub's search, and every fork and clone can see it. If the repo is public or shared, treat the key as leaked (high). If the repo is private and only you have access, it is medium, because a stranger with your app cannot see your history.

**How mobsec detects it.** With `gitleaks` installed, it runs `gitleaks git` and maps results to its own detector ids. Without it, it reads every blob once with `git rev-list --all --objects`, skips blobs over 1 MB, and stops after 500 MB of text, saying so in the report.

**Why replace before cleaning history.** Rewriting history does not pull the key back from anyone who already fetched it, from GitHub's cache of the old commits, from CI logs, from a teammate's laptop, or from the APK you shipped. Secret-scanning bots index public commits within minutes. So the only action that makes the key harmless is revoking it. After that, cleaning history is housekeeping to avoid noise in future scans.

**Fix.**
1. Replace the key in the provider's dashboard.
2. Remove it from the current code and commit.
3. Optionally rewrite history with `git filter-repo --replace-text <file>` (or the BFG Repo-Cleaner), force-push, and ask every collaborator to re-clone. mobsec never does this for you (rule 13).
4. Add a pre-commit scan to stop the next one: `gitleaks protect --staged` in a pre-commit hook.

**Retest.** `/mobsec:keys`.

## Keys in the built app that are not in source

**Why it matters.** CI can inject a key at build time (`EXPO_PUBLIC_*` from EAS environment variables, `--dart-define` from a script, a Gradle `buildConfigField` from CI secrets). The source looks clean, the app is not.

**How mobsec detects it.** It scans the strings of the unpacked build with the same detectors, and reports any hit that did not appear in source as "baked in by a build step".

**Fix.** Find the variable in `eas.json`, your CI configuration or the build script, and stop passing the private value. Replace the key.

**Retest.** `/mobsec:keys <build file>`.

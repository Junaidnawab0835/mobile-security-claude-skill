# mobsec

A Claude Code plugin that audits a mobile app you built (often with AI help) before you publish it. It finds leaked API keys, debug builds, open databases, logged passwords, and the things app stores reject, and it tells you in plain words what to fix first.

It works on the source code, on the built app file (APK, AAB or IPA), and on a connected Android phone or emulator. Everything runs on your machine in plain Python 3. No key value, file content or app binary is ever sent anywhere.

## Install

Inside Claude Code:

```
/plugin marketplace add Junaidnawab0835/mobsec
/plugin install mobsec@mobsec-marketplace
```

Or from the terminal:

```
claude plugin marketplace add Junaidnawab0835/mobsec
claude plugin install mobsec@mobsec-marketplace
```

To try it from a clone without installing:

```
claude --plugin-dir /path/to/mobsec
```

Requirements: Python 3.9 or newer (macOS and most Linux systems have it). Optional: `adb` for phone checks, `git` for history checks, `gitleaks` for a deeper history scan.

## Use

Open Claude Code in your app's folder and type:

```
/mobsec:audit
```

The first time, it asks ten short questions about the app on one screen (is it yours, what kind of app, which stores, framework, backend, where the release build is, login, payments, repo visibility, test phone). Answers are saved in `.mobsec.json` and never asked again. Then it runs every check it can and prints one report.

Before you upload to a store, run the strict gate on the exact file you will upload:

```
/mobsec:release android/app/build/outputs/bundle/release/app-release.aab
```

`release` says PASS only when every required check ran and found nothing critical or high. If a required check could not run, the result is INCOMPLETE, never PASS.

## Commands

| Command | What it does |
|---|---|
| `/mobsec:audit [build]` | Everything that can run, one report. Start here. |
| `/mobsec:setup [key=value]` | The first-run questions. Re-run to change an answer. |
| `/mobsec:keys [build]` | Private keys and secrets in source, git history and the built app. Tells public-by-design keys from private ones. |
| `/mobsec:reverse <build>` | What a stranger sees when they unpack your app: debug flags, debug signing, readable code, source maps, bundled secrets, paid-content checks done in the app. |
| `/mobsec:logs` | Passwords, tokens, codes, card numbers and personal data in log calls and analytics. With a phone connected, records logs while you use the app. |
| `/mobsec:network [build]` | Plain HTTP, trust of user certificates, WebView bridges, deep links, direct calls to AI providers from the app. |
| `/mobsec:backend` | Supabase tables without row-level security, open Firebase rules, API routes without login, paid status trusted from the app. |
| `/mobsec:device [package]` | With an Android phone or emulator: debuggable, readable private files, backup exposure, exported screens, tokens in storage, screenshot protection, live log leaks. |
| `/mobsec:release <build>` | Strict pre-publish gate: all required checks plus production readiness (privacy policy, account deletion, target SDK, permission strings, crash reporting). |
| `/mobsec:fix [critical\|high\|all\|id]` | Applies fixes from the last report one approved change at a time. Only you can start it. |

Every command re-reads the saved report, so a re-run shows what is new, what was fixed and what is still open.

Each run writes three files to `.mobsec/` in your project: a Markdown report, a JSON report with stable finding ids, and a formatted PDF you can open or share (`latest.pdf` is always the newest). `.mobsec/` is added to your `.gitignore` automatically.

## App-type profiles

Checks and severities change with the kind of app. Choose one or more in setup, or let mobsec guess from the SDKs in your code.

| Profile | Extra attention |
|---|---|
| video, music or paid content | Screenshot and recording protection on the player, signed expiring media URLs, DRM or encrypted downloads |
| payments | Receipt verification on the server, no secret payment keys in the app, root detection, certificate pinning |
| health | Encrypted local storage, no health terms in logs or analytics, screen protection on record screens |
| social or chat | Rate limits, exported components, deep link verification, token storage |
| AI | No provider keys in the app, calls through your own server, spend limits |
| kids | No third-party analytics with identifiers, no ads SDKs, parental gates |

## The rules it follows

1. **Only apps you own.** The first question is whether the app is yours or you have written permission. A "no" stops everything.
2. **Key values never leave the scripts.** When a key is found, the report shows the detector name, the file and line, the length and a 4-character fingerprint. Never the key, never a prefix, never a suffix. Claude sees only that masked output. A local-only command shows you the location when you need it.
3. **Nothing is uploaded.** The scripts make no network calls. Claude reads the masked report text, nothing else.
4. **Found keys are never used.** mobsec never tries a key to see if it works.
5. **Strict results.** PASS means every required check ran and found nothing critical or high. Anything that could not run is listed as NOT TESTED with the reason.
6. **Every finding carries proof, a risk in plain words, a fix, and a retest command.** Findings seen directly are marked Confirmed; findings read from code are marked Likely.
7. **Accepting a finding is explicit and expires.** Accepted findings move to their own section with the reason and the date they come back.
8. **Scanning never changes your code.** Only `/mobsec:fix` edits files, one approved diff at a time, and it never touches `.env` values, keystores, git history, live servers or provider accounts.

## Limits

- Android first. iOS checks cover the IPA (plists, provisioning profile, bundles, encryption state) but there are no live device checks on iOS.
- App Store IPAs are partly encrypted; the binary is reported as NOT TESTED, assets and bundles are still checked.
- Certificate details need `apksigner` or `keytool`; without them signing is reported from the signing block only.
- `adb` checks on a real phone are limited by Android itself: private files of a release build cannot be read on an unrooted phone. mobsec says so instead of pretending.
- Supabase and Firebase rules are checked only if they live in the repo (migrations, `firestore.rules`). Rules kept only in the dashboard are NOT TESTED.
- A clean report is not a guarantee. It means these checks found nothing.

## Test it

```
python3 tests/test_scan.py
```

This builds a deliberately insecure sample app and a clean one (source trees plus synthetic APK, AAB and IPA files with made-up keys), then checks that every planted problem is found, the clean app passes, and no key value appears in any report.

## Licence

MIT. See `LICENSE`.

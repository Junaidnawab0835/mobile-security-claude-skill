# mobsec

Security audit skills for mobile apps, run by your coding agent before you publish. mobsec finds leaked API keys, debug builds, open databases, logged passwords and the things app stores reject, and it tells you in plain words what to fix first. It is built for apps written quickly or with AI help, where nobody has checked the security side yet.

Everything runs on your machine in plain Python 3. No key value, file content or app binary is ever sent anywhere. The agent reads only the masked report.

## Contents

- [When to use it](#when-to-use-it)
- [What it does](#what-it-does)
- [Install](#install)
- [How to use](#how-to-use)
- [Skills](#skills)
- [App-type profiles](#app-type-profiles)
- [Example](#example)
- [The rules it follows](#the-rules-it-follows)
- [Limits](#limits)
- [Tips](#tips)
- [Test it](#test-it)
- [Licence](#licence)

## When to use it

- Before the first public release of an app, or before any release after big changes.
- Before making a repository public.
- When you inherited an app and want to know what is exposed.
- As a weekly check in CI, with the PDF report attached to the build.

## What it does

mobsec looks at three things and gives one report:

| Source | What is checked |
|---|---|
| Source code and git history | API keys and secrets (26 detectors), passwords and personal data in log calls, plain HTTP, certificate checks switched off, old TLS, WebView bridges and URLs, deep links, mutable PendingIntents, broad FileProviders, broken encryption and hardcoded crypto keys, unmasked password fields, keyboard cache, clipboard, external storage, database rules, API routes without login, purchase flags trusted from the app, store readiness (privacy manifest, tracking prompt, known-vulnerable dependencies) |
| The built app (APK, AAB, IPA) | Debug flags, debug signing, readable code, source maps, bundled secrets and config files, Hermes and Flutter build modes, transport security, provisioning profile, native library debug symbols, PIE and stack protection, ARC, v1-only signing, signing key size |
| A connected Android phone | Debuggable flag, readable private files, backup exposure, exported screens and services, tokens in storage, screenshot protection, live log leaks confirmed with canary values |

Each finding carries proof, a risk in plain words, a fix for your framework and a retest command. Findings seen directly are marked Confirmed; findings read from code are marked Likely.

Every finding is tagged with the matching OWASP Mobile Application Security Testing Guide (MASTG) test and Mobile Application Security Weakness (MASWE) ids, and backend findings with the OWASP API Security Top 10 item. Each report states how many of the 294 MASTG tests the run covered, and lists the tests that need a device or a human tester for your app type.

Supported frameworks: Expo, React Native, Flutter, Capacitor, native Android and iOS. Supported backends: Supabase, Firebase, and your own Express or Next.js API.

## Install

In your coding agent's session, from any folder:

```
/plugin marketplace add Junaidnawab0835/mobile-security-claude-skill
/plugin install mobsec@mobsec-marketplace
```

Requirements: Python 3.9 or newer (macOS and most Linux systems have it). Optional: `adb` for phone checks, `git` for history checks, `gitleaks` for a deeper history scan.

To try a clone without installing, start your agent with its `--plugin-dir` option pointing at the cloned folder.

## How to use

### Basic usage

Open your agent in the app's folder and type:

```
/mobsec:audit
```

The first time, it asks ten short questions about the app on one screen: is it yours, what kind of app, which stores, framework, backend, where the release build is, login, payments, repository visibility, test phone. Reply `ok` to accept the detected answers. They are saved in `.mobsec.json` and never asked again. Then every check that can run runs, and you get one report.

### Advanced usage

Before you upload to a store, run the strict gate on the exact file you will upload:

```
/mobsec:release android/app/build/outputs/bundle/release/app-release.aab
```

`release` says PASS only when every required check ran and found nothing critical or high. If a required check could not run, the result is INCOMPLETE, never PASS.

The report also includes a starting table for the Google Play Data safety form and the App Store privacy labels, built from the SDKs in your app.

Every run writes three files to `.mobsec/` in your project: a Markdown report, a JSON report with stable finding ids, and a formatted PDF you can open or share (`latest.pdf` is always the newest). `.mobsec/` is added to your `.gitignore` automatically.

The scanner also runs on its own, for CI:

```
python3 scripts/scan.py --project . --command release --build app-release.aab
```

Exit code 0 is PASS, 1 is FAIL, 2 is INCOMPLETE, 3 is an error.

## Skills

| Skill | What it does |
|---|---|
| `/mobsec:audit [build]` | Everything that can run, one report. Start here. |
| `/mobsec:setup [key=value]` | The first-run questions. Re-run to change an answer. |
| `/mobsec:keys [build]` | Private keys and secrets in source, git history and the built app. Tells public-by-design keys from private ones. |
| `/mobsec:reverse <build>` | What a stranger sees when they unpack your app: debug flags, debug signing, readable code, source maps, bundled secrets, paid-content checks done in the app. |
| `/mobsec:logs` | Passwords, tokens, codes, card numbers and personal data in log calls and analytics. With a phone connected, records logs while you use the app. |
| `/mobsec:network [build]` | Plain HTTP, trust of user certificates, WebView bridges, deep links, direct calls to AI providers from the app. |
| `/mobsec:crypto` | Broken encryption: DES and RC4, ECB mode, keys and IVs written in the code, MD5 on passwords, predictable random tokens. |
| `/mobsec:resilience [build]` | How hard the app is to tamper with: root, debugger, hook and emulator detection, attestation, biometric locks that can be bypassed, native binary hardening and signing key strength. |
| `/mobsec:backend` | Supabase tables without row-level security, open Firebase rules, API routes without login, paid status trusted from the app. |
| `/mobsec:device [package]` | With an Android phone or emulator: debuggable, readable private files, backup exposure, exported screens, tokens in storage, screenshot protection, live log leaks. |
| `/mobsec:release <build>` | Strict pre-publish gate: all required checks plus production readiness (privacy policy, account deletion, target SDK, permission strings, crash reporting). |
| `/mobsec:fix [critical\|high\|all\|id]` | Applies fixes from the last report one approved change at a time. Only you can start it. |

Each skill lives in `skills/<name>/SKILL.md` and follows the same structure: when to use it, what it does, how to use it, the exact steps the agent follows, an example, tips and common use cases. Plain words work too: "is my app safe to publish" starts the audit, "did I leak a key" starts the key check.

## App-type profiles

Checks and severities change with the kind of app. Choose one or more in setup, or let mobsec guess from the SDKs in your code.

| Profile | Extra attention |
|---|---|
| video, music or paid content | Screenshot and recording protection on the player, signed expiring media URLs, DRM or encrypted downloads |
| payments | Receipt verification on the server, no secret payment keys in the app, root detection, certificate pinning on your own API |
| health | Encrypted local storage, no health terms in logs or analytics, screen protection on record screens |
| social or chat | Rate limits, exported components, deep link verification, token storage |
| AI | No provider keys in the app, calls through your own server, spend limits |
| kids | No third-party analytics with identifiers, no ads SDKs, parental gates |

Guides for every check and profile are in `references/`, with the fix for each framework.

## Example

You type `/mobsec:audit` in an Expo project that calls OpenAI from the app.

```
RESULT: FAIL (2 critical, 1 high, 2 medium, 0 low, 1 info)
Command: audit   Framework: expo   App: com.example.sample   Profiles: ai   Owner confirmed: yes

DO THIS FIRST
- Replace the openai key in the provider's dashboard now. Check its usage and billing for the last 30 days and set a spending limit.

CRITICAL  keys.openai:src/api.ts:5b8f
Title:    OpenAI API key
Where:    src/api.ts:12
Proof:    OpenAI API key, 64 characters, fingerprint 5b8f. The key itself is not shown.
Sure?:    Confirmed
Risk:     Anyone with the app can use your account and run up your bill.
Fix:      Replace the key in the OpenAI dashboard, then move the call behind your own server endpoint.
Retest:   /mobsec:keys

CRITICAL  network.ai-direct-call:src/api.ts:a91c
Title:    AI provider called directly from the app
...
```

Then `/mobsec:fix critical` shows two diffs, one at a time, and `/mobsec:release <new build>` confirms the new build is clean.

## The rules it follows

1. **Only apps you own.** The first question is whether the app is yours or you have written permission. A "no" stops everything.
2. **Key values never leave the scripts.** When a key is found, the report shows the detector name, the file and line, the length and a 4-character fingerprint. Never the key, never a prefix, never a suffix. The agent sees only that masked output. A local-only command shows you the location when you need it.
3. **Nothing is uploaded.** The scripts make no network calls. The agent reads the masked report text, nothing else.
4. **Found keys are never used.** mobsec never tries a key to see if it works.
5. **Strict results.** PASS means every required check ran and found nothing critical or high. Anything that could not run is listed as NOT TESTED with the reason.
6. **Every finding carries proof, a risk in plain words, a fix, and a retest command.**
7. **Accepting a finding is explicit and expires.** Accepted findings move to their own section with the reason and the date they come back.
8. **Scanning never changes your code.** Only `/mobsec:fix` edits files, one approved diff at a time, and it never touches `.env` values, keystores, git history, live servers or provider accounts.

## Limits

- Android first. iOS checks cover the IPA (plists, provisioning profile, bundles, encryption state) but there are no live device checks on iOS.
- App Store IPAs are partly encrypted; the binary is reported as NOT TESTED, assets and bundles are still checked.
- Certificate details need `apksigner` or `keytool`; without them signing is reported from the signing block only.
- `adb` checks on a real phone are limited by Android itself: private files of a release build cannot be read on an unrooted phone. mobsec says so instead of pretending.
- Supabase and Firebase rules are checked only if they live in the repository (migrations, `firestore.rules`). Rules kept only in the dashboard are NOT TESTED.
- A clean report is not a guarantee. It means these checks found nothing.

## Tips

- Always scan the exact build you will upload. Most serious findings live in the built app.
- Replace a leaked key in the provider's dashboard before anything else. Removing it from code does not revoke it.
- Pick every app type that applies in setup. Each one adds checks; none removes any.
- Keep the PDF with each release. The next report shows what is new, fixed and still open.

## Test it

```
python3 tests/test_scan.py
```

This builds a deliberately insecure sample app and a clean one (source trees plus synthetic APK, AAB and IPA files with made-up keys), then checks that every planted problem is found, the clean app passes, the PDF is well formed, and no key value appears in any report. Eval cases for the plugin eval runner are in `evals/`.

## Licence

MIT. See `LICENSE`.

OWASP MASTG and MASWE ids and titles in `rules/standards.json` come from the OWASP Mobile Application Security project (github.com/OWASP/mastg, github.com/OWASP/maswe), licensed CC BY-SA 4.0.

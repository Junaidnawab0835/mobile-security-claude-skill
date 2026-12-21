# mobsec

Security audit skills for mobile apps, run by your coding agent before you publish. mobsec finds leaked API keys, debug builds, open databases, logged passwords and the things app stores reject, and it tells you in plain words what to fix first. It is built for apps written quickly or with AI help, where nobody has checked the security side yet.

Everything runs on your machine in plain Python 3. No key value, file content or app binary is ever sent anywhere. The agent reads only the masked report.

## Contents

- [When to use it](#when-to-use-it)
- [What it does](#what-it-does)
- [Install](#install)
- [How to use](#how-to-use)
- [Questions it asks about your app](#questions-it-asks-about-your-app)
- [Skills](#skills)
- [App-type profiles](#app-type-profiles)
- [Example](#example)
- [The rules it follows](#the-rules-it-follows)
- [Limits](#limits)
- [Tips](#tips)
- [Test it](#test-it)
- [Project layout](#project-layout)
- [Licence](#licence)

## When to use it

- Before the first public release of an app, or before any release after big changes.
- Before making a repository public.
- When you inherited an app and want to know what is exposed.
- As a weekly check in CI, with the PDF report attached to the build.

## What it does

mobsec has 12 skills. Each one looks at one area, and `/mobsec:audit` runs them all and gives one report. The checks read three sources:

| Source | What is checked |
|---|---|
| Source code and git history | API keys and secrets (26 detectors), passwords and personal data in log calls, plain HTTP, certificate checks switched off, old TLS, WebView bridges and URLs, deep links, mutable PendingIntents, broad FileProviders, broken encryption and hardcoded crypto keys, predictable random tokens, unmasked password fields, keyboard cache, clipboard, external storage, root, debugger, hook and emulator detection, attestation, biometric locks, database rules, API routes without login, purchase flags trusted from the app, store readiness (privacy manifest, tracking prompt, known-vulnerable dependencies) |
| The built app (APK, AAB, IPA) | Debug flags, debug signing, readable code, source maps, bundled secrets and config files, Hermes and Flutter build modes, transport security, provisioning profile, native library debug symbols, position-independent code and stack protection, ARC, v1-only signing, signing key size |
| A connected Android phone | Debuggable flag, readable private files, backup exposure, exported screens and services, tokens in storage, screenshot protection, live log leaks confirmed with canary values |

Each finding carries proof, a risk in plain words, a fix for your framework and a retest command. Findings seen directly are marked Confirmed; findings read from code are marked Likely.

The checks follow the OWASP Mobile Application Security Testing Guide. Each report counts only the current tests for the platforms your app ships on, says how many ran from your code and build, and lists the ones that need a running app or a human tester. The JSON and PDF reports tag each finding with its OWASP ids.

Supported frameworks: Expo, React Native, Flutter, Capacitor, native Android and iOS. Supported backends: Supabase, Firebase, and your own Express or Next.js API.

## Install

In your coding agent's session, from any folder:

```
/plugin marketplace add Junaidnawab0835/mobile-security-claude-skill
/plugin install mobsec@mobsec-marketplace
```

Requirements: Python 3.9 or newer (macOS and most Linux systems have it). Nothing else is needed. Optional tools add checks when present:

| Tool | Adds |
|---|---|
| `adb` | Phone and emulator checks, live log capture |
| `git` | Keys in git history |
| `gitleaks` | A deeper git history scan |
| `osv-scanner` | Known-vulnerable dependencies from lockfiles and SBOM files, run offline. Download its database once yourself; mobsec never goes online. |

To try a clone without installing, start your agent with its `--plugin-dir` option pointing at the cloned folder.

## How to use

### Basic usage

Open your agent in the app's folder and type:

```
/mobsec:audit
```

The first time, it asks ten short questions about the app as clickable options (see [Questions it asks about your app](#questions-it-asks-about-your-app)). Detected answers are pre-selected as "(Recommended)". They are saved in `.mobsec.json` and never asked again. Then every check that can run runs, and you get one report.

### Advanced usage

Before you upload to a store, run the strict gate on the exact file you will upload:

```
/mobsec:release android/app/build/outputs/bundle/release/app-release.aab
```

`release` says PASS only when every required check ran and found nothing critical or high. If a required check could not run, the result is INCOMPLETE, never PASS.

Every report has the same parts:

- A verdict (PASS, FAIL or INCOMPLETE), counts by severity, and how many of the OWASP tests that apply to your app ran.
- A "do this first" box when anything is critical.
- One card per finding: title, where, proof, how sure, risk, fix and retest command. The JSON and PDF add the OWASP ids.
- Not tested: each check that could not run, with the reason and what would make it run.
- Needs a device or a tester: the tests for your app type that a static scan cannot run.
- Store privacy forms: a starting table for the Google Play Data safety form and the App Store privacy labels, built from the SDKs in your app.
- The checklist for your app type.

Every run writes three files to `.mobsec/` in your project: a Markdown report, a JSON report with stable finding ids, and a formatted PDF you can open or share (`latest.pdf` is always the newest). `.mobsec/` is added to your `.gitignore` automatically.

The scanner also runs on its own, for CI:

```
python3 scripts/scan.py --project . --command release --build app-release.aab
```

Exit code 0 is PASS, 1 is FAIL, 2 is INCOMPLETE, 3 is an error.

## Questions it asks about your app

Before the first scan, `/mobsec:setup` asks ten questions so the checks fit the app. They appear as clickable options on three short screens, with an "Other" box for typing your own answer. mobsec detects what it can first and marks those answers "(Recommended)", so most people only click through. The answers are saved in `.mobsec.json` and every other skill reads them from there.

If your agent has no option tool, the same questions come as one numbered list, and you reply `ok` to accept the suggestions.

| # | Question | Why it is asked |
|---|---|---|
| 1 | Is this your app, or has the owner asked you in writing to test it? | mobsec only tests apps you own or may test. "No" stops every command. There is no guess for this one. |
| 2 | What kind of app is it? Two pick-any questions: video, payments, health; then chat, AI, kids | Adds the checks that matter for that type, for example screenshot blocking for video and biometric locks for payments. |
| 3 | Which stores will you publish on? (Android, iOS) | Decides which build checks the release gate requires. |
| 4 | Which framework? (Expo, React Native, Flutter, Capacitor, native) | Picks how the build is unpacked and which fixes are shown. |
| 5 | Which backend? (Supabase, Firebase, your own API, none) | Turns on the database rules and API route checks. |
| 6 | Where is the release build? | Build checks need the exact file you will upload. Leave empty for source-only checks. |
| 7 | Does the app have login, and a test account for scanning? | The live log test types made-up values into a test account, never a real one. |
| 8 | Does it take payments or subscriptions? Which provider? | Turns on the check that paid status is verified on the server. |
| 9 | Is the git repository public or shared? | A key in git history is high when others can see it, medium when they cannot. |
| 10 | Is a test phone or emulator connected with the release build? | Phone checks run only when one is connected. |

To change one answer later, pass it directly, for example `/mobsec:setup profiles=payments repo_visibility=public`.

## Skills

**Start here**

| Skill | What it does |
|---|---|
| `/mobsec:audit [build]` | Everything that can run, one report. |
| `/mobsec:setup [key=value]` | The first-run questions. Re-run to change an answer. |
| `/mobsec:release <build>` | Strict pre-publish gate: every required check on the file you will upload, plus store readiness (privacy policy, account deletion, target SDK, permission strings, privacy manifest, tracking prompt, crash reporting). |
| `/mobsec:fix [critical\|high\|all\|id]` | Applies fixes from the last report one change at a time. Each change is shown as a diff with Apply, Skip and Stop buttons. Only you can start it. |

**One area at a time**

| Skill | What it does |
|---|---|
| `/mobsec:keys [build]` | Private keys and secrets in source, git history and the built app. Tells public-by-design keys from private ones. |
| `/mobsec:reverse <build>` | What a stranger sees when they unpack your app: debug flags, debug signing, readable code, source maps, bundled secrets, paid-content checks done in the app. |
| `/mobsec:logs` | Passwords, tokens, codes, card numbers and personal data in log calls and analytics. With a phone connected, records logs while you use the app. |
| `/mobsec:network [build]` | Plain HTTP, certificate checks switched off, raw SSL sockets, expired pins, old TLS, weak ATS exceptions, user certificates trusted, WebView bridges, URLs and content access, UIWebView, deep links and URL scheme handlers, PendingIntents, FileProviders, object deserialisation, SQL injection in content providers, direct calls to AI providers. |
| `/mobsec:crypto` | Broken encryption: DES and RC4, ECB mode, keys and IVs written in the code, keys that are too short or used for two purposes, removed crypto providers, MD5 or SHA-1 on passwords, predictable random tokens. Key values are never shown. |
| `/mobsec:resilience [build]` | How hard the app is to tamper with: root, debugger, hook and emulator detection, Play Integrity and App Attest, signature checks, biometric locks that can be bypassed or stay unlocked, StrictMode, native binary hardening, signing key strength and the iOS code signature format. |
| `/mobsec:device [package]` | Static: unmasked password fields, keyboard cache, clipboard, external storage, token storage, screenshot protection, overlay protection, files exposed in the iOS Files app. With an Android phone or emulator: debuggable, readable private files, backup exposure, exported screens, live log leaks. |
| `/mobsec:backend` | Supabase tables without row-level security, open Firebase rules, API routes without login or rate limits, paid status trusted from the app. |

Each skill lives in `skills/<name>/SKILL.md` and follows the same structure: when to use it, what it does, how to use it, the exact steps the agent follows, an example, tips and common use cases. Plain words work too: "is my app safe to publish" starts the audit, "did I leak a key" starts the key check.

## App-type profiles

Checks and severities change with the kind of app. Choose one or more in setup, or let mobsec guess from the SDKs in your code. In-app subscriptions alone (for example RevenueCat) do not make an app a payments app, and ad SDKs alone do not make it a kids app. Missing tamper protections are reported only for the video, payments and health types, because OWASP treats them as defence in depth.

| Profile | Extra attention |
|---|---|
| video, music or paid content | Screenshot and recording protection on the player, signed expiring media URLs, DRM or encrypted downloads, attestation |
| payments, banking, wallet or e-commerce | Receipt verification on the server, no secret payment keys in the app, certificate pinning on your own API, root detection and attestation, biometric locks tied to a key, no PIN fallback for payments, clipboard, secure random codes |
| health | Encrypted local storage, no health terms in logs or analytics, screen protection on record screens, biometric locks tied to a key, attestation, notification content |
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

A crypto finding looks the same, and never shows the key:

```
HIGH      crypto.hardcoded-key:lib/crypto/vault.dart:e7a4
Title:    Encryption key written in the code
Where:    lib/crypto/vault.dart:2
Proof:    Line 2 creates an encryption key from a string in the code. The value is not shown.
Sure?:    Confirmed
Fix:      Generate a random key once (Key.fromSecureRandom(32)) and store it with flutter_secure_storage.
Retest:   /mobsec:crypto
```

## The rules it follows

1. **Only apps you own.** The first question is whether the app is yours or you have written permission. A "no" stops everything.
2. **Key values never leave the scripts.** When a key is found, the report shows the detector name, the file and line, the length and a 4-character fingerprint. Never the key, never a prefix, never a suffix. Encryption keys and IVs written in the code get the same treatment. The agent sees only that masked output. A local-only command shows you the location when you need it.
3. **Nothing is uploaded.** The scripts make no network calls, and `osv-scanner` runs in offline mode. The agent reads the masked report text, nothing else.
4. **Found keys are never used.** mobsec never tries a key to see if it works.
5. **Strict results.** PASS means every required check ran and found nothing critical or high. Anything that could not run is listed as NOT TESTED with the reason.
6. **Every finding carries proof, a risk in plain words, a fix, and a retest command.**
7. **Accepting a finding is explicit and expires.** Accepted findings move to their own section with the reason and the date they come back.
8. **Scanning never changes your code.** Only `/mobsec:fix` edits files, one approved diff at a time, and it never touches `.env` values, keystores, git history, live servers or provider accounts.

## Limits

- Android first. iOS checks cover the IPA (plists, provisioning profile, bundles, encryption state) but there are no live device checks on iOS.
- App Store IPAs are partly encrypted; the binary is reported as NOT TESTED, assets and bundles are still checked.
- Signing scheme, debug certificate and key size are read from the APK, AAB or signing block directly. Certificate expiry and chains are not checked.
- Tamper protections are detected by the libraries and API calls in the source. mobsec does not check how a RASP SDK is configured, and it does not try to bypass anything.
- Native hardening checks read ELF and Mach-O headers and symbol tables. They cannot tell your own native code from a third-party library, so the report lists the libraries by name.
- Dependency vulnerabilities need `osv-scanner` with a database you downloaded. Without it the check is NOT TESTED.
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

This builds a deliberately insecure sample app and a clean one: source trees plus synthetic APK, AAB and IPA files with made-up keys, ELF and Mach-O binaries, and RSA signing certificates. The tests check that:

- every planted problem is found in the source, the APK, the AAB and the IPA;
- the clean app passes the release gate with no crypto, network, device or resilience finding;
- no key value or encryption key appears in any report, Markdown, JSON or PDF;
- the binary, certificate, manifest and `osv-scanner` readers return the right values;
- every finding carries its OWASP ids in the JSON and PDF, and the chat report stays free of them;
- OWASP coverage counts only the tests for the platforms the app ships on.

Eval cases for the plugin eval runner are in `evals/`: one plain-words request per skill, plus one unrelated request that must not start any mobsec skill.

## Project layout

| Folder | What is in it |
|---|---|
| `skills/` | One `SKILL.md` per skill: when to use it, what it does, the steps the agent follows, an example, tips |
| `scripts/` | `scan.py` (the scanner), `adb_check.py` (phone checks) and the `mobsec` package with one module per check |
| `rules/` | Key detectors, log terms, app-type profiles, pattern rules, OWASP mapping and the SDK data table, all JSON |
| `references/` | One guide per check and per app type, with the fix for each framework |
| `tools/` | Generators for `rules/static.json` and `rules/standards.json` |
| `tests/` | Fixture builder, planted problems and the test suite |
| `evals/` | Cases for the plugin eval runner |

To add a pattern rule, edit `tools/gen_static_rules.py`, run it into `rules/static.json`, add the rule's OWASP ids to `tools/gen_standards.py`, and plant an example in `tests/make_fixtures.py`.

## Licence

MIT. See `LICENSE`.

OWASP MASTG and MASWE ids and titles in `rules/standards.json` come from the OWASP Mobile Application Security project (github.com/OWASP/mastg, github.com/OWASP/maswe), licensed CC BY-SA 4.0.

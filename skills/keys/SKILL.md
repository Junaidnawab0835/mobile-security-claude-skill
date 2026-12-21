---
name: keys
description: Finds private API keys and secrets in source code, git history and the built app (APK, AAB, IPA), and tells public-by-design keys from private ones. Use when the user asks "are my API keys exposed", "did I leak a key", "is my OpenAI/Stripe/Supabase key in the app", or "scan for secrets".
argument-hint: "[path-to-apk-aab-or-ipa]"
allowed-tools: Bash("${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *) Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *) Bash(python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *)
disallowed-tools: Edit Write MultiEdit NotebookEdit
---


# mobsec keys

Key check only. Read-only. The scanner matches keys on the user's computer and prints the detector name, the file, the length and a fingerprint. **The key value never appears in the output, so it never leaves the computer.** Flagged lines are not opened to look at the key.

## When to Use This Skill

- When the user suspects a key or secret is in the code, the git history or the built app.
- Before making a repository public.
- After a provider warns about unusual usage or an exposed key.

## What This Skill Does

- Scans source files, `.env` files, config files and the git history with 26 detectors (OpenAI, Anthropic, Google, Stripe, Supabase, AWS, Twilio, SendGrid, GitHub, Slack, RevenueCat, database URLs, private key blocks and more).
- Scans the built app when given: DEX strings, JavaScript and Hermes bundles, Flutter libraries, assets, plists, bundled `.env` and Firebase config files.
- Tells public-by-design keys (Stripe publishable, Supabase publishable or anon, Firebase web config) from private ones, and flags private keys placed in public variables such as `EXPO_PUBLIC_*`.
- Reports each key as detector, location, length and 4-character fingerprint only.

## How to Use

### Basic Usage

```
/mobsec:keys
```

### Advanced Usage

```
/mobsec:keys build/app/outputs/bundle/release/app-release.aab
```

Adds the built app to the scan. A key found in the build is critical whatever the source looks like, because the build is what users download.

## Steps

1. Confirm setup exists (`--detect`, see the setup skill). Ownership must be confirmed.

2. Run:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" --project . --command single --checks keys --build "$0"
```

   Drop `--build "$0"` when no build file was given. Add `--no-history` only if the user asks to skip git history.

3. Show the report as printed. Then explain, in plain words and at most six lines:
   - **Private keys found** (critical): the key must be replaced in the provider's dashboard first, and the call moved behind the user's server. Cleaning git history alone does nothing.
   - **Public-by-design keys** (info): Stripe publishable, Supabase publishable or `anon`, Firebase web config. No action, but a Supabase `anon` key is only safe with RLS on every table (`/mobsec:backend`).
   - **Private key in a public place** (critical): `EXPO_PUBLIC_*`, `VITE_*`, `NEXT_PUBLIC_*` or Expo's `extra` block are copied into the app in plain text.
   - **Keys in git history**: high if the repo is public or shared, medium if private.

4. If a finding is a known false alarm (a documented example key, a test fixture), offer the accept command with a reason and expiry. Never accept a private key finding.

5. If the user asks which key it is, give them the local command and let them run it themselves:

```text
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" --project . --show-local "<finding id>"
```

   It prints the file and line on their screen only. You do not run it and do not read the file.

## Rules

- Never print or infer a key value. Never run a found key against any service.
- Never rotate or replace a key in anyone's account. Say where to do it.
- Do not change files. For fixes the user types `/mobsec:fix`.

## Example

User: "I think I left an API key in my React Native app."

```
CRITICAL  keys.stripe-secret:.env:055f
Title:    Stripe secret or restricted key
Where:    .env:1
Proof:    Stripe secret or restricted key, 36 characters, fingerprint 055f. The key itself is not shown.
Fix:      Roll the key in the Stripe dashboard. Only the publishable key (pk_) belongs in the app.
HIGH      keys.history-stripe-secret:.env (in history, blob 18bf5692)
```

The skill explains that the key must be replaced first, then moved behind the server, and that cleaning git history alone changes nothing.

## Tips

- The fingerprint is enough to tell two keys apart. To see the file and line yourself, run the `--show-local` command the skill gives you; it prints on your screen only.
- A Supabase anon key is public by design but only safe when every table has row-level security. Run `/mobsec:backend` too.
- A key in git history is high when the repository is public or shared, medium when private. Set `repo_visibility` in setup.

## Common Use Cases

- A pre-publish check of a repository that started as a private prototype.
- Confirming that a rotated key is gone from the new build.
- Finding a `.env` file that was bundled into the app by mistake.

## Background reading

When the user asks why a finding matters or how to fix it in their framework, read the matching guide in `${CLAUDE_PLUGIN_ROOT}/references/` (keys.md). Quote the fix for their framework, not every framework.

## At the end

The script also writes a formatted PDF of the same report next to the Markdown and JSON files (`.mobsec/report-<stamp>.pdf`, latest copy at `.mobsec/latest.pdf`). Finish your reply with one line that gives the PDF path, so the user can open or share it. The PDF holds the same masked text: no key values.

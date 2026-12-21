---
name: release
description: Strict pre-publish gate. Runs every required check on the exact build you will upload plus production readiness (privacy policy, account deletion, permissions, target SDK, staging URLs) and returns PASS, FAIL or INCOMPLETE. Use when the user asks "is my app ready to publish", "can I ship this", "pre-release check", "release gate", or "store readiness".
argument-hint: "<path-to-apk-aab-or-ipa>"
allowed-tools: Bash("${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *) Bash(python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *) Bash(python "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" *)
disallowed-tools: Edit Write MultiEdit NotebookEdit
---

# mobsec release

The gate before publishing. Read-only. Same checks as audit, but the required set is enforced: reverse engineering, keys in source and in the build, logs, network, production readiness, and backend when a backend is declared. Device checks are optional and listed as not tested when no phone is attached.

## Steps

1. Confirm setup exists and ownership is confirmed (`--detect`).

2. Insist on a build file. Use `$0`, else `release_build` from `.mobsec.json`, else the first `release_builds` entry from `--detect`. Tell the user it must be the exact file they will upload; a debug build or an old build gives a wrong answer. If there is no build, say how to make one (see the reverse skill) and stop with INCOMPLETE rather than running without it.

3. Run:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/scan.py" --project . --command release --build "$0"
```

   If `.mobsec/device.json` exists from a recent device run, add `--merge-device .mobsec/device.json`.

4. Show the report as printed. The first line is the verdict. Then add at most six lines:
   - **PASS**: say what was not tested and what it would take to cover it. Remind them a pass means no known serious issue, not that the app cannot be hacked.
   - **FAIL**: list the critical and high ids in fix order, then "Run `/mobsec:fix`, rebuild, and run `/mobsec:release <new build>` again."
   - **INCOMPLETE**: name the missing required check and the one command or tool that would make it run.
   - Point at the store items the scanner can only partly check: privacy policy URL in the listing, data safety form or privacy labels matching the SDKs in the app, account deletion.

5. An accepted critical finding still fails release. Say so if it applies.

## Rules

- Read-only. No file changes. Fixes go through `/mobsec:fix`.
- Never soften the verdict. Report the result line exactly as printed.
- Never print or infer a key value.

## Background reading

When the user asks why a finding matters or how to fix it in their framework, read the matching guide in `${CLAUDE_PLUGIN_ROOT}/references/` (production.md and the others). Quote the fix for their framework, not every framework.

## At the end

The script also writes a formatted PDF of the same report next to the Markdown and JSON files (`.mobsec/report-<stamp>.pdf`, latest copy at `.mobsec/latest.pdf`). Finish your reply with one line that gives the PDF path, so the user can open or share it. The PDF holds the same masked text: no key values.

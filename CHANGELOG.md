# Changelog

## 0.1.0 (unreleased)

First version.

- Ten commands: audit, setup, reverse, keys, logs, device, network, backend, release, fix.
- Source checks: keys (26 detectors, git history), logs, network, backend (Supabase SQL, Firebase rules, Express and Next route handlers), production readiness.
- Build checks: APK and AAB (binary and protobuf manifests, DEX strings, signing block, Hermes and plain JS bundles, Flutter, source maps, bundled config), IPA (plists, provisioning profile, Mach-O encryption state, bundles).
- Android device checks over adb: debuggable, backup, exported components, private files, token search, screenshot protection, live logcat.
- App-type profiles: video, payments, health, social, ai, kids.
- Saved reports in Markdown, JSON and PDF (no dependencies) with stable finding ids, diff against the previous run, accepted findings with expiry.
- Key values never appear in reports; only detector, location, length and fingerprint.
- Test fixtures: insecure and clean sample apps with synthetic APK, AAB and IPA files.

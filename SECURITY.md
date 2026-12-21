# Reporting a problem in mobsec

If you find a way that mobsec leaks a key value, sends data off the machine, changes files it should not, or reports PASS when it should not, please report it privately.

- Open a private security advisory on the GitHub repository (Security tab, "Report a vulnerability"), or
- email the address listed on the repository's profile page.

Please include the mobsec version (`.claude-plugin/plugin.json`), the command you ran, and a redacted copy of the report. Do not include real keys.

You should get a first reply within 7 days. Fixed issues are listed in `CHANGELOG.md`.

## What mobsec promises

- The scripts make no network calls.
- Key values, file contents and app binaries are never written to the report or shown to the agent. Reports contain detector names, locations, lengths and 4-character fingerprints only.
- Scans never modify your project. Only `/mobsec:fix` edits files, one approved change at a time.

A report that breaks any of these promises is a security issue, even if no data was actually exposed.

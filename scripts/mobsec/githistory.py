"""Keys in git history. Uses gitleaks when present, otherwise reads every blob once with limits."""
import json
import os
import shutil
import subprocess

from .keys import scan_text_for_keys
from .model import Finding, NotTested, fingerprint
from .strings import looks_binary

MAX_BLOB = 1024 * 1024
MAX_TOTAL = 500 * 1024 * 1024


def scan_history(root, repo_visibility="private", current_paths=None, timeout=600):
    """Return (findings, not_tested, info_dict)."""
    info = {"method": None, "blobs": 0, "bytes": 0, "partial": False}
    if not os.path.isdir(os.path.join(root, ".git")):
        return [], [NotTested("keys-history", "no-git")], info
    if not shutil.which("git"):
        return [], [NotTested("keys-history", "tool-missing", "git is not installed")], info
    sev = {"public": "high", "shared": "high", "private": "medium"}.get(repo_visibility, "medium")
    if shutil.which("gitleaks"):
        try:
            res = subprocess.run(["gitleaks", "git", "--no-banner", "--report-format", "json", "--report-path", "/dev/stdout", "--exit-code", "0", root],
                                 capture_output=True, text=True, timeout=timeout, cwd=root)
            info["method"] = "gitleaks"
            data = json.loads(res.stdout or "[]")
            out = []
            seen = set()
            for item in data:
                secret = item.get("Secret") or item.get("Match") or ""
                fp = fingerprint(secret)
                key = (item.get("RuleID"), fp)
                if key in seen:
                    continue
                seen.add(key)
                path = item.get("File", "")
                commit = (item.get("Commit") or "")[:10]
                out.append(Finding("keys", "history-%s" % (item.get("RuleID") or "secret"), sev, "Key in git history (%s)" % (item.get("RuleID") or "secret"),
                                   "%s @ %s" % (path, commit), "gitleaks found a %s in commit %s, fingerprint %s. The key is not shown." % (item.get("RuleID"), commit, fp),
                                   "Replace the key in the provider's dashboard. Cleaning history alone is not enough. If the repo is public, assume the key is already taken.",
                                   risk="Anyone who can read the repository history has the key.", retest="/mobsec:keys", path=path, fp_source=secret,
                                   meta={"commit": commit, "method": "gitleaks"}))
            return out, [], info
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    # Fallback: every blob once.
    info["method"] = "builtin"
    try:
        rev = subprocess.run(["git", "-C", root, "rev-list", "--all", "--objects"], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return [], [NotTested("keys-history", "tool-missing", "git rev-list failed")], info
    blobs = []
    for line in rev.stdout.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1]:
            blobs.append((parts[0], parts[1]))
    if not blobs:
        return [], [], info
    out = []
    seen = set()
    total = 0
    try:
        proc = subprocess.Popen(["git", "-C", root, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    except OSError:
        return [], [NotTested("keys-history", "tool-missing", "git cat-file failed")], info
    try:
        for sha, path in blobs:
            if total >= MAX_TOTAL:
                info["partial"] = True
                break
            proc.stdin.write((sha + "\n").encode())
            proc.stdin.flush()
            header = proc.stdout.readline().decode("utf-8", "replace").strip()
            parts = header.split()
            if len(parts) != 3:
                continue
            _, otype, size = parts
            size = int(size)
            data = proc.stdout.read(size)
            proc.stdout.read(1)
            if otype != "blob" or size == 0:
                continue
            if size > MAX_BLOB or looks_binary(data[:4096]):
                continue
            info["blobs"] += 1
            total += size
            text = data.decode("utf-8", "replace")
            for f in scan_text_for_keys(text, path, in_build=False):
                if f.meta.get("public") is True:
                    continue
                key = (f.rule, f.fp)
                if key in seen:
                    continue
                seen.add(key)
                if current_paths is not None and path in current_paths:
                    f.meta["also_in_working_tree"] = True
                f.rule = "history-" + f.rule
                f.severity = sev if f.severity in ("critical", "high") else f.severity
                f.title = "Key in git history: " + f.title
                f.where = "%s (in history, blob %s)" % (path, sha[:10])
                f.fix = "Replace the key in the provider's dashboard first. Cleaning history alone is not enough. Then remove it from the current code if it is still there."
                f.risk = "Anyone who can read the repository history has the key." + (" This repo is %s." % repo_visibility)
                f.meta["method"] = "builtin"
                out.append(f)
    finally:
        try:
            proc.stdin.close()
            proc.terminate()
        except OSError:
            pass
    info["bytes"] = total
    return out, ([NotTested("keys-history", "size-limit", "stopped after %d MB of history" % (MAX_TOTAL // (1024 * 1024)))] if info["partial"] else []), info

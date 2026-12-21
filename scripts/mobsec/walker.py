"""Walks a project folder with the plan's skip rules and size limits."""
import fnmatch
import os

from .config import DEFAULT_SKIP_DIRS
from .strings import looks_binary

MAX_TEXT_FILE = 5 * 1024 * 1024       # bigger files are scanned for strings only
MAX_TOTAL_TEXT = 500 * 1024 * 1024    # stop reading text after this many bytes

TEXT_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".kt", ".kts", ".java", ".gradle",
    ".properties", ".xml", ".dart", ".yaml", ".yml", ".swift", ".m", ".h", ".plist", ".env",
    ".toml", ".ini", ".cfg", ".conf", ".sql", ".rules", ".md", ".txt", ".html", ".css", ".sh",
    ".py", ".rb", ".go", ".rs", ".php", ".vue", ".svelte", ".graphql", ".prisma", ".pbxproj",
    ".entitlements", ".strings", ".xcconfig", ".lock", ".pem", ".key", ".crt", ".cer", ".p8", ".xcprivacy",
}


def _gitignore_patterns(root):
    pats = []
    gi = os.path.join(root, ".gitignore")
    if os.path.isfile(gi):
        try:
            with open(gi, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("!"):
                        continue
                    pats.append(line.rstrip("/"))
        except OSError:
            pass
    return pats


def _matches_any(rel, name, patterns):
    for p in patterns:
        p = p.strip("/")
        if not p:
            continue
        if fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p) or rel == p or rel.startswith(p + "/"):
            return True
    return False


class Walker:
    def __init__(self, root, ignore_paths=None, respect_gitignore=True, skip_secret_files_in_gitignore=True):
        self.root = os.path.abspath(root)
        self.skip_dirs = set(DEFAULT_SKIP_DIRS)
        self.ignore_paths = list(ignore_paths or [])
        self.gitignore = _gitignore_patterns(self.root) if respect_gitignore else []
        self.skipped = []          # (relpath, reason)
        self.text_bytes = 0
        self.hit_limit = False

    def rel(self, path):
        return os.path.relpath(path, self.root).replace(os.sep, "/")

    def files(self):
        """Yield (abs_path, rel_path) for files that should be scanned."""
        for dirpath, dirnames, filenames in os.walk(self.root, topdown=True, followlinks=False):
            rel_dir = self.rel(dirpath)
            keep = []
            for d in dirnames:
                rel = d if rel_dir == "." else rel_dir + "/" + d
                full = os.path.join(dirpath, d)
                if os.path.islink(full):
                    self.skipped.append((rel, "symlink"))
                    continue
                if d in self.skip_dirs or rel in self.skip_dirs:
                    self.skipped.append((rel, "default skip"))
                    continue
                if _matches_any(rel, d, self.ignore_paths):
                    self.skipped.append((rel, "ignore_paths"))
                    continue
                if self.gitignore and _matches_any(rel, d, self.gitignore) and d not in (".env",):
                    self.skipped.append((rel, ".gitignore"))
                    continue
                keep.append(d)
            dirnames[:] = keep
            for f in filenames:
                full = os.path.join(dirpath, f)
                rel = f if rel_dir == "." else rel_dir + "/" + f
                if os.path.islink(full):
                    continue
                if _matches_any(rel, f, self.ignore_paths):
                    self.skipped.append((rel, "ignore_paths"))
                    continue
                # .env files are scanned even when gitignored: they are the classic leak.
                if self.gitignore and not f.startswith(".env") and _matches_any(rel, f, self.gitignore):
                    continue
                yield full, rel

    def read_text(self, path):
        """Return (text, mode). mode is 'text', 'strings' or None when skipped."""
        try:
            size = os.path.getsize(path)
        except OSError:
            return None, None
        if size == 0:
            return "", "text"
        if self.text_bytes >= MAX_TOTAL_TEXT:
            self.hit_limit = True
            return None, None
        try:
            with open(path, "rb") as fh:
                head = fh.read(4096)
                if size > MAX_TEXT_FILE or looks_binary(head):
                    return None, "strings"
                rest = fh.read()
        except OSError:
            return None, None
        data = head + rest
        self.text_bytes += len(data)
        return data.decode("utf-8", "replace"), "text"

    def read_bytes(self, path, limit=64 * 1024 * 1024):
        try:
            with open(path, "rb") as fh:
                return fh.read(limit)
        except OSError:
            return b""

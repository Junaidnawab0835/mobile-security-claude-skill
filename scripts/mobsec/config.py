"""Project settings and accepted findings: .mobsec.json at the project root."""
import datetime
import json
import os

CONFIG_NAME = ".mobsec.json"
OUT_DIR = ".mobsec"

DEFAULT_SKIP_DIRS = [
    "node_modules", "Pods", "build", ".gradle", ".dart_tool", "DerivedData", ".git",
    ".idea", ".vscode", ".expo", ".expo-shared", "ios/build", "android/build",
    "android/.gradle", "android/app/build", ".next", "dist", "coverage", "__pycache__",
    ".mobsec", "vendor", "ephemeral", ".packages", ".plugin_symlinks", ".svn", ".hg", "web-build", ".turbo", ".parcel-cache",
]

QUESTIONS = [
    {"key": "owner_confirmed", "type": "bool", "required": True,
     "question": "Is this your app, or has the owner asked you in writing to test it?",
     "why": "mobsec only tests apps you own or are authorised to test. 'No' stops every command."},
    {"key": "profiles", "type": "list", "required": True,
     "question": "What kind of app is it? Pick all that apply.",
     "why": "Chooses extra checks, for example screenshot blocking for video apps.",
     "choices": ["video", "payments", "health", "social", "ai", "kids", "generic"]},
    {"key": "stores", "type": "list", "required": True,
     "question": "Which stores will you publish on?",
     "why": "Decides which build checks are required for a release result.",
     "choices": ["android", "ios"]},
    {"key": "framework", "type": "choice", "required": True,
     "question": "Framework",
     "why": "Chooses the unpacker and the fixes.",
     "choices": ["expo", "react-native", "flutter", "capacitor", "android", "ios", "unknown"]},
    {"key": "backend", "type": "list", "required": True,
     "question": "Backend",
     "why": "Chooses the backend check.",
     "choices": ["supabase", "firebase", "custom-api", "none"]},
    {"key": "release_build", "type": "path", "required": False,
     "question": "Where is the release build? Leave empty for source-only checks.",
     "why": "Build checks need the exact file you will upload."},
    {"key": "has_login", "type": "bool", "required": True,
     "question": "Does the app have login, and do you have a test account for scanning?",
     "why": "The canary test types fake values into a test account."},
    {"key": "payments", "type": "choice", "required": True,
     "question": "Does it take payments or subscriptions? Which provider?",
     "why": "Purchase verification check.",
     "choices": ["none", "stripe", "revenuecat", "play-billing", "storekit", "other"]},
    {"key": "repo_visibility", "type": "choice", "required": True,
     "question": "Is the git repository public or shared with others?",
     "why": "A key in git history is high if others can see the history, medium if not.",
     "choices": ["private", "shared", "public"]},
    {"key": "device_connected", "type": "bool", "required": False,
     "question": "Is a test phone or emulator connected with the release build installed?",
     "why": "Device checks run only with a device."},
]


class ProjectConfig:
    def __init__(self, project_dir):
        self.project_dir = os.path.abspath(project_dir) if project_dir else None
        self.path = os.path.join(self.project_dir, CONFIG_NAME) if self.project_dir else None
        self.data = {}
        self.exists = False
        if self.path and os.path.isfile(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as fh:
                    self.data = json.load(fh) or {}
                self.exists = True
            except (OSError, ValueError):
                self.data = {}

    # --- answers -----------------------------------------------------------
    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        self.data[key] = value

    def setup_complete(self):
        return all(self.data.get(q["key"]) is not None for q in QUESTIONS if q["required"])

    def missing_answers(self):
        return [q for q in QUESTIONS if q["required"] and self.data.get(q["key"]) is None]

    @property
    def owner_confirmed(self):
        return self.data.get("owner_confirmed") is True

    @property
    def profiles(self):
        p = self.data.get("profiles") or []
        return [x for x in p if x and x != "generic"]

    @property
    def ignore_paths(self):
        return list(self.data.get("ignore_paths") or [])

    @property
    def accepted(self):
        return list(self.data.get("accepted") or [])

    def accepted_entry(self, finding_id):
        today = datetime.date.today().isoformat()
        for entry in self.accepted:
            if entry.get("id") == finding_id:
                until = entry.get("until")
                if until and until < today:
                    return None
                return entry
        return None

    def accept(self, finding_id, reason, until=None):
        entries = [e for e in self.accepted if e.get("id") != finding_id]
        entry = {"id": finding_id, "reason": reason, "added": datetime.date.today().isoformat()}
        if until:
            entry["until"] = until
        entries.append(entry)
        self.data["accepted"] = entries

    def save(self):
        if not self.path:
            raise ValueError("no project directory")
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        self.exists = True

    # --- output folder -------------------------------------------------------
    def out_dir(self):
        d = os.path.join(self.project_dir or os.getcwd(), OUT_DIR)
        os.makedirs(d, exist_ok=True)
        self._ensure_gitignore()
        return d

    def _ensure_gitignore(self):
        if not self.project_dir:
            return
        gi = os.path.join(self.project_dir, ".gitignore")
        try:
            existing = ""
            if os.path.isfile(gi):
                with open(gi, "r", encoding="utf-8", errors="replace") as fh:
                    existing = fh.read()
            if OUT_DIR + "/" in existing.splitlines() or OUT_DIR in existing.splitlines():
                return
            if not os.path.isdir(os.path.join(self.project_dir, ".git")):
                return
            with open(gi, "a", encoding="utf-8") as fh:
                if existing and not existing.endswith("\n"):
                    fh.write("\n")
                fh.write("# mobsec reports name your files and accepted risks\n%s/\n" % OUT_DIR)
        except OSError:
            pass

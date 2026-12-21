"""Turns the setup questions into option screens for an agent's multiple-choice question tool.

Each screen holds at most 4 questions and each question 2 to 4 options, with a free-text "Other"
added by the tool. Detected or saved answers come first and are marked "(Recommended)". Every
option carries the value to save, so the agent maps a chosen label straight to a setup value.
"""

REC = " (Recommended)"
MAX_HEADER = 12

_FRAMEWORKS = [
    ("flutter", "Flutter", "Dart app built with Flutter"),
    ("expo", "Expo", "React Native app managed by Expo"),
    ("react-native", "React Native", "React Native without Expo"),
    ("capacitor", "Capacitor", "Web app wrapped with Capacitor or Ionic"),
    ("android", "Native Android", "Kotlin or Java app"),
    ("ios", "Native iOS", "Swift or Objective-C app"),
]
_PAYMENTS = [
    ("none", "None", "No payments or subscriptions"),
    ("revenuecat", "RevenueCat", "Subscriptions through RevenueCat"),
    ("stripe", "Stripe", "Payments through Stripe"),
    ("store", "Store billing", "Google Play Billing or StoreKit directly"),
]
_USUAL_BUILD = {
    "flutter": "build/app/outputs/bundle/release/app-release.aab",
    "android": "app/build/outputs/bundle/release/app-release.aab",
    "ios": "build/ios/ipa/App.ipa",
}
_REPO = [
    ("private", "Private", "Only you can see the repository"),
    ("shared", "Shared with a team", "Private, but other people can see it"),
    ("public", "Public", "Anyone can see it, including its history"),
]


def _mark(options, recommended_values):
    """Put recommended options first and mark them."""
    rec = [o for o in options if o["value"] in recommended_values]
    rest = [o for o in options if o["value"] not in recommended_values]
    for o in rec:
        o["label"] += REC
    return rec + rest


def _opt(value, label, description):
    return {"value": value, "label": label, "description": description}


def build_ask(det, answers):
    """det: output of detect_all. answers: saved answers from .mobsec.json (may be empty)."""
    def pick(key, guess):
        cur = answers.get(key)
        return cur if cur not in (None, "", []) else guess

    stores = pick("stores", det.get("stores_guess") or [])
    framework = pick("framework", det.get("framework") or "unknown")
    backend = pick("backend", det.get("backend") or [])
    profiles = pick("profiles", det.get("profiles_guess") or [])
    payments = pick("payments", det.get("payments_guess") or "none")
    if payments in ("play-billing", "storekit"):
        payments = "store"
    login = pick("has_login", det.get("has_login_guess"))
    repo = pick("repo_visibility", det.get("repo_visibility_guess") or "private")
    device = pick("device_connected", any(s == "device" for _, s in det.get("devices") or []))
    builds = det.get("release_builds") or []
    saved_build = answers.get("release_build")
    if saved_build and saved_build not in builds:
        builds = [saved_build] + builds

    q_owner = {"key": "owner_confirmed", "header": "Ownership", "multiSelect": False,
               "question": "Is this your app, or has its owner asked you in writing to test it?",
               "options": [_opt(True, "Yes, I may test it", "I own the app or have written permission"),
                           _opt(False, "No", "mobsec stops here and saves nothing")]}

    q_stores = {"key": "stores", "header": "Stores", "multiSelect": True,
                "question": "Which stores will you publish on?",
                "options": _mark([_opt("android", "Google Play", "Android release"), _opt("ios", "App Store", "iOS release")], set(stores))}

    fw = list(_FRAMEWORKS)
    if framework in [f[0] for f in fw]:
        fw.sort(key=lambda f: f[0] != framework)
    fw_opts = [_opt(v, l, d) for v, l, d in fw[:4]]
    q_framework = {"key": "framework", "header": "Framework", "multiSelect": False,
                   "question": "Which framework is the app built with?",
                   "options": _mark(fw_opts, {framework})}

    q_backend = {"key": "backend", "header": "Backend", "multiSelect": True,
                 "question": "Which backend does the app use?",
                 "options": _mark([_opt("supabase", "Supabase", "Database rules checked from migrations"),
                                   _opt("firebase", "Firebase", "Firestore, Realtime Database and Storage rules"),
                                   _opt("custom-api", "Own API", "Your own server code in this repository"),
                                   _opt("none", "None", "No backend, or not in this repository")], set(backend))}

    q_type1 = {"key": "profiles", "header": "App type", "multiSelect": True,
               "question": "Does the app handle any of these? Pick all that apply.",
               "options": _mark([_opt("video", "Video or paid content", "Adds screenshot blocking and media URL checks"),
                                 _opt("payments", "Payments or shopping", "Banking, wallet or checkout; not just subscriptions"),
                                 _opt("health", "Health or fitness", "Medical, fitness or health records"),
                                 _opt("generic", "None of these", "No extra checks from this list")], set(profiles) or {"generic"})}
    q_type2 = {"key": "profiles", "header": "App type 2", "multiSelect": True,
               "question": "And any of these? Pick all that apply.",
               "options": _mark([_opt("social", "Chat or social", "Messages, profiles, matching"),
                                 _opt("ai", "AI features", "Calls an AI model"),
                                 _opt("kids", "For children", "Kids or education audience"),
                                 _opt("generic", "None of these", "No extra checks from this list")], set(profiles) or {"generic"})}

    q_payments = {"key": "payments", "header": "Payments", "multiSelect": False,
                  "question": "Does the app take payments or subscriptions?",
                  "options": _mark([_opt(v, l, d) for v, l, d in _PAYMENTS], {payments})}

    login_opts = [_opt(True, "Yes, with a test account", "Needed for the live log test"),
                  _opt(True, "Yes, no test account", "Live log test will be skipped"),
                  _opt(False, "No login", "The app has no accounts")]
    if login is True:
        login_opts[0]["label"] += REC
    elif login is False:
        login_opts = [login_opts[2], login_opts[0], login_opts[1]]
        login_opts[0]["label"] += REC
    q_login = {"key": "has_login", "header": "Login", "multiSelect": False,
               "question": "Does the app have login?", "options": login_opts}

    build_opts = [_opt(b, b if len(b) <= 60 else "..." + b[-57:], "Release build found in the project") for b in builds[:2]]
    build_opts = _mark(build_opts, set(builds[:1]))
    no_build = _opt("", "No build yet", "Source checks only; build checks are listed as not tested")
    if build_opts:
        build_opts.append(no_build)
    else:
        no_build["label"] += REC
        usual = _USUAL_BUILD.get(framework, "android/app/build/outputs/bundle/release/app-release.aab")
        build_opts = [no_build, _opt(usual, usual, "Where %s puts the release build. Build it before running the release gate." % framework)]
    q_build = {"key": "release_build", "header": "Build", "multiSelect": False,
               "question": "Which file will you upload to the store? Choose Other to type a path.",
               "options": build_opts}

    q_repo = {"key": "repo_visibility", "header": "Repository", "multiSelect": False,
              "question": "Who can see the git repository?",
              "options": _mark([_opt(v, l, d) for v, l, d in _REPO], {repo})}

    q_device = {"key": "device_connected", "header": "Test phone", "multiSelect": False,
                "question": "Is a test phone or emulator connected with the release build installed?",
                "options": _mark([_opt(True, "Yes, connected", "Runs the phone checks"),
                                  _opt(False, "No", "Phone checks are listed as not tested")], {bool(device)})}

    screens = [[q_owner, q_stores, q_framework, q_backend],
               [q_type1, q_type2, q_payments, q_login],
               [q_build, q_repo, q_device]]
    return screens


def answers_to_setup(screens, chosen):
    """chosen: {question text: [labels]} as returned by the tool. Returns {key: value} ready for --setup."""
    out = {}
    profiles = []
    for screen in screens:
        for q in screen:
            labels = chosen.get(q["question"])
            if labels is None:
                continue
            if isinstance(labels, str):
                labels = [x.strip() for x in labels.split(",")] if q["multiSelect"] else [labels]
            values = []
            for lab in labels:
                match = next((o["value"] for o in q["options"] if o["label"] == lab or o["label"].replace(REC, "") == lab), None)
                values.append(match if match is not None or lab in ("", None) else lab)
            if q["key"] == "profiles":
                profiles += [v for v in values if v != "generic"]
            elif q["multiSelect"]:
                out[q["key"]] = [v for v in values if v]
            else:
                out[q["key"]] = values[0] if values else None
    if any(q["key"] == "profiles" for s in screens for q in s if q["question"] in chosen):
        out["profiles"] = sorted(set(profiles)) or ["generic"]
    if out.get("payments") == "store":
        out["payments"] = "storekit" if out.get("stores") == ["ios"] else "play-billing"
    return out

"""Project-wide platform checks from OWASP MASTG that need to see the whole app, not one line:
the Google Play Services security provider (MASTG-TEST-0295), overlay protection on sensitive
screens (MASTG-TEST-0340), and iOS files exposed through the Files app (MASTG-TEST-0303).
"""
import re

from .model import Finding

_PROVIDER_UPDATE = re.compile(r"ProviderInstaller\.installIfNeeded(?:Async)?\b")
_OVERLAY = re.compile(r"filterTouchesWhenObscured|setFilterTouchesWhenObscured|onFilterTouchEventForSecurity|FLAG_WINDOW_IS_OBSCURED|FLAG_WINDOW_IS_PARTIALLY_OBSCURED|setHideOverlayWindows|HIDE_OVERLAY_WINDOWS")
_DOCS_WRITE = re.compile(r"documentDirectory|URL\.documentsDirectory|NSDocumentDirectory|getApplicationDocumentsDirectory|RNFS\.DocumentDirectoryPath|FileSystem\.documentDirectory|Directory\.Documents")
_PLIST_SHARING = re.compile(r"<key>(UIFileSharingEnabled|LSSupportsOpeningDocumentsInPlace)</key>\s*<true\s*/>")
_SENSITIVE_WORDS = re.compile(r"(?i)token|password|secret|session|backup|export|account|record|health|card|wallet|\.sqlite|\.db\b|\.realm")
APPLIES_TO = ("payments", "health")


class PlatformState(object):
    def __init__(self):
        self.provider_update = False
        self.overlay = False
        self.android_code = False
        self.docs_writes = []      # (rel, line)
        self.sharing_flags = {}    # flag -> rel

    def observe(self, text, rel, ext, base):
        if ext in (".kt", ".java"):
            self.android_code = True
        if not self.provider_update and _PROVIDER_UPDATE.search(text):
            self.provider_update = True
        if not self.overlay and _OVERLAY.search(text):
            self.overlay = True
        if base == "Info.plist" or ext == ".plist":
            for m in _PLIST_SHARING.finditer(text):
                self.sharing_flags.setdefault(m.group(1), rel)
        elif len(self.docs_writes) < 5:
            for m in _DOCS_WRITE.finditer(text):
                window = text[max(0, m.start() - 300): m.end() + 300]
                if _SENSITIVE_WORDS.search(window):
                    self.docs_writes.append((rel, text.count("\n", 0, m.start()) + 1))
                    break

    def finish(self, profiles, stores, framework):
        out = []
        android = "android" in (stores or []) or framework == "android"
        ios = "ios" in (stores or []) or framework == "ios"
        sensitive = [p for p in profiles or [] if p in APPLIES_TO]
        if android and sensitive and not self.provider_update:
            out.append(Finding("network", "security-provider-not-updated", "low", "Google Play Services security provider is not updated", "project",
                               "No ProviderInstaller.installIfNeeded or installIfNeededAsync call was found. Reported because the app type is %s." % ", ".join(sensitive),
                               "Call ProviderInstaller.installIfNeededAsync(context, listener) when the app starts, before any network call, and handle the failure (for example by warning the user).",
                               sure="likely", risk="Phones with an outdated TLS library stay exposed to known TLS bugs while the app talks to your server.",
                               retest="/mobsec:network", path="project", fp_source="gmsprovider"))
        if android and sensitive and not self.overlay:
            out.append(Finding("device", "overlay-protection-missing", "low", "Sensitive screens are not protected from overlays", "project",
                               "No filterTouchesWhenObscured, onFilterTouchEventForSecurity or setHideOverlayWindows was found. Reported because the app type is %s." % ", ".join(sensitive),
                               "Set android:filterTouchesWhenObscured=\"true\" on buttons that confirm payments or permissions, or call window.setHideOverlayWindows(true) on those screens (Android 12+).",
                               sure="likely", risk="A malicious app can draw over your screen and trick the user into tapping something else (tapjacking).",
                               retest="/mobsec:device", path="project", fp_source="overlay"))
        if ios and self.sharing_flags and self.docs_writes:
            rel, line = self.docs_writes[0]
            flags = ", ".join(sorted(self.sharing_flags))
            out.append(Finding("device", "ios-documents-shared", "medium", "Files in Documents are visible in the Files app", "%s:%d" % (rel, line),
                               "Info.plist sets %s, and line %d writes what looks like account or app data to the Documents folder." % (flags, line),
                               "Store private data in Library/Application Support instead of Documents, or encrypt it with a Keychain key. Keep Documents for files the user is meant to see.",
                               sure="likely", risk="With file sharing on, anyone with the unlocked phone or a USB cable can copy those files.",
                               retest="/mobsec:device", path=rel, line=line, fp_source="iosdocs|%s" % rel))
        return out

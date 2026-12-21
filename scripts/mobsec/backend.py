"""Backend checks from code in the repo: Supabase RLS, Firebase rules, API route auth, rate limits, purchases."""
import os
import re

from .model import Finding

RETEST = "/mobsec:backend"

# --- Supabase SQL ---------------------------------------------------------------
_CREATE_TABLE = re.compile(r"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?((?:\"?[a-z_][a-z0-9_]*\"?\.)?\"?[a-z_][a-z0-9_]*\"?)")
_ENABLE_RLS = re.compile(r"(?is)alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?((?:\"?[a-z_][a-z0-9_]*\"?\.)?\"?[a-z_][a-z0-9_]*\"?)\s+enable\s+row\s+level\s+security")
_DISABLE_RLS = re.compile(r"(?is)alter\s+table\s+(?:only\s+)?((?:\"?[a-z_][a-z0-9_]*\"?\.)?\"?[a-z_][a-z0-9_]*\"?)\s+disable\s+row\s+level\s+security")
_POLICY = re.compile(r"(?is)create\s+policy\s+(\"[^\"]+\"|[a-z_][a-z0-9_]*)\s+on\s+((?:\"?[a-z_][a-z0-9_]*\"?\.)?\"?[a-z_][a-z0-9_]*\"?)(.*?);")
_TRUE_CLAUSE = re.compile(r"(?is)(?:using|with\s+check)\s*\(\s*true\s*\)")
_AUTH_UID = re.compile(r"(?i)auth\.uid\(\)|auth\.jwt\(\)|auth\.role\(\)")
_GRANT_ANON = re.compile(r"(?is)grant\s+(?:all|insert|update|delete)[^;]*\s+to\s+anon\b")

# --- Firebase rules ---------------------------------------------------------------
_FB_OPEN = re.compile(r"allow\s+(read|write|read\s*,\s*write|get|list|create|update|delete)[^;]*?:\s*if\s+true\s*;")
_FB_OPEN_WRITE_ANY = re.compile(r"allow\s+(?:write|read\s*,\s*write)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;")
_RTDB_OPEN = re.compile(r"\"\.(read|write)\"\s*:\s*(?:true|\"true\")")
_RTDB_AUTH_ONLY = re.compile(r"\"\.write\"\s*:\s*\"auth\s*!=\s*null\"")

# --- API routes ---------------------------------------------------------------
_EXPRESS_ROUTE = re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]\s*,(.*?)\)\s*;?", re.S)
_NEXT_HANDLER = re.compile(r"export\s+(?:default\s+)?(?:async\s+)?function\s+(?:handler|GET|POST|PUT|PATCH|DELETE)\b")
_AUTH_WORDS = re.compile(r"(?i)\b(?:auth|authenticate|requireAuth|isAuthenticated|verifyToken|verifyIdToken|getUser|getSession|session|jwt\.verify|passport|clerk|withAuth|protect|requireUser|supabase\.auth|currentUser|Authorization|bearer)\b")
_OWNER_WORDS = re.compile(r"(?i)\b(?:user_id|userId|owner_id|ownerId|uid|auth\.uid|req\.user|user\.id|session\.user)\b")
_ID_FROM_CLIENT = re.compile(r"(?i)(?:req\.(?:params|query|body)\.(?:id|userId|user_id|orderId|order_id|accountId)|params\.(?:id|userId)|searchParams\.get\(['\"](?:id|userId)['\"]\))")
_RATE_LIMIT = re.compile(r"(?i)rate[-_]?limit|express-rate-limit|@upstash/ratelimit|rateLimiter|throttle|slowDown|Bottleneck")
_AUTH_ROUTE = re.compile(r"(?i)/(?:login|signin|sign-in|otp|verify|register|signup|sign-up|reset|forgot|chat|completion|generate|ai)\b")
_PURCHASE_CLIENT_TRUST = re.compile(r"(?i)(?:isPremium|is_premium|isPro|subscribed|hasPaid|premium)\s*[:=]\s*(?:true|req\.body\.\w+|body\.\w+)|\.update\(\s*\{\s*(?:is_premium|isPremium|plan|tier)\s*:")
_PURCHASE_VERIFY = re.compile(r"(?i)androidpublisher|purchases\.(?:products|subscriptions)|verifyReceipt|appstoreconnect|storekit|App Store Server|revenuecat.*webhook|stripe\.webhooks\.constructEvent|constructEvent|verifyPurchase|googleapis\.com/androidpublisher")

SQL_EXT = {".sql"}
RULES_EXT = {".rules"}
SERVER_EXT = {".js", ".ts", ".mjs", ".cjs", ".tsx", ".py", ".go", ".rb", ".php", ".kt", ".java"}
SERVER_HINTS = ("/api/", "/server/", "/backend/", "/functions/", "supabase/functions", "/pages/api/", "/app/api/", "/routes/", "/controllers/", "netlify/functions", "/workers/")


def is_server_file(rel_path, ext):
    p = "/" + rel_path.lower()
    return ext in SERVER_EXT and any(h in p for h in SERVER_HINTS)


class BackendState:
    """Accumulates cross-file facts (tables, RLS, policies) during the walk."""

    def __init__(self):
        self.tables = {}        # name -> (rel_path, line)
        self.rls_enabled = set()
        self.rls_disabled = set()
        self.policies = {}      # table -> count
        self.saw_sql = False
        self.saw_firebase_rules = False
        self.saw_api = False
        self.rate_limit_seen = False
        self.auth_routes = []   # (rel_path, line, path)
        self.purchase_verify_seen = False
        self.purchase_client_trust = []
        self.findings = []

    def finish(self, backends):
        out = list(self.findings)
        if self.saw_sql:
            for table, (rel, line) in self.tables.items():
                short = table.split(".")[-1].strip('"')
                if short in ("schema_migrations", "migrations") or table in self.rls_enabled or short in {t.split(".")[-1].strip('"') for t in self.rls_enabled}:
                    continue
                out.append(Finding("backend", "rls-missing", "critical", "Table %s has no row-level security" % short, "%s:%d" % (rel, line),
                                   "create table found, but no `alter table %s enable row level security` anywhere in the repo." % short,
                                   "Add `alter table %s enable row level security;` and policies that use auth.uid(). Without RLS the anon key can read and write every row." % short,
                                   sure="likely", risk="Any user, or anyone with the publishable key, can read and change every row in this table.",
                                   retest=RETEST, path=rel, line=line, fp_source="rls|%s" % table))
            for table in self.rls_enabled:
                short = table.split(".")[-1].strip('"')
                if self.policies.get(short, 0) == 0 and table in self.tables:
                    rel, line = self.tables[table]
                    out.append(Finding("backend", "rls-no-policy", "info", "Table %s has RLS on but no policy in the repo" % short, "%s:%d" % (rel, line),
                                       "RLS is enabled and no policy was found. Nothing can read the table through the API, which may be intended.",
                                       "If the app needs to read it, add a policy scoped to auth.uid(). If policies live only in the dashboard, export them as a migration.",
                                       sure="likely", risk="None if intended.", retest=RETEST, path=rel, line=line, fp_source="nopolicy|%s" % table))
        if self.saw_api:
            if self.auth_routes and not self.rate_limit_seen:
                rel, line, path = self.auth_routes[0]
                out.append(Finding("backend", "rate-limit-missing", "high", "No rate limit on login, OTP or AI routes", "%s:%d" % (rel, line),
                                   "%d sensitive route(s) such as %s, and no rate-limit middleware anywhere in the server code." % (len(self.auth_routes), path),
                                   "Add express-rate-limit, @upstash/ratelimit, or your platform's limiter to login, OTP, sign-up and paid AI routes.",
                                   sure="likely", risk="Password guessing, OTP brute force and AI bill run-up are all unlimited.",
                                   retest=RETEST, path=rel, line=line, fp_source="ratelimit"))
            for rel, line in self.purchase_client_trust:
                if self.purchase_verify_seen:
                    continue
                out.append(Finding("backend", "purchase-client-trusted", "critical", "Premium status set from what the app sends", "%s:%d" % (rel, line),
                                   "A premium or paid flag is written from request data, and no receipt or webhook verification was found in the repo.",
                                   "Verify the purchase on the server with the Google Play Developer API, the App Store Server API, RevenueCat, or a signature-checked Stripe webhook, and set the flag only there.",
                                   sure="likely", risk="Anyone can call this route and give themselves paid features for free.",
                                   retest=RETEST, path=rel, line=line, fp_source="purchasetrust|%s|%d" % (rel, line)))
        return out


def scan_sql(text, rel_path, state):
    state.saw_sql = True
    for m in _CREATE_TABLE.finditer(text):
        name = m.group(1).lower()
        if name.startswith(("auth.", "storage.", "extensions.", "pg_", "supabase_")):
            continue
        state.tables.setdefault(name, (rel_path, text.count("\n", 0, m.start()) + 1))
    for m in _ENABLE_RLS.finditer(text):
        state.rls_enabled.add(m.group(1).lower())
    for m in _DISABLE_RLS.finditer(text):
        name = m.group(1).lower()
        state.rls_disabled.add(name)
        line = text.count("\n", 0, m.start()) + 1
        state.findings.append(Finding("backend", "rls-disabled", "critical", "RLS disabled on %s" % name.split(".")[-1], "%s:%d" % (rel_path, line),
                                      "alter table ... disable row level security.", "Re-enable RLS and fix the policy instead.",
                                      risk="Every row is readable and writable through the API.", retest=RETEST, path=rel_path, line=line, fp_source="rlsoff|%s" % name))
    for m in _POLICY.finditer(text):
        table = m.group(2).lower().split(".")[-1].strip('"')
        state.policies[table] = state.policies.get(table, 0) + 1
        body = m.group(3)
        line = text.count("\n", 0, m.start()) + 1
        if _TRUE_CLAUSE.search(body) and not _AUTH_UID.search(body):
            is_write = re.search(r"(?i)for\s+(?:insert|update|delete|all)", body) is not None
            sev = "critical" if is_write else "high"
            state.findings.append(Finding("backend", "rls-policy-true", sev, "Policy on %s allows everyone" % table, "%s:%d" % (rel_path, line),
                                          "Policy %s uses `true` with no auth.uid() check%s." % (m.group(1), " and covers writes" if is_write else ""),
                                          "Scope the policy: `using (auth.uid() = user_id)` and `with check (auth.uid() = user_id)`.",
                                          risk="Any user can %s every row in this table." % ("change or delete" if is_write else "read"),
                                          retest=RETEST, path=rel_path, line=line, fp_source="policytrue|%s|%s" % (table, m.group(1))))
    for m in _GRANT_ANON.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        state.findings.append(Finding("backend", "grant-anon-write", "high", "Write privileges granted to anon role", "%s:%d" % (rel_path, line),
                                      "grant ... to anon includes insert, update or delete.", "Grant writes to authenticated only, and rely on RLS policies.",
                                      sure="likely", risk="Unauthenticated requests can write to the table if RLS allows it.", retest=RETEST, path=rel_path, line=line, fp_source="grantanon|%d" % line))


def scan_firebase_rules(text, rel_path, state):
    state.saw_firebase_rules = True
    base = os.path.basename(rel_path)
    product = "Storage" if "storage" in base.lower() else "Firestore"
    for m in _FB_OPEN.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        what = m.group(1)
        sev = "critical" if "write" in what or what in ("create", "update", "delete") else "high"
        state.findings.append(Finding("backend", "firebase-open", sev, "%s rule allows %s to everyone" % (product, what), "%s:%d" % (rel_path, line),
                                      "allow %s: if true;" % what, "Scope the rule to the signed-in owner: `allow %s: if request.auth != null && request.auth.uid == resource.data.ownerId;`" % what,
                                      risk="Anyone on the internet can %s this data with your public config." % ("change" if sev == "critical" else "read"),
                                      retest=RETEST, path=rel_path, line=line, fp_source="fbopen|%s|%d" % (what, line)))
    for m in _FB_OPEN_WRITE_ANY.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        state.findings.append(Finding("backend", "firebase-any-user", "high", "%s rule lets any signed-in user write" % product, "%s:%d" % (rel_path, line),
                                      "allow write: if request.auth != null; with no ownership check.",
                                      "Add an ownership check: `request.auth.uid == resource.data.ownerId` (or request.resource.data.ownerId on create).",
                                      risk="Any user with an account can change other users' data.", retest=RETEST, path=rel_path, line=line, fp_source="fbany|%d" % line))


def scan_rtdb_rules(text, rel_path, state):
    state.saw_firebase_rules = True
    for m in _RTDB_OPEN.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        what = m.group(1)
        state.findings.append(Finding("backend", "firebase-open", "critical" if what == "write" else "high", "Realtime Database allows %s to everyone" % what, "%s:%d" % (rel_path, line),
                                      "\".%s\": true" % what, "Scope it: `\".%s\": \"auth != null && auth.uid == $uid\"`." % what,
                                      risk="Anyone on the internet can %s this data." % ("change" if what == "write" else "read"),
                                      retest=RETEST, path=rel_path, line=line, fp_source="rtdb|%s|%d" % (what, line)))


def scan_server_code(text, rel_path, state):
    state.saw_api = True
    if _RATE_LIMIT.search(text):
        state.rate_limit_seen = True
    if _PURCHASE_VERIFY.search(text):
        state.purchase_verify_seen = True
    for m in _PURCHASE_CLIENT_TRUST.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        state.purchase_client_trust.append((rel_path, line))
        break
    file_has_auth = bool(_AUTH_WORDS.search(text))
    for m in _EXPRESS_ROUTE.finditer(text):
        method, path, handler = m.group(1), m.group(2), m.group(3)
        line = text.count("\n", 0, m.start()) + 1
        if _AUTH_ROUTE.search(path):
            state.auth_routes.append((rel_path, line, path))
        if re.search(r"(?i)/(?:health|ping|status|public|webhook|login|signin|register|signup|auth|oauth|callback)\b", path):
            continue
        if not _AUTH_WORDS.search(handler) and not (file_has_auth and re.search(r"(?i)app\.use\([^)]*(?:auth|protect|requireAuth)", text)):
            state.findings.append(Finding("backend", "route-no-auth", "high", "%s %s has no login check" % (method.upper(), path), "%s:%d" % (rel_path, line),
                                          "No auth middleware or token check found in this route or as app.use() in the same file.",
                                          "Add an auth middleware that verifies the user's token before the handler runs, or document why this route is public.",
                                          sure="likely", risk="Anyone can call this route without an account.",
                                          retest=RETEST, path=rel_path, line=line, fp_source="noauth|%s|%s" % (method, path)))
        elif _ID_FROM_CLIENT.search(handler) and not _OWNER_WORDS.search(handler):
            state.findings.append(Finding("backend", "ownership-missing", "high", "%s %s uses a client id without an owner check" % (method.upper(), path), "%s:%d" % (rel_path, line),
                                          "The handler reads an id from params, query or body and never compares it with the logged-in user.",
                                          "Filter by the logged-in user: `where id = :id and user_id = :currentUser`, or check ownership before returning the row.",
                                          sure="likely", risk="A logged-in user can read or change other users' records by changing the id.",
                                          retest=RETEST, path=rel_path, line=line, fp_source="owner|%s|%s" % (method, path)))
    if _NEXT_HANDLER.search(text) and not file_has_auth and not re.search(r"(?i)webhook|health|public|og-image|sitemap|robots", rel_path):
        line = text.count("\n", 0, _NEXT_HANDLER.search(text).start()) + 1
        if _AUTH_ROUTE.search(rel_path):
            state.auth_routes.append((rel_path, line, rel_path))
        else:
            state.findings.append(Finding("backend", "route-no-auth", "high", "API route file has no login check", "%s:%d" % (rel_path, line),
                                          "A route handler is exported and the file never checks a session or token.",
                                          "Verify the user's session or token at the top of the handler and return 401 when missing.",
                                          sure="likely", risk="Anyone can call this route without an account.",
                                          retest=RETEST, path=rel_path, line=line, fp_source="noauth|%s" % rel_path))

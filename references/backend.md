# Backend: can one user read or change another user's data?

**What this check finds.** `/mobsec:backend` reads the database rules and API code in your repo: Supabase migrations and policies, Firestore, Realtime Database and Storage rules, Express and Next.js routes, Supabase Edge Functions and Firebase Functions. It reports tables without row-level security or with policies that let everyone in, Firebase rules that allow open reading or writing, API routes without a login check, routes that take an id from the client and never check who owns the row, missing rate limits on login, OTP, sign-up and paid AI requests, purchases trusted from the app instead of verified on the server, and AI calls made from the app. It never connects to your live database (rule 15). If your rules live only in a dashboard, export them into the repo first (`supabase db pull`, or copy `firestore.rules`); otherwise the check is marked not tested. Most backend findings are "Likely" rather than "Confirmed", because the code suggests the problem but the plugin did not see it happen. To confirm, you can type `yes, test live` with two test accounts you created.

## The rule behind every finding here

The app is in the attacker's hands (`reverse-engineering.md`). Anything the app sends can be changed: the user id, the price, the `isPremium` flag, the row id. So the server must take the user's identity from the verified login token, never from the request body, and must check that identity against the row before every read and write.

## Supabase tables without RLS, or with open policies

**Why it matters.** The app talks to Supabase with the publishable or `anon` key, which anyone can take out of the app (`keys.md`). That is by design. The only thing between a stranger with that key and your data is row-level security (RLS). A table without RLS is fully readable and writable by anyone with your project URL. A table with RLS but a policy written as `using (true)` is the same thing with extra steps. A policy of `to authenticated using (true)` means "any logged-in user can read every row", which for a `messages` or `orders` table is still a breach, because signing up is free.

A table with RLS enabled and no policies denies everything to `anon` and `authenticated`. That is a safe starting point. You then add the narrowest policy that makes the app work.

The two key generations matter here too. Legacy `anon` and `service_role` JWTs look alike, and the `service_role` key bypasses RLS. `keys.md` explains how mobsec tells them apart and the timeline for the new `sb_publishable_` and `sb_secret_` keys. If the app uses the secret or `service_role` key, RLS does not apply at all, and that finding is critical.

**How mobsec detects it.** In `supabase/migrations/*.sql`, `supabase/schema.sql` or any `.sql` file: a `create table` in the `public` schema with no matching `alter table ... enable row level security`; a `create policy` whose `using` or `with check` expression is `true` (or an expression without `auth.uid()`, `auth.jwt()` or a join to a table that has one) on a table whose name suggests user data; policies granted `to anon` for insert, update or delete; `security definer` functions exposed over RPC that take a user id as a parameter; storage buckets created with `public = true` while the app stores user uploads in them; views without `security_invoker = true` over RLS-protected tables (a view bypasses the base table's RLS otherwise, on Postgres 15 and later you can fix that). Also the client code: `.from('table')` calls the scanner matches to tables, so a table the app never touches is reported at a lower severity. The `social` profile raises missing RLS to critical.

**Fix.** Enable RLS on every table in `public`, then write policies scoped to the logged-in user. Keep them in a migration file in the repo so the check can read them and so you can review changes.
```sql
alter table public.notes enable row level security;

create policy "users read own notes"
  on public.notes for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy "users insert own notes"
  on public.notes for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy "users update own notes"
  on public.notes for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "users delete own notes"
  on public.notes for delete
  to authenticated
  using ((select auth.uid()) = user_id);
```
Notes on the SQL:
- `(select auth.uid())` instead of bare `auth.uid()` lets Postgres cache the value once per query, which Supabase recommends for performance. Both are correct.
- `with check` is what stops a user inserting a row with someone else's `user_id`. A policy with only `using` on insert does nothing.
- Make `user_id` `not null default auth.uid()` so the client cannot forget or fake it.
- For shared data (a chat thread with two participants), scope through a membership table: `using (exists (select 1 from thread_members m where m.thread_id = messages.thread_id and m.user_id = (select auth.uid())))`.
- A reference table that really is public (`plans`, `countries`) may have `for select to anon, authenticated using (true)`. Never `true` on insert, update or delete.
- Storage: make buckets private and add policies on `storage.objects` that compare `(storage.foldername(name))[1]` to `auth.uid()::text`, with uploads stored under `<user id>/...`. Serve files with `createSignedUrl` for a short time.
- Views: `create view ... with (security_invoker = true)`.
- Deploy with `supabase db push`. `fix` writes the migration and marks it "needs a deploy".

The client side is the same for every framework: `supabase.from('notes').select()` with the publishable key and the user's session. Nothing changes in the app when RLS is done right, which is how you know the policies match what the app needs.

**Retest.** `/mobsec:backend`.

## Firestore, Realtime Database or Storage rules that allow open access

**Why it matters.** Firebase client SDKs talk to the database directly with a public config, so Security Rules are the only access control. The "test mode" rules that the console offers (`allow read, write: if true` with a date, or `".read": true`) expire or stay open; either way they ship. `allow read, write: if request.auth != null` is the next common mistake: any user who signs up can read every other user's documents.

**How mobsec detects it.** `firestore.rules`, `database.rules.json` and `storage.rules` in the repo. Flagged: `if true`; `if request.auth != null` as the only condition on a path that holds per-user data; `request.time < timestamp.date(...)` test-mode rules; wildcard `match /{document=**}` with any allow; missing `rules` files while the app imports `firebase/firestore`, `cloud_firestore` or the Android or iOS Firebase SDKs (then "not tested", with the export instruction). Severity: critical when open to everyone, high when open to any signed-in user on user data.

**Fix.** Scope every path to `request.auth.uid`, and validate writes.
```text
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, update, delete: if request.auth != null && request.auth.uid == userId;
      allow create: if request.auth != null && request.auth.uid == userId
                    && request.resource.data.keys().hasOnly(['displayName', 'createdAt']);
    }
    match /users/{userId}/notes/{noteId} {
      allow read, write: if request.auth != null && request.auth.uid == userId;
    }
    match /threads/{threadId} {
      allow read: if request.auth != null
                  && request.auth.uid in resource.data.participants;
      match /messages/{messageId} {
        allow read, create: if request.auth != null
          && request.auth.uid in get(/databases/$(database)/documents/threads/$(threadId)).data.participants;
      }
    }
  }
}
```
Realtime Database (`database.rules.json`):
```json
{
  "rules": {
    "users": {
      "$uid": {
        ".read": "auth != null && auth.uid === $uid",
        ".write": "auth != null && auth.uid === $uid"
      }
    }
  }
}
```
Storage (`storage.rules`):
```text
service firebase.storage {
  match /b/{bucket}/o {
    match /users/{userId}/{allPaths=**} {
      allow read, write: if request.auth != null && request.auth.uid == userId
                         && request.resource.size < 10 * 1024 * 1024;
    }
  }
}
```
Keep the files in the repo and deploy with `firebase deploy --only firestore:rules,database,storage`. Write tests with the Firebase emulator (`@firebase/rules-unit-testing`) so a change that opens a path fails CI. Turn on App Check to cut abuse from scripts that are not your app; it is not a replacement for rules. Client code is the same in every framework.

**Retest.** `/mobsec:backend`.

## API routes without a login check

**Why it matters.** A route like `GET /api/users/:id/orders` that never reads the `Authorization` header serves anyone who guesses a URL. With sequential ids, "guessing" is a loop.

**How mobsec detects it.** Express: `app.get|post|put|delete(...)` or `router.*` handlers with no auth middleware applied to the router or route, where middleware is recognised by names like `requireAuth`, `authenticate`, `verifyToken`, `passport.authenticate`, `clerkMiddleware`, or by a call to `jwt.verify`, `jose.jwtVerify`, `supabase.auth.getUser`, `admin.auth().verifyIdToken` in the handler chain. Next.js: `app/**/route.ts` handlers or `pages/api/*` without one of those calls, and without `middleware.ts` matching the path. Supabase Edge Functions: no `Authorization` header read and no `getUser` call (note that the Supabase gateway checks a JWT by default unless `--no-verify-jwt`, but that only proves the caller has some valid token, not who they are). Firebase Functions: `onRequest` without token verification, or `onCall` that never reads `request.auth`. Health checks and webhook receivers are excluded by path name. High.

**Fix.** One middleware that verifies the token and attaches the user id, applied to every route that is not public by design.
- Express with Supabase Auth:
  ```ts
  import { createClient } from '@supabase/supabase-js';
  const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SECRET_KEY!);

  export async function requireAuth(req, res, next) {
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
    if (!token) return res.status(401).json({ error: 'missing token' });
    const { data, error } = await supabase.auth.getUser(token);
    if (error || !data.user) return res.status(401).json({ error: 'invalid token' });
    req.user = data.user;      // id comes from the verified token, never from the body
    next();
  }

  app.use('/api', requireAuth);
  ```
  For Firebase Auth replace the `getUser` call with `admin.auth().verifyIdToken(token)` and use `decoded.uid`.
- Next.js route handler: call the same verification at the top of each handler, or in `middleware.ts` for a path matcher, and read the user id from the result. Never trust a `userId` field in the JSON body or query string.
- Supabase Edge Function: create the client with the request's `Authorization` header so RLS applies, and call `getUser()` to get the id:
  ```ts
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!,
    { global: { headers: { Authorization: req.headers.get('Authorization')! } } });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response('Unauthorized', { status: 401 });
  ```
- Firebase Functions: prefer `onCall`, which verifies the token for you, and reject when `request.auth` is null.

The app side is identical in every framework: send `Authorization: Bearer <session access token>` on every call, and refresh it with the auth SDK.

**Retest.** `/mobsec:backend`.

## Routes that take an id from the client and never check ownership

**Why it matters.** This is the most common real-world bug in vibe-coded backends. The route checks that the caller is logged in, then runs `delete from notes where id = $1` with the id from the URL. Any user can delete any note by changing the number. The same applies to `userId` in a request body: the server must ignore it and use the id from the token.

**How mobsec detects it.** A handler behind auth that reads `req.params.id`, `req.body.userId`, `searchParams.get('id')` or similar, and then queries by that value alone: SQL without a `user_id = ` condition tied to the token user, Prisma or Drizzle `where: { id }` without `userId`, Supabase server client with the secret key (which bypasses RLS) filtering only on `id`, Firestore Admin SDK `doc(id)` without a parent path or field check. High; critical in the `social` profile.

**Fix.** Every query includes the owner.
```ts
app.delete('/api/notes/:id', requireAuth, async (req, res) => {
  const { rowCount } = await db.query(
    'delete from notes where id = $1 and user_id = $2',
    [req.params.id, req.user.id]
  );
  if (rowCount === 0) return res.status(404).end();   // not found and not yours look the same
  res.status(204).end();
});
```
With Prisma: `prisma.note.deleteMany({ where: { id, userId: req.user.id } })`. With Supabase on the server, prefer the user's own token (previous section) so RLS does the ownership check for you, and keep the secret key for jobs that truly need it. For shared resources, check membership in the same query, not in a separate request that the client could skip.

**Retest.** `/mobsec:backend`.

## No rate limit on login, OTP, sign-up or paid requests

**Why it matters.** Without a limit, a script can try a million passwords, guess a six-digit OTP in a few hours, create thousands of accounts for free trials, or call your AI endpoint until the bill arrives. Supabase Auth and Firebase Auth have built-in limits on their own endpoints; your custom endpoints have none until you add them.

**How mobsec detects it.** Routes whose path or handler matches login, signin, otp, verify, code, signup, register, reset, chat, completion, generate, and no `express-rate-limit`, `@upstash/ratelimit`, `rate-limiter-flexible`, Cloudflare or API gateway configuration, or a custom counter in the handler. Also an OTP compare without an attempt counter. Medium; high for OTP verification and paid AI endpoints.

**Fix.**
- Express:
  ```ts
  import rateLimit from 'express-rate-limit';
  const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true });
  app.post('/api/auth/otp/verify', authLimiter, verifyOtp);
  ```
  Key AI endpoints by user id, not IP: `keyGenerator: (req) => req.user.id`.
- Serverless (Next.js on Vercel, Supabase Edge Functions, Firebase Functions): in-memory counters reset on every cold start. Use a shared store: `@upstash/ratelimit` with Redis, or a `rate_limits` table with a row per user and window.
- OTP: six digits with no limit is guessable. Limit verification to 5 attempts per code, expire codes after 10 minutes, and invalidate the code after a success. Better: let Supabase Auth or Firebase Auth send and verify the code.
- Paid AI calls: a per-user daily budget in the database (tokens or requests), checked before the provider call and updated after it. Set a hard spending limit in the provider dashboard as the backstop.

**Retest.** `/mobsec:backend`.

## Purchases trusted from the app

**Why it matters.** If the server marks a user premium because the app said "purchase succeeded", a modified app can say that for free. The store or payment provider can confirm every purchase from the server side; nothing the app reports is proof. Critical in the `payments` profile, high otherwise.

**How mobsec detects it.** A route or database write that sets `is_premium`, `plan`, `subscription_status`, `credits` or similar from a request body, with no call to the Google Play Developer API, App Store Server API, RevenueCat API or webhook handler, or a Stripe webhook without signature verification. Client-side: a `verifyPurchase` function that writes to the database directly from the app. Also `reverse-engineering.md`, "Premium checks only on the phone".

**Fix.** Verify on the server, then write the entitlement yourself. The app only reads it.
- Google Play: the app sends the `purchaseToken`. The server, with a service account that has the Play Developer API enabled, calls `purchases.subscriptionsv2.get(packageName, token)` (subscriptions) or `purchases.products.get` (one-time) and checks the state, then acknowledges. Subscribe to Real-time developer notifications (Pub/Sub) to learn about cancellations and refunds.
  ```ts
  const { google } = require('googleapis');
  const publisher = google.androidpublisher({ version: 'v3', auth });
  const sub = await publisher.purchases.subscriptionsv2.get({ packageName, token });
  const active = sub.data.subscriptionState === 'SUBSCRIPTION_STATE_ACTIVE';
  ```
- App Store: the app sends the `signedTransactionInfo` (StoreKit 2 JWS). The server verifies it with Apple's `app-store-server-library` (`SignedDataVerifier.verifyAndDecodeTransaction`) and checks `bundleId`, `productId` and `expiresDate`. Enable App Store Server Notifications V2 for renewals and refunds.
- RevenueCat: handle its webhooks on your server (check the `Authorization` header value you configured in the dashboard), or call `GET https://api.revenuecat.com/v1/subscribers/{app_user_id}` with the **secret** key from the server. Never trust `customerInfo` sent by the app.
- Stripe: grant access only in the webhook handler, after checking the signature against the raw body.
  ```ts
  app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), (req, res) => {
    let event;
    try {
      event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET);
    } catch (err) { return res.status(400).send('bad signature'); }
    if (event.type === 'checkout.session.completed' || event.type === 'invoice.paid') {
      grantAccess(event.data.object.client_reference_id);   // your user id, set when creating the session
    }
    if (event.type === 'customer.subscription.deleted') revokeAccess(/* ... */);
    res.json({ received: true });
  });
  ```
  The raw body matters: `express.json()` on this route breaks the signature check.
- The app, in every framework: after the purchase SDK returns, call your server once, then read the entitlement from your server or from a database row that only the server can write (RLS: `for select using (auth.uid() = user_id)`, no insert or update policy).

**Retest.** `/mobsec:backend` and `/mobsec:reverse <build file>`.

## AI calls made from the app

**Why it matters.** Calling OpenAI, Anthropic or Gemini from the app means the key is in the app (`keys.md`), there is no per-user limit, no spend cap you control, no record of who asked what, and your system prompt is readable by anyone who unzips the build. Critical in the `ai` profile, high otherwise.

**How mobsec detects it.** Provider SDKs or host names in app code (see `network.md`), a system prompt string in the app, and the absence of a server route that forwards to the provider with auth and a limit.

**Fix.** The app sends the user's text to your endpoint with the user's login token. Your server checks the user, the rate limit and the budget, adds the system prompt, calls the provider with the key from its environment, and streams the answer back. Store the conversation per user with RLS or rules.
- Express or Next.js route (same shape for either):
  ```ts
  app.post('/api/chat', requireAuth, aiLimiter, async (req, res) => {
    if (!(await hasBudget(req.user.id))) return res.status(402).json({ error: 'daily limit reached' });
    const result = await openai.chat.completions.create({
      model: 'gpt-4.1-mini',
      messages: [{ role: 'system', content: SYSTEM_PROMPT }, ...sanitize(req.body.messages)],
      max_tokens: 1024,
    });
    await recordUsage(req.user.id, result.usage);
    res.json({ reply: result.choices[0].message.content });
  });
  ```
- Supabase Edge Function: the same with `Deno.env.get('OPENAI_API_KEY')` and the `getUser()` check from above. Set the key with `supabase secrets set OPENAI_API_KEY=sk-proj-XXXX`.
- Firebase Functions: `defineSecret('OPENAI_API_KEY')` and an `onCall` function that rejects when `request.auth` is null.
- The exception: Firebase AI Logic (previously Vertex AI in Firebase) is designed for client use, with App Check, per-user quotas and no key in the app. mobsec reports it as info.
- App side, every framework: replace the provider SDK with a `fetch` or HTTP client call to your endpoint. Delete the system prompt from the app.

**Retest.** `/mobsec:backend`, `/mobsec:keys` and `/mobsec:network`.

## What this check does not cover

- Your hosting provider's own settings (public buckets at the cloud level, open database ports). Check those in the provider console.
- Live confirmation, unless you type `yes, test live` with two test accounts.
- Logic bugs that are not access control, such as a coupon that can be applied twice. The `payments` profile adds a few of these as advice only.

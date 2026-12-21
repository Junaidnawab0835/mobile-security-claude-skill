# Profile: AI chat or AI tool

**What this check finds.** The `ai` profile is applied when the app depends on an AI SDK (`openai`, `@anthropic-ai/sdk`, `@google/generative-ai`, `@google/genai`, `langchain`, `ai`, `@ai-sdk/*`, `dart_openai`, `google_generative_ai`, `anthropic_sdk_dart`, `mistralai`, `groq-sdk`, `replicate`, `cohere-ai`) or when the code talks to `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `chat/completions` or `messages.create`, or holds a `systemPrompt`. It adds four checks: AI calls made from the app; no per-user rate limit or spend cap; the system prompt shipped inside the app; conversation history not scoped to its owner. It raises every AI provider key finding and a direct provider call from the app to critical. The money risk is immediate: a key in the app is a key in every user's hands, and a scripted loop against your key can spend your monthly budget in an hour. It also prints advice about keeping prompts and answers out of third-party analytics.

## What the profile changes

| Base finding | Base severity | In this profile | Why |
|---|---|---|---|
| `keys.openai`, `keys.anthropic` | critical | critical, and "Likely" findings count as fails | The key is the whole product cost |
| `keys.google-api-key` | medium | critical when used against Gemini | Same key format, billable |
| `network.ai-direct-call` | high | critical | Proves the key is in the app even if the regex missed it |
| `backend.ownership-missing` on conversations | high | high (confirmed if a thread id is guessable) | Private conversations are the data |

Added checks: `ai-call-from-app`, `ai-rate-limit`, `system-prompt-in-app`, `conversation-ownership`.

## Questions the setup screen asks for this profile

| Question | Default | Used for |
|---|---|---|
| Which AI provider or providers does the app use? | Guessed from dependencies and host names | Which key detectors are raised |
| Do users pay per use, by subscription, or is it free? | Guessed from purchase SDKs | How strict the rate-limit finding is |
| Is conversation history saved? Where? | Guessed from database tables named messages or conversations | Whether the ownership check runs |
| Does the app use voice or realtime streaming? | Guessed from WebRTC or realtime SDKs | Allows the ephemeral-token pattern as a pass |

## AI calls made from the app

**Why it matters.** `new OpenAI({ apiKey })` in a React Native file, `OpenAI.apiKey = ...` in Dart, or a `fetch('https://api.anthropic.com/v1/messages', { headers: { 'x-api-key': ... } })` means the key is compiled into the app. `/mobsec:reverse` will find it in the Hermes string table or in `libapp.so` in seconds, and so will anyone else. There is also no way to say no to a user, no record of who asked what, and no spend cap under your control.

**How mobsec detects it.** Provider SDK imports or host names in app source (outside `server/`, `api/`, `functions/`, `supabase/functions/`), `dangerouslyAllowBrowser: true`, and provider host names in the build's strings. Critical. Two exceptions are reported as info: Firebase AI Logic (previously Vertex AI in Firebase) with App Check enabled, which is built for client use with quotas; and the ephemeral-token pattern for realtime voice, where your server mints a short-lived client token per user (OpenAI Realtime `client_secrets`, or an equivalent) and the app never sees the long-lived key.

**Fix.** The app calls your endpoint with the user's login token. Your server checks the user, the limit and the budget, adds the system prompt, calls the provider, and streams back. `backend.md`, "AI calls made from the app", has the Express, Edge Function and Firebase Functions versions. App side:
- Native Android (Kotlin): an OkHttp or Ktor call to `https://api.example.com/chat` with `Authorization: Bearer <session token>`; for streaming, read the response body as server-sent events.
- React Native / Expo: `fetch` to your endpoint; for streaming use `expo/fetch` (SDK 52 and later) or `react-native-sse`. Remove the `openai` package from the app's dependencies unless you use only its types. Delete `EXPO_PUBLIC_OPENAI_API_KEY`.
- Flutter: `http` or `dio` to your endpoint; stream with `client.send()` and read the byte stream. Remove `dart_openai` from `pubspec.yaml`.
- Capacitor: `fetch` from the web layer to your endpoint; use `CapacitorHttp` if you need to avoid CORS. Remove the provider SDK from `package.json`.
- iOS: `URLSession` with `bytes(for:)` for streaming. Remove any provider Swift package.
- With the Vercel AI SDK: keep `ai` and `@ai-sdk/*` on the server route; the app uses the `useChat` hook pointed at your route with the auth header, never a provider package.

**Retest.** `/mobsec:keys`, `/mobsec:network`, then `/mobsec:reverse <build file>` to confirm no provider host or key in the build.

## No per-user rate limit or spend cap

**Why it matters.** Moving the key to the server is step one. Without a limit, one user (or one script with a free account) can still make a million requests through your endpoint and you pay. Limits need three layers: a per-user request rate, a per-user daily token or cost budget, and a hard spending limit at the provider as the backstop.

**How mobsec detects it.** The server route that calls the provider has no `express-rate-limit`, `@upstash/ratelimit`, `rate-limiter-flexible`, gateway rule or custom counter, and no budget check against a usage table before the call or usage write after it. Sign-up without email verification or CAPTCHA next to a free AI tier raises the severity, because accounts are then free to script. High.

**Fix.**
- Server (Express shape; the same logic fits a Next.js route, an Edge Function or a Cloud Function):
  ```ts
  const aiLimiter = rateLimit({ windowMs: 60_000, limit: 20, keyGenerator: (req) => req.user.id });

  app.post('/api/chat', requireAuth, aiLimiter, async (req, res) => {
    const used = await usageToday(req.user.id);                 // tokens from a usage table
    if (used > DAILY_TOKEN_BUDGET) return res.status(402).json({ error: 'daily limit reached' });
    const result = await openai.chat.completions.create({ model, messages, max_tokens: 1024 });
    await recordUsage(req.user.id, result.usage.total_tokens);
    res.json(result.choices[0].message);
  });
  ```
  Cap `max_tokens` and the input length. Trim history to the last N turns so a long conversation does not grow the bill each message.
- Serverless: counters must live in Redis or the database; in-memory maps reset on every cold start.
- Provider dashboard: set a monthly hard limit and an alert at half of it. OpenAI, Anthropic and Google all offer this.
- Paid tiers: tie the budget to the subscription record that `backend.md`, "Purchases trusted from the app", shows how to verify.
- Sign-up: require email or phone verification, or Supabase Auth's CAPTCHA integration, before the first AI request.

**Retest.** `/mobsec:backend`.

## System prompt shipped in the app

**Why it matters.** The system prompt is readable by anyone who unzips the build, because strings survive every kind of obfuscation (`reverse-engineering.md`). That gives away your product logic, any instructions you would rather not have quoted on social media, and any "do not reveal" rules, which then do not work. If the prompt is in the app, the app is also the one assembling the request, which means the user can change it.

**How mobsec detects it.** Long string literals beginning with "You are", "Act as", "System:" or assigned to `systemPrompt`, `system_prompt`, `SYSTEM_PROMPT`, `instructions` in app code or in the build's strings. Medium; high when the prompt contains anything that looks like a credential, an internal URL or a customer name.

**Fix.** Keep the prompt on the server, in code or in a database table with versioning. The app sends only the user's messages and perhaps a mode name (`"mode": "tutor"`) that the server maps to a prompt. Every framework: delete the string from the app. If the prompt must vary by user, compute it on the server from the user's record, not from values the app sends.

**Retest.** `/mobsec:reverse <build file>`.

## Conversation history not scoped to its owner

**Why it matters.** Conversations are the most private data an AI app holds. A `conversations` table with RLS off, a policy of `to authenticated using (true)`, or a `GET /api/conversations/:id` that never checks `user_id`, lets any user read any other user's chats by changing an id. `backend.md` covers the general pattern; this profile checks it specifically for conversation and message tables.

**How mobsec detects it.** Tables or collections named `conversations`, `threads`, `chats`, `messages` without RLS or rules scoped to the owner; API routes on those paths without an ownership condition; conversation ids that are sequential integers (guessable) rather than UUIDs. High, confirmed with `yes, test live` and two test accounts.

**Fix.**
- Supabase:
  ```sql
  alter table public.conversations enable row level security;
  alter table public.messages enable row level security;
  create policy "own conversations" on public.conversations for all to authenticated
    using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
  create policy "own messages" on public.messages for all to authenticated
    using (exists (select 1 from conversations c where c.id = messages.conversation_id and c.user_id = (select auth.uid())))
    with check (exists (select 1 from conversations c where c.id = messages.conversation_id and c.user_id = (select auth.uid())));
  ```
  Use `uuid` primary keys with `default gen_random_uuid()`.
- Firebase: store messages under `users/{uid}/conversations/{id}/messages/{mid}` and allow access only when `request.auth.uid == uid`.
- Your own API: every query includes `user_id = <token user>`; the server writes assistant replies under the same conversation it verified.
- App, every framework: no change when the rules are right; the client already sends the session.
- Deletion: give users a way to delete a conversation and all of it, including the copy you sent to the provider if you opted into retention there; state the provider's retention in your privacy policy.

**Retest.** `/mobsec:backend`.

## Prompts and answers sent to third-party analytics

Advice; the scanner reports it under `logs.analytics-email` when it can see the call. Analytics tools with autocapture record text inputs and screen content. Session replay records the whole conversation. Treat prompts and answers as user content: track `message_sent` with the length and model name, never the text. PostHog: `captureText: false` and mask inputs; Sentry replay: `maskAllText: true`; Mixpanel and Amplitude: do not pass the message as a property. Crash breadcrumbs that include request bodies carry prompts too; set `beforeBreadcrumb` to drop the body on `/api/chat`.

## Model output is untrusted input

Advice. The answer the model returns may contain content that a user or a web page steered. Do not render it as HTML in a WebView with a bridge (`network.md`), do not pass it to `eval`, a shell, or a SQL string on the server, and do not let a tool call run with more permissions than the user who asked. If the server lets the model call tools, each tool checks the user's identity and limits exactly as an API route would.

## If a provider key has already leaked

The order matters, and `keys.md` explains why cleaning history is last.

| Step | Where | Why first |
|---|---|---|
| 1. Create a new key, then revoke the old one | OpenAI dashboard, Anthropic console, Google AI Studio or Cloud Console | Every build and clone still holds the old key |
| 2. Read usage and billing for the last 30 days | The provider's usage page | mobsec never tests a key (rule 5); this is the only way to see abuse |
| 3. Set a hard monthly limit | Provider billing settings | Caps the damage of the next leak |
| 4. Move the call to your server with the new key | `backend.md` | Otherwise the new key ships in the next build |
| 5. Rebuild, publish, and run `/mobsec:keys <build file>` | Your project | Proves the build is clean |
| 6. Remove the key from git history if the repo is shared | `git filter-repo` | Housekeeping once the key is dead |

## What the canary session tests in this profile

| You type | Where | A hit means |
|---|---|---|
| `Canary Note 7f3a` | The chat input | Prompts reach logs, analytics, replay or shared storage |
| `canary7f3a@example.com` | The sign-up email field | Identity reaches a third party together with usage events |
| `Canary7f3a!Pw` | The password field | Password reaches logs |

The session also records whether the app's network traffic goes to `api.example.com` (yours) or to a provider host. A direct provider host in the live traffic confirms `network.ai-direct-call` as critical.

## Related base checks that matter more here

- Exposed keys (`keys.md`): the whole profile exists because of this one. `EXPO_PUBLIC_*`, `VITE_*` and the Expo `extra` block are public places; a provider key there is critical even before the build.
- Reverse engineering (`reverse-engineering.md`): Hermes bytecode and Flutter obfuscation do not hide strings. The provider host, the key and the system prompt are all strings.
- Rate limits (`backend.md`): login and sign-up limits matter as much as the chat route, because accounts are how a script gets past per-user limits.

## Checklist before release

- [ ] No provider SDK, host name or key in the app; `/mobsec:reverse` finds none in the build
- [ ] Server route verifies the user, rate-limits per user, enforces a daily budget, caps `max_tokens`
- [ ] Hard spending limit and alert set in the provider dashboard
- [ ] System prompt lives on the server only
- [ ] Conversations and messages scoped to the owner with RLS or rules; UUID ids
- [ ] Users can delete conversations; privacy policy names the provider and its retention
- [ ] No prompts or answers in analytics, replay or crash breadcrumbs
- [ ] Sign-up requires verification before the first paid call

**Retest for the whole profile.** `/mobsec:release <build file>` with `"profiles": ["ai"]` in `.mobsec.json`.

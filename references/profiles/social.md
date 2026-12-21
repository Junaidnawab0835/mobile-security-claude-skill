# Profile: chat, social or dating

**What this check finds.** The `social` profile is applied when the app uses WebSockets or realtime libraries (`socket.io-client`, Supabase Realtime, Stream Chat, Sendbird, `react-native-gifted-chat`, Firestore `onSnapshot`, `web_socket_channel`) or when the code talks about messages, conversations, matches, swipes or photo uploads. It adds six checks: media URLs that never expire; message previews shown on the lock screen; exact location sent or stored; EXIF data left in uploaded photos; no block and report feature; screenshots allowed on disappearing-message screens. It raises a missing ownership check and missing RLS to critical, because user A reading user B's thread is the defining failure of a social app, and it raises location in logs to high. Dating apps carry extra weight: a leaked location or an unblockable harasser is a physical safety problem, not only a privacy one.

## What the profile changes

| Base finding | Base severity | In this profile | Why |
|---|---|---|---|
| `backend.ownership-missing` | high | critical | Any user can read any thread by changing an id |
| `backend.rls-missing` | high | critical | Same, through the database directly |
| `logs.location` | medium | high | Coordinates in logs reveal where a user lives |
| `device.screen-capture` on ephemeral screens | medium | high | Disappearing messages that do not disappear |

Added checks: `media-url-expiry`, `notification-preview`, `location-rounding`, `exif-strip`, `block-report-present`, `screen-capture-ephemeral`.

## Questions the setup screen asks for this profile

| Question | Default | Used for |
|---|---|---|
| Can users send photos or videos to each other? | Guessed from image picker and upload code | Media URL and EXIF checks |
| Does the app use location for discovery (nearby, distance)? | Guessed from location packages | Location rounding check and its severity |
| Are there disappearing or view-once messages? | No | Screen capture check on those screens |
| Can strangers message each other before a match or follow? | Yes | Severity of the block and report finding |

## Media URLs that never expire

**Why it matters.** A photo sent in a private chat should not be viewable by anyone who has the URL a year later. Public bucket URLs and Firebase Storage download URLs (whose token does not expire) can be forwarded, scraped and indexed. Signed URLs with a short life, or storage rules that check the viewer is a participant, keep the photo inside the conversation.

**How mobsec detects it.** Upload code writing to a public Supabase bucket (`storage/v1/object/public/`), a Firebase bucket with `allow read: if true` or `if request.auth != null`, or an S3 bucket with public ACLs; message records storing a permanent URL; no `createSignedUrl`, `getSignedUrl` or presign step on read. High.

**Fix.**
- Supabase (any framework): private bucket, uploads under `<thread id>/<file>`, a policy on `storage.objects` that checks thread membership, and `createSignedUrl(path, 3600)` when rendering. Cache signed URLs in memory, not in the messages table.
  ```sql
  create policy "participants read thread media" on storage.objects for select to authenticated
    using (bucket_id = 'chat-media' and exists (
      select 1 from thread_members m
      where m.thread_id::text = (storage.foldername(name))[1] and m.user_id = (select auth.uid())));
  ```
- Firebase: `storage.rules` that read the thread document and check `request.auth.uid in resource.data.participants`, and load images with the SDK (`getBytes`, or `getDownloadURL` only for participants, with the understanding that the URL can be shared). For stricter control, a Cloud Function returns a signed URL from the Admin SDK with a short expiry.
- Your own API: S3 presigned GET URLs with `expiresIn: 3600`, issued only after a membership check.
- The app, every framework: request the URL when the message is shown; never persist it.

**Retest.** `/mobsec:backend`.

## Message previews on the lock screen

**Why it matters.** "Alex: are you still coming tonight?" on a locked phone is readable by anyone near it. For dating and private chat, the notification should name the app and maybe the sender, and show the text only after unlock, unless the user chose otherwise. Android has a per-notification visibility setting; iOS has a system-wide "Show Previews" setting plus a per-app placeholder, and the app should respect it rather than fight it.

**How mobsec detects it.** Push payloads built with the message body in the notification part (not the data part), and notification code without `VISIBILITY_PRIVATE` plus a public version on Android, or without a `hiddenPreviewsBodyPlaceholder` category on iOS. Medium.

**Fix.**
- Native Android (Kotlin):
  ```kotlin
  val publicVersion = NotificationCompat.Builder(ctx, channelId).setContentTitle("New message").setSmallIcon(R.drawable.ic_msg).build()
  val n = NotificationCompat.Builder(ctx, channelId)
      .setContentTitle(sender).setContentText(body).setSmallIcon(R.drawable.ic_msg)
      .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
      .setPublicVersion(publicVersion).build()
  ```
  Send FCM **data** messages so this code runs, instead of notification messages that the system displays as-is.
- React Native / Expo: `expo-notifications` channel with `lockscreenVisibility: Notifications.AndroidNotificationVisibility.PRIVATE`; send data-only pushes and build the notification in a background handler. On iOS, use a Notification Service Extension (`expo-notification-service-extension` or a custom target) and the placeholder category below.
- Flutter: `flutter_local_notifications` with `AndroidNotificationDetails(visibility: NotificationVisibility.private)` from an FCM background handler.
- Capacitor: `@capacitor/push-notifications` shows what the payload says; send data-only pushes and use `@capacitor/local-notifications` to display them with a private visibility.
- iOS: register a category with a placeholder and respect the user's setting:
  ```swift
  let cat = UNNotificationCategory(identifier: "message", actions: [], intentIdentifiers: [],
      hiddenPreviewsBodyPlaceholder: "%u new messages", options: [])
  UNUserNotificationCenter.current().setNotificationCategories([cat])
  ```
  Offer an in-app toggle "Show message text in notifications" that changes the push payload server-side.

**Retest.** `/mobsec:release <build file>`.

## Exact location sent or stored

**Why it matters.** Dating and "nearby" features need distance, not coordinates. Storing exact coordinates lets an attacker who can read the table (or who triangulates by moving a fake location and watching the distance change) find where a user sleeps. Rounding before sending, computing distance on the server, and never returning another user's coordinates to the app close most of this.

**How mobsec detects it.** `getCurrentPosition`, `Geolocator`, `FusedLocationProviderClient`, `CLLocationManager` results written to the backend or to a message without rounding (`toFixed(2)`, geohash, grid snapping); API responses or tables that carry other users' `latitude` and `longitude`; location in logs (`logs.location`, high here). High.

**Fix.**
- Every framework: round to two decimals (about 1.1 km) or geohash precision 5 before the value leaves the phone, store only that, compute distance on the server, and return `distance_km` rounded to the nearest kilometre.
  ```ts
  const coarse = { lat: Math.round(lat * 100) / 100, lng: Math.round(lng * 100) / 100 };
  ```
- Server with Postgres: `ST_SnapToGrid` or store the geohash; the discovery query returns ids and a bucketed distance, never coordinates. RLS on the `locations` table: `for select using (auth.uid() = user_id)` so the app can read only its own row; discovery goes through a function or endpoint that returns distances.
- Firebase: store geohashes (the `geofire` libraries do this) and keep the raw location out of the user document that other users can read.
- Add random jitter per user (fixed per account, not per request) so repeated queries cannot average it out.

**Retest.** `/mobsec:backend` and `/mobsec:logs`.

## EXIF data left in uploaded photos

**Why it matters.** A photo from the camera carries EXIF metadata: GPS coordinates of where it was taken, the exact time, the device model. Upload it as-is and every recipient, and anyone who gets the file, learns where the sender was. Re-encoding the image drops the metadata.

**How mobsec detects it.** Upload code that sends the picker's file URI or bytes directly (`FormData.append('file', { uri })`, `storage.upload(path, file)`, `putFile(uri)`) without a resize, compress or re-encode step in between. Medium; high in dating apps where the profile-photo location is the user's home.

**Fix.**
- Native Android (Kotlin): decode to a `Bitmap` and `compress(Bitmap.CompressFormat.JPEG, 85, out)`; the result has no EXIF. If you must keep orientation, read it first and rotate the bitmap.
- React Native / Expo: `ImageManipulator.manipulateAsync(uri, [{ resize: { width: 1600 } }], { compress: 0.8, format: SaveFormat.JPEG })` re-encodes and strips EXIF. `expo-image-picker`'s `exif: false` only omits the data from the result object; the file still has it.
- Flutter: `flutter_image_compress` (keeps EXIF only when `keepExif: true`, default false) or decode and re-encode with the `image` package.
- Capacitor: `@capacitor/camera` with `resultType: CameraResultType.Base64` still contains EXIF; draw it on a `<canvas>` and export with `toBlob` before upload.
- iOS: `UIImage(data:)` then `jpegData(compressionQuality: 0.8)` produces a file without EXIF GPS. `PHAsset` requests should not use the original `imageData` for upload.
- Server, any backend: strip again on receipt (`sharp(buffer).rotate().jpeg().toBuffer()` in Node) so an older app version cannot leak.

**Retest.** `/mobsec:release <build file>` lists the upload path with the re-encode step it found.

## No block and report feature

**Why it matters.** Apple Guideline 1.2 requires apps with user-generated content to offer blocking and reporting, and to act on reports; Google Play's User Generated Content policy requires the same. Beyond policy, a blocked user must actually lose access: hiding them in the UI while the backend still delivers their messages is not a block.

**How mobsec detects it.** No `block`, `report`, `mute` or `hide` action in the UI; or a `blocks` table or collection that is not referenced by the RLS policy or rules on messages, threads and profiles. Medium (blocks release in the plan's store checks), critical when combined with a missing ownership check.

**Fix.**
- Database: a `blocks(blocker_id, blocked_id)` table, and policies that consult it.
  ```sql
  create policy "no messages from blocked users" on public.messages for select to authenticated
    using (
      exists (select 1 from thread_members m where m.thread_id = messages.thread_id and m.user_id = (select auth.uid()))
      and not exists (select 1 from blocks b where b.blocker_id = (select auth.uid()) and b.blocked_id = messages.sender_id)
    );
  ```
  Also stop the blocked user from inserting into the thread and from seeing the blocker's profile.
- Firebase: a `blocks/{uid}/{blockedUid}` collection and rules on messages that check `!exists(/databases/$(database)/documents/blocks/$(resource.data.recipientId)/$(request.auth.uid))`.
- App, every framework: a block and a report action on every profile and message, a confirmation, and a report endpoint that stores the reporter, the target, the reason and the content id. Review reports within 24 hours, which both stores expect.

**Retest.** `/mobsec:backend`.

## Screenshots on disappearing-message screens

**Why it matters.** View-once photos and disappearing messages promise that the content does not persist. A screenshot breaks the promise silently. Android can block it; iOS can only detect it after the fact and tell the sender, which is what the large messaging apps do.

**How mobsec detects it.** Screens or components named `ephemeral`, `viewOnce`, `disappearing`, `secret`, `vanish` without `FLAG_SECURE` on Android or `userDidTakeScreenshotNotification` handling on iOS. High in this profile.

**Fix.** `FLAG_SECURE` on those screens (`device.md` snippets for each framework). On iOS, observe `UIApplication.userDidTakeScreenshotNotification` and `UIScreen.capturedDidChangeNotification`; hide the content while capture is on and notify the sender through your API when a screenshot happens. Expo: `ScreenCapture.addScreenshotListener`. Flutter: `screen_protector` or `screenshot_callback`. Capacitor: `@capacitor-community/privacy-screen` plus a native listener.

**Retest.** `/mobsec:device`.

## Related base checks that matter more here

- Ownership checks and RLS (`backend.md`): critical in this profile. Confirm with `yes, test live` and two test accounts that account A cannot fetch account B's thread by id.
- Tokens in plain storage (`device.md`): a stolen session token reads every conversation; store it in Keystore or Keychain.
- Deep links (`network.md`): a `myapp://chat/123` link that opens a thread without checking membership is an ownership bug through another door.
- Rate limits (`backend.md`): message sending, friend requests and reports need limits, or one account can spam thousands of users.

## Checklist before release

- [ ] RLS or rules scope threads, messages and media to participants; blocked users are excluded in the policy
- [ ] Media URLs are signed and short-lived, or protected by participant rules
- [ ] Notifications hide message text on the lock screen by default
- [ ] Location rounded on the phone, distance computed on the server, no other user's coordinates returned
- [ ] Photos re-encoded before upload; EXIF stripped again on the server
- [ ] Block and report exist in the UI and in the backend, with a review process
- [ ] Disappearing-message screens block or detect capture
- [ ] No location, message text or emails in logs (`/mobsec:logs` with the canary session)

**Retest for the whole profile.** `/mobsec:release <build file>` with `"profiles": ["social"]` in `.mobsec.json`.

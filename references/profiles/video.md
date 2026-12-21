# Profile: video, music or paid content

**What this check finds.** The `video` profile is applied when the app uses a media player (`expo-av`, `expo-video`, `react-native-video`, `video_player`, `better_player`, `chewie`, `just_audio`, ExoPlayer or Media3, `react-native-track-player`, AVPlayer) or when the code mentions HLS, DASH, Widevine, FairPlay or DRM. It adds four checks: screen capture allowed on the player screen, media served from public or non-expiring URLs, paid content without DRM or encrypted HLS, and offline downloads stored in plain files. It raises cleartext HTTP to high, because a media URL over HTTP is trivially recorded, and raises a premium check that runs only on the phone to critical, because for a content app that check is the product. It also prints advice about casting and AirPlay that the scanner cannot verify.

## What the profile changes

| Base finding | Base severity | In this profile | Why |
|---|---|---|---|
| `network.cleartext` | high | high (confirmed, not optional) | A stream over HTTP can be saved by anyone on the network |
| `reverse.premium-client-only` | high | critical | The paid content is the product; a flipped flag unlocks all of it |
| `device.screen-capture` on player screens | medium | high | Recording the screen is the simplest way to copy the content |

Added checks: `screen-capture-player`, `signed-media-urls`, `drm-present`, `download-encryption`.

## Screen capture allowed on the player screen

**Why it matters.** A screen recorder captures the video and audio exactly as the user sees it. On Android, `FLAG_SECURE` makes the player window black in screenshots, recordings, the recent-apps switcher and on mirrored or non-HDCP displays. On iOS there is no way to block a screenshot or recording; the app can only detect recording and hide the player, and DRM-protected streams go black on their own during capture.

**How mobsec detects it.** It finds the screen or route that holds the player component (`VideoView`, `Video`, `Chewie`, `PlayerView`, `AVPlayerViewController`) and looks for `FLAG_SECURE`, `usePreventScreenCapture`, `preventScreenCaptureAsync`, `FlutterWindowManager.addFlags`, `ScreenProtector`, `PrivacyScreen`, or on iOS `isCaptured` handling in that screen. With a phone attached it opens the player and runs `adb shell screencap`; a non-black image confirms the finding.

**Fix.**
- Native Android (Kotlin): in the player activity, before `setContentView`:
  ```kotlin
  window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
  ```
  If the player is a Compose screen inside a single activity, add the flag in a `DisposableEffect` and clear it with `window.clearFlags(...)` on dispose.
- React Native / Expo:
  ```tsx
  import { usePreventScreenCapture } from 'expo-screen-capture';
  export function PlayerScreen() {
    usePreventScreenCapture();
    return <VideoView player={player} />;
  }
  ```
  The hook sets `FLAG_SECURE` on Android. On iOS it uses a workaround that hides content from screenshots; test it on your target iOS versions and still use DRM for paid content.
- Flutter:
  ```dart
  @override
  void initState() { super.initState(); FlutterWindowManager.addFlags(FlutterWindowManager.FLAG_SECURE); }
  @override
  void dispose() { FlutterWindowManager.clearFlags(FlutterWindowManager.FLAG_SECURE); super.dispose(); }
  ```
  `screen_protector` offers the same plus the iOS workaround.
- Capacitor: `@capacitor-community/privacy-screen` with `enable()` when the player page opens and `disable()` when it closes. It sets `FLAG_SECURE` on Android only.
- iOS: observe `UIScreen.capturedDidChangeNotification` and pause or hide the player when `UIScreen.main.isCaptured` is true. Check the value on `viewWillAppear` as well. FairPlay streams are blanked by the system during recording, so DRM is the real protection.

**Retest.** `/mobsec:device` with the player screen open when asked.

## Media served from public or non-expiring URLs

**Why it matters.** If a video plays from `https://bucket.s3.amazonaws.com/course1/lesson3.mp4` or a public Supabase bucket, anyone who finds the URL (it is in the app's network traffic, and often in the API response) can download it or post it. A signed URL carries an expiry and a signature, so a shared link dies in minutes. Firebase Storage download URLs contain a token that never expires unless you revoke it, so they count as public here.

**How mobsec detects it.** Media URLs in source and in API client code that point at a public bucket pattern (`storage.googleapis.com`, `s3.amazonaws.com`, `supabase.co/storage/v1/object/public/`, `firebasestorage.googleapis.com` with `token=`), with no `createSignedUrl`, `getSignedUrl`, presign, CloudFront or Mux or Cloudflare Stream token call. Supabase buckets created with `public = true` in migrations while media is stored there. High for paid content, medium for free content.

**Fix.** Make the bucket private and issue short-lived URLs from the server after checking the user's entitlement.
- Supabase (any framework):
  ```ts
  // server, after checking the user owns the course
  const { data } = await supabase.storage.from('videos').createSignedUrl(`course1/lesson3.m3u8`, 300);
  ```
  For HLS, sign the playlist and every segment, or put the bucket behind a CDN that signs cookies. A simpler route is a streaming service (Mux, Cloudflare Stream, Bunny Stream) with signed playback tokens.
- Firebase: keep files private, scope `storage.rules` to the buyer, and have a Cloud Function return a URL from the Admin SDK's `getSignedUrl({ expires: Date.now() + 300_000 })`. Do not hand out `getDownloadURL` results for paid media.
- S3 or R2: presigned URLs from the server (`getSignedUrl(s3, new GetObjectCommand(...), { expiresIn: 300 })`), or CloudFront signed cookies for whole-course access.
- The app, every framework: the player receives the URL from your API at play time and never stores it.

**Retest.** `/mobsec:backend` and `/mobsec:network`.

## Paid content without DRM or encrypted HLS

**Why it matters.** Signed URLs stop sharing of links. They do not stop a paying user from downloading the file with a browser extension and sharing the file. DRM (Widevine on Android, FairPlay on iOS) encrypts the stream, and the keys are released only to a trusted player on a verified device, so even a captured stream is useless. Encrypted HLS (AES-128 with a key URL behind login) is weaker, because the key is handed to the app in clear, but it still stops casual copying and is far cheaper to set up. Which one you need depends on your content terms; the report says that.

**How mobsec detects it.** Player code with a stream URL and no `DrmConfiguration`, `drm` prop, `BetterPlayerDrmConfiguration`, `AVContentKeySession`, `FPS` or `EXT-X-KEY` handling. Reported as medium with the note "required if your content licence demands it, otherwise a business decision".

**Fix.**
- Native Android (Kotlin), Media3:
  ```kotlin
  val item = MediaItem.Builder()
      .setUri(streamUrl)
      .setDrmConfiguration(
          MediaItem.DrmConfiguration.Builder(C.WIDEVINE_UUID)
              .setLicenseUri("https://license.example.com/widevine")
              .setLicenseRequestHeaders(mapOf("Authorization" to "Bearer $sessionToken"))
              .build())
      .build()
  ```
- React Native / Expo: `expo-video` takes `drm: { type: 'widevine' | 'fairplay', licenseServer, headers }` on the source. `react-native-video` takes `drm={{ type: DRMType.WIDEVINE, licenseServer, headers }}` and `DRMType.FAIRPLAY` with `certificateUrl` on iOS.
- Flutter: `better_player` with `BetterPlayerDrmConfiguration(drmType: BetterPlayerDrmType.widevine, licenseUrl: ..., headers: ...)`; on iOS `BetterPlayerDrmType.fairplay` with `certificateUrl`. `video_player` alone has no DRM; use encrypted HLS as the minimum.
- Capacitor: the HTML5 player in the Android WebView supports Widevine through EME. On iOS, WKWebView does not give you FairPlay; use a native player plugin or encrypted HLS.
- iOS: `AVContentKeySession` with your FairPlay certificate and license server, or a packaging service that provides the SDK.
- Encrypted HLS, any framework: have the packager add `#EXT-X-KEY:METHOD=AES-128,URI="https://api.example.com/keys/123"` and serve the key only to logged-in buyers. The key request carries the user's cookie or header.

**Retest.** `/mobsec:release <build file>` lists the check as info once DRM or key handling is present.

## Offline downloads in plain files

**Why it matters.** A downloaded `.mp4` in the app's files folder is a normal file. On a rooted phone, in a backup on an old target SDK, or through a file-exposure bug, it is a free copy of the content. Downloads should be encrypted with a key that lives in Keystore or Keychain, or use the DRM system's offline licence.

**How mobsec detects it.** Download code (`DownloadManager`, `expo-file-system` `downloadAsync`, `flutter_downloader`, `Dio.download`, `URLSessionDownloadTask`, `AVAssetDownloadTask`) writing media file types without `AesCipherDataSink`, `OfflineLicenseHelper`, an encryption step, or `AVAssetDownloadURLSession` with persistent FairPlay keys. Medium; high when the content is paid.

**Fix.**
- Native Android (Kotlin): Media3's `SimpleCache` with `AesCipherDataSink` and `AesCipherDataSource`, using a 16-byte secret generated once and stored in the Keystore-backed storage from `device.md`. For DRM content, `OfflineLicenseHelper` to download a licence with the stream.
- React Native / Expo: download to `FileSystem.documentDirectory`, then encrypt with a key from `expo-secure-store` (`expo-crypto` for the key, a native AES module for the data). Exclude the folder from backups. Prefer a player SDK with offline DRM if downloads are a core feature.
- Flutter: encrypt the file after download with the `cryptography` package and keep the key in `flutter_secure_storage`. `better_player` has no offline DRM; use a vendor SDK if you need it.
- Capacitor: downloads land in the web-visible filesystem through `@capacitor/filesystem`; encrypt before writing and decrypt into memory for playback, or do not offer downloads.
- iOS: `AVAssetDownloadURLSession` with `AVContentKeySession` persistent keys for FairPlay content. Mark the folder with `isExcludedFromBackup = true` and `NSFileProtectionComplete`.

**Retest.** `/mobsec:device` on a rooted emulator to see the downloaded files.

## Casting and AirPlay

Advice only; the scanner cannot know your licence terms. Casting sends the stream URL or the decrypted frames to another device. `FLAG_SECURE` blacks out screen mirroring on Android but does not stop a Cast integration you added yourself. On iOS, `player.allowsExternalPlayback = false` disables AirPlay video (audio still plays), and `usesExternalPlaybackWhileExternalScreenIsActive` controls mirroring behaviour. If your terms forbid casting, do not add the Cast SDK, set `allowsExternalPlayback = false`, and rely on DRM output rules (Widevine L1 and FairPlay enforce HDCP on HDMI).

## Questions the setup screen asks for this profile

| Question | Default | Used for |
|---|---|---|
| Is any of the content paid or licensed from someone else? | Guessed from purchase SDKs | Severity of DRM and premium findings |
| Can users download for offline viewing? | Guessed from download code | Whether the download check runs |
| Must casting and AirPlay be blocked under your terms? | No | Whether the advice appears as a finding |

## Deciding how much protection you need

The scanner cannot know your content terms. Use this table to decide, and record the decision as an accepted finding with a reason when you choose the lighter option.

| Content | Minimum | Recommended | Why |
|---|---|---|---|
| Free, your own | Signed URLs optional | HTTPS only | Nothing to protect but bandwidth |
| Paid, your own (courses, podcasts) | Signed, expiring URLs and `FLAG_SECURE` | Encrypted HLS with keys behind login | Stops link sharing and casual downloads |
| Paid, licensed from a studio or label | Whatever the licence says, usually DRM | Widevine L1 and FairPlay, offline licences, no casting | Licence audits check for this |
| User-generated (creators upload) | Signed URLs scoped to subscribers | Encrypted HLS, watermarking | Creators expect their paywall to hold |

## What a copy of the app reveals

Run `/mobsec:reverse` on the build and read the strings. In a content app the usual findings are the CDN base URL, the licence server URL, the HLS key URL pattern, and the entitlement field names (`isSubscribed`, `plan`). None of these are secrets if the server does its job: the CDN refuses unsigned requests, the licence server checks the session token, and the entitlement is read from the server, not from a stored flag. If any of them works without a token, the premium check is client-only and the finding is critical in this profile.

## Checklist before release

- [ ] Player screens set `FLAG_SECURE` (Android) and hide content when `isCaptured` is true (iOS)
- [ ] Media bucket is private; URLs are signed and expire within minutes
- [ ] Paid streams use DRM or encrypted HLS with keys behind login
- [ ] Downloads are encrypted or use offline DRM licences, and are excluded from backups
- [ ] Casting and AirPlay match your terms
- [ ] Entitlement comes from the server after a verified purchase (`backend.md`)
- [ ] No `usesCleartextTraffic` or `NSAllowsArbitraryLoads` (`network.md`)

## Related base checks that matter more here

- Premium checks on the phone only (`reverse-engineering.md`): critical in this profile. The server decides what the user may stream and signs the URL or releases the key only then.
- Cleartext HTTP (`network.md`): high. Media over HTTP is saved with one command.
- Purchase verification (`backend.md`): a subscription that the server never verified is free content.

**Retest for the whole profile.** `/mobsec:release <build file>` with `"profiles": ["video"]` in `.mobsec.json`.

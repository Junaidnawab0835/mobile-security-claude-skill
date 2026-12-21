# Profile: kids or education

**What this check finds.** The `kids` profile is applied when the app has an age gate or parental gate, uses classroom terms, mentions COPPA, or includes advertising and tracking SDKs next to child-facing words (`react-native-google-mobile-ads`, `google_mobile_ads`, `expo-ads-admob`, `play-services-ads`, `react-native-fbsdk-next`, `facebook_app_events`). It adds four checks: advertising or tracking SDKs that collect data; no parental gate before purchases and outside links; permissions beyond what the app needs; a store age rating or target-audience declaration that does not match the app. It raises an unused permission to high, because Google Play's Families policy treats permissions strictly for child-directed apps, and location in logs to high. The legal background is COPPA in the US (under 13), GDPR's parental consent age in the EU (13 to 16 by country), Apple's Kids Category rules (Guideline 1.3 and 5.1.4) and Google Play's Families policy. The practical rule that satisfies all of them: collect as little as possible, and nothing for advertising.

## What the profile changes

| Base finding | Base severity | In this profile | Why |
|---|---|---|---|
| `production.permission-unused` | low | high | Families policy forbids unneeded permissions; reviewers check |
| `logs.location` | medium | high | A child's location in a log or a third-party tool is the worst leak this app can have |
| `logs.analytics-email` | medium | high | Personal data to analytics needs parental consent |
| `network.webview-bridge` with remote content | high | high, and any outside link needs a gate | Remote pages can show anything to a child |

Added checks: `no-ad-tracking-sdks`, `parental-gate`, `minimal-permissions`, `age-rating`.

## Questions the setup screen asks for this profile

| Question | Default | Used for |
|---|---|---|
| Is the app made for children, or for a mixed audience that includes children? | Guessed from store files and words in the code | Which store programme applies (Kids Category, Designed for Families) |
| Do children create accounts? | Guessed from auth SDKs | Whether consent and data minimisation checks run |
| Does the app show ads? | Guessed from ad SDKs | Whether the ad SDK check fails or passes with child-directed settings |
| Are there purchases or links to the web? | Guessed from purchase SDKs and `Linking` calls | Whether the parental gate check runs |

## Advertising or tracking SDKs that collect data

**Why it matters.** Ad and analytics SDKs collect the advertising id, device fingerprints and behaviour. For a child-directed app that is illegal without verifiable parental consent under COPPA, and both stores forbid it. Apple's Kids Category bans third-party analytics and advertising unless the SDK collects no identifiers and does not track. Google Play's Families policy allows ads only through self-certified ad SDKs in child-directed mode, forbids the advertising id and other persistent identifiers, and forbids behavioural ads. The Facebook SDK has no child-directed mode and should not be in a kids app at all.

**How mobsec detects it.** Ad and tracking SDKs in dependencies: AdMob or Google Mobile Ads without `tagForChildDirectedTreatment` and `maxAdContentRating` set; Facebook SDK, AppsFlyer, Adjust, Branch, Mixpanel or Amplitude with device id collection on; Firebase Analytics without `google_analytics_adid_collection_enabled = false`; `expo-tracking-transparency` or `AppTrackingTransparency` use (a tracking prompt in a kids app is itself a review rejection). High, critical when the ad SDK is present without child-directed mode.

**Fix.**
- Remove tracking SDKs. For analytics, keep one tool with identifiers off, or none.
- Native Android (Kotlin), Google Mobile Ads:
  ```kotlin
  MobileAds.setRequestConfiguration(RequestConfiguration.Builder()
      .setTagForChildDirectedTreatment(RequestConfiguration.TAG_FOR_CHILD_DIRECTED_TREATMENT_TRUE)
      .setMaxAdContentRating(RequestConfiguration.MAX_AD_CONTENT_RATING_G)
      .build())
  ```
  And in `AndroidManifest.xml`: `<meta-data android:name="google_analytics_adid_collection_enabled" android:value="false" />`.
- React Native / Expo: `react-native-google-mobile-ads` `mobileAds().setRequestConfiguration({ tagForChildDirectedTreatment: true, maxAdContentRating: MaxAdContentRating.G })`. Remove `react-native-fbsdk-next`. Do not call `requestTrackingPermissionsAsync`.
- Flutter: `MobileAds.instance.updateRequestConfiguration(RequestConfiguration(tagForChildDirectedTreatment: TagForChildDirectedTreatment.yes, maxAdContentRating: MaxAdContentRating.g))`. Remove `facebook_app_events`.
- Capacitor: `@capacitor-community/admob` with `tagForChildDirectedTreatment: true` in `initialize()`.
- iOS: the same AdMob configuration through `GADMobileAds.sharedInstance().requestConfiguration`; add `SKAdNetwork` entries only for networks you keep. Never show the ATT prompt.
- Store: enable Google Play's child-directed treatment in the Families declaration, and in App Store Connect choose the Kids Category only if you meet all its rules.

**Retest.** `/mobsec:release <build file>`.

## No parental gate before purchases and outside links

**Why it matters.** A child should not be able to buy, open a browser, email, or reach a social network with one tap. Apple requires a parental gate before purchases, links out of the app and other commerce in the Kids Category (Guideline 1.3). Google Play's Families policy requires that children cannot reach content or purchases meant for adults without an adult's action. A gate is a task a young child cannot do: a written-number maths question, a hold-for-three-seconds gesture, or the device's own authentication for the parent.

**How mobsec detects it.** Calls to `Linking.openURL`, `url_launcher`, `@capacitor/browser`, `Intent.ACTION_VIEW`, `UIApplication.open`, purchase SDK methods, share sheets, and rating prompts that are not preceded by a function or screen named `parentGate`, `parentalGate`, `adultGate`, `askParent` or a biometric check. High.

**Fix.**
- Every framework: one reusable gate component or function, called before each of those actions. Generate a new question each time, never show the answer on the same screen, and require a real action: "Enter the answer: seventeen plus twenty-four" (as words) or `BiometricPrompt` / `LocalAuthentication` for the device owner. Do not cache a passed gate for more than a few minutes.
- React Native / Expo example shape:
  ```tsx
  async function openExternal(url: string) {
    const ok = await showParentGate();   // modal with a word-number question
    if (ok) await WebBrowser.openBrowserAsync(url);
  }
  ```
- Purchases: the gate goes in front of the purchase sheet; the OS password prompt is not a substitute, because "Ask to Buy" may be off.
- Keep outside links to a minimum: a privacy policy and support page behind the gate, nothing else.

**Retest.** `/mobsec:release <build file>` lists each exit point with the gate it found.

## Permissions beyond what the app needs

**Why it matters.** Play's Families policy forbids child-directed apps from requesting location permissions and from transmitting precise location, the advertising id, or other persistent identifiers. Camera, microphone and contacts need a clear in-app purpose. Apple reviewers apply the same scrutiny in the Kids Category. Libraries add permissions through manifest merging, so the merged manifest is what matters.

**How mobsec detects it.** Every `<uses-permission>` in the merged manifest and every `NS*UsageDescription` in `Info.plist`, matched to code that uses it (`production.md`). Any location permission in a child-directed app: high. `READ_CONTACTS`, `RECORD_AUDIO`, `CAMERA`, `READ_PHONE_STATE`, `AD_ID` without matching code: high. The `AD_ID` permission, which the Play Services Ads library adds, is reported even when the ad SDK is present with child-directed mode, because the Families policy requires the ad SDK not to use it.

**Fix.**
- Native Android (Kotlin), Flutter, Capacitor: remove permissions, and strip library-added ones:
  ```xml
  <uses-permission android:name="com.google.android.gms.permission.AD_ID" tools:node="remove" />
  <uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" tools:node="remove" />
  ```
- React Native / Expo: `android.blockedPermissions` in `app.json` for the ones above; remove `expo-location` if unused.
- iOS: remove the matching API use and the purpose string; remove entitlements the app does not need.
- If the app really needs a camera (a drawing app that photographs a page), explain it on screen before the system prompt and process the image on the device.

**Retest.** `/mobsec:release <build file>`.

## Age rating and target-audience declaration

**Why it matters.** Google Play asks for a target age group in "Target audience and content"; declaring an audience that includes children enrols the app in the Families policy, and declaring an adult audience for an app that is clearly for children is a policy violation and a removal. The content rating questionnaire (IARC) must describe the app honestly. Apple's age rating and the Kids Category are separate choices with their own rules; choosing the Kids Category is a promise to follow 1.3 and 5.1.4. Mismatches are a common first-review rejection.

**How mobsec detects it.** Words in the store listing files kept in the repo (`fastlane/metadata`, `store/` folders, `app.json` descriptions) and in the UI that indicate children ("kids", "for ages", "preschool", "classroom", "parents"), compared with a `.mobsec.json` answer about the declared audience. A mismatch, or no answer, is medium with a note on what to declare.

**Fix.** Decide the audience first, then make the code match. If children are in the audience: finish the Families declaration in Play Console, fill the IARC questionnaire, add a privacy policy written for parents, and in App Store Connect set the age rating and decide on the Kids Category. If the app is for a mixed audience, use a neutral age screen (ask for a birth year without saying what unlocks what) and give under-13 users the child-safe mode: no ads, no sign-up with personal data, no chat with strangers.

**Retest.** `/mobsec:release <build file>`.

## Age gate and accounts

Advice. A date-of-birth screen that says "you must be 13" teaches a child to pick an older year; ask neutrally and do not let the user try again immediately. Do not store the birth date; store the computed age band, or nothing. For children, avoid accounts that collect an email or a name: use a device-local profile, or a parent account that creates child profiles. If you must collect a child's personal data, COPPA requires verifiable parental consent before collection, which is a flow most small teams should avoid by design.

A neutral age screen in React Native, as a shape to copy in any framework:
```tsx
// Ask for a birth year only; do not say what the answer unlocks; keep the band, not the year.
const band = year >= new Date().getFullYear() - 12 ? 'child' : 'adult';
await SecureStore.setItemAsync('age_band', band);        // never the year
if (band === 'child') enableChildMode();                  // no ads, no sign-up, no chat
```
Keep the screen's text the same for both outcomes, and do not let the user re-enter a different year on the next launch.

## Personal data in logs, analytics and storage

Advice, raised by this profile. Anything a child types (name, drawing title, voice recording) is personal data. Apply `logs.md` fully, keep analytics event-only, and keep user content on the device or under the parent account's RLS or rules (`backend.md`). The canary note typed into any child-facing text field must stay out of logcat and out of every third-party tool.

## Which store programme applies

| Your audience | Google Play | App Store | What changes in this profile |
|---|---|---|---|
| Only children (under 13) | Target audience includes children; Families policy applies in full; "Designed for Families" optional | Kids Category (age bands 5 and under, 6 to 8, 9 to 11) with Guidelines 1.3 and 5.1.4 | Every check in this file fails the release when unmet |
| Children and adults (a family app, a school app with teachers) | Target audience includes children; Families policy applies to the whole app unless you add a neutral age screen and a child mode | Standard category, honest age rating, parental consent for under-13 data | Ad and tracking rules apply to the child mode; the age gate check runs |
| Adults only, but children might use it (a drawing app) | Declare adults only, and make sure the listing and the UI do not appeal mainly to children | Standard | Profile not applied; the generic checks run |

Declaring adults only for an app that is obviously for children is treated by both stores as a violation, not a loophole.

## What the canary session tests in this profile

| You type | Where | A hit means |
|---|---|---|
| `Canary Note 7f3a` | Any text field a child can type into (name, title, answer) | Child content reaches logs, analytics or shared storage |
| `canary7f3a@example.com` | A parent email field, if any | Parent identity reaches a third party |
| Open an outside link or start a purchase | The app's exit points | Confirms whether the gate appears before the action |

Watch the live traffic too: a request to an ad or analytics host during the session that carries the advertising id confirms `no-ad-tracking-sdks` as critical.

## Related base checks that matter more here

- Permissions and purpose strings (`production.md`): high here; the merged manifest, not your own, is what the store reads.
- Logs and analytics (`logs.md`): any child-typed content in a log or event is personal data without consent.
- WebViews and deep links (`network.md`): remote content inside the app can show anything; keep WebViews to bundled pages and put outside links behind the gate.
- Backend (`backend.md`): classroom apps often give teachers access to many children's records; ownership checks must cover the class membership, not only the user's own row.

## Checklist before release

- [ ] No tracking SDKs; ads, if any, through a certified SDK in child-directed mode with the advertising id disabled
- [ ] Parental gate before purchases, outside links, sharing, rating prompts and support email
- [ ] Merged manifest and `Info.plist` list only permissions the app uses; no location in a child-directed app
- [ ] Play Families declaration, IARC rating, Apple age rating and Kids Category choice all match the app
- [ ] Neutral age screen; no birth date stored; no child personal data collected without a consent flow
- [ ] No child-typed content in logs, analytics or crash tools (`/mobsec:logs` with the canary session)
- [ ] Privacy policy written for parents and linked in the app and both store listings

**Retest for the whole profile.** `/mobsec:release <build file>` with `"profiles": ["kids"]` in `.mobsec.json`.

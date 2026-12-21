# Profile: health, fitness or medical

**What this check finds.** The `health` profile is applied when the app uses HealthKit, Health Connect (`react-native-health`, `health`, `health_connect`, `expo-health`, `androidx.health.connect`) or when the code mentions diagnoses, medication, heart rate or symptoms. It adds five checks: the local database is not encrypted; health terms reach logs, crash reports or analytics; screens that show records allow screenshots; health data is included in backups; there is no export and no delete-my-data path. It raises health data in a log to critical, `allowBackup` on an old target to high, and a login token in plain storage to high. Health data is special in law (HIPAA in the US for covered entities, GDPR Article 9 in the EU, and both stores' health policies) and in consequence: a leaked diagnosis cannot be rotated like a key. Apps in this profile should also get a professional security and privacy review before launch.

## What the profile changes

| Base finding | Base severity | In this profile | Why |
|---|---|---|---|
| `logs.health` | high | critical | A diagnosis in logcat is a reportable breach |
| `device.backup-allowed` | high or low by target SDK | high | Backups copy the records to a laptop or to a cloud account |
| `device.plain-token-storage` | high | high (confirmed on rooted emulator) | The token opens the records |
| `logs.analytics-email` with health terms | medium | critical | Apple and Google forbid health data in analytics and ads |
| `device.screen-capture` on record screens | medium | high | Screenshots of records sync to photo clouds |

Added checks: `local-db-encryption`, `screen-capture-sensitive`, `backup-excludes-health`, `analytics-no-health`, `data-export-delete`.

## Questions the setup screen asks for this profile

| Question | Default | Used for |
|---|---|---|
| Does the app store health records on the phone (not only in the cloud)? | Guessed from database packages | Whether the local encryption check runs |
| Does it read from HealthKit or Health Connect? | Guessed from dependencies | Platform policy checks and purpose strings |
| Is the app used by a clinic or employer (HIPAA, DPA)? | No | Adds a note to book a compliance review; does not change severities |

## Local database not encrypted

**Why it matters.** A SQLite or Realm file with records is readable by anyone who gets the file: from a backup, a rooted phone, a lost unlocked device with USB debugging on, or a future bug that exposes the files folder. Encrypting the database with a key held in Keystore or Keychain means the file alone is useless. On iOS, Data Protection encrypts files at rest with the user's passcode when you ask for the complete level.

**How mobsec detects it.** Database packages in use (`Room`, `sqflite`, `drift`, `isar`, `realm`, `expo-sqlite`, `op-sqlite`, `react-native-sqlite-storage`, `WatermelonDB`, Core Data) without an encryption layer (`SupportFactory` from SQLCipher, `sqflite_sqlcipher`, `sqlcipher_flutter_libs`, `op-sqlite` with the SQLCipher flag, Realm `encryptionKey`, `NSFileProtectionComplete`), while the app writes health terms to it. High. Confirmed on a rooted emulator when the canary note is found in plain text in `/data/data/<package>/databases/`.

**Fix.**
- Native Android (Kotlin): Room with SQLCipher.
  ```kotlin
  val passphrase = KeyStoreHelper.getOrCreateDbKey()        // 32 random bytes, wrapped by an AndroidKeyStore key
  val factory = SupportOpenHelperFactory(passphrase)
  val db = Room.databaseBuilder(context, AppDb::class.java, "health.db").openHelperFactory(factory).build()
  ```
  Dependency: `net.zetetic:sqlcipher-android`. Never derive the passphrase from a constant in code.
- React Native / Expo: `op-sqlite` built with the `OP_SQLITE_USE_SQLCIPHER=1` flag and `open({ name, encryptionKey })`, with the key generated once by `expo-crypto` and stored in `expo-secure-store`. `expo-sqlite` has no encryption; WatermelonDB has none.
- Flutter: `drift` with `sqlcipher_flutter_libs` (`NativeDatabase(file, setup: (db) => db.execute("pragma key = '$key'"))`), or `sqflite_sqlcipher` with `password:`. Key from `flutter_secure_storage`. Isar and Hive offer their own encryption options; use them.
- Capacitor: `@capacitor-community/sqlite` supports SQLCipher encryption on both platforms (`encrypted: true`, with the secret set through its `setEncryptionSecret`). Keep records out of `localStorage` and IndexedDB.
- iOS: turn on the Data Protection capability (sets `NSFileProtectionComplete` as the default for new files), and for Core Data set `NSPersistentStoreFileProtectionKey` to `.complete`. Files are then unreadable while the phone is locked. Add SQLCipher if the file must also resist an unlocked, jailbroken device.

**Retest.** `/mobsec:device` on a rooted emulator; the canary note must not appear in the database files.

## Health terms in logs, crash reports or analytics

**Why it matters.** Logs are readable over USB and get pasted into bug reports. Crash reports and analytics go to third parties and are kept for months. Apple's rule 5.1.3 forbids using HealthKit data for advertising or sending it to analytics not needed for the app's health function; Google's Health Connect policy limits use to what the user asked for. A `logEvent('symptom_added', { symptom })` call breaks both.

**How mobsec detects it.** The `logs.health` term (`diagnosis`, `medication`, `heart_rate`, `blood`, `symptom`, `prescription`) in any log call (critical), in any analytics or crash call (`analytics-no-health`, critical), and in the canary session when you type `Canary Note 7f3a` into a symptom or note field and it shows up in logcat.

**Fix.**
- Every framework: remove the value from the call. Log and track the event name only (`symptom_added`), never the content. Apply the release log stripping from `logs.md`. Add a `beforeSend` or `beforeBreadcrumb` hook in Sentry that drops events with health field names, and keep `sendDefaultPii` false.
- Native Android (Kotlin): `Firebase.analytics.logEvent("symptom_added") {}` with no parameters.
- React Native / Expo: `analytics().logEvent('symptom_added')`; configure PostHog or Mixpanel with autocapture off for screens that show records.
- Flutter: `FirebaseAnalytics.instance.logEvent(name: 'symptom_added')`.
- Capacitor: the same calls through the Firebase or Sentry Capacitor plugins.
- iOS: `Analytics.logEvent("symptom_added", parameters: nil)`.

**Retest.** `/mobsec:logs` with the canary session.

## Screenshots allowed on record screens

**Why it matters.** Screenshots of a lab result or medication list end up in the photo library and in cloud photo backup, and in the app switcher for anyone who picks up the phone. `device.md`, "Sensitive screens that allow screenshots", has the full snippets.

**How mobsec detects it.** Screens named with `record`, `result`, `report`, `medication`, `diagnosis`, `history`, `health`, `medical` without `FLAG_SECURE`, `usePreventScreenCapture`, `FlutterWindowManager.addFlags`, `PrivacyScreen`, or iOS `isCaptured` handling. Confirmed with `adb shell screencap`.

**Fix.** `FLAG_SECURE` on Android in every framework (`expo-screen-capture`, `flutter_windowmanager`, `@capacitor-community/privacy-screen`); on iOS hide the content when `UIScreen.main.isCaptured` is true and blur the window when the app resigns active. Allowing screenshots on purpose (users often want to share a result with a doctor) is a legitimate choice; if you make it, add an in-app share button that exports a PDF and record the finding as accepted.

**Retest.** `/mobsec:device`.

## Health data included in backups

**Why it matters.** `adb backup` on apps targeting Android 11 or lower, Google's cloud backup, device-to-device transfer, and iCloud or computer backups on iOS all copy the app's files. A backup on a shared laptop or a family cloud account is a copy of the records outside your control. HealthKit's own store is only included in encrypted backups; your app's database has no such protection by default.

**How mobsec detects it.** `allowBackup` not false, or `dataExtractionRules` and `fullBackupContent` that do not exclude the database and preferences that hold records (high). iOS: files written to Documents without `isExcludedFromBackup`.

**Fix.**
- Native Android (Kotlin), Flutter, Capacitor: either `android:allowBackup="false"`, or exclusion rules in both `res/xml/data_extraction_rules.xml` (Android 12 and later) and `res/xml/backup_rules.xml` (Android 11 and lower):
  ```xml
  <data-extraction-rules>
      <cloud-backup><exclude domain="database" path="health.db" /><exclude domain="sharedpref" path="auth.xml" /></cloud-backup>
      <device-transfer><exclude domain="database" path="health.db" /><exclude domain="sharedpref" path="auth.xml" /></device-transfer>
  </data-extraction-rules>
  ```
- React Native / Expo: `"android": { "allowBackup": false }` in `app.json`, or a config plugin that writes the rules above.
- iOS:
  ```swift
  var values = URLResourceValues(); values.isExcludedFromBackup = true
  try dbUrl.setResourceValues(values)
  ```
  Do this on the database file and any export folder. Data Protection complete also means a computer backup is encrypted with the device passcode only when the user chose an encrypted backup, so exclusion is still needed.

**Retest.** `/mobsec:device`.

## No export and no delete-my-data path

**Why it matters.** Users have a right to a copy of their health data and to its deletion (GDPR Articles 15 to 20, HIPAA's right of access, and both stores' account deletion rules in `production.md`). Deleting the account without deleting the records, or deleting records only on the phone while the server keeps them, does not meet the requirement.

**How mobsec detects it.** Auth present and no delete-account flow (`production.md`), or a delete flow that only calls the client SDK (`user.delete()`, `signOut`) without a server function that removes rows and storage objects; no export action (`share`, `export`, `download my data`, a CSV or PDF generator) in the app or in the API. Medium; blocks release when account deletion is missing.

**Fix.**
- Server, any backend: one endpoint that returns the user's records as JSON or PDF, and one that deletes the auth user and every row and file tied to the user id. Supabase: an Edge Function with `supabase.auth.admin.deleteUser(user.id)` plus `on delete cascade` on every table that references `auth.users`, and a loop over storage objects under `<user id>/`. Firebase: a function on `auth.user().onDelete` that removes Firestore documents and Storage files, or the "Delete User Data" extension.
- App, every framework: "Export my data" and "Delete my account and data" under settings, each with a confirmation, calling those endpoints. Delete the local database and Keystore or Keychain entries after the server confirms.
- HealthKit and Health Connect data you read but did not create stays in the platform store; say so in the confirmation text.

**Retest.** `/mobsec:release <build file>`.

## Login token in plain storage

**Why it matters.** In this profile the token is the key to the records. `device.md`, "Tokens in plain storage", has the snippets. The severity stays high, and the finding is confirmed when the rooted-emulator run finds the token from the canary session in `shared_prefs`, `RKStorage` (AsyncStorage's SQLite file), `NSUserDefaults` or `localStorage`.

**How mobsec detects it.** As in `device.md`, plus a check that the Supabase or Firebase Auth client was given a secure storage adapter rather than the default AsyncStorage persistence.

**Fix.** `expo-secure-store` or `react-native-keychain` with a "LargeSecureStore" adapter for Supabase sessions, `flutter_secure_storage`, a Keystore and Keychain plugin for Capacitor, Keystore-wrapped encryption on native Android, Keychain with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` on iOS.

**Retest.** `/mobsec:device` on a rooted emulator.

## What the canary session tests in this profile

| You type | Where | A hit means |
|---|---|---|
| `Canary Note 7f3a` | A symptom, note or medication name field | Record content reaches logs, shared storage, analytics or an unencrypted database |
| `canary7f3a@example.com` | The email field at sign-up | Identity reaches a third party together with health events |
| `Canary7f3a!Pw` | The password field | Password reaches logs |

Run it once on a normal phone (logs and shared storage) and once on a rooted emulator (private files and the database). The report labels rooted findings.

## Platform policy items the scanner only lists

- **Health Connect (Android):** each data type needs its own permission in the manifest (`android.permission.health.READ_HEART_RATE`), an activity with the `androidx.health.ACTION_SHOW_PERMISSIONS_RATIONALE` intent filter that shows your privacy policy, and a completed Health Connect declaration form in Play Console. Reading data you do not use is a policy violation.
- **HealthKit (iOS):** `NSHealthShareUsageDescription` and `NSHealthUpdateUsageDescription` purpose strings, the HealthKit capability, and a privacy policy that covers health data. HealthKit data may not be stored in iCloud by you, used for advertising, or sold.
- **Store listing:** the data-safety form (Play) and privacy labels (App Store) must list health data as collected, with its purpose. The canary session is a good way to see which third parties receive it.

## Related base checks that matter more here

- Open database rules (`backend.md`): one user reading another's records is the worst outcome this profile can have. Policies must use `auth.uid()` or `request.auth.uid`; a `to authenticated using (true)` policy on a records table is critical.
- Exported components (`device.md`): an exported activity that shows a record skips your login screen and your biometric lock.
- Permission purpose strings and privacy manifest (`production.md`): HealthKit and Health Connect need both before the store accepts the build.

## Checklist before release

- [ ] Local database encrypted with a key in Keystore or Keychain; iOS Data Protection complete
- [ ] No health terms in logs, crash reports or analytics; canary note stays out of logcat
- [ ] Record screens block screenshots on Android and hide content during iOS capture
- [ ] Database and token files excluded from Android and iOS backups
- [ ] Export and delete-my-data work end to end, including the server
- [ ] Health Connect and HealthKit declarations, purpose strings and privacy policy in place
- [ ] Login token in secure storage; RLS or rules scoped to the user (`backend.md`)
- [ ] A privacy and security review booked before launch

**Retest for the whole profile.** `/mobsec:release <build file>` with `"profiles": ["health"]` in `.mobsec.json`.

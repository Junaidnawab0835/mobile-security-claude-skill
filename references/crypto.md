# Cryptography

**What this check finds.** `/mobsec:crypto` reads the app's source for broken algorithms, ECB mode, keys and IVs written in the code, weak password hashing, and predictable random numbers used for secrets. Each finding carries its OWASP MASTG test and MASWE weakness id.

| Rule | Severity | OWASP |
|---|---|---|
| `crypto.weak-cipher` | high | MASTG-TEST-0221, 0210, MASWE-0007 |
| `crypto.ecb-mode` | high | MASTG-TEST-0232, 0317, MASWE-0007 |
| `crypto.hardcoded-key` | high | MASTG-TEST-0212, 0213, 0214, MASWE-0003 |
| `crypto.static-iv` | high | MASTG-TEST-0309, MASWE-0007 |
| `crypto.weak-hash` | medium | MASTG-TEST-0211, MASWE-0008 |
| `crypto.insecure-random` | medium | MASTG-TEST-0204, 0311, MASWE-0012 |

## Keys written in the code

**Why it matters.** Anything in the app package can be read by anyone who downloads it. A key in the code is a public key, whatever the variable is called.

**Fix.**
- Android (Kotlin): create the key with `KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")` and a `KeyGenParameterSpec` for `PURPOSE_ENCRYPT or PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`. The key never leaves secure hardware.
- Flutter: `Key.fromSecureRandom(32)` once, stored with `flutter_secure_storage`; or use `flutter_secure_storage` directly for small values.
- React Native / Expo: store secrets with `expo-secure-store` or `react-native-keychain`. Do not run CryptoJS with a fixed passphrase.
- iOS: `SymmetricKey(size: .bits256)` stored in the Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, or a Secure Enclave key.

## ECB mode and fixed IVs

**Why it matters.** ECB encrypts equal blocks to equal output, so structure shows through. A fixed IV with CBC leaks whether two messages start the same; with GCM it breaks the encryption entirely. On Android, `Cipher.getInstance("AES")` without a mode is ECB.

**Fix.** `Cipher.getInstance("AES/GCM/NoPadding")` with a new 12-byte random IV per message (`GCMParameterSpec(128, iv)`), stored next to the ciphertext. Dart: `AES(key, mode: AESMode.gcm)` with `IV.fromSecureRandom(12)`. iOS: `AES.GCM.seal(data, using: key)` creates the nonce for you.

## Password hashing

**Why it matters.** MD5 and SHA-1 are fast, so stolen hashes are cracked with lookup tables in seconds.

**Fix.** Do not hash passwords in the app. Send them over TLS to the server, and hash there with Argon2id, bcrypt or scrypt. Supabase and Firebase Auth already do this.

## Predictable random numbers

**Why it matters.** `Math.random()`, `java.util.Random` and Dart's `Random()` are predictable. Codes and tokens made with them can be guessed.

**Fix.** `SecureRandom` (Android), `Random.secure()` (Dart), `crypto.getRandomValues` or `expo-crypto` `getRandomBytes` (JavaScript), `SecRandomCopyBytes` (iOS). Better: let the server create tokens, codes and invite links.

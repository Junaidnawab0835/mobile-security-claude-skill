# Resilience and local authentication

**What this check finds.** `/mobsec:resilience` looks for tamper protections in the source, biometric locks that can be bypassed, and hardening flags in the native binaries and signing certificate of the build. OWASP lists these under MASVS-RESILIENCE and MASVS-AUTH. They slow an attacker down; they do not replace server-side checks.

| Rule | Default | OWASP |
|---|---|---|
| `resilience.root-detection-missing` | low, payments medium | MASTG-TEST-0324, 0240, MASWE-0051 |
| `resilience.debugger-detection-missing` | low | MASTG-TEST-0352, 0401, MASWE-0064 |
| `resilience.hook-detection-missing` | low | MASWE-0065 |
| `resilience.emulator-detection-missing` | low | MASWE-0053 |
| `resilience.attestation-missing` | low, payments, health and video medium | MASWE-0054, MASWE-0056 |
| `resilience.integrity-check-missing` | low | MASTG-TEST-0338, 0387, MASWE-0057 |
| `resilience.screen-lock-check-missing` | low | MASTG-TEST-0247, 0248, MASWE-0017 |
| `resilience.biometric-no-crypto` | medium (Android), low; payments and health high | MASTG-TEST-0327, MASWE-0020 |
| `resilience.biometric-fallback` | low, payments medium | MASTG-TEST-0326, 0268, MASWE-0021 |
| `resilience.biometric-enrollment` | medium, payments and health high | MASTG-TEST-0328, 0270, MASWE-0022 |
| `resilience.strictmode` | low | MASTG-TEST-0265, MASWE-0061 |
| `resilience.native-debug-symbols` | medium with DWARF, low with a symbol table | MASTG-TEST-0288, 0219, MASWE-0061 |
| `resilience.native-no-pie` | medium | MASTG-TEST-0222, 0228, MASWE-0045 |
| `resilience.native-no-canary` | low | MASTG-TEST-0223, 0229, MASWE-0045 |
| `resilience.no-arc` | low | MASTG-TEST-0230, MASWE-0045 |
| `resilience.apk-v1-only` | medium | MASTG-TEST-0224, MASWE-0056 |
| `resilience.weak-signing-key` | medium | MASTG-TEST-0225, MASWE-0056 |

Missing-control findings appear only for the payments, health and video app types, and not at all when a RASP SDK (freeRASP, Talsec, Appdome, DexGuard, iXGuard, Promon, Approov and similar) is found.

## Biometric locks

**Why it matters.** `BiometricPrompt.authenticate(info)`, `local_auth.authenticate`, `expo-local-authentication` and `LAContext.evaluatePolicy` return success or failure. A hooking tool such as Frida can make them report success. Tying the prompt to a key means the secret only exists after a real match.

**Fix.**
- Android (Kotlin): `KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT or PURPOSE_DECRYPT).setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true)`, then `prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))` and use the returned cipher.
- iOS: store the secret with `SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)`.
- Flutter: `flutter_secure_storage` with biometric access options on both platforms, or verify on your server after the prompt.
- React Native / Expo: `expo-secure-store` `requireAuthentication: true`, or `react-native-keychain` with `accessControl: BIOMETRY_CURRENT_SET`.

## Native binaries

**Why it matters.** Symbol tables and DWARF sections name every function. Text relocations mean the code is not position independent. C code without a stack protector is easier to exploit after a memory bug.

**Fix.** Keep the NDK and Xcode defaults: release builds stripped, `-fPIC`, `-fstack-protector-strong`, ARC on. For Flutter, build with `--obfuscate --split-debug-info=<dir>`. For third-party libraries, update them.

## Signing

**Why it matters.** APKs signed only with the v1 JAR scheme can be modified on older Android versions without breaking the signature. RSA keys under 2048 bits are too short.

**Fix.** Let Android Gradle Plugin or `apksigner` sign (v2 and v3 are on by default). For a short upload key on Play, request an upload key reset in Play Console.

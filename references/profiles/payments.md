# Profile: payments, banking, wallet or e-commerce

**What this check finds.** The `payments` profile is applied when the app uses Stripe, Plaid, RevenueCat, PayPal, Razorpay, Braintree or Square SDKs, or when the code talks about balances, wallets, checkout, card numbers, IBANs or payouts. It adds six checks: screen capture allowed on balance, card and transfer screens; card data stored or logged; purchases trusted from the app; no biometric or PIN check before a payment or after the app returns from the background; no certificate pinning on payment calls; sensitive values left on the clipboard. It raises missing pinning to high, a purchase trusted from the client to critical, a login token in plain storage to critical, and a card number in a log to critical. It also prints advice about session timeouts and root detection that the scanner cannot verify. Apps that move money should also get a professional security test (plan, section 12); this profile is the floor, not the ceiling.

## What the profile changes

| Base finding | Base severity | In this profile | Why |
|---|---|---|---|
| `network.pinning-missing` | medium | high | A reader on the network path is a realistic threat for money |
| `backend.purchase-client-trusted` | high | critical | Free premium, or free goods |
| `device.plain-token-storage` | high | critical | The token moves money |
| `logs.card` | critical | critical (confirmed by canary if a card field exists) | Card data in logs is a PCI breach |
| `device.screen-capture` on balance and card screens | medium | high | Screenshots sync to cloud photo libraries |

Added checks: `screen-capture-sensitive`, `card-data-storage`, `purchase-server-verification`, `biometric-recheck`, `pinning-present`, `clipboard-sensitive`.

## Screen capture on balance, card and transfer screens

**Why it matters.** A screenshot of a card, a balance or a transfer confirmation lands in the photo library, in iCloud or Google Photos, and in the recent-apps switcher visible to anyone glancing at the phone. Malware with screen recording permission sees the same.

**How mobsec detects it.** Screens whose file or route name matches `card`, `wallet`, `balance`, `payment`, `checkout`, `transfer`, `payout`, `pin` or `otp` without `FLAG_SECURE`, `usePreventScreenCapture`, `FlutterWindowManager.addFlags`, `PrivacyScreen` or iOS `isCaptured` handling. Confirmed on the phone with `adb shell screencap` while the screen is open.

**Fix.** The same code as `device.md`, "Sensitive screens that allow screenshots", applied to every screen in the list above. Short form:
- Native Android (Kotlin): `window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)` in the activity, or per Compose screen in a `DisposableEffect`.
- React Native / Expo: `usePreventScreenCapture()` from `expo-screen-capture` in each screen component.
- Flutter: `FlutterWindowManager.addFlags(FlutterWindowManager.FLAG_SECURE)` in `initState`, cleared in `dispose`.
- Capacitor: `@capacitor-community/privacy-screen` enabled for the app, since most pages in a payments app are sensitive.
- iOS: hide amounts and card details when `UIScreen.main.isCaptured` is true; blur the window in `sceneWillResignActive` so the app switcher shows nothing. Screenshots cannot be blocked.

**Retest.** `/mobsec:device`.

## Card numbers stored or logged

**Why it matters.** A full card number (PAN), expiry and CVV in your database, SharedPreferences, AsyncStorage or logs puts you in PCI DSS scope as a merchant storing card data, which almost no small team can meet. CVV may never be stored after authorisation, by anyone. A card form you built yourself, posting to your server, has the same effect. The provider SDKs exist so the card number goes from the user's phone to the provider and you only ever see a token.

**How mobsec detects it.** Fields or variables named `cardNumber`, `card_number`, `pan`, `cvv`, `cvc`, `expiry` written to storage or a database, sent to your own API instead of the provider, or logged (`logs.card`, critical). A `TextInput` for a card number that is not the provider's component (`CardField`, `PaymentSheet`, `CardFormField`, `CardElement`). Any storage of these values is critical.

**Fix.** Use the provider's UI component and tokenization, and delete any card columns.
- Native Android (Kotlin): Stripe `PaymentSheet` or `CardInputWidget`; the server creates a `PaymentIntent` and the app confirms it with the client secret.
- React Native / Expo: `@stripe/stripe-react-native` `<CardField />` or `presentPaymentSheet()`. Never read `cardDetails.number`; the SDK does not expose it for this reason.
- Flutter: `flutter_stripe` `CardField` or `Stripe.instance.presentPaymentSheet()`.
- Capacitor: `@capacitor-community/stripe` `presentPaymentSheet`.
- iOS: `PaymentSheet` from `StripePaymentSheet`, or Apple Pay through `PKPaymentAuthorizationController`.
- Server: create intents and customers, store only the provider's `customer_id` and `payment_method_id`, and the last four digits and brand for display.

**Retest.** `/mobsec:logs` with a test card in the canary session, `/mobsec:device`, `/mobsec:backend`.

## Purchases trusted from the app

**Why it matters.** This is the finding that costs money directly. If the server grants a subscription, credits or an order because the app said the payment succeeded, a modified app says so for free. `backend.md`, "Purchases trusted from the app", has the full server snippets for Google Play, the App Store, RevenueCat and Stripe webhooks.

**How mobsec detects it.** As in `backend.md`, plus: order totals and discounts computed in the app and posted to the server (`total`, `amount`, `price`, `discount`, `coupon` in a request body that the server uses without recomputing). Critical.

**Fix.** The server computes prices from its own catalogue, validates coupons itself, creates the payment with that amount, and grants access only from a signature-checked webhook or a store API call. The app displays what the server returns.

**Retest.** `/mobsec:backend`.

## No biometric or PIN check before a payment or after returning from the background

**Why it matters.** A phone left unlocked on a table, or handed to a friend to show a photo, should not allow a transfer. A re-check with Face ID, Touch ID, fingerprint or the device PIN before a payment, and when the app returns after a few minutes in the background, keeps the session useful for the owner only. Pair it with a session timeout on the server so an old token also stops working.

**How mobsec detects it.** Payment or transfer actions with no call to `BiometricPrompt`, `LocalAuthentication.authenticateAsync`, `local_auth` `authenticate`, `LAContext.evaluatePolicy`, or a biometric Capacitor plugin on the path; no `AppState` or lifecycle handler that locks the app after background time. Advice-level unless the app moves money, then medium.

**Fix.**
- Native Android (Kotlin):
  ```kotlin
  val prompt = BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {
      override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { submitTransfer() }
  })
  prompt.authenticate(BiometricPrompt.PromptInfo.Builder()
      .setTitle("Confirm transfer")
      .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
      .build())
  ```
- React Native / Expo:
  ```ts
  const result = await LocalAuthentication.authenticateAsync({ promptMessage: 'Confirm transfer', disableDeviceFallback: false });
  if (!result.success) return;
  ```
  Lock on resume: listen to `AppState` and require a re-check when the app was in the background for more than, say, two minutes.
- Flutter: `await LocalAuthentication().authenticate(localizedReason: 'Confirm transfer', options: const AuthenticationOptions(biometricOnly: false));` and `WidgetsBindingObserver.didChangeAppLifecycleState` for the resume lock.
- Capacitor: `@aparajita/capacitor-biometric-auth` `authenticate()`; `App.addListener('appStateChange', ...)` for the resume lock.
- iOS: `LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Confirm transfer")`.
- Server, every framework: the biometric check is a UI gate. The server still verifies the token, applies a short access-token lifetime (15 minutes is common for banking) and re-checks limits.

**Retest.** `/mobsec:release <build file>` lists the check with the file where the prompt was found.

## Certificate pinning on payment calls

**Why it matters.** In this profile, pinning moves from optional to expected. `network.md`, "Certificate pinning missing", has the trade-offs, the SPKI hash command and the snippets per framework. Pin the hosts that carry login and money: your API, and nothing else. Provider SDKs (Stripe, Plaid) handle their own connections; do not try to pin them.

**How mobsec detects it.** As in `network.md`, scoped to hosts used by auth and payment code. High.

**Fix.** Network security config `<pin-set>` with a backup pin and an expiry on Android (covers native, Flutter and Capacitor), `react-native-ssl-public-key-pinning` for Expo and React Native, TrustKit or a `URLSessionDelegate` on iOS. Plan the rotation before you ship the pin.

**Retest.** `/mobsec:network`.

## Sensitive values left on the clipboard

**Why it matters.** Copying an account number, IBAN or one-time code puts it on the clipboard, where every app that the user switches to can read it (Android shows a toast since Android 12, iOS shows a banner since iOS 14, but neither blocks the read). The value stays until it is overwritten.

**How mobsec detects it.** `Clipboard.setString`, `ClipboardManager.setPrimaryClip`, `Clipboard.setData`, `UIPasteboard.general.string =` with values named account, iban, otp, code, card, without a sensitive flag or a later clear. Low to medium.

**Fix.**
- Native Android (Kotlin):
  ```kotlin
  val clip = ClipData.newPlainText("account", iban).apply {
      if (Build.VERSION.SDK_INT >= 33) description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
  }
  clipboard.setPrimaryClip(clip)
  handler.postDelayed({ if (Build.VERSION.SDK_INT >= 28) clipboard.clearPrimaryClip() }, 60_000)
  ```
  The sensitive flag hides the value in the Android 13 clipboard preview.
- React Native / Expo: `expo-clipboard` has no expiry option; call `Clipboard.setStringAsync('')` after 60 seconds with a timer, and tell the user the clipboard will clear.
- Flutter: `Clipboard.setData(ClipboardData(text: iban))` then `Future.delayed(const Duration(seconds: 60), () => Clipboard.setData(const ClipboardData(text: '')))`.
- Capacitor: `@capacitor/clipboard` `write({ string })`, same timer pattern.
- iOS: `UIPasteboard.general.setItems([[UTType.plainText.identifier: iban]], options: [.expirationDate: Date().addingTimeInterval(60), .localOnly: true])`. `localOnly` keeps it off Universal Clipboard.

**Retest.** `/mobsec:release <build file>`.

## E-commerce: prices, coupons and orders

**Why it matters.** A shop app has the same problems as a wallet with a different vocabulary. If the app sends `total: 0.01`, the server must not charge 0.01. If the app sends `coupon: LAUNCH50` a hundred times, the server must not apply it a hundred times. If the app asks for `/orders/42`, the server must check that order 42 belongs to the caller.

**How mobsec detects it.** Request bodies carrying `total`, `amount`, `price`, `discount` or `coupon` that the server uses without recomputing from its own catalogue; coupon and checkout routes without a rate limit; order routes that filter by id alone (`backend.md`, "Routes that take an id from the client"). High; the order ownership case is critical here because orders hold addresses and card brands.

**Fix.**
- Server: compute the total from product ids and quantities against your own price table, validate the coupon once per user and order, and pass only that amount to Stripe (`amount` on the PaymentIntent) or to the Checkout Session line items. Store `user_id` on every order and include it in every query.
- App, every framework: send product ids and quantities, not prices. Display the total the server returns.
- Stripe Checkout and Payment Links do the price computation on Stripe's side from your catalogue; prefer them when you can.

**Retest.** `/mobsec:backend`.

## Checklist before release

- [ ] Card entry only through the provider SDK; no card columns in your database; no card values in logs
- [ ] `FLAG_SECURE` on card, balance, transfer and checkout screens; iOS switcher blur
- [ ] Login token in Keystore or Keychain, never AsyncStorage or SharedPreferences
- [ ] Purchases and orders granted only from a webhook or store API call on the server
- [ ] Prices, discounts and totals computed on the server
- [ ] Biometric or PIN before transfers and after background time
- [ ] Pinning on your API hosts with a backup pin and an expiry
- [ ] Clipboard marked sensitive and cleared after copying account numbers
- [ ] Rate limits on login, OTP, coupon and checkout routes
- [ ] A professional security test booked before launch

## Root and jailbreak detection

Advice only. Detecting a rooted or jailbroken device lets you warn the user or refuse high-value actions, and some payment partners require it. It only slows an attacker: every client-side check can be removed from the app. Prefer a server-verified attestation (Play Integrity API on Android, App Attest on iOS), where the server, not the app, decides what the verdict means. Libraries: RootBeer (Android), `jail-monkey` (React Native), `flutter_jailbreak_detection` (Flutter), `capacitor-jailbreak-root-detection` (Capacitor), and on iOS checks for writable paths outside the sandbox and known jailbreak URL schemes. Never store the verdict in the app and trust it later; the server should receive the attestation token on each sensitive request.

## Session timeout

Advice only. Keep access tokens short (15 to 30 minutes) and refresh tokens revocable on the server. Lock the UI after a few minutes in the background (previous section). Sign the user out on the server when the password changes or a new device logs in. Supabase: set the JWT expiry under Authentication settings and use `supabase.auth.signOut({ scope: 'global' })` on password change. Firebase: revoke refresh tokens with `admin.auth().revokeRefreshTokens(uid)` and check `auth_time` in rules or functions.

**Retest for the whole profile.** `/mobsec:release <build file>` with `"profiles": ["payments"]` in `.mobsec.json`, then a professional test before launch.

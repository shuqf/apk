# OnePlus Attestation Diagnostic

Android Studio project for testing Android Keystore key attestation, primarily on OnePlus 10T / OxygenOS 15.

- Creates a temporary EC P-256 key in Android Keystore with a fresh attestation challenge.
- Reads the returned X.509 certificate chain and Android Key Attestation extension (OID 1.3.6.1.4.1.11129.2.1.17).
- Displays attestation / KeyMint security levels, challenge match, certificate details and selected RootOfTrust values.
- Performs a sign/verify self-test and deletes the temporary key.
- Does not require root and does not access, export, replace, or modify factory private keys or Keybox.

**Limitations:** This diagnostic does not validate the chain against Google's current trust anchors or revocation list. A successful generated-key test does not guarantee Play Integrity or Engineering Mode will pass. Treat parsing failures as inconclusive.

## Build
Open this directory in Android Studio with JDK 17 and Android SDK Platform 35, then build the app.

Command line: `gradle assembleDebug`

APK: `app/build/outputs/apk/debug/app-debug.apk`

Official references:
- https://developer.android.com/privacy-and-security/security-key-attestation
- https://source.android.com/docs/security/features/keystore/attestation

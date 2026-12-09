# 03. Cryptography and key handling

Most mobile crypto bugs are not about algorithms. They are about where the key lives and who generated the IV.

## Rules

1. Use the platform. Android Keystore with AES-GCM, or Tink. iOS CryptoKit and the Secure Enclave. Do not write your own primitives or wrap OpenSSL yourself. (CRYP-01)
2. Generate keys on device, inside hardware backed storage, marked non exportable. (CRYP-02)
3. Let the platform generate IVs and nonces. With Keystore, leave `setRandomizedEncryptionRequired(true)`. With CryptoKit, `AES.GCM.seal` creates the nonce.
4. Use `SecureRandom` or `SecRandomCopyBytes` for anything that guards something. (CRYP-03)
5. A key derived from a 4 or 6 digit PIN is brute forceable offline in seconds. If you must use a PIN, wrap the real key with a hardware key that has attempt limits, or verify the PIN on the server.

## Auth bound keys

For keys that approve actions (transfer signing, token unwrap):

- Android: `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`, `setInvalidatedByBiometricEnrollment(true)`. Use the key through `BiometricPrompt.CryptoObject`.
- iOS: Secure Enclave P-256 key with `SecAccessControlCreateWithFlags(..., .privateKeyUsage, .biometryCurrentSet)`.

Then the server sends a challenge, the device signs it with the auth bound key, and the server verifies with the public key registered at enrollment. Hooking the biometric callback gets the attacker nothing, because there is no signature without the hardware. (AUTH-03, AUTH-04)

## Grep list for code review

```
Cipher.getInstance("AES")        # defaults to ECB on many providers
"AES/ECB
"DES" "RC4" "MD5" "SHA1"
IvParameterSpec(byteArrayOf(     # static IV
SecretKeySpec("                  # hardcoded key
java.util.Random kotlin.random.Random Math.random
CC_MD5 CC_SHA1 kCCOptionECBMode
```

Each hit needs a reason or a fix. MD5 for a cache key is fine. MD5 for integrity of a downloaded config is not.

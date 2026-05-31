// Cryptographic misuse patterns for droidsaw-apk.
//
// Matches string literals that appear in the DEX string pool when the app
// uses weak or misconfigured cryptographic primitives. All strings here are
// taken directly from Android/JCA API identifiers — they are exact substrings
// of what appears in compiled DEX when a developer calls
// Cipher.getInstance("AES/ECB/PKCS5Padding") or similar.
//
// Severity guide:
//   critical — broken by design (ECB mode, no padding on RSA, RC4)
//   high     — deprecated/weak (DES, 3DES, RC2, MD5 password hashing)
//   medium   — situationally weak (SHA-1, static IV patterns)
//   info     — worth reviewing but not inherently broken
//
// Author: droidsaw-apk

rule aes_ecb_mode
{
    meta:
        category = "crypto"
        description = "AES in ECB mode — deterministic, leaks plaintext structure, almost always wrong in application code"
        severity = "critical"
        cwe = "CWE-327"

    strings:
        $ecb1 = "AES/ECB"
        $ecb2 = "AES_ECB"
        // Without explicit mode, Android defaults to ECB on some providers
        $ecb3 = "getInstance(\"AES\")"

    condition:
        any of them
}

rule rsa_no_padding
{
    meta:
        category = "crypto"
        description = "RSA without padding (NoPadding) — vulnerable to textbook RSA attacks; plaintext can be recovered"
        severity = "critical"
        cwe = "CWE-780"

    strings:
        $np1 = "RSA/ECB/NoPadding"
        $np2 = "RSA/NONE/NoPadding"

    condition:
        any of them
}

rule rc4_rc2_weak_cipher
{
    meta:
        category = "crypto"
        description = "RC4 or RC2 stream cipher — RC4 has known biases and is prohibited in TLS; RC2 has weak key schedule"
        severity = "critical"
        cwe = "CWE-327"

    strings:
        $rc4a = "\"RC4\""
        $rc4b = "ARCFOUR"
        $rc2  = "\"RC2\""

    condition:
        any of them
}

rule pkcs1_v1_5_rsa
{
    meta:
        category = "crypto"
        description = "RSA PKCS#1 v1.5 encryption padding — vulnerable to Bleichenbacher/ROBOT oracle attacks; prefer OAEP"
        severity = "medium"
        cwe = "CWE-780"

    strings:
        $p1 = "RSA/ECB/PKCS1Padding"
        $p2 = "RSA/NONE/PKCS1Padding"

    condition:
        any of them
}

rule custom_prng
{
    meta:
        category = "crypto"
        description = "SHA1PRNG — Android's SHA1PRNG had a well-known seeding flaw pre-4.2; avoid for security-sensitive random generation"
        severity = "medium"
        cwe = "CWE-338"

    strings:
        $prng = "SHA1PRNG"

    condition:
        $prng
}

rule des_weak_cipher
{
    meta:
        category = "crypto"
        description = "DES / Triple-DES (DESede) — single DES has a 56-bit key (brute-forceable); 3DES is deprecated (64-bit block, Sweet32 birthday attack). Prefer AES-GCM."
        severity = "high"
        cwe = "CWE-327"

    strings:
        $des1 = "DES/ECB" ascii wide nocase
        $des2 = "DES/CBC" ascii wide nocase
        $des3 = "DESede" ascii wide nocase fullword
        $des4 = "Cipher.getInstance(\"DES" ascii wide nocase

    condition:
        any of them
}

rule blowfish_weak_cipher
{
    meta:
        category = "crypto"
        description = "Blowfish block cipher — 64-bit block exposes Sweet32 birthday-bound collisions on long ciphertexts; superseded by AES. Flag for review."
        severity = "medium"
        cwe = "CWE-327"

    strings:
        $bf1 = "Blowfish" ascii wide nocase fullword

    condition:
        any of them
}

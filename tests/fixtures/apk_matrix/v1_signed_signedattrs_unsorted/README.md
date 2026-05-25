# v1_signed_signedattrs_unsorted

v1-signed APK whose CERT.RSA SignerInfo carries `signedAttrs` PRESENT
with two attributes laid out on the wire in non-canonical order:

- `[0]` body wire order: `messageDigest`, then `contentType`.
- Canonical (DER-sorted) order: `contentType`, then `messageDigest`
  (by X.690 §11.6 lexicographic compare on full TLV encodings — the
  PKCS#9 OIDs end in `..09.03` and `..09.04` respectively).

The signature is computed over `SHA-256(canonical_set_form)`, where
`canonical_set_form = 0x31 ‖ len ‖ contentType ‖ messageDigest`. The
wire body in the `[0]` IMPLICIT field is the reverse.

## What the fixture exercises

- **Without the guard behavior**: `extract_first_signerinfo` re-tagged the `[0]`
  body verbatim as a SET → verifier digested the non-canonical form →
  RSA verify failed → `V1SignatureValidity::NotVerified { reason:
  RsaVerifyFailed }` → `v1_pkcs7_validity = "not_verified"`.
- **With the guard behavior**: the walker splits the body into
  per-attribute TLVs, sorts by X.690 §11.6, and re-emits as a SET in
  DER-canonical order → verifier digests the canonical form → RSA
  verify succeeds → `v1_pkcs7_validity = "verified"`.

This is the same shape produced by Microsoft signtool–style timestamped
JARs and some legacy J2SE / enterprise PKI flows. `apksigner` /
`jarsigner` canonical-sort internally and verify these correctly;
droidsaw now matches.

## Cryptographic primitives

Ephemeral RSA-2048 + self-signed X.509 cert built at test time, same
generator as the sibling `v1_signed` / `v1_signed_tampered` fixtures.

Synth: `synth_fixture("v1_signed_signedattrs_unsorted", ...)` →
`v1_signed_apk_bytes_signedattrs_unsorted(...)` in
`tests/fixture_ratchet.rs`.

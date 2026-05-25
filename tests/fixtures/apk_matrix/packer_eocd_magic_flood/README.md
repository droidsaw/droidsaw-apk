# packer_eocd_magic_flood

Real APK followed by a 64-byte tail of repeated `PK\x05\x06` magic
(16 signatures back-to-back, no padding). The flood is written past
the real EOCD record; the real EOCD's `comment_length` stays at 0,
so spec-compliant backward-scanners (like the `zip` crate's
`ZipArchive::new`) still locate the real EOCD and parse the APK.

The fixture exercises two behaviours of the `DoubleEocd` detector:

1. **Adversarial-allocation bound**. Without the validation guard, the
   `offsets: Vec<u64>` was uncapped — a 64 KiB flood of magic would
   push ~16 384 entries and format a multi-MB `detail` string per
   anomaly. With the guard the vec is capped at `MAX_EOCD_OFFSETS = 16` and
   the `count` field carries the pre-cap validated-EOCD count.
2. **Structural-validation gate**. Each of the 16 flood candidates
   reads the next 18 bytes as its 22-byte EOCD header. Those bytes are
   other magic signatures, so `cd_size`/`cd_offset`/`comment_length`
   decode to nonsense values; both structural gates reject the
   candidate. Only the real EOCD (comment_length = 0, CD pointing at
   valid offsets before itself) passes validation.

**Golden**: `zip_anomaly_count = 0`. The flood produces zero anomalies
with the guard — validated-count is 1, the `DoubleEocd` trigger condition
(`validated_count > 1`) is false, and the real EOCD carries no
suspicious comment.

Without the guard behaviour: `scan_tail_for_eocds` returned 17 offsets (1 real +
16 flood), `DoubleEocd` fired, `detail` string listed all 17 in hex.

Synth: `synth_fixture("packer_eocd_magic_flood", ...)` → append
`b"PK\x05\x06" × 16` to the finalized ZIP buffer.

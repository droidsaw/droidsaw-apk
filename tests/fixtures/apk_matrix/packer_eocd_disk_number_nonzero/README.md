# packer_eocd_disk_number_nonzero

Minimal APK with the EOCD `total_entries` field patched to `2` while
`entries_on_this_disk` stays at `1`. Other disk fields canonical.

Per PKWARE APPNOTE §4.4.21-§4.4.24 single-volume APKs always satisfy:

- `disk_number = 0`
- `disk_with_cd_start = 0`
- `entries_on_this_disk == total_entries`

A deviation in any of those fields is structurally invalid (multi-
volume single-file is nonsense for an APK) and a known packer / anti-
analysis signal. The fixture mutates `total_entries` specifically
because (a) `zip::ZipArchive` rejects `disk_number != 0` outright
("multi-disk files not implemented"), and (b) the zip crate uses
`entries_on_this_disk` to drive its CDFH-iteration loop — so a
mismatch on `total_entries` (which the crate reads but doesn't iterate
on) is the only one that survives parse and lets the droidsaw detector
fire.

**Golden**: `zip_anomaly_count = 1`. The new
`ZipAnomalyKind::NonZeroDiskNumber` variant fires with
`disk_number = 0, disk_with_cd_start = 0, entries_on_this_disk = 1,
total_entries = 2`. Detection-only at this pass; severity classification
+ response routing are deferred (matches `SuspiciousEocdComment` /
`DoubleEocd` sibling pattern).

Synth: `synth_fixture("packer_eocd_disk_number_nonzero", ...)` →
`write_zip` a minimal APK with one `resources.arsc` entry, then
`patch_eocd_total_entries(&mut bytes, 2)`.

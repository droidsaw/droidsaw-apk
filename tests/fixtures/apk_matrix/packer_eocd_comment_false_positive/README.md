# packer_eocd_comment_false_positive

Real APK with a 4 KB EOCD comment that contains a literal `PK\x05\x06`
byte sequence at offset 2000 inside the comment. This shape exercises
the `DoubleEocd` detector's structural-validation gate: the in-comment
magic bytes are NOT a real EOCD record — they sit inside another
anomaly's data field.

**Without the validation guard**: `scan_tail_for_eocds` walked the
trailing 64 KiB looking for the magic signature and counted the
in-comment occurrence as a second EOCD. `DoubleEocd` fired alongside
`SuspiciousEocdComment`, producing a spurious high-severity signal on
what is only a comment-smuggling pattern.

**With the guard**: `scan_tail_for_eocds` validates each magic candidate
against the 22-byte EOCD header layout:

1. `central_directory_offset + central_directory_size <= offset` — CD
   must lie before the record that ends it.
2. `offset + 22 + comment_length <= file_size` — the fixed header plus
   declared comment must fit in the file.

The in-comment `PK\x05\x06` reads junk comment bytes as its header
fields; both gates fail. Only the real EOCD survives, so `DoubleEocd`
does NOT fire.

**Golden**: `zip_anomaly_count = 1` — the surviving `SuspiciousEocdComment`
anomaly (4 KB non-empty comment). `DoubleEocd` is absent by design.

Synth: `synth_fixture("packer_eocd_comment_false_positive", ...)` →
`splice_eocd_comment(&mut bytes, &4096-byte comment with magic at 2000)`.

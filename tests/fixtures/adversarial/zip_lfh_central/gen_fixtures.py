#!/usr/bin/env python3
"""Generate adversarial APK fixtures for the LFH-vs-central-directory
differential detector (CWE-436 ZIP-container interpretation conflicts).

Each fixture is a minimal but real APK (one `classes.dex` + one
`resources.arsc`, both stored uncompressed) whose central directory is
consistent enough for `libziparchive` / zip-rs to parse it, while a
single local file header (or the leading bytes) diverges to model a
known attack:

  clean.apk              control — LFH and CD agree; fires no new finding.
  lfh_size_mismatch.apk  LFH compressed/uncompressed size of classes.dex
                         mangled away from the CD value (BadPack).
  lfh_method_mismatch.apk LFH compression_method of classes.dex set to
                         Deflate while the CD (and the actual stored
                         bytes) say Stored (ZIP-schizophrenia).
  encryption_flag.apk    classes.dex LFH general-purpose bit 0 set
                         (Oblivion) — CD left clear so the archive still
                         extracts (Android reads the CD; jadx/zipfile,
                         reading the LFH, would refuse).
  leading_non_zip.apk    ELF magic prepended; the trailing EOCD still
                         parses (Janus generalization / polymock
                         content-type evasion).

These are crafted by hand (struct-pack) rather than via Python's
`zipfile`, because `zipfile` keeps the LFH and CD in lock-step and would
not let us introduce the divergence. The bytes are committed so the
Rust integration test (`tests/zip_lfh_central_differential.rs`) can load
them and so a reviewer can cross-check on-device-equivalent tools
(`unzip -l`, `zipinfo`, `apktool`) against the same artifact.

Re-run after editing:  python3 gen_fixtures.py
"""

import struct
import os

OUT_DIR = os.path.dirname(os.path.abspath(__file__))

LFH_SIG = 0x04034B50
CD_SIG = 0x02014B50
EOCD_SIG = 0x06054B50

GP_ENCRYPTED = 0x0001  # general-purpose bit 0
METHOD_STORED = 0
METHOD_DEFLATE = 8


def crc32(data: bytes) -> int:
    import zlib

    return zlib.crc32(data) & 0xFFFFFFFF


def minimal_dex() -> bytes:
    """0x70-byte DEX header zone with magic + method_ids_size=1.

    Matches the synthetic DEX shape used by the crate's existing
    integration tests; `Apk::parse` accepts it as a DEX without needing
    a valid string-pool / type table.
    """
    v = bytearray(0x70)
    v[0:8] = b"dex\n035\0"
    struct.pack_into("<I", v, 0x50, 1)  # method_ids_size = 1
    return bytes(v)


def empty_arsc() -> bytes:
    # RES_TABLE_TYPE(0x0002), header_size=12, total_size=12, package_count=0
    return struct.pack("<HHII", 0x0002, 12, 12, 0)


class Entry:
    def __init__(self, name, data, *, lfh_gp=0, lfh_method=METHOD_STORED,
                 lfh_csize=None, lfh_usize=None, cd_gp=0,
                 cd_method=METHOD_STORED):
        self.name = name.encode("utf-8")
        self.data = data
        self.crc = crc32(data)
        self.lfh_gp = lfh_gp
        self.lfh_method = lfh_method
        # None => use the true (CD-authoritative) size.
        self.lfh_csize = lfh_csize if lfh_csize is not None else len(data)
        self.lfh_usize = lfh_usize if lfh_usize is not None else len(data)
        self.cd_gp = cd_gp
        self.cd_method = cd_method


def build_zip(entries, prepend=b"") -> bytes:
    """Assemble a ZIP from entries with independent LFH and CD fields.

    Offsets stored in the CD/EOCD are relative to the start of the ZIP
    stream (i.e. they ignore `prepend`); spec-compliant readers that
    support a prepended self-extracting stub recompute the delta from the
    EOCD position, so the archive still parses with leading bytes.
    """
    out = bytearray(prepend)
    zip_base = len(prepend)
    local_offsets = []

    for e in entries:
        local_offsets.append(len(out) - zip_base)
        # Local file header (PKWARE 4.3.7).
        out += struct.pack(
            "<IHHHHHIIIHH",
            LFH_SIG, 20, e.lfh_gp, e.lfh_method, 0, 0,
            e.crc, e.lfh_csize, e.lfh_usize, len(e.name), 0,
        )
        out += e.name
        out += e.data

    cd_start = len(out) - zip_base
    cd = bytearray()
    for e, off in zip(entries, local_offsets):
        # Central-directory file header (PKWARE 4.3.12).
        cd += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            CD_SIG, 20, 20, e.cd_gp, e.cd_method, 0, 0,
            e.crc, len(e.data), len(e.data), len(e.name), 0, 0, 0, 0, 0, off,
        )
        cd += e.name
    out += cd
    cd_size = len(cd)

    # End of central directory (PKWARE 4.3.16).
    out += struct.pack(
        "<IHHHHIIH",
        EOCD_SIG, 0, 0, len(entries), len(entries), cd_size, cd_start, 0,
    )
    return bytes(out)


def write(name: str, data: bytes):
    path = os.path.join(OUT_DIR, name)
    with open(path, "wb") as f:
        f.write(data)
    print(f"wrote {name} ({len(data)} bytes)")


def main():
    dex = minimal_dex()
    arsc = empty_arsc()

    # clean control — LFH and CD agree everywhere.
    write("clean.apk", build_zip([
        Entry("classes.dex", dex),
        Entry("resources.arsc", arsc),
    ]))

    # BadPack: LFH sizes of classes.dex mangled away from the CD.
    write("lfh_size_mismatch.apk", build_zip([
        Entry("classes.dex", dex, lfh_csize=len(dex) + 4096,
              lfh_usize=len(dex) + 4096),
        Entry("resources.arsc", arsc),
    ]))

    # ZIP-schizophrenia: LFH says Deflate, CD (and the bytes) say Stored.
    write("lfh_method_mismatch.apk", build_zip([
        Entry("classes.dex", dex, lfh_method=METHOD_DEFLATE,
              cd_method=METHOD_STORED),
        Entry("resources.arsc", arsc),
    ]))

    # Oblivion: classes.dex LFH encryption flag set; CD left clear so the
    # archive still extracts on a CD-reading runtime.
    write("encryption_flag.apk", build_zip([
        Entry("classes.dex", dex, lfh_gp=GP_ENCRYPTED, cd_gp=0),
        Entry("resources.arsc", arsc),
    ]))

    # Janus generalization / polymock: ELF magic prepended; trailing EOCD
    # still parses.
    write("leading_non_zip.apk", build_zip([
        Entry("classes.dex", dex),
        Entry("resources.arsc", arsc),
    ], prepend=b"\x7fELF\x02\x01\x01\x00"))


if __name__ == "__main__":
    main()

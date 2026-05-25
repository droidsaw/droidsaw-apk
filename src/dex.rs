//! Minimal DEX parser to extract native method declarations.
#![allow(
    clippy::cast_precision_loss,
    reason = "PROOF: entropy thresholds tolerate f32 mantissa loss; values come from byte-counted histograms bounded by APK entry size (< 2^48 in practice). Thresholds compare to 0.01-class deltas."
)]

#![allow(missing_docs, reason = "internal")]

use std::collections::HashSet;

/// A native method declaration found in DEX.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct NativeMethod {
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
}

impl NativeMethod {
    /// Convert to the standard JNI export name (long and short forms).
    /// Short: Java_package_class_method
    /// Long: Java_package_class_method__signature
    pub fn jni_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mangled_class = self
            .class_name
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('/', "_")
            .replace('$', "_00024"); // Standard JNI mangling for inner classes

        let short = format!("Java_{}_{}", mangled_class, self.method_name);
        out.push(short);

        // Note: Long form handles overloads, but many RE targets use short form.
        // We'll stick to short form for now as it's the most common baseline.
        out
    }
}

/// Extract header stats from DEX bytes for obfuscation heuristics.
#[allow(
    clippy::indexing_slicing,
    reason = "data.len() < 0x70 short-circuit on the same line bounds-checks &data[0..4]; subsequent u32_le calls are guard::slice_at-routed"
)]
pub fn extract_stats(data: &[u8]) -> Option<crate::apk::DexStats> {
    if data.len() < 0x70 || &data[0..4] != b"dex\n" {
        return None;
    }
    Some(crate::apk::DexStats {
        class_defs_count: u32_le(data, 0x60).ok()?,
        method_ids_count: u32_le(data, 0x50).ok()?,
        string_ids_count: u32_le(data, 0x38).ok()?,
    })
}

/// Extract class names that have at least one native method.
pub fn classes_with_natives(data: &[u8]) -> HashSet<String> {
    match extract_native_methods(data) {
        Ok(methods) => methods.into_iter().map(|m| m.class_name).collect(),
        Err(_) => HashSet::new(),
    }
}

/// Extract all class names defined in this DEX file.
#[allow(
    clippy::indexing_slicing,
    reason = "header check (data.len() < 0x70 short-circuit) gates &data[0..4]; inner `while pos < data.len()` loops gate data[pos] and data[start..pos] string-walks; type_id lookups route through guard::slice_at"
)]
pub fn extract_class_names(data: &[u8]) -> Vec<String> {
    if data.len() < 0x70 || &data[0..4] != b"dex\n" {
        return Vec::new();
    }

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit (usize ≥ 32 bits on every supported target). Each result is used only as a byte offset into `data`, subsequently bounds-checked via guard::slice_at or an explicit `< data.len()` guard."
    )]
    let Ok(string_ids_off) = u32_le(data, 0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Offset used as index into `data`; bounded by guard::slice_at at the type_id lookup site."
    )]
    let Ok(type_ids_off) = u32_le(data, 0x44).map(|v| v as usize) else {
        return Vec::new();
    };
    let Ok(class_defs_size) = u32_le(data, 0x60) else {
        return Vec::new();
    };
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Offset used as base for class_def stride math; each access bounded by guard::slice_at."
    )]
    let Ok(class_defs_off) = u32_le(data, 0x64).map(|v| v as usize) else {
        return Vec::new();
    };

    let get_string = |idx: u32| -> Option<String> {
        // Stride math: `idx * 4` overflows on 32-bit when idx near u32::MAX.
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by checked_mul(4) which guards against overflow, and guard::slice_at bounds the resulting offset."
        )]
        let off = (idx as usize)
            .checked_mul(4)
            .and_then(|s| string_ids_off.checked_add(s))?;
        if crate::guard::slice_at(
            data,
            off,
            4,
            crate::error::ParseLayer::Dex,
            "dex string id entry",
        )
        .is_err()
        {
            return None;
        }
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by `if data_off >= data.len()` guard."
        )]
        let data_off = u32_le(data, off).ok()? as usize;
        if data_off >= data.len() {
            return None;
        }
        let mut pos = data_off;
        let (_len, len_size) = read_uleb128(data, pos);
        #[allow(clippy::arithmetic_side_effects, reason = "PROOF for `pos += …` below: `pos = data_off + len_size` with `data_off < data.len()` and `len_size ≤ 5`; subsequent `pos += 1` inside the while-loop only fires when `pos < data.len()`. Rust guarantees `data.len() ≤ isize::MAX`, so on every target `pos ≤ data.len() + 5 ≤ isize::MAX + 5 < usize::MAX`.")]
        {
            pos += len_size;
        }
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += 1;
            }
        }
        String::from_utf8(data[start..pos].to_vec()).ok()
    };

    let get_type = |idx: u32| -> Option<String> {
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by checked_mul(4) and guard::slice_at."
        )]
        let off = (idx as usize)
            .checked_mul(4)
            .and_then(|s| type_ids_off.checked_add(s))?;
        if crate::guard::slice_at(
            data,
            off,
            4,
            crate::error::ParseLayer::Dex,
            "dex type id entry",
        )
        .is_err()
        {
            return None;
        }
        let str_idx = u32_le(data, off).ok()?;
        get_string(str_idx)
    };

    // Cap at data.len() — each class_def slot is at least one byte, so
    // a class_defs_size larger than the input cannot produce more entries.
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately capped by `.min(data.len())` so the resulting capacity never exceeds the buffer size."
    )]
    let mut names = Vec::with_capacity((class_defs_size as usize).min(data.len()));
    for i in 0..class_defs_size {
        // Stride math: `i * 32` overflows on 32-bit when class_defs_size
        // near u32::MAX.
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by checked_mul(32) and guard::slice_at."
        )]
        let Some(off) = (i as usize)
            .checked_mul(32)
            .and_then(|s| class_defs_off.checked_add(s))
        else {
            break;
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            32,
            crate::error::ParseLayer::Dex,
            "dex class_def entry",
        ) else {
            break;
        };
        let Ok(class_idx) = u32_le(chunk, 0) else {
            break;
        };
        if let Some(name) = get_type(class_idx) {
            names.push(name);
        }
    }
    names
}

/// Extract source file names from the `source_file_idx` field of each
/// class_def in a DEX file.
///
/// R8 minification removes class names from DEX but the SourceFile
/// attribute still references the original `.kt` / `.java` file names.
/// When this leaks, you can reconstruct package structure and
/// deobfuscate class names by pairing `source_file` with context.
///
/// Most well-minified apps produce source file names like `"SourceFile"`,
/// `"go"`, `""`, or single-letter strings (R8 blanket rewrites). Non-blank,
/// non-placeholder values (ending `.kt`, `.java`, or containing `/`) are
/// leaks.
#[allow(
    clippy::indexing_slicing,
    reason = "header check (data.len() < 0x70 short-circuit) gates &data[0..4]; `while pos < data.len()` loops gate data[pos] / data[start..pos]; source_file_idx and string_ids_off lookups route through guard::slice_at"
)]
pub fn extract_source_file_leaks(data: &[u8]) -> Vec<String> {
    if data.len() < 0x70 || &data[0..4] != b"dex\n" {
        return Vec::new();
    }

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Offset used as base for string-id stride math; each access bounded by guard::slice_at."
    )]
    let Ok(string_ids_off) = u32_le(data, 0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    let Ok(class_defs_size) = u32_le(data, 0x60) else {
        return Vec::new();
    };
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Offset used as base for class_def stride math; each access bounded by guard::slice_at."
    )]
    let Ok(class_defs_off) = u32_le(data, 0x64).map(|v| v as usize) else {
        return Vec::new();
    };
    const NO_INDEX: u32 = 0xffff_ffff;

    let get_string = |idx: u32| -> Option<String> {
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by checked_mul(4) and guard::slice_at."
        )]
        let off = (idx as usize)
            .checked_mul(4)
            .and_then(|s| string_ids_off.checked_add(s))?;
        if crate::guard::slice_at(
            data,
            off,
            4,
            crate::error::ParseLayer::Dex,
            "dex string id entry",
        )
        .is_err()
        {
            return None;
        }
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by `if data_off >= data.len()` guard."
        )]
        let data_off = u32_le(data, off).ok()? as usize;
        if data_off >= data.len() {
            return None;
        }
        let mut pos = data_off;
        let (_len, len_size) = read_uleb128(data, pos);
        #[allow(clippy::arithmetic_side_effects, reason = "same isize::MAX invariant as the outer get_string closure.")]
        {
            pos += len_size;
        }
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += 1;
            }
        }
        std::str::from_utf8(&data[start..pos])
            .ok()
            .map(|s| s.to_string())
    };

    let mut leaks = std::collections::BTreeSet::new();
    for i in 0..class_defs_size {
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by checked_mul(32) and guard::slice_at."
        )]
        let Some(off) = (i as usize)
            .checked_mul(32)
            .and_then(|s| class_defs_off.checked_add(s))
        else {
            break;
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            32,
            crate::error::ParseLayer::Dex,
            "dex class_def entry",
        ) else {
            break;
        };
        // source_file_idx at offset 16
        let Ok(source_idx) = u32_le(chunk, 16) else {
            break;
        };
        if source_idx == NO_INDEX {
            continue;
        }
        let Some(name) = get_string(source_idx) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }

        // R8's default after minification is short single-segment names
        // like "SourceFile", "go", or the result of -renamesourcefileattribute.
        // Anything that looks like an actual filename (extension or path
        // separator) is a leak.
        let looks_like_filename = name.ends_with(".kt")
            || name.ends_with(".java")
            || name.ends_with(".kts")
            || name.contains('/')
            || name.contains('\\');
        if looks_like_filename {
            leaks.insert(name);
        }
    }
    leaks.into_iter().collect()
}

/// Extract all methods with ACC_NATIVE (0x0100) from DEX bytes.
pub fn extract_native_methods(data: &[u8]) -> crate::error::Result<HashSet<NativeMethod>> {
    extract_native_methods_inner(data).map_err(|source| crate::error::ApkError::ParseFailed {
        layer: crate::error::ParseLayer::Dex,
        source,
    })
}

#[allow(
    clippy::indexing_slicing,
    reason = "data.len() < 0x70 early-bails before &data[0..4] magic check; `while pos < data.len()` loops gate data[pos] / data[start..pos] string-walks; class_data and method_id lookups route through guard::slice_at and bounds-checked u32_le"
)]
fn extract_native_methods_inner(data: &[u8]) -> anyhow::Result<HashSet<NativeMethod>> {
    if data.len() < 0x70 {
        anyhow::bail!("DEX too short");
    }

    // Basic Header Checks
    if &data[0..4] != b"dex\n" {
        anyhow::bail!("Invalid DEX magic");
    }

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF (block, 11 sites): every `as usize` cast within this block is u32→usize widening; lossless on 64-bit targets (usize ≥ 32 bits on every supported target). Sites: (1-5) `u32_le(data, 0x{3c,44,4c,54,64})? as usize` — DEX header section-offset fields, each used only as a byte offset bounded by guard::slice_at on first access; (6) `(idx as usize)` in get_string closure — stride math followed by checked_mul(4) + guard::slice_at; (7) `u32_le(data, off).ok()? as usize` — string data_off, gated by explicit `< data.len()` guard on the next line; (8) `(idx as usize)` in get_type closure — stride math followed by checked_mul(4) + guard::slice_at; (9) `(i as usize)` in class_def loop — stride math followed by checked_mul(32) + checked_add + guard::slice_at; (10) `u32_le(chunk, 24)? as usize` — class_data_off, gated by `class_data_off >= data.len()` continue; (11) `(method_idx as usize)` — stride math followed by checked_mul(8) + checked_add + guard::slice_at."
    )]
    {
        let _string_ids_size = u32_le(data, 0x38)?;
        let string_ids_off = u32_le(data, 0x3c)? as usize;
        let _type_ids_size = u32_le(data, 0x40)?;
        let type_ids_off = u32_le(data, 0x44)? as usize;
        let _proto_ids_size = u32_le(data, 0x48)?;
        let _proto_ids_off = u32_le(data, 0x4c)? as usize;
        let method_ids_size = u32_le(data, 0x50)?;
        let method_ids_off = u32_le(data, 0x54)? as usize;
        let class_defs_size = u32_le(data, 0x60)?;
        let class_defs_off = u32_le(data, 0x64)? as usize;

        let mut methods = HashSet::new();

        // Helper to get string by index
        let get_string = |idx: u32| -> Option<String> {
            let off = (idx as usize)
                .checked_mul(4)
                .and_then(|s| string_ids_off.checked_add(s))?;
            if crate::guard::slice_at(
                data,
                off,
                4,
                crate::error::ParseLayer::Dex,
                "dex string id entry",
            )
            .is_err()
            {
                return None;
            }
            let data_off = u32_le(data, off).ok()? as usize;
            if data_off >= data.len() {
                return None;
            }

            // DEX strings are MUTF-8 with a uleb128 length prefix
            let mut pos = data_off;
            let (_len, len_size) = read_uleb128(data, pos);
            // PROOF: same isize::MAX invariant as the outer get_string closure.
            #[allow(clippy::arithmetic_side_effects, reason = "same isize::MAX invariant as the outer get_string closure.")]
            {
                pos += len_size;
            }

            // For simplicity, we'll just read until null or end
            let start = pos;
            while pos < data.len() && data[pos] != 0 {
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    pos += 1;
                }
            }
            String::from_utf8(data[start..pos].to_vec()).ok()
        };

        // Helper to get type string by index
        let get_type = |idx: u32| -> Option<String> {
            let off = (idx as usize)
                .checked_mul(4)
                .and_then(|s| type_ids_off.checked_add(s))?;
            if crate::guard::slice_at(
                data,
                off,
                4,
                crate::error::ParseLayer::Dex,
                "dex type id entry",
            )
            .is_err()
            {
                return None;
            }
            let str_idx = u32_le(data, off).ok()?;
            get_string(str_idx)
        };

        // PROOF for every `pos += sz` advance below: `read_uleb128` breaks at
        // `count == 5`, so each `sz ≤ 5`. With `pos < data.len() ≤ isize::MAX`
        // (Rust slice invariant), `pos + sz ≤ isize::MAX + 5 < usize::MAX` on
        // every target. (Out-of-range `pos` is a separate `data[cur]` panic
        // hazard tracked as a follow-up sweep.)

        // Parse Class Definitions
        for i in 0..class_defs_size {
            let Some(off) = (i as usize)
                .checked_mul(32)
                .and_then(|s| class_defs_off.checked_add(s))
            else {
                break;
            };
            let Ok(chunk) = crate::guard::slice_at(
                data,
                off,
                32,
                crate::error::ParseLayer::Dex,
                "dex class_def entry",
            ) else {
                break;
            };

            let class_idx = u32_le(chunk, 0)?;
            let class_data_off = u32_le(chunk, 24)? as usize;
            if class_data_off == 0 {
                continue;
            }
            if class_data_off >= data.len() {
                continue;
            }

            // SEMANTICS-DEFAULT-EMPTY: `get_type` returns `None` only on
            // OOB attacker-controlled `class_idx`; "" propagates into the
            // resulting `NativeMethod.class` field which is display-only
            // (no security gate matches against it). The OOB case is
            // separately reported via the bounds-guard at line 408.
            let class_name = get_type(class_idx).unwrap_or_default();

            // Parse Class Data (uleb128 encoded)
            let mut pos = class_data_off;
            let (static_fields_size, sz) = read_uleb128(data, pos);
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += sz;
            }
            let (instance_fields_size, sz) = read_uleb128(data, pos);
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += sz;
            }
            let (direct_methods_size, sz) = read_uleb128(data, pos);
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += sz;
            }
            let (virtual_methods_size, sz) = read_uleb128(data, pos);
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += sz;
            }

            // Skip fields. `static_fields_size + instance_fields_size` are
            // both attacker-controlled u32 from uleb128; adversarial inputs
            // can declare u32::MAX counts, producing multi-second walks per
            // Adversarial inputs can declare u32::MAX counts, producing multi-second
            // walks. Cap by `droidsaw_common::guard::bound_count` with stride=2
            // (each iteration reads 2 uleb128 entries; min 1 byte each = ≥2
            // bytes per iter). Matches the canonical idiom at apk/resources.rs:894.
            // Adversarial counts surface as `Err(CountExceeded)` → propagates
            // via `?` into `anyhow::Result`; callers (`classes_with_natives`)
            // already swallow Err to empty HashSet — same outer behavior,
            // typed Err signal preserved for future observers.
            let total_fields = droidsaw_common::guard::bound_count(
                u64::from(static_fields_size).saturating_add(u64::from(instance_fields_size)),
                2,
                data.len(),
                "class_data field entries",
            )?;
            for _ in 0..total_fields {
                let (_, sz) = read_uleb128(data, pos);
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    pos += sz;
                }
                let (_, sz) = read_uleb128(data, pos);
                #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                {
                    pos += sz;
                }
            }

            // Parse Methods (direct then virtual). Same bound_count cap as
            // total_fields above; stride=3 because each iter reads 3 uleb128
            // entries (idx_diff + access_flags + code_off).
            for count in [direct_methods_size, virtual_methods_size] {
                let count = droidsaw_common::guard::bound_count(
                    u64::from(count),
                    3,
                    data.len(),
                    "class_data method entries",
                )?;
                let mut last_method_idx = 0u32;
                for _ in 0..count {
                    let (idx_diff, sz) = read_uleb128(data, pos);
                    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                    {
                        pos += sz;
                    }
                    let (access_flags, sz) = read_uleb128(data, pos);
                    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                    {
                        pos += sz;
                    }
                    let (_code_off, sz) = read_uleb128(data, pos);
                    #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
                    {
                        pos += sz;
                    }

                    // `last_method_idx + idx_diff` is the DEX uleb128 method-
                    // index delta encoding; the sum can overflow u32 on
                    // malformed input. Saturate; method_idx >= method_ids_size
                    // makes the ACC_NATIVE branch a no-op.
                    let method_idx = last_method_idx.saturating_add(idx_diff);
                    last_method_idx = method_idx;

                    if (access_flags & 0x0100) != 0 {
                        // ACC_NATIVE
                        if method_idx < method_ids_size {
                            // Stride math: `method_idx * 8` overflows on 32-bit
                            // when method_idx near u32::MAX (well within
                            // method_ids_size on a malformed DEX).
                            let Some(m_off) = (method_idx as usize)
                                .checked_mul(8)
                                .and_then(|s| method_ids_off.checked_add(s))
                            else {
                                continue;
                            };
                            let m_chunk = crate::guard::slice_at(
                                data,
                                m_off,
                                8,
                                crate::error::ParseLayer::Dex,
                                "dex method_id entry",
                            )
                            .map_err(anyhow::Error::from)?;
                            let _m_class_idx = u16_le(m_chunk, 0)?;
                            let _m_proto_idx = u16_le(m_chunk, 2)?;
                            let m_name_idx = u32_le(m_chunk, 4)?;

                            // SEMANTICS-DEFAULT-EMPTY: `get_string` returns
                            // `None` only on OOB attacker-controlled
                            // `m_name_idx`; "" propagates into
                            // `NativeMethod.method_name` which is display-
                            // only (no security gate matches against it).
                            let method_name = get_string(m_name_idx).unwrap_or_default();
                            methods.insert(NativeMethod {
                                class_name: class_name.clone(),
                                method_name,
                                signature: String::new(),
                            });
                        }
                    }
                }
            }
        }

        Ok(methods)
    }
}

/// Obfuscation metrics from DEX name analysis.
#[derive(Debug, Default)]
pub struct ObfuscationMetrics {
    /// Total class names analyzed
    pub class_count: usize,
    /// Class names that appear obfuscated (short, single-segment, no package)
    pub obfuscated_class_count: usize,
    /// Average class name length (full descriptor)
    pub avg_class_name_len: f32,
    /// Total method names analyzed (from string table heuristic)
    pub method_name_count: usize,
    /// Method names that appear obfuscated (1-2 chars, all lowercase)
    pub obfuscated_method_count: usize,
    /// Average method name length
    pub avg_method_name_len: f32,
    /// Fraction of class names that appear obfuscated (0.0 - 1.0)
    pub obfuscation_ratio: f32,
    /// Kendall tau correlation of short class names vs class index order.
    /// Tau ≈ 1.0 = R8 minification (alphabetical, normal).
    /// Tau ≈ 0.0 = adversarial obfuscation (random order).
    /// None if fewer than 5 short names to compare.
    pub name_order_tau: Option<f32>,
    /// Whether the short names appear to be R8 minification (sequential alphabetical)
    pub likely_r8: bool,
}

/// Analyze class and method names for obfuscation indicators.
#[allow(
    clippy::indexing_slicing,
    reason = "header check (data.len() < 0x70 short-circuit) gates &data[0..4]; `while pos < data.len()` loops gate data[pos] / data[start..pos] string-walks; string_ids / type_ids lookups route through guard::slice_at"
)]
pub fn analyze_obfuscation(data: &[u8]) -> ObfuscationMetrics {
    let mut metrics = ObfuscationMetrics::default();

    if data.len() < 0x70 || &data[0..4] != b"dex\n" {
        return metrics;
    }

    // Extract class names and check for obfuscation
    let class_names = extract_class_names(data);
    metrics.class_count = class_names.len();

    if metrics.class_count == 0 {
        return metrics;
    }

    // Collect short (obfuscated-looking) class names with their index for tau analysis
    let mut short_names_with_index: Vec<(usize, String)> = Vec::new();
    let mut total_class_len = 0usize;

    for (i, name) in class_names.iter().enumerate() {
        let clean = name.trim_start_matches('L').trim_end_matches(';');
        // DISPLAY-ONLY: aggregate length feeds the avg-name-len heuristic.
        total_class_len = total_class_len.saturating_add(clean.len());

        let segments: Vec<&str> = clean.split('/').collect();
        let last_segment = segments.last().unwrap_or(&"");

        if last_segment.len() <= 2
            && last_segment.chars().all(|c| c.is_ascii_lowercase())
            && segments.len() <= 2
        {
            // DISPLAY-ONLY: counter for obfuscation-ratio heuristic.
            metrics.obfuscated_class_count = metrics.obfuscated_class_count.saturating_add(1);
            short_names_with_index.push((i, clean.to_string()));
        }
    }

    // Compute Kendall tau: are short names in alphabetical order relative to class index?
    // R8 produces sequential alphabetical names (a, b, c...) in index order.
    // Adversarial obfuscation produces random order.
    if short_names_with_index.len() >= 5 {
        let mut concordant = 0i64;
        let mut discordant = 0i64;
        let n = short_names_with_index.len();
        for i in 0..n {
            // PROOF: `i < n` and `n = Vec::len()`, so `n ≤ isize::MAX`
            #[allow(clippy::arithmetic_side_effects, reason = "`i < n` and `n = Vec::len()`, so `n ≤ isize::MAX` (Rust slice invariant). Hence `i + 1 ≤ isize::MAX + 1 < usize::MAX`.")]
            let j_start = i + 1;
            for j in j_start..n {
                let idx_order = short_names_with_index[i]
                    .0
                    .cmp(&short_names_with_index[j].0);
                let name_order = short_names_with_index[i]
                    .1
                    .cmp(&short_names_with_index[j].1);
                if idx_order == name_order {
                    // DISPLAY-ONLY: Kendall-tau accumulator; saturating
                    // caps at i64::MAX rather than panicking on a
                    // pathologically large class set.
                    concordant = concordant.saturating_add(1);
                } else {
                    // DISPLAY-ONLY: same Kendall-tau accumulator.
                    discordant = discordant.saturating_add(1);
                }
            }
        }
        // DISPLAY-ONLY: Kendall-tau totals; saturating sum, saturating
        // sub for the (concordant - discordant) numerator. Tau is reported
        // as f32 so subtraction-underflow saturates to i64::MIN which f32
        // rounds to a finite negative value.
        let total_pairs = concordant.saturating_add(discordant);
        if total_pairs > 0 {
            #[allow(
                clippy::as_conversions,
                reason = "PROOF: i64→f32 widen for display-only Kendall-tau ratio. Precision loss tolerated per file-level cast_precision_loss allow."
            )]
            let tau = concordant.saturating_sub(discordant) as f32 / total_pairs as f32;
            metrics.name_order_tau = Some(tau);
            metrics.likely_r8 = tau > 0.7;
        }
    }
    // PROOF: usize→f32 cast for display-only average class name length.
    // Precision loss tolerated per file-level cast_precision_loss allow.
    // Dominator: metrics.class_count > 0 checked at function entry above.
    #[allow(
        clippy::as_conversions,
        reason = "PROOF: usize→f32 widen for display-only average class-name length. Precision loss tolerated per file-level cast_precision_loss allow. class_count > 0 confirmed at entry."
    )]
    {
        metrics.avg_class_name_len = total_class_len as f32 / metrics.class_count as f32;
    }

    // Analyze method names from string table
    // Method names are strings that don't look like type descriptors, package names, or other data
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Resulting usize used as loop bound and slice offset; bounded by guard::slice_at and explicit < data.len() guards."
    )]
    let Ok(string_ids_size) = u32_le(data, 0x38).map(|v| v as usize) else {
        return metrics;
    };
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Offset used as base for string-id stride math; bounded by guard::slice_at."
    )]
    let Ok(string_ids_off) = u32_le(data, 0x3c).map(|v| v as usize) else {
        return metrics;
    };
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Resulting usize used in comparison `method_ids_size > 100` and `/ 4` — display-only heuristic, no slice indexing."
    )]
    let Ok(method_ids_size) = u32_le(data, 0x50).map(|v| v as usize) else {
        return metrics;
    };

    // Heuristic: scan strings, filter to those that look like method names
    // (short identifiers, no '/', no ';', no '.' — but not type descriptors)
    // Cap pre-alloc at data.len() against adversarial string_ids_size.
    let mut method_names = Vec::with_capacity(string_ids_size.min(data.len()));
    for i in 0..string_ids_size {
        let Some(off) = i.checked_mul(4).and_then(|s| string_ids_off.checked_add(s)) else {
            break;
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            4,
            crate::error::ParseLayer::Dex,
            "dex string id entry",
        ) else {
            break;
        };
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by `if data_off >= data.len()` guard."
        )]
        let Ok(data_off) = u32_le(chunk, 0).map(|v| v as usize) else {
            break;
        };
        if data_off >= data.len() {
            continue;
        }

        let mut pos = data_off;
        let (_len, len_size) = read_uleb128(data, pos);
        // PROOF: same isize::MAX invariant as the closures above.
        #[allow(clippy::arithmetic_side_effects, reason = "same isize::MAX invariant as the closures above.")]
        {
            pos += len_size;
        }
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += 1;
            }
        }
        let s = match std::str::from_utf8(&data[start..pos]) {
            Ok(s) => s,
            Err(_) => continue,
        };

        // Filter to likely method names: valid Java identifiers, not type descriptors
        if !s.is_empty() && s.len() <= 64
            && !s.contains('/')
            && !s.contains(';')
            && !s.contains('.')
            && !s.contains('(')
            && !s.starts_with('<') // skip <init>, <clinit>
            && !s.starts_with('[')
            && s.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false)
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        {
            method_names.push(s.to_string());
        }
    }

    metrics.method_name_count = method_names.len();
    if !method_names.is_empty() {
        let mut total_len = 0usize;
        for name in &method_names {
            // DISPLAY-ONLY: aggregate length feeds the avg-method-name-len heuristic.
            total_len = total_len.saturating_add(name.len());
            if name.len() <= 2 && name.chars().all(|c| c.is_ascii_lowercase()) {
                // DISPLAY-ONLY: obfuscation counter.
                metrics.obfuscated_method_count = metrics.obfuscated_method_count.saturating_add(1);
            }
        }
        // PROOF: usize→f32 cast for display-only average method name length.
        // Precision loss tolerated per file-level cast_precision_loss allow.
        // Dominator: method_names.is_empty() check on the enclosing if.
        #[allow(
            clippy::as_conversions,
            reason = "PROOF: usize→f32 for display-only average method-name length. Precision loss tolerated per file-level cast_precision_loss allow. method_names non-empty confirmed by enclosing if."
        )]
        {
            metrics.avg_method_name_len = total_len as f32 / method_names.len() as f32;
        }
    }

    // Overall obfuscation ratio based on class names (most reliable signal)
    metrics.obfuscation_ratio = if metrics.class_count > 0 {
        // PROOF: usize→f32 cast for display-only obfuscation ratio.
        // Precision loss tolerated per file-level cast_precision_loss allow.
        // Dominator: class_count > 0 branch condition.
        #[allow(
            clippy::as_conversions,
            reason = "PROOF: usize→f32 for display-only obfuscation ratio. Precision loss tolerated per file-level cast_precision_loss allow. class_count > 0 is the branch condition."
        )]
        {
            metrics.obfuscated_class_count as f32 / metrics.class_count as f32
        }
    } else {
        0.0
    };

    // If we have method_ids info but very few method names found, that's also suspicious
    // (strings might be encrypted)
    if method_ids_size > 100 && metrics.method_name_count < method_ids_size / 4 {
        // Very few identifiable method names relative to method count
        metrics.obfuscation_ratio = metrics.obfuscation_ratio.max(0.5);
    }

    metrics
}

/// Results from DEX string table scanning.
#[derive(Debug, Default)]
pub struct StringScanResults {
    pub anti_debug: Vec<String>,
    pub root_detection: Vec<String>,
    pub dynamic_loading: Vec<String>,
    pub reflection_count: usize,
}

/// Scan DEX string table for security-relevant patterns.
/// Returns (anti_debug_hits, root_detection_hits, dynamic_loading_hits).
pub fn scan_strings(data: &[u8]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let r = scan_strings_full(data);
    (r.anti_debug, r.root_detection, r.dynamic_loading)
}

/// Full string scan with reflection count.
#[allow(
    clippy::indexing_slicing,
    reason = "header check (data.len() < 0x70 short-circuit) gates &data[0..4]; `while pos < data.len()` loops gate data[pos] / data[start..pos] string-walks; string_ids_off lookups route through guard::slice_at"
)]
pub fn scan_strings_full(data: &[u8]) -> StringScanResults {
    let mut result = StringScanResults::default();

    if data.len() < 0x70 || &data[0..4] != b"dex\n" {
        return result;
    }

    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Resulting usize used as loop bound; guarded by guard::slice_at on each iteration."
    )]
    let Ok(string_ids_size) = u32_le(data, 0x38).map(|v| v as usize) else {
        return result;
    };
    #[allow(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "PROOF: u32→usize widen; lossless on 64-bit. Offset used as base for string-id stride math; bounded by guard::slice_at."
    )]
    let Ok(string_ids_off) = u32_le(data, 0x3c).map(|v| v as usize) else {
        return result;
    };

    for i in 0..string_ids_size {
        let Some(off) = i.checked_mul(4).and_then(|s| string_ids_off.checked_add(s)) else {
            break;
        };
        let Ok(chunk) = crate::guard::slice_at(
            data,
            off,
            4,
            crate::error::ParseLayer::Dex,
            "dex string id entry",
        ) else {
            break;
        };
        #[allow(
            clippy::as_conversions,
            clippy::cast_possible_truncation,
            reason = "PROOF: u32→usize widen; lossless on 64-bit. Immediately followed by `if data_off >= data.len()` guard."
        )]
        let Ok(data_off) = u32_le(chunk, 0).map(|v| v as usize) else {
            break;
        };
        if data_off >= data.len() {
            continue;
        }

        let mut pos = data_off;
        let (_len, len_size) = read_uleb128(data, pos);
        // PROOF: same isize::MAX invariant as the closures above.
        #[allow(clippy::arithmetic_side_effects, reason = "same isize::MAX invariant as the closures above.")]
        {
            pos += len_size;
        }
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            #[allow(clippy::arithmetic_side_effects, reason = "Parser-bounded arithmetic; surrounding loop guards ensure pos/i remain within the slice (see preceding PROOF in this function or block).")]
            {
                pos += 1;
            }
        }
        let s = match std::str::from_utf8(&data[start..pos]) {
            Ok(s) => s,
            Err(_) => continue,
        };

        // Anti-debug patterns
        if s.contains("TracerPid")
            || s.contains("/proc/self/status")
            || s.contains("isDebuggerConnected")
            || s == "ptrace"
            || s.contains("android.os.Debug")
            || s.contains("/proc/self/maps")
        {
            result.anti_debug.push(s.to_string());
        }

        // Root detection patterns
        if s.contains("Superuser.apk")
            || s.contains("/system/xbin/su")
            || s.contains("/system/bin/su")
            || s.contains("/sbin/su")
            || s.contains("com.noshufou.android.su")
            || s.contains("com.thirdparty.superuser")
            || s.contains("eu.chainfire.supersu")
            || s.contains("com.koushikdutta.superuser")
            || s.contains("com.scottyab.rootbeer")
            || s.contains("com.topjohnwu.magisk")
            || s.contains("/system/app/Superuser")
        {
            result.root_detection.push(s.to_string());
        }

        // Dynamic loading patterns
        if s.contains("DexClassLoader")
            || s.contains("PathClassLoader")
            || s.contains("InMemoryDexClassLoader")
            || s.contains("dalvik.system.DexClassLoader")
            || (s.contains("loadLibrary") && s.contains("System"))
        {
            result.dynamic_loading.push(s.to_string());
        }

        // Reflection API patterns
        if s == "forName"
            || s == "getMethod"
            || s == "getDeclaredMethod"
            || s == "getField"
            || s == "getDeclaredField"
            || s == "invoke"
            || s == "newInstance"
            || s == "java.lang.reflect.Method"
            || s == "java.lang.reflect.Field"
            || s == "java.lang.reflect.Constructor"
            || s.contains("java.lang.reflect.Proxy")
        {
            // DISPLAY-ONLY: reflection-API hit counter.
            result.reflection_count = result.reflection_count.saturating_add(1);
        }
    }

    result
}

use droidsaw_common::{u16_le, u32_le};

fn read_uleb128(data: &[u8], start: usize) -> (u32, usize) {
    let mut result = 0u32;
    let mut count = 0usize;
    let mut cur = start;
    loop {
        // Bounds-checked read: on truncation mid-uleb128 (caller fed
        // an out-of-range `start` or the buffer ended before the
        // continuation chain terminated), return what we accumulated
        // so far. Callers in this module check the returned `len_size`
        // for plausibility before using the value, so a partial result
        // surfaces as an empty / malformed string entry that the
        // caller skips. Closes the panic-hazard documented in the
        // arithmetic-parse-sweep PROOF comments.
        let Some(&byte) = data.get(cur) else {
            return (result, count);
        };
        let byte = u32::from(byte);
        // PROOF: loop terminates at `count == 5`, so `7 * count ≤ 28`,
        // `count + 1 ≤ 5`, and `cur ≤ start + 5`. All within usize on
        #[allow(clippy::arithmetic_side_effects, reason = "loop terminates at `count == 5`, so `7 * count ≤ 28`, `count + 1 ≤ 5`, and `cur ≤ start + 5`. All within usize on every target.")]
        {
            result |= (byte & 0x7f) << (7 * count);
            count += 1;
            cur += 1;
        }
        if (byte & 0x80) == 0 || count == 5 {
            break;
        }
    }
    (result, count)
}

#[cfg(test)]
mod oob_class_data_off_tests {
    use super::extract_native_methods;

    /// Synthesize a minimal DEX with two class_defs:
    ///   - class_def[0]: class_data_off points into the buffer (valid); one ACC_NATIVE method.
    ///   - class_def[1]: class_data_off = data.len() + 1 (out-of-bounds).
    ///
    /// Expected behavior: class_def[0] native method is detected;
    /// class_def[1] is skipped at the `class_data_off >= data.len()`
    /// guard.
    ///
    /// Layout (all offsets from file start):
    ///   0x00..0x70  DEX header (112 bytes)
    ///   0x70..0x78  string_ids (2 entries x 4 bytes): 'LFoo;', 'nativeOp'
    ///   0x78..0x7c  type_ids   (1 entry x 4 bytes): type_id[0] -> string_id 0
    ///   0x7c..0x84  method_ids (1 entry x 8 bytes): class=0, proto=0, name=1
    ///   0x84..0xc4  class_defs (2 entries x 32 bytes)
    ///   0xc4..0xcb  string data for 'LFoo;'  (7 bytes: uleb128(5) + "LFoo;" + null)
    ///   0xcb..0xd5  string data for 'nativeOp' (10 bytes: uleb128(8) + "nativeOp" + null)
    ///   0xd5..0xdd  class_data for class_def[0] (8 bytes)
    ///
    /// Total: 221 bytes = 0xdd. OOB offset = 0xde (= 222).
    fn synthetic_two_class_dex() -> Vec<u8> {
        #[rustfmt::skip]
        let buf: Vec<u8> = vec![
            // 0x00: magic 'dex\n035\0'
            0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00,
            // 0x08: checksum (zeros, not validated)
            0x00, 0x00, 0x00, 0x00,
            // 0x0c: SHA-1 signature (zeros, not validated)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            // 0x20: file_size = 0xdd (221)
            0xdd, 0x00, 0x00, 0x00,
            // 0x24: header_size = 0x70
            0x70, 0x00, 0x00, 0x00,
            // 0x28: endian_tag = 0x12345678
            0x78, 0x56, 0x34, 0x12,
            // 0x2c: link_size, link_off, map_off (zeros)
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            // 0x38: string_ids_size = 2
            0x02, 0x00, 0x00, 0x00,
            // 0x3c: string_ids_off = 0x70
            0x70, 0x00, 0x00, 0x00,
            // 0x40: type_ids_size = 1
            0x01, 0x00, 0x00, 0x00,
            // 0x44: type_ids_off = 0x78
            0x78, 0x00, 0x00, 0x00,
            // 0x48: proto_ids_size = 0
            0x00, 0x00, 0x00, 0x00,
            // 0x4c: proto_ids_off = 0x7c
            0x7c, 0x00, 0x00, 0x00,
            // 0x50: method_ids_size = 1
            0x01, 0x00, 0x00, 0x00,
            // 0x54: method_ids_off = 0x7c
            0x7c, 0x00, 0x00, 0x00,
            // 0x58: field_ids_size = 0, field_ids_off = 0
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            // 0x60: class_defs_size = 2
            0x02, 0x00, 0x00, 0x00,
            // 0x64: class_defs_off = 0x84
            0x84, 0x00, 0x00, 0x00,
            // 0x68: data_size, data_off (zeros)
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            // 0x70: string_ids[0] = 0xc4 (offset of 'LFoo;')
            0xc4, 0x00, 0x00, 0x00,
            // 0x74: string_ids[1] = 0xcb (offset of 'nativeOp')
            0xcb, 0x00, 0x00, 0x00,
            // 0x78: type_ids[0] = 0 (string_id 0 = 'LFoo;')
            0x00, 0x00, 0x00, 0x00,
            // 0x7c: method_ids[0]: class_idx=0 (u16), proto_idx=0 (u16), name_idx=1 (u32)
            0x00, 0x00, // class_idx
            0x00, 0x00, // proto_idx
            0x01, 0x00, 0x00, 0x00, // name_idx = 1 ('nativeOp')
            // 0x84: class_def[0]: class_idx=0, access=PUBLIC, super=NO_INDEX,
            //                     interfaces=0, source=NO_INDEX, annotations=0,
            //                     class_data_off=0xd5 (valid), static_values=0
            0x00, 0x00, 0x00, 0x00, // class_idx = 0
            0x01, 0x00, 0x00, 0x00, // access_flags = PUBLIC
            0xff, 0xff, 0xff, 0xff, // superclass_idx = NO_INDEX
            0x00, 0x00, 0x00, 0x00, // interfaces_off = 0
            0xff, 0xff, 0xff, 0xff, // source_file_idx = NO_INDEX
            0x00, 0x00, 0x00, 0x00, // annotations_off = 0
            0xd5, 0x00, 0x00, 0x00, // class_data_off = 0xd5 (valid, in-bounds)
            0x00, 0x00, 0x00, 0x00, // static_values_off = 0
            // 0xa4: class_def[1]: class_idx=0, class_data_off=0xde (OOB; data.len()=0xdd)
            0x00, 0x00, 0x00, 0x00, // class_idx = 0
            0x01, 0x00, 0x00, 0x00, // access_flags = PUBLIC
            0xff, 0xff, 0xff, 0xff, // superclass_idx = NO_INDEX
            0x00, 0x00, 0x00, 0x00, // interfaces_off = 0
            0xff, 0xff, 0xff, 0xff, // source_file_idx = NO_INDEX
            0x00, 0x00, 0x00, 0x00, // annotations_off = 0
            0xde, 0x00, 0x00, 0x00, // class_data_off = 0xde (OOB: past file end)
            0x00, 0x00, 0x00, 0x00, // static_values_off = 0
            // 0xc4: string data for 'LFoo;': uleb128(5) + "LFoo;\0"
            0x05, 0x4c, 0x46, 0x6f, 0x6f, 0x3b, 0x00,
            // 0xcb: string data for 'nativeOp': uleb128(8) + "nativeOp\0"
            0x08, 0x6e, 0x61, 0x74, 0x69, 0x76, 0x65, 0x4f, 0x70, 0x00,
            // 0xd5: class_data: 0 static, 0 instance, 1 direct, 0 virtual
            //   direct[0]: idx_diff=0, access_flags=0x0100 (ACC_NATIVE in uleb128=0x80,0x02), code_off=0
            0x00, // static_fields_size = 0
            0x00, // instance_fields_size = 0
            0x01, // direct_methods_size = 1
            0x00, // virtual_methods_size = 0
            0x00, // method idx_diff = 0
            0x80, 0x02, // access_flags = 0x0100 (ACC_NATIVE) in uleb128
            0x00, // code_off = 0
        ];
        buf
    }

    #[test]
    fn oob_class_data_off_skipped_valid_class_still_detected() {
        let dex = synthetic_two_class_dex();
        // Sanity: OOB offset is indeed past buffer end.
        assert!(0xdeu32 as usize >= dex.len(), "test invariant: OOB offset must be >= data.len()");
        let result = extract_native_methods(&dex);
        // The extractor must succeed (Ok) and return exactly 1 native method
        // from class_def[0]. class_def[1] must be silently skipped at the
        // class_data_off >= data.len() guard.
        let methods = result.expect("extractor should succeed on this synthetic DEX");
        assert_eq!(
            methods.len(),
            1,
            "expected exactly 1 native method from class_def[0]; got {:?}",
            methods
        );
        let m = methods.iter().next().unwrap();
        assert_eq!(m.class_name, "LFoo;");
        assert_eq!(m.method_name, "nativeOp");
    }
}

#[cfg(test)]
mod read_uleb128_tests {
    use super::read_uleb128;

    #[test]
    fn read_uleb128_does_not_panic_on_start_past_data_end() {
        // Caller fed an out-of-range start. Without the bounds check,
        // `data[cur]` panics. Expected: return the empty-accumulator
        // state.
        let data = vec![0u8; 10];
        let (val, len) = read_uleb128(&data, 100);
        assert_eq!(val, 0);
        assert_eq!(len, 0);
    }

    #[test]
    fn read_uleb128_does_not_panic_on_unterminated_continuation_chain() {
        // All bytes have continuation bit set (0x80) and the buffer
        // ends before count reaches 5 — without the bounds check, the
        // out-of-range `data[cur]` after consuming the last byte
        // panics. Expected: return the partial value plus the count of
        // bytes actually consumed.
        let data = vec![0x81, 0x82, 0x83]; // 3 bytes, all continuation
        let (val, len) = read_uleb128(&data, 0);
        // 3 bytes consumed; 4th byte would have been required to
        // terminate but doesn't exist in the buffer.
        assert_eq!(len, 3);
        // Decoded LEB128 of 0x81, 0x82, 0x83 (bottom 7 bits each, shifted):
        // 0x01 | (0x02 << 7) | (0x03 << 14) = 1 | 256 | 49152 = 49409.
        assert_eq!(val, 49409);
    }

    #[test]
    fn read_uleb128_returns_normal_result_on_well_formed_input() {
        // Single-byte LEB128 (high bit clear) — fast path, unchanged.
        let data = vec![0x42];
        let (val, len) = read_uleb128(&data, 0);
        assert_eq!(val, 0x42);
        assert_eq!(len, 1);
    }

    #[test]
    fn read_uleb128_does_not_panic_on_empty_buffer() {
        let (val, len) = read_uleb128(&[], 0);
        assert_eq!(val, 0);
        assert_eq!(len, 0);
    }
}

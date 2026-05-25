//! Minimal extension-based enumeration of bundled ML model files
//! inside an APK. v1 ships filename-extension classification and a
//! SHA-256 of file contents; no magic-byte verification, no model-
//! identity inference. The SBOM emit consumes the resulting
//! [`MlModelFile`] entries and surfaces them as CycloneDX 1.5
//! `components[type=file]` with `droidsaw:ml-model:*` namespaced
//! properties.
//!
//! Magic-byte verification, ML-component-type promotion (CycloneDX
//! 1.6's `machine-learning-model` type + `mlInfo`/`modelCard` fields),
//! framework-binding correlation, and SPDX license correlation are
//! tracked separately.
//!
//! Honest-absence discipline: filenames + format + size + sha256 are
//! all we ship. Model identity (`is this Gemma 2B / Llama 3.1 / Phi?`)
//! is downstream consumer work — too lossy to infer from filenames.

use sha2::{Digest as _, Sha256};

/// One bundled ML model file detected in an APK. Populated at parse
/// time during the per-entry walk; consumed by the SBOM emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlModelFile {
    /// Path inside the APK (e.g., `assets/models/foo.tflite`).
    pub path: String,
    /// Format inferred from filename extension only. Currently, we do not
    /// verify the file's magic bytes — `format = Tflite` means
    /// "filename ended in `.tflite`", not "the file's contents start
    /// with the TFL3 magic." Magic-byte verification may be added in future versions.
    pub format: MlModelFormat,
    /// File size in bytes (uncompressed).
    pub size_bytes: u64,
    /// SHA-256 of the file's uncompressed contents, lower-case hex,
    /// 64 chars. Mirrors the SBOM emit's per-component
    /// `hashes[].SHA-256` byte-for-byte.
    pub sha256: String,
}

/// ML model formats droidsaw recognizes by filename extension.
/// Mirrors the canonical extension list in
/// [`crate::apk::classifier::is_expected_high_entropy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlModelFormat {
    /// TensorFlow Lite (`.tflite`). FlatBuffer-based; runtime is
    /// `libtensorflowlite_jni.so` per `sdk_inventory.rs`.
    Tflite,
    /// ONNX (`.onnx`). Protocol-Buffer-based; runtime is ONNX
    /// Runtime / DirectML / similar.
    Onnx,
    /// Alibaba MNN (`.mnn`). Mobile neural-network format.
    Mnn,
    /// PyTorch serialized tensor / TorchScript (`.pt`). ZIP-wrapped
    /// pickle protocol or TorchScript IR.
    PyTorchPt,
    /// Keras HDF5 (`.h5`). HDF5-based weight + architecture bundle.
    KerasH5,
    /// GGUF (`.gguf`). llama.cpp / ggml on-device LLM weight format.
    Gguf,
    /// safetensors (`.safetensors`). HuggingFace's safe tensor
    /// serialization (header-length prefix + JSON header + tensor
    /// data; designed to avoid pickle's RCE class).
    Safetensors,
}

impl MlModelFormat {
    /// Lower-case extension token (no leading dot). Emitted into
    /// SBOM `droidsaw:ml-model:format`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Tflite => "tflite",
            Self::Onnx => "onnx",
            Self::Mnn => "mnn",
            Self::PyTorchPt => "pt",
            Self::KerasH5 => "h5",
            Self::Gguf => "gguf",
            Self::Safetensors => "safetensors",
        }
    }

    /// Match against `path`'s lower-case suffix. Returns `None` when
    /// the path doesn't end in any recognized ML-model extension.
    ///
    /// Note: `.pb` (Protocol Buffer) is intentionally NOT included —
    /// the extension is overloaded (TF SavedModel uses it, but so do
    /// many non-ML protobufs in Android apps). Including it would
    /// false-positive on every protobuf in `assets/`. v1+1 may revisit
    /// with magic-byte disambiguation if a use case warrants.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".tflite") {
            Some(Self::Tflite)
        } else if lower.ends_with(".onnx") {
            Some(Self::Onnx)
        } else if lower.ends_with(".mnn") {
            Some(Self::Mnn)
        } else if lower.ends_with(".pt") {
            Some(Self::PyTorchPt)
        } else if lower.ends_with(".h5") {
            Some(Self::KerasH5)
        } else if lower.ends_with(".gguf") {
            Some(Self::Gguf)
        } else if lower.ends_with(".safetensors") {
            Some(Self::Safetensors)
        } else {
            None
        }
    }
}

/// Build an [`MlModelFile`] from a path + the file's uncompressed
/// contents. Returns `None` when the path doesn't match any
/// recognized ML-model extension — callers walk the APK entries and
/// invoke this per entry; non-matches drop silently.
#[must_use]
pub fn extract(path: &str, contents: &[u8]) -> Option<MlModelFile> {
    let format = MlModelFormat::from_path(path)?;
    let sha256 = sha256_hex(contents);
    Some(MlModelFile {
        path: path.to_owned(),
        format,
        size_bytes: u64::try_from(contents.len()).unwrap_or(u64::MAX),
        sha256,
    })
}

/// Lower-case-hex SHA-256 of the given bytes. Mirrors
/// `nested_jar_cataloger::sha256_hex` + `droidsaw/src/commands/sbom.rs`'s
/// helper so the per-model digest matches the emit-time `hashes[]`
/// content byte-for-byte.
#[must_use]
fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for byte in d {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_match_per_format() {
        assert_eq!(MlModelFormat::from_path("foo.tflite"), Some(MlModelFormat::Tflite));
        assert_eq!(MlModelFormat::from_path("FOO.TFLITE"), Some(MlModelFormat::Tflite));
        assert_eq!(MlModelFormat::from_path("a/b/c.onnx"), Some(MlModelFormat::Onnx));
        assert_eq!(MlModelFormat::from_path("model.gguf"), Some(MlModelFormat::Gguf));
        assert_eq!(
            MlModelFormat::from_path("weights.safetensors"),
            Some(MlModelFormat::Safetensors),
        );
        assert_eq!(MlModelFormat::from_path("model.pt"), Some(MlModelFormat::PyTorchPt));
        assert_eq!(MlModelFormat::from_path("model.h5"), Some(MlModelFormat::KerasH5));
        assert_eq!(MlModelFormat::from_path("model.mnn"), Some(MlModelFormat::Mnn));
    }

    #[test]
    fn protobuf_pb_extension_does_not_match() {
        // `.pb` is overloaded; including it would false-positive on
        // every Android protobuf in assets/. Honest absence.
        assert_eq!(MlModelFormat::from_path("config.pb"), None);
        assert_eq!(MlModelFormat::from_path("saved_model.pb"), None);
    }

    #[test]
    fn non_ml_extensions_yield_none() {
        assert_eq!(MlModelFormat::from_path("README.md"), None);
        assert_eq!(MlModelFormat::from_path("classes.dex"), None);
        assert_eq!(MlModelFormat::from_path("libfoo.so"), None);
        assert_eq!(MlModelFormat::from_path(""), None);
    }

    #[test]
    fn extract_builds_full_record() {
        let body = b"\x1c\x00\x00\x00TFL3\x00\x00\x00\x00";
        let m = extract("assets/models/sample.tflite", body).expect("matched");
        assert_eq!(m.path, "assets/models/sample.tflite");
        assert_eq!(m.format, MlModelFormat::Tflite);
        assert_eq!(m.size_bytes, body.len() as u64);
        assert_eq!(m.sha256.len(), 64);
        assert!(m.sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn extract_returns_none_on_non_ml_path() {
        let body = b"not a model";
        assert!(extract("assets/config.json", body).is_none());
    }

    #[test]
    fn as_str_round_trip() {
        // The emitted format token must round-trip back through
        // from_path("anything." + as_str()) — guards against drift.
        for fmt in [
            MlModelFormat::Tflite,
            MlModelFormat::Onnx,
            MlModelFormat::Mnn,
            MlModelFormat::PyTorchPt,
            MlModelFormat::KerasH5,
            MlModelFormat::Gguf,
            MlModelFormat::Safetensors,
        ] {
            let path = format!("x.{}", fmt.as_str());
            assert_eq!(
                MlModelFormat::from_path(&path),
                Some(fmt),
                "{:?} did not round-trip via as_str()",
                fmt,
            );
        }
    }
}

//! Audit for known Android packer / protector signatures.
//!
//! Matches characteristic `.so` filenames against a static table of
//! known vendor signatures (Bangcle, Ijiami, Qihoo 360, Baidu,
//! Tencent Legu, Alibaba, APKProtect, Kiwisec, DexProtector, Medusa,
//! NaverProtect). One Finding per detected packer; severity High
//! (packer presence is a deployment-quality signal that affects how
//! every downstream detector should interpret the binary).
//!
//! The signature table lives inline (no separate fixture file)
//! because the set of canonical packer .so names is small + stable;
//! adding a new vendor is a one-line edit to PACKER_SIGNATURES.
//!
//! Peeled from `apk/mod.rs` during the
//! the godfile-peel refactor stream.

use std::collections::BTreeMap;

impl super::Apk {
    /// Detect known Android packers/protectors by characteristic .so filenames and assets.
    pub fn audit_packer_fingerprints(&self) -> Vec<crate::manifest::Finding> {
        // (pattern, packer_name) — matched against native lib names and entry paths
        const PACKER_SIGNATURES: &[(&str, &str)] = &[
            // Bangcle / SecNeo
            ("libsecexe.so", "Bangcle"),
            ("libsecmain.so", "Bangcle"),
            ("libDexHelper.so", "Bangcle"),
            // Ijiami
            ("libexec.so", "Ijiami"),
            ("libexecmain.so", "Ijiami"),
            // Qihoo 360
            ("libprotectClass.so", "Qihoo 360"),
            ("libjiagu.so", "Qihoo 360"),
            // Baidu
            ("libbaiduprotect.so", "Baidu"),
            // Tencent Legu
            ("libshella.so", "Tencent Legu"),
            ("libshellx.so", "Tencent Legu"),
            ("libBugly.so", "Tencent Legu"),
            // Ali (Alibaba)
            ("libmobisec.so", "Alibaba"),
            ("libaliprotect.so", "Alibaba"),
            // APKProtect
            ("libAPKProtect.so", "APKProtect"),
            // Kiwi / Kiwisec
            ("libkwscmm.so", "Kiwisec"),
            // DexProtector
            ("libdexprotector.so", "DexProtector"),
            // Medusa
            ("libmedl.so", "Medusa"),
            // NaverProtect (LINE/Naver)
            ("libnprt.so", "NaverProtect"),
        ];

        let mut detected: BTreeMap<&str, Vec<String>> = BTreeMap::new();

        for libs in self.native_libs.values() {
            for lib in libs {
                for &(pattern, packer) in PACKER_SIGNATURES {
                    if lib.name == pattern {
                        detected.entry(packer).or_default().push(lib.path.clone());
                    }
                }
            }
        }

        detected
            .into_iter()
            .map(|(packer, libs)| crate::manifest::Finding::new(
                "PACKER_DETECTED",
                droidsaw_common::Layer::Apk,
                crate::manifest::Severity::High,
                format!("{} packer/protector detected: {}", packer, libs.join(", ")),
            ))
            .collect()
    }
}

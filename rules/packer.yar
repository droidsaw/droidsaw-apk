// Android packer and protector fingerprints for droidsaw-apk.
//
// Rules match strings present in DEX bytecode, ELF native libraries,
// and binary AndroidManifest.xml — the raw bytes fed to the YARA scanner.
// DEX string pools contain all referenced class descriptors (including
// injected stubs), so packer class names reliably appear even when the
// main dex is encrypted.
//
// Author: droidsaw-apk

rule bangcle_secshell
{
    meta:
        category = "packer"
        vendor = "Bangcle/SecShell"
        source = "https://www.bangcle.com/"
        description = "Bangcle (SecShell) native encryption wrapper — injects libsecexe/libsecmain and a JNI stub class"
        severity = "info"

    strings:
        $lib_exe  = "libsecexe.so"
        $lib_main = "libsecmain.so"
        $jni      = "com/bangcle/andjni"
        $core     = "bangcle_core"

    condition:
        any of them
}

rule qihoo360_jiagu
{
    meta:
        category = "packer"
        vendor = "Qihoo 360"
        description = "Qihoo 360 Jiagu app protector — injects libjiagu.so and a stub loader under com/qihoo"
        severity = "info"

    strings:
        $lib1   = "libjiagu.so"
        $lib2   = "libjiagu_a.so"
        $lib3   = "libjiagu_x.so"
        $class1 = "com/qihoo/util"
        $class2 = "jiagu/s"

    condition:
        any of them
}

rule tencent_legu
{
    meta:
        category = "packer"
        vendor = "Tencent"
        description = "Tencent Legu app protector — injects libtprt.so and a stub under com/tencent/tprt"
        severity = "info"

    strings:
        $lib    = "libtprt.so"
        $class1 = "com/tencent/tprt"
        // Encrypted asset name pattern used by older Legu versions
        $asset  = "0OO00l111l1l"

    condition:
        any of them
}

rule netease_jiagu
{
    meta:
        category = "packer"
        vendor = "NetEase"
        description = "NetEase Jiagu app protector — injects libjghook.so and a proxy class"
        severity = "info"

    strings:
        $lib    = "libjghook.so"
        $class1 = "com/netease/nis/andproxy"

    condition:
        any of them
}

rule nq_shield
{
    meta:
        category = "packer"
        vendor = "NQ Mobile"
        description = "NQ Shield app protector"
        severity = "info"

    strings:
        $lib = "libnqshield.so"

    condition:
        $lib
}

rule ijiami
{
    meta:
        category = "packer"
        vendor = "Ijiami"
        description = "Ijiami app protector — recognizable by its stub class and native lib names"
        severity = "info"

    strings:
        $class1 = "com/ijiami/amc"
        $class2 = "com/ijiami/sjni"
        $lib    = "libamc.so"

    condition:
        any of them
}

rule dexguard
{
    meta:
        category = "obfuscator"
        vendor = "GuardSquare"
        source = "https://www.guardsquare.com/dexguard"
        description = "DexGuard commercial Android obfuscator and protector (GuardSquare)"
        severity = "info"

    strings:
        $pkg    = "com/guardsquare/dexguard"
        $encr   = "DexGuardStringEncryptor"
        // DexGuard's reflection-based API hiding leaves this marker
        $refl   = "com/guardsquare/proguard/repackaged"

    condition:
        any of them
}

rule arxan_digitalai
{
    meta:
        category = "packer"
        vendor = "Digital.ai (Arxan)"
        description = "Arxan / Digital.ai app protection — enterprise-grade tamper detection and obfuscation"
        severity = "info"

    strings:
        $lib   = "libArxanEngineCore.so"
        $class = "com/arxan/androidsec"
        $str1  = "arxan"

    condition:
        any of them
}

rule kiwi_security
{
    meta:
        category = "packer"
        vendor = "Kiwi Security"
        description = "Kiwi Security app protector"
        severity = "info"

    strings:
        $lib   = "libkwsec.so"
        $class = "com/kiwisec"

    condition:
        any of them
}

rule alibaba_walle
{
    meta:
        category = "packer"
        vendor = "Alibaba"
        description = "Alibaba Walle / Ali-Shield app protector"
        severity = "info"

    strings:
        $lib1  = "libwalle.so"
        $lib2  = "libmobisec.so"
        $class = "com/alibaba/wireless/security"

    condition:
        any of them
}

// ── Standard obfuscators (near-universal baseline) ────────────────────────

rule proguard_r8
{
    meta:
        category = "obfuscator"
        vendor = "Google / Guardsquare"
        description = "ProGuard or R8 obfuscation — standard Android build-time shrinker/obfuscator. Near-universal on Play Store apps; presence alone is not suspicious but confirms obfuscation is active."
        severity = "info"
        ref = "https://developer.android.com/build/shrink-code"

    strings:
        // ProGuard leaves a mapping comment in DEX debug info; R8 leaves its own marker.
        // Both produce single-letter class/method/field names at full obfuscation.
        $pg_map   = "proguard.map"
        $pg_conf  = "proguard-rules.pro"
        $r8_marker = "com.android.tools.r8"
        // Kotlin metadata survives obfuscation and is rewritten by R8
        $kotlin_r8 = "kotlin.Metadata"

    condition:
        any of them
}

// ── Non-Chinese commercial protectors ─────────────────────────────────────

rule promon_shield
{
    meta:
        category = "packer"
        vendor = "Promon (Norway)"
        source = "https://promon.co/security-news/promon-shield/"
        description = "Promon SHIELD — enterprise-grade runtime application self-protection (RASP), common in Nordic banking apps"
        severity = "info"

    strings:
        $lib   = "libpromon.so"
        $class = "no/promon/shield"
        $str1  = "PromonSHIELD"

    condition:
        any of them
}

rule appsealing
{
    meta:
        category = "packer"
        vendor = "INITECH (South Korea)"
        source = "https://www.appsealing.com/"
        description = "AppSealing — Korean app protector widely used in gaming and fintech"
        severity = "info"

    strings:
        $lib   = "libappsealing.so"
        $class = "com/inka/appsealing"
        $str1  = "AppSealing"

    condition:
        any of them
}

rule liapp
{
    meta:
        category = "packer"
        vendor = "Lockincomp (South Korea)"
        source = "https://liapp.lockincomp.com/"
        description = "LIAPP — Korean RASP/obfuscation solution"
        severity = "info"

    strings:
        $lib   = "libliapp.so"
        $class = "com/lockincomp/liapp"

    condition:
        any of them
}

rule vkey_trusted_execution
{
    meta:
        category = "packer"
        vendor = "V-Key (Singapore)"
        source = "https://www.v-key.com/"
        description = "V-Key Trusted Execution — hardware-backed key protection, common in APAC banking"
        severity = "info"

    strings:
        $lib   = "libv-key.so"
        $class = "com/vkey/android"
        $str1  = "V-Key"

    condition:
        any of them
}

rule guardsquare_mobile_protect
{
    meta:
        category = "packer"
        vendor = "GuardSquare (Belgium)"
        source = "https://www.guardsquare.com/mobile-protect"
        description = "GuardSquare Mobile Protect (formerly iXGuard for iOS-style obfuscation on Android)"
        severity = "info"

    strings:
        $class = "com/guardsquare/mobileprotect"
        $str1  = "MobileProtect"

    condition:
        any of them
}

rule verimatrix_afc
{
    meta:
        category = "packer"
        vendor = "Verimatrix (USA)"
        source = "https://www.verimatrix.com/products/application-protection/"
        description = "Verimatrix Application Protection (formerly Inside Secure AFC) — common in media/DRM apps"
        severity = "info"

    strings:
        $lib   = "libverimatrix.so"
        $class = "com/verimatrix/protect"
        $str1  = "Verimatrix"

    condition:
        any of them
}

rule irdeto_protect
{
    meta:
        category = "packer"
        vendor = "Irdeto (Netherlands)"
        source = "https://irdeto.com/application-shielding/"
        description = "Irdeto Application Shielding — used in media, gaming, and financial apps"
        severity = "info"

    strings:
        $lib   = "libirdeto.so"
        $class = "com/irdeto/shield"
        $str1  = "Irdeto"

    condition:
        any of them
}

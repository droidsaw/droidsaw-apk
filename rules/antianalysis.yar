// Anti-analysis and hardening indicator rules for droidsaw-apk.
//
// These patterns identify apps that actively resist reverse engineering,
// dynamic analysis, or runtime instrumentation. Presence is not inherently
// malicious — banking, DRM, and enterprise apps legitimately use these
// techniques — but they are high-signal indicators for triage:
//
//   - High density of matches → expect a harder RE engagement
//   - Specific tool names (Magisk, Xposed) → targeted mitigations
//   - Root + debugger together → comprehensive hardening
//
// All patterns match string literals in the DEX string pool or ELF
// string sections, so they fire on compiled code without decompilation.
//
// Author: droidsaw-apk

// ── Xposed / LSPosed detection ────────────────────────────────────────────

rule xposed_detection
{
    meta:
        category = "antianalysis"
        description = "Xposed/LSPosed framework detection — app checks for hook framework in the process stack or file system"
        severity = "info"
        ref = "https://github.com/LSPosed/LSPosed"

    strings:
        $xposed1 = "de.robv.android.xposed"
        $xposed2 = "XposedBridge"
        $xposed3 = "XposedHelpers"
        $lsposed  = "org.lsposed"

    condition:
        any of them
}

// ── Root detection ────────────────────────────────────────────────────────

rule root_detection
{
    meta:
        category = "antianalysis"
        description = "Root/jailbreak detection — app checks for su binary, Magisk, SuperSU, or other root indicators"
        severity = "info"

    strings:
        $magisk1   = "com.topjohnwu.magisk"
        $magisk2   = "/sbin/.magisk"
        $magisk3   = "MagiskHide"
        $supersu1  = "com.noshufou.android.su"
        $supersu2  = "eu.chainfire.supersu"
        $superuser = "com.koushikdutta.superuser"
        $rootbeer  = "com.scottyab.rootbeer"
        $su_path1  = "/system/xbin/su"
        $su_path2  = "/system/bin/su"
        $su_path3  = "/sbin/su"
        $su_apk    = "Superuser.apk"

    condition:
        2 of them
}

// ── Debugger detection ────────────────────────────────────────────────────

rule debugger_detection
{
    meta:
        category = "antianalysis"
        description = "Debugger detection — app reads TracerPid, calls isDebuggerConnected, or uses ptrace self-attachment"
        severity = "info"

    strings:
        $tracer     = "TracerPid"
        $dbg_conn   = "isDebuggerConnected"
        $dbg_wait   = "waitForDebugger"
        $proc_stat  = "/proc/self/status"
        // ptrace anti-debug: app calls ptrace(PTRACE_TRACEME) to block other tracers
        $ptrace     = "ptrace"

    condition:
        2 of them
}

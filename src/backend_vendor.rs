//! M.6 — Backend vendor inference from hostnames.
//!
//! Takes hostnames that droidsaw-apk has already parsed (network security
//! config pins, `<data android:host="...">` entries on intent filters) and
//! classifies each by a cloud / CDN / SaaS pattern. The output answers one
//! recon question: *what cloud vendors is this app talking to?* — which
//! drives pivot-tool selection downstream.
//!
//! This module is intentionally scoped to **hostnames already surfaced
//! by the container + manifest + NSC parsers**. It does **not** scan DEX
//! strings or asset bodies. URL / hostname extraction from DEX belongs
//! in droidsaw-dex feeding trufflehog / semgrep — see the ping on
//! drives pivot-tool selection downstream.

use std::collections::BTreeSet;

/// A backend vendor category inferred from hostname patterns.
///
/// Ordered for `BTreeSet` stability; variant names match the
/// canonical short forms used in recon reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BackendVendor {
    /// Amazon Web Services. `*.amazonaws.com`, `*.s3.*`, `*.cloudfront.net`
    /// is split out separately.
    Aws,
    /// Google Cloud Platform. `*.appspot.com`, `*.googleapis.com`,
    /// `*.firebaseio.com`, `*.firebaseapp.com`, `*.run.app`.
    Gcp,
    /// Microsoft Azure. `*.azurewebsites.net`, `*.blob.core.windows.net`,
    /// `*.azureedge.net`, `*.azure.com`.
    Azure,
    /// Akamai CDN. `*.akamaized.net`, `*.akamaihd.net`, `*.edgekey.net`.
    Akamai,
    /// CloudFront CDN (AWS). Tracked separately from the parent AWS
    /// bucket because it tells recon the app is behind an edge layer
    /// rather than fronting origin infrastructure directly.
    CloudFront,
    /// Fastly CDN. `*.fastly.net`, `*.fastlylb.net`.
    Fastly,
    /// Cloudflare CDN / edge. `*.cloudflare.com`, `*.workers.dev`,
    /// `*.pages.dev`.
    Cloudflare,
    /// Heroku. `*.herokuapp.com`.
    Heroku,
    /// Vercel. `*.vercel.app`.
    Vercel,
    /// Netlify. `*.netlify.app`, `*.netlify.com`.
    Netlify,
    /// Firebase (specifically the Realtime DB / hosting shape, a
    /// subset of GCP that recon specifically cares about because
    /// open-RTDB misconfiguration is a primary finding class).
    Firebase,
}

impl BackendVendor {
    /// Human-readable label used in findings and JSON output.
    pub fn label(&self) -> &'static str {
        match self {
            BackendVendor::Aws => "AWS",
            BackendVendor::Gcp => "GCP",
            BackendVendor::Azure => "Azure",
            BackendVendor::Akamai => "Akamai",
            BackendVendor::CloudFront => "CloudFront",
            BackendVendor::Fastly => "Fastly",
            BackendVendor::Cloudflare => "Cloudflare",
            BackendVendor::Heroku => "Heroku",
            BackendVendor::Vercel => "Vercel",
            BackendVendor::Netlify => "Netlify",
            BackendVendor::Firebase => "Firebase",
        }
    }
}

/// Classify a single hostname by vendor suffix match.
///
/// Matching is case-insensitive and requires the pattern to appear
/// as a suffix (or contain a labelled infix like `.s3.`) — it does
/// not blindly substring-match, because that would false-positive on
/// vanity domains (`my-aws-blog.com`, `cloudflare-review.example`).
pub fn classify(hostname: &str) -> Option<BackendVendor> {
    let h = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }

    // Firebase checked first — it's a GCP subset but recon treats it
    // specially, so we want the more specific label when both apply.
    if h.ends_with(".firebaseio.com") || h.ends_with(".firebaseapp.com") || h.ends_with(".web.app")
    {
        return Some(BackendVendor::Firebase);
    }

    // AWS S3 can appear as `<bucket>.s3.amazonaws.com`,
    // `<bucket>.s3-<region>.amazonaws.com`, or `s3.<region>.amazonaws.com`.
    if h.ends_with(".amazonaws.com") || h == "amazonaws.com" {
        return Some(BackendVendor::Aws);
    }
    if h.ends_with(".cloudfront.net") {
        return Some(BackendVendor::CloudFront);
    }

    // GCP catch-alls after the Firebase / RTDB carve-out.
    if h.ends_with(".appspot.com")
        || h.ends_with(".googleapis.com")
        || h.ends_with(".run.app")
        || h.ends_with(".cloudfunctions.net")
        || h.ends_with(".googleusercontent.com")
    {
        return Some(BackendVendor::Gcp);
    }

    // Azure: multiple suffixes, covered by a single short list.
    if h.ends_with(".azurewebsites.net")
        || h.ends_with(".blob.core.windows.net")
        || h.ends_with(".queue.core.windows.net")
        || h.ends_with(".table.core.windows.net")
        || h.ends_with(".azureedge.net")
        || h.ends_with(".azurecontainer.io")
    {
        return Some(BackendVendor::Azure);
    }

    if h.ends_with(".akamaized.net")
        || h.ends_with(".akamaihd.net")
        || h.ends_with(".edgekey.net")
        || h.ends_with(".akamaiedge.net")
    {
        return Some(BackendVendor::Akamai);
    }

    if h.ends_with(".fastly.net") || h.ends_with(".fastlylb.net") {
        return Some(BackendVendor::Fastly);
    }

    if h.ends_with(".cloudflare.com") || h.ends_with(".workers.dev") || h.ends_with(".pages.dev") {
        return Some(BackendVendor::Cloudflare);
    }

    if h.ends_with(".herokuapp.com") {
        return Some(BackendVendor::Heroku);
    }
    if h.ends_with(".vercel.app") {
        return Some(BackendVendor::Vercel);
    }
    if h.ends_with(".netlify.app") || h.ends_with(".netlify.com") {
        return Some(BackendVendor::Netlify);
    }

    None
}

/// Classify a batch of hostnames, returning the set of distinct
/// vendors observed. Empty input → empty set.
pub fn classify_all<I, S>(hostnames: I) -> BTreeSet<BackendVendor>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    hostnames
        .into_iter()
        .filter_map(|h| classify(h.as_ref()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_canonical_aws_s3_bucket() {
        assert_eq!(
            classify("my-bucket.s3.amazonaws.com"),
            Some(BackendVendor::Aws)
        );
        assert_eq!(
            classify("s3.us-east-1.amazonaws.com"),
            Some(BackendVendor::Aws)
        );
    }

    #[test]
    fn firebase_wins_over_generic_gcp() {
        assert_eq!(
            classify("myapp.firebaseio.com"),
            Some(BackendVendor::Firebase)
        );
        assert_eq!(
            classify("myapp-12345.firebaseapp.com"),
            Some(BackendVendor::Firebase)
        );
    }

    #[test]
    fn generic_gcp_endpoints_land_on_gcp() {
        assert_eq!(classify("myapp.appspot.com"), Some(BackendVendor::Gcp));
        assert_eq!(classify("fcm.googleapis.com"), Some(BackendVendor::Gcp));
        assert_eq!(
            classify("myservice-abc123.run.app"),
            Some(BackendVendor::Gcp)
        );
    }

    #[test]
    fn cloudfront_split_from_aws() {
        assert_eq!(
            classify("d1234.cloudfront.net"),
            Some(BackendVendor::CloudFront)
        );
    }

    #[test]
    fn azure_blob_storage() {
        assert_eq!(
            classify("mystore.blob.core.windows.net"),
            Some(BackendVendor::Azure),
        );
    }

    #[test]
    fn no_false_positive_on_vanity_domains() {
        // Don't blindly substring-match.
        assert_eq!(classify("aws-blog.example.com"), None);
        assert_eq!(classify("cloudflare-review.example"), None);
        assert_eq!(classify("firebase-tutorial.dev"), None);
    }

    #[test]
    fn handles_trailing_dot_and_case() {
        assert_eq!(
            classify("MYAPP.FIREBASEIO.COM."),
            Some(BackendVendor::Firebase)
        );
    }

    #[test]
    fn empty_hostname_returns_none() {
        assert_eq!(classify(""), None);
        assert_eq!(classify("   "), None);
    }

    #[test]
    fn classify_all_deduplicates() {
        let hosts = vec![
            "cdn.cloudfront.net",
            "static.cloudfront.net",
            "myapp.firebaseio.com",
        ];
        let set = classify_all(&hosts);
        assert_eq!(set.len(), 2);
        assert!(set.contains(&BackendVendor::CloudFront));
        assert!(set.contains(&BackendVendor::Firebase));
    }
}

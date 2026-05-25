//! network_security_config.xml parser.
//!
//! Extracts certificate pinning, cleartext policy, and trust anchor
//! configuration from Android's network security config.
#![allow(missing_docs, reason = "internal")]

use crate::binary_xml::{BinaryXml, XmlElement};
use crate::manifest::{Finding, Severity};

/// Parsed network security configuration.
#[derive(Debug, Default)]
pub struct NetworkSecurityConfig {
    /// Base config: cleartext traffic allowed?
    pub base_cleartext: Option<bool>,
    /// Domain-specific configurations
    pub domain_configs: Vec<DomainConfig>,
}

/// Configuration for a specific set of domains.
#[derive(Debug)]
pub struct DomainConfig {
    /// Domains this config applies to
    pub domains: Vec<Domain>,
    /// Whether cleartext traffic is allowed for these domains
    pub cleartext_permitted: Option<bool>,
    /// Certificate pins
    pub pins: Vec<CertPin>,
    /// Pin set expiration date
    pub pin_expiry: Option<String>,
    /// Trust anchors (user, system, or custom)
    pub trust_user_certs: bool,
    /// Findings for malformed `<pin>` elements (empty digest or empty value)
    /// that were skipped rather than pushed into `pins`.
    pub malformed_pin_findings: Vec<Finding>,
}

/// A domain entry.
#[derive(Debug)]
pub struct Domain {
    pub name: String,
    pub include_subdomains: bool,
}

/// A certificate pin.
#[derive(Debug)]
pub struct CertPin {
    /// Digest algorithm (e.g., "SHA-256")
    pub digest: String,
    /// Base64-encoded pin value
    pub value: String,
}

const NS_ANDROID: &str = "http://schemas.android.com/apk/res/android";

impl NetworkSecurityConfig {
    /// Parse from raw binary XML bytes in strict mode. Unknown child
    /// elements under `<network-security-config>` or `<trust-anchors>`
    /// surface as a typed `Err`; use
    /// [`NetworkSecurityConfig::from_binary_xml_with_config`] to opt
    /// into lenient parsing.
    pub fn from_binary_xml(data: &[u8]) -> crate::error::Result<Self> {
        Self::from_binary_xml_with_config(data, &crate::config::ParseConfig::strict())
    }

    /// Parse from raw binary XML bytes with an explicit
    /// [`crate::config::ParseConfig`].
    pub fn from_binary_xml_with_config(
        data: &[u8],
        cfg: &crate::config::ParseConfig,
    ) -> crate::error::Result<Self> {
        use crate::error::{ApkError, ParseLayer};
        let xml = BinaryXml::decode_with_config(data, cfg)?;
        let root = xml.root.as_ref().ok_or_else(|| ApkError::Structural {
            layer: ParseLayer::NetworkSecurityXml,
            detail: "no root element".into(),
        })?;

        if root.name != "network-security-config" {
            return Err(ApkError::Structural {
                layer: ParseLayer::NetworkSecurityXml,
                detail: std::borrow::Cow::Owned(format!(
                    "expected <network-security-config>, got <{}>",
                    root.name
                )),
            });
        }

        let mut config = NetworkSecurityConfig::default();

        for child in &root.children {
            match child.name.as_str() {
                "base-config" => {
                    config.base_cleartext = child
                        .attr("", "cleartextTrafficPermitted")
                        .or_else(|| child.attr(NS_ANDROID, "cleartextTrafficPermitted"))
                        .map(|v| v == "true");
                }
                "domain-config" => {
                    config.domain_configs.push(parse_domain_config(child, cfg)?);
                }
                _ if cfg.lenient_unknown_chunks => {}
                other => {
                    return Err(ApkError::Structural {
                        layer: ParseLayer::NetworkSecurityXml,
                        detail: std::borrow::Cow::Owned(format!(
                            "unknown <network-security-config> child element <{other}> \
                             (strict mode; pass ParseConfig::lenient to skip)"
                        )),
                    });
                }
            }
        }

        Ok(config)
    }

    /// Security findings from the network security config.
    pub fn security_findings(&self) -> Vec<Finding> {
        let mut findings = Vec::new();

        if self.base_cleartext == Some(true) {
            findings.push(
                Finding::new(
                    "NSC_BASE_CLEARTEXT",
                    droidsaw_common::Layer::Apk,
                    Severity::Medium,
                    "base-config allows cleartext traffic for all domains",
                )
                .with_cwe(319),
            );
        }

        for dc in &self.domain_configs {
            let domains: Vec<&str> = dc.domains.iter().map(|d| d.name.as_str()).collect();
            let domain_str = domains.join(", ");

            if dc.cleartext_permitted == Some(true) {
                findings.push(
                    Finding::new(
                        "NSC_DOMAIN_CLEARTEXT",
                        droidsaw_common::Layer::Apk,
                        Severity::Medium,
                        format!("cleartext permitted for: {domain_str}"),
                    )
                    .with_cwe(319),
                );
            }

            if dc.trust_user_certs {
                findings.push(
                    Finding::new(
                        "NSC_USER_CA_TRUSTED",
                        droidsaw_common::Layer::Apk,
                        Severity::High,
                        format!("user-installed CAs trusted for: {domain_str}"),
                    )
                    .with_cwe(295),
                );
            }

            for pin in &dc.pins {
                if pin.digest == "SHA-1" {
                    findings.push(
                        Finding::new(
                            "NSC_WEAK_PIN_DIGEST",
                            droidsaw_common::Layer::Apk,
                            Severity::High,
                            format!("SHA-1 certificate pin for: {domain_str}"),
                        )
                        .with_cwe(328),
                    );
                }
            }

            if !dc.pins.is_empty() {
                findings.push(Finding::new(
                    "NSC_CERT_PINNING",
                    droidsaw_common::Layer::Apk,
                    Severity::Info,
                    format!(
                        "{} pin(s) for: {domain_str}{}",
                        dc.pins.len(),
                        dc.pin_expiry
                            .as_ref()
                            .map(|e| format!(" (expires: {e})"))
                            .unwrap_or_default()
                    ),
                ));
            }

            findings.extend(dc.malformed_pin_findings.iter().cloned());
        }

        findings
    }
}

fn parse_domain_config(
    element: &XmlElement,
    cfg: &crate::config::ParseConfig,
) -> crate::error::Result<DomainConfig> {
    use crate::error::{ApkError, ParseLayer};
    let mut dc = DomainConfig {
        domains: Vec::new(),
        cleartext_permitted: element
            .attr("", "cleartextTrafficPermitted")
            .or_else(|| element.attr(NS_ANDROID, "cleartextTrafficPermitted"))
            .map(|v| v == "true"),
        pins: Vec::new(),
        pin_expiry: None,
        trust_user_certs: false,
        malformed_pin_findings: Vec::new(),
    };

    for child in &element.children {
        match child.name.as_str() {
            "domain" => {
                let include_sub = child
                    .attr("", "includeSubdomains")
                    .or_else(|| child.attr(NS_ANDROID, "includeSubdomains"))
                    .map(|v| v == "true")
                    .unwrap_or(false);
                // Domain text is in the first text child or as content
                // In binary XML, text content appears as an attribute with empty name
                let name = child
                    .attributes
                    .iter()
                    .find(|a| a.name.is_empty())
                    .map(|a| a.value.clone())
                    .unwrap_or_default();
                if !name.is_empty() {
                    dc.domains.push(Domain {
                        name,
                        include_subdomains: include_sub,
                    });
                }
            }
            "pin-set" => {
                dc.pin_expiry = child
                    .attr("", "expiration")
                    .or_else(|| child.attr(NS_ANDROID, "expiration"));
                for pin in &child.children {
                    if pin.name == "pin" {
                        let Some(digest) = pin
                            .attr("", "digest")
                            .or_else(|| pin.attr(NS_ANDROID, "digest"))
                            .filter(|s| !s.is_empty())
                        else {
                            dc.malformed_pin_findings.push(
                                Finding::new(
                                    "NSC_CERT_PINNING_MALFORMED",
                                    droidsaw_common::Layer::Apk,
                                    Severity::Medium,
                                    "network_security_config: <pin> element missing or empty digest attribute",
                                )
                                .with_cwe(295),
                            );
                            continue;
                        };
                        let Some(value) = pin
                            .attributes
                            .iter()
                            .find(|a| a.name.is_empty())
                            .map(|a| a.value.clone())
                            .filter(|s| !s.is_empty())
                        else {
                            dc.malformed_pin_findings.push(
                                Finding::new(
                                    "NSC_CERT_PINNING_MALFORMED",
                                    droidsaw_common::Layer::Apk,
                                    Severity::Medium,
                                    "network_security_config: <pin> element has empty pin value",
                                )
                                .with_cwe(295),
                            );
                            continue;
                        };
                        dc.pins.push(CertPin {
                            digest: digest.to_owned(),
                            value,
                        });
                    }
                }
            }
            "trust-anchors" => {
                for cert in &child.children {
                    if cert.name == "certificates" {
                        let src = cert
                            .attr("", "src")
                            .or_else(|| cert.attr(NS_ANDROID, "src"))
                            .unwrap_or_default();
                        if src == "user" {
                            dc.trust_user_certs = true;
                        }
                    } else if !cfg.lenient_unknown_chunks {
                        return Err(ApkError::Structural {
                            layer: ParseLayer::NetworkSecurityXml,
                            detail: std::borrow::Cow::Owned(format!(
                                "unknown <trust-anchors> child element <{}> \
                                 (strict mode; pass ParseConfig::lenient to skip)",
                                cert.name
                            )),
                        });
                    }
                }
            }
            _ if cfg.lenient_unknown_chunks => {}
            other => {
                return Err(ApkError::Structural {
                    layer: ParseLayer::NetworkSecurityXml,
                    detail: std::borrow::Cow::Owned(format!(
                        "unknown <domain-config> child element <{other}> \
                         (strict mode; pass ParseConfig::lenient to skip)"
                    )),
                });
            }
        }
    }

    Ok(dc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary_xml::{XmlAttribute, XmlElement};
    use crate::config::ParseConfig;

    /// Build a synthetic `<domain-config>` XmlElement containing a `<pin-set>`
    /// with three `<pin>` children:
    ///   1. well-formed: digest="SHA-256", value="abc123=="
    ///   2. malformed: digest attribute absent
    ///   3. malformed: digest present but value (text content) is empty
    fn make_domain_config_elem() -> XmlElement {
        let pin_well_formed = XmlElement {
            namespace: String::new(),
            name: "pin".into(),
            attributes: vec![
                XmlAttribute {
                    namespace: String::new(),
                    name: "digest".into(),
                    value: "SHA-256".into(),
                },
                // text content encoded as attribute with empty name
                XmlAttribute {
                    namespace: String::new(),
                    name: String::new(),
                    value: "abc123==".into(),
                },
            ],
            children: vec![],
        };

        let pin_empty_digest = XmlElement {
            namespace: String::new(),
            name: "pin".into(),
            // no digest attribute at all
            attributes: vec![
                XmlAttribute {
                    namespace: String::new(),
                    name: String::new(),
                    value: "xyz456==".into(),
                },
            ],
            children: vec![],
        };

        let pin_empty_value = XmlElement {
            namespace: String::new(),
            name: "pin".into(),
            attributes: vec![
                XmlAttribute {
                    namespace: String::new(),
                    name: "digest".into(),
                    value: "SHA-256".into(),
                },
                // empty text content
                XmlAttribute {
                    namespace: String::new(),
                    name: String::new(),
                    value: String::new(),
                },
            ],
            children: vec![],
        };

        let pin_set = XmlElement {
            namespace: String::new(),
            name: "pin-set".into(),
            attributes: vec![],
            children: vec![pin_well_formed, pin_empty_digest, pin_empty_value],
        };

        XmlElement {
            namespace: String::new(),
            name: "domain-config".into(),
            attributes: vec![],
            children: vec![pin_set],
        }
    }

    #[test]
    fn malformed_pins_skipped_and_finding_emitted() {
        let elem = make_domain_config_elem();
        let cfg = ParseConfig::lenient();
        let dc = parse_domain_config(&elem, &cfg).expect("parse should succeed");

        // Only the well-formed pin reaches dc.pins
        assert_eq!(dc.pins.len(), 1, "expected exactly 1 valid pin");
        assert_eq!(dc.pins[0].digest, "SHA-256");
        assert_eq!(dc.pins[0].value, "abc123==");

        // Two malformed pins each emit one finding
        assert_eq!(
            dc.malformed_pin_findings.len(),
            2,
            "expected 2 NSC_CERT_PINNING_MALFORMED findings"
        );
        for f in &dc.malformed_pin_findings {
            assert_eq!(f.id, "NSC_CERT_PINNING_MALFORMED");
            assert_eq!(f.severity, Severity::Medium);
        }

        // security_findings() surfaces them alongside the Info finding for
        // the valid pin.
        let config = NetworkSecurityConfig {
            base_cleartext: None,
            domain_configs: vec![dc],
        };
        let findings = config.security_findings();
        let malformed: Vec<_> = findings
            .iter()
            .filter(|f| f.id == "NSC_CERT_PINNING_MALFORMED")
            .collect();
        assert_eq!(malformed.len(), 2, "security_findings must re-emit both malformed findings");

        let info: Vec<_> = findings
            .iter()
            .filter(|f| f.id == "NSC_CERT_PINNING")
            .collect();
        assert_eq!(info.len(), 1, "NSC_CERT_PINNING Info finding must still appear for the valid pin");
    }
}

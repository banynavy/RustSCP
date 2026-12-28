//! Certificates that the user trusts by their fingerprint, as `-certificate` in scripts of the
//! original does.

use crate::error::{CoreError, CoreResult};
use crate::model::SessionConfig;
use sha1::Digest as _;
use std::sync::Arc;

/// Fingerprints of certificates, by SHA-256 or SHA-1. By default none, which trusts nothing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CertificatePins(Vec<Vec<u8>>);

impl CertificatePins {
    /// Takes fingerprints separated by `;`, in hexadecimal digits with or without `:` or `-` between
    /// them.
    pub fn parse(spec: &str) -> CoreResult<Self> {
        let parts = spec.split(';').map(str::trim).filter(|part| !part.is_empty());
        let pins = parts.map(parse_one).collect::<CoreResult<Vec<_>>>()?;
        if pins.is_empty() {
            return Err(CoreError::InvalidConfig("No certificate fingerprint given".into()));
        }
        Ok(Self(pins))
    }

    /// Those of a session. What cannot be read is left out, so that it does not trust anything.
    pub fn from_config(config: &SessionConfig) -> Option<Arc<Self>> {
        let spec = config.expected_hostkey.as_deref()?;
        let mut pins = Vec::new();
        for part in spec.split(';').map(str::trim).filter(|part| !part.is_empty()) {
            match parse_one(part) {
                Ok(pin) => pins.push(pin),
                Err(error) => tracing::warn!("{error}"),
            }
        }
        (!pins.is_empty()).then(|| Arc::new(Self(pins)))
    }

    /// `der` is the certificate itself.
    pub fn matches(&self, der: &[u8]) -> bool {
        let (sha256, sha1) = (sha2::Sha256::digest(der), sha1::Sha1::digest(der));
        self.0.iter().any(|pin| pin[..] == sha256[..] || pin[..] == sha1[..])
    }
}

fn parse_one(text: &str) -> CoreResult<Vec<u8>> {
    let refused = || {
        CoreError::InvalidConfig(format!(
            "'{text}' is not the SHA-256 or SHA-1 fingerprint of a certificate"
        ))
    };
    let lower = text.to_ascii_lowercase();
    // The last two are how openssl shows them.
    let digits = [
        "sha-256:",
        "sha256:",
        "sha-1:",
        "sha1:",
        "sha256 fingerprint=",
        "sha1 fingerprint=",
    ];
    let digits = digits.iter().find_map(|prefix| lower.strip_prefix(prefix)).unwrap_or(&lower);
    let digits: String = digits.chars().filter(|c| !matches!(c, ':' | '-' | ' ')).collect();
    if !matches!(digits.len(), 64 | 40) || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(refused());
    }
    let pairs = (0..digits.len()).step_by(2).map(|at| u8::from_str_radix(&digits[at..at + 2], 16));
    pairs.collect::<Result<_, _>>().map_err(|_| refused())
}

/// SHA-256 of a certificate as it is shown to the user, who can take it over as it is.
pub fn certificate_fingerprint(der: &[u8]) -> String {
    let digest = sha2::Sha256::digest(der);
    digest.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_read_in_every_usual_form() {
        let der = b"certificate";
        let shown = certificate_fingerprint(der);
        let plain = shown.replace(':', "");
        let sha1: String = sha1::Sha1::digest(der).iter().map(|b| format!("{b:02X}-")).collect();
        let other = "00".repeat(32);
        for spec in [
            shown.clone(),
            plain.to_uppercase(),
            format!("SHA-256:{shown}"),
            format!("sha256 Fingerprint={}", shown.to_uppercase()),
            sha1.trim_end_matches('-').to_string(),
            format!("{other}; {shown}"),
        ] {
            assert!(CertificatePins::parse(&spec).unwrap().matches(der), "{spec}");
        }
        assert!(!CertificatePins::parse(&other).unwrap().matches(der));
        assert!(!CertificatePins::default().matches(der));
    }

    #[test]
    fn anything_else_is_refused_and_never_trusted() {
        let md5 = "11".repeat(16);
        let (good, bad) = ("ab".repeat(32), "zz".repeat(32));
        for spec in ["", " ; ", "*", &md5, &bad, &format!("{good};{md5}")] {
            assert!(CertificatePins::parse(spec).is_err(), "{spec}");
        }
        let config = |spec: &str| SessionConfig {
            expected_hostkey: Some(spec.to_string()),
            ..SessionConfig::default()
        };
        assert!(CertificatePins::from_config(&SessionConfig::default()).is_none());
        assert!(CertificatePins::from_config(&config("*")).is_none());
        let pins = CertificatePins::from_config(&config(&format!("{md5};{good}"))).unwrap();
        assert_eq!(*pins, CertificatePins::parse(&good).unwrap());
    }
}

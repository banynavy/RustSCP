use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[cfg(test)]
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

pub struct SigV4Params<'a> {
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub host: &'a str,
    pub region: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub payload_hash: &'a str,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub now: DateTime<Utc>,
}

pub struct SignedHeaders {
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn sign_v4(p: &SigV4Params<'_>) -> SignedHeaders {
    let amz_date = p.now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = p.now.format("%Y%m%d").to_string();

    let mut headers: Vec<(String, String)> = Vec::with_capacity(3 + p.extra_headers.len());
    headers.push(("host".to_string(), p.host.trim().to_string()));
    headers.push((
        "x-amz-content-sha256".to_string(),
        p.payload_hash.trim().to_string(),
    ));
    headers.push(("x-amz-date".to_string(), amz_date.clone()));
    for &(k, v) in p.extra_headers {
        let lower_k = k.trim().to_ascii_lowercase();
        if lower_k.is_empty() {
            continue;
        }
        // Avoid duplicating core headers if caller passes them redundantly
        if matches!(
            lower_k.as_str(),
            "host" | "x-amz-content-sha256" | "x-amz-date"
        ) {
            continue;
        }
        headers.push((lower_k, v.trim().to_string()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        p.method,
        p.canonical_uri,
        p.canonical_query,
        canonical_headers,
        signed_headers,
        p.payload_hash
    );

    let credential_scope = format!("{}/{}/s3/aws4_request", date_stamp, p.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{}", p.secret_key).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, p.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        p.access_key, credential_scope, signed_headers, signature
    );

    SignedHeaders {
        amz_date,
        payload_hash: p.payload_hash.to_string(),
        authorization,
    }
}

/// Strict RFC 3986 percent-encoding for AWS SigV4 query parameter names and values.
/// Keeps only unreserved characters (`A-Za-z0-9-_.~`) and encodes everything else
/// (including spaces as `%20`, `*` as `%2A`, `/` as `%2F`, `+` as `%2B`).
pub fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            other => {
                out.push_str(&format!("%{:02X}", other));
            }
        }
    }
    out
}

pub fn encode_s3_path(path: &str) -> String {
    let mut out = String::new();
    for b in path.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(*b as char);
            }
            other => {
                out.push_str(&format!("%{:02X}", other));
            }
        }
    }
    if out.starts_with('/') {
        out
    } else {
        format!("/{out}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn sigv4_produces_deterministic_signature() {
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let headers = sign_v4(&SigV4Params {
            method: "GET",
            canonical_uri: "/my-bucket/test.txt",
            canonical_query: "",
            host: "s3.us-east-1.amazonaws.com",
            region: "us-east-1",
            access_key: "AKIAEXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            payload_hash: &sha256_hex(b""),
            extra_headers: &[],
            now,
        });
        assert_eq!(headers.amz_date, "20250101T000000Z");
        assert!(headers
            .authorization
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20250101/us-east-1/s3/aws4_request"));
    }

    #[test]
    fn sigv4_signs_sorted_copy_source_and_security_token_headers() {
        let now = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let with_extras = sign_v4(&SigV4Params {
            method: "PUT",
            canonical_uri: "/dst-bucket/dst.txt",
            canonical_query: "",
            host: "s3.us-east-1.amazonaws.com",
            region: "us-east-1",
            access_key: "AKIAEXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            payload_hash: UNSIGNED_PAYLOAD,
            extra_headers: &[
                ("X-Amz-Security-Token", "IQoJb3JpZ2luX2VjEC0="),
                ("X-Amz-Copy-Source", "/src-bucket/src%20file.txt"),
            ],
            now,
        });
        assert!(with_extras.authorization.contains(
            "SignedHeaders=host;x-amz-content-sha256;x-amz-copy-source;x-amz-date;x-amz-security-token,"
        ));

        // Signature must differ when extra headers change
        let without_extras = sign_v4(&SigV4Params {
            method: "PUT",
            canonical_uri: "/dst-bucket/dst.txt",
            canonical_query: "",
            host: "s3.us-east-1.amazonaws.com",
            region: "us-east-1",
            access_key: "AKIAEXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            payload_hash: UNSIGNED_PAYLOAD,
            extra_headers: &[],
            now,
        });
        assert_ne!(with_extras.authorization, without_extras.authorization);
    }

    #[test]
    fn rfc3986_encoding_uses_percent20_and_encodes_star_and_slash() {
        assert_eq!(
            percent_encode_rfc3986("dir/my file*+~_-.txt"),
            "dir%2Fmy%20file%2A%2B~_-.txt"
        );
    }
}

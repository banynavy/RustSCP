//! Where a bucket is: a request has to go to the right endpoint, and to be signed for the right
//! region. Servers tell both when they refuse a request.

use quick_xml::events::Event;
use quick_xml::Reader;
use rscp_core::{CoreError, CoreResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub region: String,
    /// Scheme, host and port.
    pub endpoint: String,
    /// Host and port as in the `Host` header.
    pub host_header: String,
}

/// What an answer tells about the right place.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Hint {
    pub region: Option<String>,
    /// A host, possibly with the bucket in front.
    pub endpoint: Option<String>,
    /// The URL of a redirect.
    pub location: Option<String>,
    /// The endpoint is wrong, and not only the region of the signature.
    pub is_redirect: bool,
}

impl Place {
    pub fn new(endpoint: String, region: String) -> CoreResult<Self> {
        let parsed = url::Url::parse(&endpoint)
            .map_err(|e| CoreError::InvalidConfig(format!("Invalid S3 endpoint: {e}")))?;
        let host = parsed.host_str().unwrap_or("");
        let host_header = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        Ok(Self {
            region,
            endpoint,
            host_header,
        })
    }

    /// The next place to try for a bucket after an answer from this one. `None` if there is nothing
    /// new in the answer, or if it leads to a foreign host: requests are signed with the account of
    /// the user, and contain the session token, so only the service that was set up gets them.
    pub fn moved(&self, bucket: &str, hint: &Hint) -> Option<Self> {
        let url = url::Url::parse(&self.endpoint).ok()?;
        let host = url.host_str()?;
        let named_host = hint.endpoint.as_deref().and_then(|name| host_without(bucket, name));
        let location = hint.location.as_deref().and_then(|l| url::Url::parse(l).ok());
        let location_host = location
            .as_ref()
            .and_then(|l| l.host_str())
            .and_then(|name| host_without(bucket, name));

        let told_region = hint.region.clone().filter(|region| is_region(region));

        let mut next = self.clone();
        let Some(amazon) = AmazonHost::parse(host) else {
            // Another service: always the same host, at most by TLS from now on.
            let is_upgrade = url.scheme() == "http"
                && url.port().is_none()
                && location_host.as_deref() == Some(host)
                && location.is_some_and(|l| l.scheme() == "https" && l.port().is_none());
            if hint.is_redirect && is_upgrade {
                next.endpoint = format!("https://{host}");
            }
            next.region = told_region.unwrap_or(next.region);
            return (next != *self).then_some(next);
        };

        let named = [named_host, location_host].into_iter().flatten().find_map(|name| {
            let named = AmazonHost::parse(&name)?;
            let is_usable = named.is_plain && named.suffix == amazon.suffix;
            let region = named.region;
            is_usable.then_some((name, region))
        });
        let (named_host, named_region) = named.unzip();
        let region = told_region.or(named_region.flatten());
        // As long as the server does not redirect, only the region is wrong. If it is right as well,
        // it is the endpoint after all, which HEAD cannot tell.
        let moves_host = hint.is_redirect || region.as_ref() == Some(&self.region);
        let regional = region.as_deref().and_then(|region| amazon.in_region(region));
        if let Some(host) = regional.or(named_host).filter(|_| moves_host) {
            let port = url.port().map(|port| format!(":{port}")).unwrap_or_default();
            next.host_header = format!("{host}{port}");
            next.endpoint = format!("{}://{}", url.scheme(), next.host_header);
        }
        next.region = region.unwrap_or(next.region);
        (next != *self).then_some(next)
    }
}

/// The host name in lower case, without the bucket in front.
fn host_without(bucket: &str, name: &str) -> Option<String> {
    let name = name.trim().to_ascii_lowercase();
    let is_valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    if name.is_empty() || !name.bytes().all(is_valid) {
        return None;
    }
    let host = name.strip_prefix(bucket).and_then(|rest| rest.strip_prefix('.'));
    Some(host.map(str::to_string).unwrap_or(name))
}

/// Host of Amazon S3.
struct AmazonHost<'a> {
    suffix: &'static str,
    /// The part before the region.
    service: &'a str,
    region: Option<String>,
    /// One of the endpoints for all customers. Other names below the domain can belong to anybody,
    /// such as `s3-name.us-east-1.elb.amazonaws.com`.
    is_plain: bool,
}

impl<'a> AmazonHost<'a> {
    fn parse(host: &'a str) -> Option<Self> {
        let suffixes = [".amazonaws.com", ".amazonaws.com.cn"];
        let (name, suffix) = suffixes
            .into_iter()
            .find_map(|suffix| Some((host.strip_suffix(suffix)?, suffix)))?;
        let services = ["s3", "s3.dualstack", "s3-fips", "s3-fips.dualstack"];
        let (service, region) = match name.strip_prefix("s3-").filter(|r| is_amazon_region(r)) {
            Some(region) => ("s3", Some(region)),
            None => match name.rsplit_once('.') {
                Some((service, region)) if is_amazon_region(region) => (service, Some(region)),
                _ => (name, None),
            },
        };
        Some(Self {
            suffix,
            service,
            region: region.map(str::to_string),
            is_plain: services.contains(&service) && (region.is_some() || service == "s3"),
        })
    }

    /// The same kind of endpoint in another region. `None` for special ones, such as in a VPC.
    fn in_region(&self, region: &str) -> Option<String> {
        (self.is_plain && is_amazon_region(region))
            .then(|| format!("{}.{region}{}", self.service, self.suffix))
    }
}

/// Other services have regions with any name.
fn is_region(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Like `eu-west-1` or `us-gov-east-1`.
fn is_amazon_region(name: &str) -> bool {
    let parts: Vec<&str> = name.split('-').collect();
    let Some((number, words)) = parts.split_last() else {
        return false;
    };
    let is_word = |word: &&str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase());
    words.len() >= 2
        && words.iter().all(is_word)
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// The region in a message, such as "the region 'us-east-1' is wrong; expecting 'eu-west-1'".
pub(crate) fn region_in_message(message: &str, wrong: &str) -> Option<String> {
    message
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .rfind(|word| *word != wrong && is_amazon_region(word))
        .map(str::to_string)
}

/// The region in the answer to GetBucketLocation. The oldest regions have other names there.
pub(crate) fn parse_location_xml(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut region = None;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(e)) if e.local_name().as_ref() == b"LocationConstraint" => {
                region = Some(String::new());
                break;
            }
            Ok(Event::Start(e)) if e.local_name().as_ref() == b"LocationConstraint" => {
                region = Some(String::new());
            }
            Ok(Event::Text(t)) => {
                if let Some(region) = &mut region {
                    region.push_str(t.unescape().unwrap_or_default().trim());
                }
            }
            Ok(Event::End(_)) if region.is_some() => break,
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
    region.map(|region| match region.as_str() {
        "" => "us-east-1".to_string(),
        "EU" => "eu-west-1".to_string(),
        _ => region,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(endpoint: &str, region: &str) -> Place {
        Place::new(endpoint.to_string(), region.to_string()).unwrap()
    }

    fn hint(region: &str, endpoint: &str, is_redirect: bool) -> Hint {
        let some = |text: &str| Some(text.to_string()).filter(|text| !text.is_empty());
        Hint {
            region: some(region),
            endpoint: some(endpoint),
            location: None,
            is_redirect,
        }
    }

    #[test]
    fn follows_a_bucket_to_its_region() {
        for (from, hint, to, region) in [
            ("s3.us-east-1", hint("eu-west-1", "", true), "s3.eu-west-1", "eu-west-1"),
            ("s3", hint("eu-west-1", "b.s3.amazonaws.com", true), "s3.eu-west-1", "eu-west-1"),
            // The region only from the endpoint.
            ("s3", hint("", "b.s3-us-west-2.amazonaws.com", true), "s3.us-west-2", "us-west-2"),
            ("s3", hint("", "s3.dualstack.us-west-2.amazonaws.com", true), "s3.us-west-2", "us-west-2"),
            // The kind of the endpoint stays.
            (
                "s3.dualstack.us-east-1",
                hint("eu-west-1", "s3-eu-west-1.amazonaws.com", true),
                "s3.dualstack.eu-west-1",
                "eu-west-1",
            ),
            // Only the signature was wrong.
            ("s3", hint("eu-west-1", "", false), "s3", "eu-west-1"),
            ("s3-accelerate", hint("eu-west-1", "", false), "s3-accelerate", "eu-west-1"),
        ] {
            let moved = place(&format!("https://{from}.amazonaws.com"), "us-east-1").moved("b", &hint);
            let expected = place(&format!("https://{to}.amazonaws.com"), region);
            assert_eq!(moved, Some(expected), "{from} {hint:?}");
        }
        // The region was right already, so it is the endpoint.
        let global = place("https://s3.amazonaws.com", "eu-west-1");
        let moved = global.moved("b", &hint("eu-west-1", "", false));
        assert_eq!(moved, Some(place("https://s3.eu-west-1.amazonaws.com", "eu-west-1")));
        assert_eq!(moved.unwrap().moved("b", &hint("eu-west-1", "", true)), None);
        // The port stays, and so does the partition.
        let china = place("http://s3.cn-north-1.amazonaws.com.cn:8080", "cn-north-1");
        let moved = china.moved("b", &hint("cn-northwest-1", "", true)).unwrap();
        assert_eq!(moved.endpoint, "http://s3.cn-northwest-1.amazonaws.com.cn:8080");
        assert_eq!(moved.host_header, "s3.cn-northwest-1.amazonaws.com.cn:8080");
    }

    #[test]
    fn never_leads_to_a_foreign_host() {
        let amazon = place("https://s3.us-east-1.amazonaws.com", "us-east-1");
        for host in [
            "evil.example",
            "s3.eu-west-1.amazonaws.com.evil.example",
            "evil.example/.s3.eu-west-1.amazonaws.com",
            "user@s3.eu-west-1.amazonaws.com",
            "evil.example#.amazonaws.com",
            "s3-evil-1.us-east-1.elb.amazonaws.com",
            "ec2-1-2-3-4.us-west-2.compute.amazonaws.com",
            "s3.cn-north-1.amazonaws.com.cn",
        ] {
            assert_eq!(amazon.moved("b", &hint("", host, true)), None, "{host}");
            let location = Hint {
                location: Some(format!("https://{host}/key")),
                is_redirect: true,
                ..Hint::default()
            };
            let moved = amazon.moved("b", &location);
            let is_allowed = moved.as_ref().is_none_or(|p| p.endpoint.ends_with(".amazonaws.com"));
            assert!(is_allowed && !format!("{moved:?}").contains("evil"), "{host}: {moved:?}");
        }
        for region in ["eu.evil.example/", "eu-west-1.evil.example", "a b", ""] {
            assert_eq!(amazon.moved("b", &hint(region, "", true)), None, "{region}");
        }

        let own = place("http://storage.example", "us-east-1");
        for endpoint in ["s3.eu-west-1.amazonaws.com", "other.example"] {
            assert_eq!(own.moved("b", &hint("", endpoint, true)), None);
            let moved = own.moved("b", &hint("eu-1", endpoint, true)).unwrap();
            assert_eq!(moved, place("http://storage.example", "eu-1"));
        }
        let location = |url: &str| Hint {
            location: Some(url.to_string()),
            is_redirect: true,
            ..Hint::default()
        };
        assert_eq!(own.moved("b", &location("http://other.example/b/key")), None);
        assert_eq!(own.moved("b", &location("https://other.example/b/key")), None);
        assert_eq!(own.moved("b", &location("https://storage.example:8443/b/key")), None);
        let moved = own.moved("b", &location("https://storage.example/b/key"));
        assert_eq!(moved, Some(place("https://storage.example", "us-east-1")));
        assert_eq!(moved.unwrap().moved("b", &location("http://storage.example/b/key")), None);
    }

    #[test]
    fn finds_the_region_in_answers() {
        let message = "The authorization header is malformed; the region 'us-east-1' is wrong; \
                       expecting 'eu-west-1'";
        assert_eq!(region_in_message(message, "us-east-1").as_deref(), Some("eu-west-1"));
        let message = "The unspecified location constraint is incompatible for the region specific \
                       endpoint this request was sent to.";
        assert_eq!(region_in_message(message, "us-east-1"), None);

        let location = |text: &str| parse_location_xml(text);
        let namespace = "xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"";
        for (xml, region) in [
            (format!("<LocationConstraint {namespace}/>"), "us-east-1"),
            (format!("<LocationConstraint {namespace}></LocationConstraint>"), "us-east-1"),
            ("<LocationConstraint>EU</LocationConstraint>".into(), "eu-west-1"),
            ("<LocationConstraint>us-west-2</LocationConstraint>".into(), "us-west-2"),
        ] {
            assert_eq!(location(&xml).as_deref(), Some(region), "{xml}");
        }
        assert_eq!(location("<Error><Code>AccessDenied</Code></Error>"), None);
        assert_eq!(location(""), None);
    }
}

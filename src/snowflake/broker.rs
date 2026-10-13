//! Broker rendezvous (reference: `common/messages/client.go`,
//! `client/lib/rendezvous.go`) and the offer clean-up the reference applies
//! before sending (`common/util.StripLocalAddresses`).

use std::net::IpAddr;

/// Client–broker protocol version.
pub(crate) const CLIENT_VERSION: &str = "1.0";
/// Path of the client poll endpoint, relative to the broker URL.
pub(crate) const CLIENT_PATH: &str = "client";

/// Why a broker exchange produced no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BrokerError {
    /// The broker answered with an error, usually "no proxies available".
    Rejected(String),
    /// The response was not a valid poll response.
    Malformed,
}

/// The NAT type sent to the broker. As in the reference, an unknown NAT is
/// first reported as unrestricted, so restricted proxies are tried first;
/// after one failed proxy connection under that assumption, the true
/// (unknown) type is sent.
#[derive(Debug, Default)]
pub(crate) struct NatPolicy {
    assumption_failed: bool,
}

impl NatPolicy {
    pub(crate) fn to_send(&self) -> &'static str {
        if self.assumption_failed {
            "unknown"
        } else {
            "unrestricted"
        }
    }

    /// A proxy matched with `sent` could not be reached.
    pub(crate) fn failure(&mut self, sent: &str) {
        if sent == "unrestricted" {
            self.assumption_failed = true;
        }
    }
}

/// Encode a client poll request: version line, then JSON with the
/// serialized offer, NAT type and bridge fingerprint.
pub(crate) fn poll_request(offer_sdp: &str, nat: &str, fingerprint: &str) -> String {
    let offer = serde_json::json!({ "type": "offer", "sdp": offer_sdp }).to_string();
    let body = serde_json::json!({ "offer": offer, "nat": nat, "fingerprint": fingerprint });
    format!("{CLIENT_VERSION}\n{body}")
}

/// Decode a client poll response into the proxy's SDP answer.
pub(crate) fn answer(response: &str) -> Result<String, BrokerError> {
    let value: serde_json::Value =
        serde_json::from_str(response).map_err(|_| BrokerError::Malformed)?;
    let field = |name| {
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let (answer, error) = (field("answer"), field("error"));
    if !error.is_empty() {
        return Err(BrokerError::Rejected(error.chars().take(200).collect()));
    }
    let description: serde_json::Value =
        serde_json::from_str(answer).map_err(|_| BrokerError::Malformed)?;
    match (
        description.get("type").and_then(|t| t.as_str()),
        description.get("sdp").and_then(|s| s.as_str()),
    ) {
        (Some("answer"), Some(sdp)) if !sdp.is_empty() => Ok(sdp.to_owned()),
        _ => Err(BrokerError::Malformed),
    }
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_loopback()
                || v4.is_unspecified()
                // Carrier-grade NAT, RFC 6598.
                || (a == 100 && b & 0xc0 == 64)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                // Unique local fc00::/7 and link-local fe80::/10.
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| is_local(IpAddr::V4(v4)))
        }
    }
}

/// Remove host candidates with local addresses, as the reference does, and
/// also mDNS (`.local`) host candidates, which no proxy can resolve.
pub(crate) fn strip_local_addresses(sdp: &str) -> String {
    let keep = |line: &str| {
        let Some(candidate) = line.strip_prefix("a=candidate:") else {
            return true;
        };
        // foundation component transport priority address port "typ" type ...
        let fields: Vec<&str> = candidate.split_ascii_whitespace().collect();
        let (Some(address), Some(kind)) = (fields.get(4), fields.get(7)) else {
            return true;
        };
        if *kind != "host" {
            return true;
        }
        if address.to_ascii_lowercase().ends_with(".local") {
            return false;
        }
        !address.parse::<IpAddr>().is_ok_and(is_local)
    };
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split_inclusive('\n') {
        if keep(line.trim_end_matches(['\r', '\n'])) {
            out.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_request_matches_reference_shape() {
        let request = poll_request(
            "v=0\r\na=x\r\n",
            "unrestricted",
            "2B280B23E1107BB62ABFC40DDCC8824814F80A72",
        );
        let (version, body) = request.split_once('\n').unwrap();
        assert_eq!(version, "1.0");
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["nat"], "unrestricted");
        assert_eq!(
            body["fingerprint"],
            "2B280B23E1107BB62ABFC40DDCC8824814F80A72"
        );
        let offer: serde_json::Value =
            serde_json::from_str(body["offer"].as_str().unwrap()).unwrap();
        assert_eq!(offer["type"], "offer");
        assert_eq!(offer["sdp"], "v=0\r\na=x\r\n");
    }

    #[test]
    fn answers_and_errors() {
        let description = serde_json::json!({"type": "answer", "sdp": "v=0\r\n"}).to_string();
        let ok = serde_json::json!({ "answer": description }).to_string();
        assert_eq!(answer(&ok), Ok("v=0\r\n".to_owned()));
        assert_eq!(
            answer(r#"{"error":"no snowflake proxies currently available"}"#),
            Err(BrokerError::Rejected(
                "no snowflake proxies currently available".to_owned()
            ))
        );
        let offer_typed = serde_json::json!({
            "answer": serde_json::json!({"type": "offer", "sdp": "v=0"}).to_string()
        });
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"answer":"not json"}"#,
            r#"{"answer":"{\"type\":\"answer\"}"}"#,
            &offer_typed.to_string(),
        ] {
            assert_eq!(answer(bad), Err(BrokerError::Malformed), "{bad}");
        }
    }

    #[test]
    fn nat_policy_falls_back_once() {
        let mut policy = NatPolicy::default();
        assert_eq!(policy.to_send(), "unrestricted");
        policy.failure("unknown");
        assert_eq!(policy.to_send(), "unrestricted");
        policy.failure("unrestricted");
        assert_eq!(policy.to_send(), "unknown");
    }

    #[test]
    fn local_candidates_are_removed() {
        let sdp = "v=0\r\n\
            a=candidate:1 1 udp 2122260223 192.168.1.5 50000 typ host generation 0\r\n\
            a=candidate:2 1 udp 2122260223 4f3c2b1a-0000-4000-8000-000000000000.local 50001 typ host\r\n\
            a=candidate:3 1 udp 1686052607 203.0.113.9 50002 typ srflx raddr 192.168.1.5 rport 50000\r\n\
            a=candidate:4 1 udp 2122260223 198.51.100.7 50003 typ host\r\n\
            a=candidate:5 1 udp 2122260223 100.64.0.1 50004 typ host\r\n\
            a=candidate:6 1 udp 2122260223 fe80::1 50005 typ host\r\n\
            a=candidate:7 1 udp 2122260223 2001:db8::1 50006 typ host\r\n\
            a=candidate:8 1 udp 2122260223 fd00::1 50007 typ host\r\n\
            a=candidate:9 1 udp 2122260223 127.0.0.1 50008 typ host\r\n\
            a=candidate:10 1 udp 2122260223 169.254.1.1 50009 typ host\r\n\
            a=candidate:11 1 udp 2122260223 ::ffff:10.0.0.1 50010 typ host\r\n\
            a=candidate:broken\r\n\
            a=end-of-candidates\r\n";
        let stripped = strip_local_addresses(sdp);
        let kept: Vec<&str> = stripped.lines().collect();
        assert_eq!(
            kept,
            [
                "v=0",
                "a=candidate:3 1 udp 1686052607 203.0.113.9 50002 typ srflx raddr 192.168.1.5 rport 50000",
                "a=candidate:4 1 udp 2122260223 198.51.100.7 50003 typ host",
                "a=candidate:7 1 udp 2122260223 2001:db8::1 50006 typ host",
                "a=candidate:broken",
                "a=end-of-candidates",
            ]
        );
        assert!(stripped.ends_with("\r\n"));
    }
}

//! Transport configuration: brokers, STUN servers and Snowflake bridges.

use std::net::SocketAddr;

/// The Tor Project's public Snowflake set-up, as Tor Browser ships it
/// (snowflake `client/torrc`): the broker directly and through its CDN, the
/// STUN servers, and the two Snowflake bridges.
pub(crate) const TOR_PROJECT: &str = r#"{
  "brokers": ["https://snowflake-broker.torproject.net/", "https://1098762253.rsc.cdn77.org/"],
  "ice": ["stun:stun.antisip.com:3478", "stun:stun.epygi.com:3478", "stun:stun.uls.co.za:3478",
          "stun:stun.voipgate.com:3478", "stun:stun.mixvoip.com:3478", "stun:stun.nextcloud.com:3478",
          "stun:stun.bethesda.net:3478", "stun:stun.nextcloud.com:443"],
  "bridges": [
    {"address": "192.0.2.3:80", "fingerprint": "2B280B23E1107BB62ABFC40DDCC8824814F80A72"},
    {"address": "192.0.2.4:80", "fingerprint": "8838024498816A039FCBBAB14E6F40A0843051FA"}
  ]
}"#;

/// Validated transport configuration.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) brokers: Vec<String>,
    pub(crate) ice: Vec<String>,
    /// Bridge address (as Arti dials it) and fingerprint (sent to the broker).
    pub(crate) bridges: Vec<(String, String)>,
}

impl Config {
    /// Parse and validate: HTTPS brokers, STUN-only ICE servers (no TURN
    /// relays and no credentials), socket-address bridges with 40-hex fingerprints.
    pub(crate) fn parse(json: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(json).ok()?;
        let strings = |name: &str, max: usize| -> Option<Vec<String>> {
            let list = value.get(name)?.as_array()?;
            if list.is_empty() || list.len() > max {
                return None;
            }
            list.iter()
                .map(|item| item.as_str().filter(|s| s.len() <= 512).map(str::to_owned))
                .collect()
        };
        let brokers = strings("brokers", 8)?;
        let ice = strings("ice", 16)?;
        if !brokers
            .iter()
            .all(|url| url.starts_with("https://") && url.ends_with('/'))
            || !ice.iter().all(|url| url.starts_with("stun:"))
        {
            return None;
        }
        let list = value.get("bridges")?.as_array()?;
        if list.is_empty() || list.len() > 16 {
            return None;
        }
        let bridges = list
            .iter()
            .map(|bridge| {
                let address = bridge.get("address")?.as_str()?;
                let fingerprint = bridge.get("fingerprint")?.as_str()?;
                let valid = address.parse::<SocketAddr>().is_ok()
                    && fingerprint.len() == 40
                    && fingerprint.bytes().all(|b| b.is_ascii_hexdigit());
                valid.then(|| (address.to_owned(), fingerprint.to_ascii_uppercase()))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            brokers,
            ice,
            bridges,
        })
    }

    /// Bridge lines for Arti (`"address FINGERPRINT"`).
    pub(crate) fn bridge_lines(&self) -> Vec<String> {
        self.bridges
            .iter()
            .map(|(address, fingerprint)| format!("{address} {fingerprint}"))
            .collect()
    }

    /// The fingerprint of the bridge Arti dials at `address`.
    pub(crate) fn fingerprint(&self, address: &str) -> Option<&str> {
        self.bridges
            .iter()
            .find(|(known, _)| known == address)
            .map(|(_, fingerprint)| fingerprint.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_project_defaults() {
        let config = Config::parse(TOR_PROJECT).unwrap();
        assert_eq!(
            config.brokers[0],
            "https://snowflake-broker.torproject.net/"
        );
        assert_eq!(config.ice.len(), 8);
        assert_eq!(
            config.bridge_lines(),
            [
                "192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72",
                "192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA"
            ]
        );
        assert_eq!(
            config.fingerprint("192.0.2.4:80"),
            Some("8838024498816A039FCBBAB14E6F40A0843051FA")
        );
        assert_eq!(config.fingerprint("198.51.100.1:443"), None);
    }

    #[test]
    fn fingerprints_are_normalised() {
        let json = r#"{"brokers":["https://b.example/"],"ice":["stun:s.example:3478"],
            "bridges":[{"address":"[2001:db8::1]:443","fingerprint":"2b280b23e1107bb62abfc40ddcc8824814f80a72"}]}"#;
        let config = Config::parse(json).unwrap();
        assert_eq!(
            config.bridges[0],
            (
                "[2001:db8::1]:443".to_owned(),
                "2B280B23E1107BB62ABFC40DDCC8824814F80A72".to_owned()
            )
        );
    }

    #[test]
    fn invalid_configurations() {
        let valid_bridge = r#"[{"address":"192.0.2.3:80","fingerprint":"2B280B23E1107BB62ABFC40DDCC8824814F80A72"}]"#;
        let make = |brokers: &str, ice: &str, bridges: &str| {
            format!(r#"{{"brokers":{brokers},"ice":{ice},"bridges":{bridges}}}"#)
        };
        let ok_brokers = r#"["https://b.example/"]"#;
        let ok_ice = r#"["stun:s.example:3478"]"#;
        assert!(Config::parse(&make(ok_brokers, ok_ice, valid_bridge)).is_some());
        for json in [
            "not json".to_owned(),
            "{}".to_owned(),
            make("[]", ok_ice, valid_bridge),
            make(r#"["http://b.example/"]"#, ok_ice, valid_bridge),
            make(r#"["https://b.example"]"#, ok_ice, valid_bridge),
            make(r#"[1]"#, ok_ice, valid_bridge),
            make(
                &format!(r#"["https://{}/"]"#, "a".repeat(600)),
                ok_ice,
                valid_bridge,
            ),
            make(ok_brokers, r#"["turn:t.example"]"#, valid_bridge),
            make(ok_brokers, "[]", valid_bridge),
            make(ok_brokers, ok_ice, "[]"),
            make(
                ok_brokers,
                ok_ice,
                r#"[{"address":"bridge.example:80","fingerprint":"2B280B23E1107BB62ABFC40DDCC8824814F80A72"}]"#,
            ),
            make(
                ok_brokers,
                ok_ice,
                r#"[{"address":"192.0.2.3:80","fingerprint":"2B28"}]"#,
            ),
            make(
                ok_brokers,
                ok_ice,
                r#"[{"address":"192.0.2.3:80","fingerprint":"ZB280B23E1107BB62ABFC40DDCC8824814F80A72"}]"#,
            ),
            make(ok_brokers, ok_ice, r#"[{"address":"192.0.2.3:80"}]"#),
            make(
                &format!("[{}]", [r#""https://b.example/""#; 9].join(",")),
                ok_ice,
                valid_bridge,
            ),
        ] {
            assert_eq!(Config::parse(&json), None, "{json}");
        }
    }
}

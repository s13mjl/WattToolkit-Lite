//! The vendor manifest endpoint, mirroring `ProxyService.Initialize`:
//! `IMicroServiceClient.Instance.Accelerate.All()` (`MicroServiceClientBase.Clients.cs`
//! L342-L352) POSTs `accelerator/projectgroups` to the production API and the
//! JSON answer is `IApiRsp<List<AccelerateProjectGroupDTO>>`.
//!
//! The request is anonymous when no login exists (`ApiConnection.cs`: the
//! `Authorization` header is only added when a token is available), which is how
//! a signed-out original still receives the list. The response field names are
//! the DTO property names (`Name`, `Items`, ...) under the API response's own
//! emoji keys (`🦄` code, `🐴` message, `🦓` content).

use crate::model::{AccelerateProject, AccelerateProjectGroup, ProxyType};
use serde::Deserialize;

/// `Constants.Urls.BaseUrl_API_Production` + the client's request URI.
const API_URL: &str = "https://api.steampp.net/accelerator/projectgroups";

/// Same 5 s global budget the other startup probes use; on expiry the caches
/// answer instead, exactly as the original falls back to `LOCAL_ACCELERATE`.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct Envelope {
    #[serde(rename = "🦄")]
    code: i64,
    #[serde(rename = "🐴")]
    message: Option<String>,
    #[serde(rename = "🦓")]
    content: Option<Vec<Group>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Group {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Items")]
    items: Option<Vec<Item>>,
    #[serde(rename = "IconUrl")]
    icon_url: Option<String>,
    #[serde(rename = "Checked")]
    checked: bool,
    #[serde(rename = "Order")]
    order: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Item {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Port")]
    port: i64,
    #[serde(rename = "MatchDomainNames")]
    match_domain_names: String,
    #[serde(rename = "ForwardDomainNames")]
    forward_domain_names: Option<String>,
    #[serde(rename = "IgnoreSSLCertVerification")]
    ignore_ssl_cert_verification: bool,
    #[serde(rename = "FakeServerName")]
    fake_server_name: Option<String>,
    #[serde(rename = "ProxyType")]
    proxy_type: i64,
    #[serde(rename = "ListenDomainNames")]
    listen_domain_names: String,
    #[serde(rename = "Checked")]
    checked: bool,
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Order")]
    order: i64,
    #[serde(rename = "FakeUserAgent")]
    fake_user_agent: Option<String>,
    #[serde(rename = "Items")]
    items: Option<Vec<Item>>,
}

fn proxy_type(raw: i64) -> ProxyType {
    match raw {
        1 => ProxyType::Redirect,
        4 => ProxyType::ServerAccelerate,
        // Local=0; DirectSuccess/DirectFailure have no separate behaviour here.
        _ => ProxyType::Normal,
    }
}

fn order(raw: i64) -> i32 {
    raw.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

impl Item {
    fn into_project(self) -> AccelerateProject {
        AccelerateProject {
            // `AccelerateProjectDTO.Id` is a `Guid`; `RestoreAccelerateEnableAllIds`
            // compares `Id.ToString()`, the lowercase hyphenated form.
            id: self.id.trim().to_lowercase(),
            name: self.name,
            order: order(self.order),
            proxy_type: proxy_type(self.proxy_type),
            match_domain_names: self.match_domain_names,
            forward_domain_names: self.forward_domain_names,
            ip_address: Vec::new(),
            ignore_ssl_cert_verification: self.ignore_ssl_cert_verification,
            port: self.port.clamp(0, u16::MAX as i64) as u16,
            fake_server_name: self.fake_server_name,
            fake_user_agent: self.fake_user_agent,
            listen_domain_names: self.listen_domain_names,
            checked: self.checked,
            // The original's DTO sets `ThreeStateEnable = Checked` when the
            // deserializer writes the property.
            three_state_enable: Some(self.checked),
            items: self
                .items
                .map(|items| items.into_iter().map(Item::into_project).collect())
                .unwrap_or_default(),
        }
    }
}

impl Group {
    fn into_group(self) -> AccelerateProjectGroup {
        AccelerateProjectGroup {
            name: self.name,
            icon_url: self.icon_url,
            order: order(self.order),
            three_state_enable: Some(self.checked),
            items: self
                .items
                .map(|items| items.into_iter().map(Item::into_project).collect())
                .unwrap_or_default(),
        }
    }
}

fn decode(text: &str) -> Result<Vec<AccelerateProjectGroup>, String> {
    let envelope: Envelope = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if !(200..=299).contains(&envelope.code) {
        return Err(format!(
            "API code {}: {}",
            envelope.code,
            envelope.message.unwrap_or_default()
        ));
    }
    Ok(envelope
        .content
        .unwrap_or_default()
        .into_iter()
        .map(Group::into_group)
        .collect())
}

/// Fetch the manifest from the vendor API. Blocking (`ureq`); callers run it on
/// the startup path, like the original's awaited `client.All()`.
pub fn fetch() -> Result<Vec<AccelerateProjectGroup>, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .build();
    let agent: ureq::Agent = config.into();
    let mut resp = agent
        .post(API_URL)
        .send_json(serde_json::json!({}))
        .map_err(|e| e.to_string())?;
    let text = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())?;
    decode(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The response shape the production endpoint answers with: emoji keys and
    /// the DTO's own PascalCase property names, one nested child included.
    #[test]
    fn the_api_manifest_maps_field_by_field() {
        let text = r#"{
            "🦄": 200,
            "🐴": null,
            "🦓": [
                {
                    "Name": "Steam 服务",
                    "Items": [
                        {
                            "Name": "Steam 社区",
                            "Port": 443,
                            "MatchDomainNames": "steamcommunity.com;www.steamcommunity.com",
                            "ForwardDomainNames": "steamcommunity.rmbgame.net",
                            "IgnoreSSLCertVerification": true,
                            "FakeServerName": "",
                            "ProxyType": 0,
                            "ListenDomainNames": "steamcommunity.com",
                            "Checked": true,
                            "Id": "BBD6DAFA-C295-EB11-ABAA-A0D3C1F2A15D",
                            "Order": 32,
                            "FakeUserAgent": null,
                            "Items": [
                                {
                                    "Name": "Steam 社区/评论 (IPv4)",
                                    "Port": 443,
                                    "MatchDomainNames": "https://steamcommunity.com/comment",
                                    "ForwardDomainNames": "https://nl.example/",
                                    "IgnoreSSLCertVerification": false,
                                    "FakeServerName": null,
                                    "ProxyType": 4,
                                    "ListenDomainNames": "steamcommunity.com",
                                    "Checked": true,
                                    "Id": "c295eb11-bbd6-dafa-abaa-a0d3c1f2a15d",
                                    "Order": 33,
                                    "FakeUserAgent": null,
                                    "Items": []
                                }
                            ]
                        }
                    ],
                    "IconUrl": "https://api.steampp.net/api/image/fcd2423e-f36b-1410-886e-00",
                    "Checked": true,
                    "Order": 1
                }
            ]
        }"#;
        let groups = decode(text).unwrap();
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        assert_eq!(g.name, "Steam 服务");
        assert_eq!(g.order, 1);
        assert!(g.icon_url.as_deref().unwrap_or("").starts_with("https://"));
        assert_eq!(g.three_state_enable, Some(true));

        let p = &g.items[0];
        assert_eq!(p.name, "Steam 社区");
        assert_eq!(p.id, "bbd6dafa-c295-eb11-abaa-a0d3c1f2a15d");
        assert_eq!(p.port, 443);
        assert_eq!(p.proxy_type, ProxyType::Normal);
        assert_eq!(
            p.forward_domain_names.as_deref(),
            Some("steamcommunity.rmbgame.net")
        );
        assert!(p.ignore_ssl_cert_verification);
        assert_eq!(p.fake_server_name.as_deref(), Some(""));
        assert_eq!(p.three_state_enable, Some(true));

        let child = &p.items[0];
        assert_eq!(child.proxy_type, ProxyType::ServerAccelerate);
        assert_eq!(
            child.match_domain_names,
            "https://steamcommunity.com/comment"
        );
        assert_eq!(child.order, 33);
    }

    /// A non-success code is an error, not an empty list: the caller has to fall
    /// back to a cache instead of showing nothing.
    #[test]
    fn a_non_success_code_is_reported() {
        let err = decode(r#"{"🦄":401,"🐴":"Unauthorized","🦓":null}"#).unwrap_err();
        assert!(err.contains("401"), "{err}");
        assert!(err.contains("Unauthorized"), "{err}");
    }

    /// The mapped list is what gets written as the local JSON cache, so it must
    /// round-trip through the model's own serializer.
    #[test]
    fn mapped_groups_round_trip_through_the_cache_format() {
        let groups = decode(
            r#"{"🦄":200,"🦓":[{"Name":"G","Items":[],"IconUrl":null,"Checked":false,"Order":2}]}"#,
        )
        .unwrap();
        let json = serde_json::to_vec(&groups).unwrap();
        let back: Vec<AccelerateProjectGroup> = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "G");
        assert_eq!(back[0].three_state_enable, Some(false));
    }

    /// The live manifest must also survive `manifest::build`, the path the proxy
    /// runs at startup. Ignored for the same offline-suite reason.
    #[test]
    #[ignore = "network"]
    fn the_live_manifest_builds_a_tree() {
        let groups = fetch().unwrap();
        let tree = crate::manifest::build(&groups, "127.0.0.1");
        assert!(!tree.is_empty(), "the API manifest built an empty tree");
        assert!(
            tree.iter().all(|node| !node.patterns().is_empty()),
            "a top-level node without patterns"
        );
        assert!(
            tree.iter()
                .any(|node| node.config().alias.is_some() || !node.config().ips.is_empty()),
            "no local entry with an address or alias"
        );
    }

    /// Every plain host pattern in the live manifest must select an entry of
    /// the tree it builds - the lookup the proxy runs per request. Wildcards,
    /// URL-shaped children and regex patterns are skipped (they need a concrete
    /// URL, and their own match is covered by the unit tests).
    #[test]
    #[ignore = "network"]
    fn every_live_host_pattern_selects_an_entry() {
        fn enable(items: &mut [crate::model::AccelerateProject]) {
            for p in items {
                p.three_state_enable = Some(true);
                enable(&mut p.items);
            }
        }
        let mut groups = fetch().unwrap();
        for g in &mut groups {
            g.three_state_enable = Some(true);
            enable(&mut g.items);
        }
        let tree = crate::manifest::build(&groups, "127.0.0.1");
        assert!(!tree.is_empty());
        for node in &tree {
            for blob in node.patterns() {
                for pattern in blob.split(';') {
                    let pattern = pattern.trim();
                    if pattern.is_empty()
                        || pattern.contains('*')
                        || pattern.contains("://")
                        || pattern.starts_with('/')
                    {
                        continue;
                    }
                    assert!(
                        crate::manifest::select(&tree, pattern, Some("https")).is_some(),
                        "pattern {pattern} must select an entry"
                    );
                }
            }
        }
    }

    /// Live check of the real endpoint and the `ureq` call path; ignored so the
    /// suite never depends on the network. Run with
    /// `cargo test -p wtlite-core -- --ignored`.
    #[test]
    #[ignore = "network"]
    fn the_live_endpoint_answers_the_clients_request() {
        let groups = fetch().unwrap();
        assert!(!groups.is_empty(), "the API returned no groups");
        assert!(groups.iter().all(|g| !g.name.is_empty()));
        assert!(groups.iter().any(|g| !g.items.is_empty()));
    }
}

//! The manifest's domain configuration tree, selected the way the original's
//! `HttpReverseProxyMiddleware` selects it.
//!
//! The original keeps one `SortedDictionary<DomainPattern, IDomainConfig>` per
//! enabled **top-level** project (`ReverseProxyConfig.AddDomainConfigs`), and a
//! matched project's children live inside its own config (`IDomainConfig.Items`,
//! a plain dictionary in manifest order) where
//! `RecursionMatchDomainConfig` re-matches the URL against them. Every field of
//! the winning entry is then used together: `TlsSni`, `TlsSniPattern`,
//! `IPAddress`, `ForwardDestination`, `UserAgent`, `Destination` and
//! `TlsIgnoreNameMismatch`.
//!
//! Reading the fields one at a time from separate per-pattern tables - which is
//! what this program did until the tree replaced them - can combine one entry's
//! substitute name with another entry's addresses, which the original never
//! does. Hence this module: `select` answers with exactly one entry.

use crate::fwd::{compare_domain_patterns, pattern_matches};
use crate::model::{AccelerateProject, AccelerateProjectGroup, ProxyType};
use std::net::IpAddr;

/// What the winning entry says about the upstream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// `IDomainConfig.IPAddress`: the address to try ahead of the answers.
    pub ips: Vec<IpAddr>,
    /// `IDomainConfig.ForwardDestination`: the hostname to dial instead.
    pub alias: Option<String>,
    /// `IDomainConfig.TlsSniPattern` (manifest `FakeServerName`), a template.
    pub fake_server_name: Option<String>,
    /// `IDomainConfig.UserAgent` (manifest `FakeUserAgent`), a template.
    pub user_agent: Option<String>,
    /// `IDomainConfig.Destination`: (host, port, https) of a Redirect project.
    pub destination: Option<(String, u16, bool)>,
    /// `IDomainConfig.TlsIgnoreNameMismatch`.
    pub ignore_cert: bool,
}

/// One manifest project with its children attached.
#[derive(Clone, Debug)]
pub struct Node {
    /// `MatchDomainNames`, split on the original's `;` separator.
    patterns: Vec<String>,
    /// `Order`, the primary sort key of the original's dictionary.
    order: i32,
    config: Selection,
    children: Vec<Node>,
    /// `ListenDomainNames`, the hosts-file entries of the original's Hosts mode.
    listen: Vec<(String, String)>,
    /// `ProxyType.ServerAccelerate`: the original forwards through its own
    /// server; this program has no such backend, so child entries of this type
    /// are skipped during matching and the parent keeps serving them.
    server_side_proxy: bool,
}

impl Node {
    fn matches(&self, subject: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern_matches(pattern, subject))
    }

    /// The manifest patterns this entry is selected by, used to build the
    /// interception and PAC domain set.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn config(&self) -> &Selection {
        &self.config
    }

    pub fn children(&self) -> &[Node] {
        &self.children
    }

    pub fn listen(&self) -> &[(String, String)] {
        &self.listen
    }

    pub fn is_server_side_proxy(&self) -> bool {
        self.server_side_proxy
    }
}

/// The addresses a local project pins for itself (the original maps
/// `ForwardDomainNames` to `IDomainConfig.IPAddress` when the value parses as an
/// IP and the project is `ProxyType.Local`). Lite carries the same information in
/// its own `ip_address` field as well, so both shapes are accepted.
fn leaf_ips(proj: &AccelerateProject) -> Vec<IpAddr> {
    if proj.proxy_type != ProxyType::Normal {
        return Vec::new();
    }
    let mut ips = proj.ip_address.clone();
    if let Some(ip) = proj
        .forward_domain_names
        .as_deref()
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
    {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

/// The substitute hostname (`ForwardDestination`) of a local project, or `None`
/// when the value is an IP (handled by `leaf_ips`) or the project is
/// server-accelerated (where `ForwardDomainNames` is the server URI, which Lite
/// cannot use).
fn leaf_alias(proj: &AccelerateProject) -> Option<String> {
    if proj.proxy_type != ProxyType::Normal {
        return None;
    }
    let aliases = proj.forward_domain_names.as_deref()?.trim();
    if aliases.is_empty() || aliases.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(aliases.to_lowercase())
}

/// `IDomainConfig.Destination`, built by the original as
/// `new UriBuilder { Scheme = Port == 443 ? https : http, Host =
/// ForwardDomainNames, Port }`: only port 443 yields an https destination, every
/// other port stays plaintext. A `Redirect` project without a destination is
/// skipped. A port of 0 is kept: the original's destination is
/// `http://host:0/`, so the plaintext leg dials `host:0` and fails exactly like
/// it; on the 443 listener non-443 destinations stay unrewritten (the existing
/// registered deviation).
fn leaf_destination(proj: &AccelerateProject) -> Option<(String, u16, bool)> {
    if proj.proxy_type != ProxyType::Redirect {
        return None;
    }
    let dest = proj
        .forward_domain_names
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    if dest.is_empty() {
        return None;
    }
    Some((dest.to_lowercase(), proj.port, proj.port == 443))
}

fn patterns_of(proj: &AccelerateProject) -> Vec<String> {
    proj.match_domain_names
        .split(';')
        .map(|d| d.trim().to_lowercase())
        .filter(|d| !d.is_empty())
        .collect()
}

/// `ListenDomainNames` in the original's shape: each entry is either a bare host
/// (pinned to the proxy address) or `"{ip} {host}"`, and the first entry for a
/// host wins (`ToDictionaryIgnoreRepeat`). A `*.` entry is skipped: the original
/// writes the hosts file verbatim, where such a line is inert, so broadening it
/// to the apex would intercept more than the original does.
fn listen_of(proj: &AccelerateProject, default_ip: &str) -> Vec<(String, String)> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for h in proj.listen_domain_names.split(';') {
        let h = h.trim().to_lowercase();
        if h.is_empty() {
            continue;
        }
        let (host, ip) = match h.split_once(' ') {
            Some((ip, host)) => (host.trim().to_string(), ip.trim().to_string()),
            None => (h, default_ip.to_string()),
        };
        if host.starts_with("*.") {
            continue;
        }
        if !host.is_empty() && !seen.contains(&host) {
            seen.push(host.clone());
            out.push((host, ip));
        }
    }
    out
}

fn node_of(proj: &AccelerateProject, default_ip: &str) -> Node {
    let children = proj
        .items
        .iter()
        .filter(|c| c.three_state_enable != Some(false))
        .map(|c| node_of(c, default_ip))
        .collect();
    let config = Selection {
        ips: leaf_ips(proj),
        alias: leaf_alias(proj),
        fake_server_name: proj
            .fake_server_name
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.to_lowercase()),
        user_agent: proj
            .fake_user_agent
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        destination: leaf_destination(proj),
        ignore_cert: proj.ignore_ssl_cert_verification,
    };
    Node {
        patterns: patterns_of(proj),
        order: proj.order,
        config,
        children,
        listen: listen_of(proj, default_ip),
        server_side_proxy: proj.proxy_type == ProxyType::ServerAccelerate,
    }
}

/// The tree the original would build from this manifest.
///
/// Two shapes are supported for where the projects live. The official data hands
/// the proxy the projects nested one level under the group nodes, each keeping its
/// own children; Lite's built-in list instead wraps projects in unnamed container
/// nodes that carry no pattern of their own. A container is therefore descended
/// into (its children take its place at the top level) while a project with
/// patterns keeps its children as `Items`, exactly like the original.
///
/// The gates are the original's: `ThreeStateEnable != false` on a project (an
/// indeterminate box counts as enabled), and the same test on the children.
/// A **group's** flag is never consulted: upstream's `GetEnableProxyDomains`
/// filters the group's projects, and a group checkbox only drives those
/// projects through the UI bindings. Filtering by the group here would drop a
/// whole group whose derived flag is stale - e.g. the saved-selection restore
/// in `AccelerateService::apply_enabled` runs before any recompute. Top-level
/// entries are sorted by `Order` then `DomainPattern.CompareTo`, which is the
/// order the original's `SortedDictionary` enumerates them in and therefore
/// decides which entry wins.
pub fn build(groups: &[AccelerateProjectGroup], default_listen_ip: &str) -> Vec<Node> {
    let mut tops: Vec<Node> = Vec::new();
    for grp in groups {
        for proj in &grp.items {
            collect_toplevel(proj, default_listen_ip, &mut tops);
        }
    }
    tops.sort_by(|a, b| {
        a.order.cmp(&b.order).then_with(|| {
            // The comparison is over the project's whole `MatchDomainNames` blob,
            // which is what `DomainPattern` holds as one key.
            let joined_a = a.patterns.join(";");
            let joined_b = b.patterns.join(";");
            compare_domain_patterns(&joined_a, &joined_b)
        })
    });
    tops
}

fn collect_toplevel(proj: &AccelerateProject, default_listen_ip: &str, out: &mut Vec<Node>) {
    if proj.three_state_enable == Some(false) {
        return;
    }
    if proj.proxy_type == ProxyType::ServerAccelerate {
        log::warn!(
            target: "wtlite_core::proxy",
            "加速项目 {} 使用服务器加速（ServerAccelerate），本程序未实现该后端：顶层条目按本地直连处理，子条目在匹配时跳过",
            proj.name
        );
    }
    if proj.match_domain_names.trim().is_empty() {
        // A container, not a dictionary entry: `AddDomainConfigs` throws on a
        // project without `MatchDomainNames`.
        for child in &proj.items {
            collect_toplevel(child, default_listen_ip, out);
        }
        return;
    }
    out.push(node_of(proj, default_listen_ip));
}

/// The entry the original would forward with, or `None` for the default domain
/// config (which is what an unmatched host gets there: `TlsSni = true`, no
/// addresses, no alias, no substitute name).
///
/// `OnlyEnableProxyScript` is the caller's gate, not this function's: the original
/// skips the manifest lookup in `TryGetDomainConfig` under that option, so each
/// consumer asks for the selection only when the manifest is in play.
/// The entry answering for `subject` (host[:port]/path?query) on a request of
/// `scheme`.
///
/// `scheme` is the connection's, as in `HttpReverseProxyMiddleware`: the
/// top-level lookup strips it (`url.Remove(0, Scheme.Length + 3)`), while
/// `RecursionMatchDomainConfig` re-matches **the full URL**
/// (`Request.GetDisplayUrl()`, scheme included). That is why the real manifest
/// writes child entries as `https://host/path`; passing `None` (no request URL,
/// e.g. a CONNECT tunnel) matches children against the scheme-less subject.
pub fn select<'a>(tree: &'a [Node], subject: &str, scheme: Option<&str>) -> Option<&'a Node> {
    let mut current = tree.iter().find(|node| node.matches(subject))?;
    let mut full_url: Option<String> = None;
    // `RecursionMatchDomainConfig`: a child whose pattern matches the same URL
    // replaces its parent, and that repeats down the tree. Children keep manifest
    // order because the original's `Items` is a plain dictionary.
    while !current.children.is_empty() {
        let url = full_url.get_or_insert_with(|| match scheme {
            Some(scheme) => format!("{scheme}://{subject}"),
            None => subject.to_string(),
        });
        // Server-accelerated children need the original's own forwarding
        // server. Without that backend their config carries no usable target,
        // so they never win: the parent entry (an alias or address that does
        // work) keeps answering, instead of the path silently degrading to a
        // direct connection.
        let Some(child) = current
            .children
            .iter()
            .find(|c| !c.is_server_side_proxy() && c.matches(url))
        else {
            break;
        };
        current = child;
    }
    Some(current)
}

/// The configured addresses, substitute name and alias a *connect* target gets,
/// for the paths that have no request URL to match yet (the CONNECT tunnel, where
/// the subject is the authority alone).
pub fn select_config(tree: &[Node], subject: &str) -> Option<Selection> {
    select(tree, subject, None).map(|node| node.config().clone())
}

/// A one-group tree for the proxy tests, built through the same `build` path
/// production uses so a test cannot disagree with the real selection rules.
#[cfg(test)]
pub(crate) fn test_tree(projects: Vec<AccelerateProject>) -> Vec<Node> {
    build(
        &[AccelerateProjectGroup {
            three_state_enable: Some(true),
            items: projects,
            ..Default::default()
        }],
        "127.0.0.1",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AccelerateProject;

    fn project(patterns: &str, order: i32, fake: Option<&str>) -> AccelerateProject {
        AccelerateProject {
            three_state_enable: Some(true),
            match_domain_names: patterns.to_string(),
            order,
            fake_server_name: fake.map(str::to_string),
            ..Default::default()
        }
    }

    fn group(items: Vec<AccelerateProject>) -> AccelerateProjectGroup {
        AccelerateProjectGroup {
            three_state_enable: Some(true),
            items,
            ..Default::default()
        }
    }

    /// Sorting is by `Order` first, and the pattern shape only breaks the tie -
    /// file order decides nothing.
    #[test]
    fn top_level_entries_sort_like_the_original_dictionary() {
        let tree = build(
            &[group(vec![
                project("late.example.com", 5, None),
                project("a.example.com", 1, None),
                project("*.example.com", 1, None),
            ])],
            "127.0.0.1",
        );
        let patterns: Vec<&str> = tree
            .iter()
            .flat_map(|n| n.patterns().iter().map(|p| p.as_str()))
            .collect();
        assert_eq!(
            patterns,
            vec!["a.example.com", "*.example.com", "late.example.com"],
            "exact before wildcard at the same order, then the higher order last"
        );
    }

    /// The whole point of the tree: one entry answers for every field, and a
    /// child whose pattern matches the URL replaces the parent it matched under.
    #[test]
    fn a_child_entry_overrides_its_parent_for_the_urls_it_matches() {
        let mut child = project("api.example.com", 9, Some("cdn.example.net"));
        child.ip_address = vec![IpAddr::from([2, 2, 2, 2])];
        let parent = AccelerateProject {
            items: vec![child],
            ..project("*.example.com", 0, Some("parent.example.net"))
        };
        let tree = build(&[group(vec![parent])], "127.0.0.1");
        assert_eq!(tree.len(), 1, "the child is not a top-level entry");

        let hit = select(&tree, "api.example.com/x", None).unwrap();
        assert_eq!(
            hit.config().fake_server_name.as_deref(),
            Some("cdn.example.net"),
            "the child's own entry answers"
        );
        assert_eq!(hit.config().ips, vec![IpAddr::from([2, 2, 2, 2])]);

        // A URL the child does not cover keeps the parent's entry.
        let hit = select(&tree, "www.example.com/x", None).unwrap();
        assert_eq!(
            hit.config().fake_server_name.as_deref(),
            Some("parent.example.net")
        );
        assert!(hit.config().ips.is_empty());
        assert!(select(&tree, "other.test/", None).is_none());
    }

    /// The real manifest writes child entries as full URLs
    /// (`https://store.steampowered.com/app/*`); the original matches those
    /// against `Request.GetDisplayUrl()`, scheme included, while the top-level
    /// lookup sees the scheme-less form. Both halves must hold: the child wins
    /// only under the scheme it names.
    #[test]
    fn url_shaped_children_match_only_under_their_own_scheme() {
        let mut child = project(
            "https://store.example.com/app/*",
            9,
            Some("cdn.example.net"),
        );
        child.proxy_type = ProxyType::Redirect;
        child.forward_domain_names = Some("store2.example.com".to_string());
        child.port = 443;
        let parent = AccelerateProject {
            items: vec![child],
            ..project("store.example.com", 0, Some("parent.example.net"))
        };
        let tree = build(&[group(vec![parent])], "127.0.0.1");
        assert_eq!(tree.len(), 1, "the child is not a top-level entry");

        let hit = select(&tree, "store.example.com/app/123", Some("https")).unwrap();
        assert_eq!(
            hit.config().destination,
            Some(("store2.example.com".to_string(), 443, true)),
            "https request under the child path gets the child's redirect"
        );

        let hit = select(&tree, "store.example.com/app/123", Some("http")).unwrap();
        assert_eq!(
            hit.config().fake_server_name.as_deref(),
            Some("parent.example.net"),
            "the same path over http keeps the parent entry"
        );

        let hit = select(&tree, "store.example.com/other", Some("https")).unwrap();
        assert_eq!(
            hit.config().fake_server_name.as_deref(),
            Some("parent.example.net"),
            "a path outside the child keeps the parent entry"
        );

        // No request URL (the CONNECT tunnel): children see the bare subject and
        // the URL-shaped pattern cannot match it.
        let hit = select(&tree, "store.example.com/app/123", None).unwrap();
        assert_eq!(
            hit.config().fake_server_name.as_deref(),
            Some("parent.example.net")
        );
    }

    /// A server-accelerated child cannot be served without the original's own
    /// backend; it must not shadow the parent's working entry.
    #[test]
    fn server_accelerated_children_do_not_shadow_the_parent() {
        let mut server = project("https://community.example.com/comments", 1, None);
        server.proxy_type = ProxyType::ServerAccelerate;
        server.forward_domain_names = Some("https://server.example/".to_string());
        let local = AccelerateProject {
            forward_domain_names: Some("cdn.example.net".to_string()),
            ..project("https://community.example.com/threads", 2, None)
        };
        let parent = AccelerateProject {
            items: vec![server, local],
            ..project("community.example.com", 0, Some("parent.example.net"))
        };
        let tree = build(&[group(vec![parent])], "127.0.0.1");

        let hit = select(&tree, "community.example.com/comments?x=1", Some("https")).unwrap();
        assert_eq!(
            hit.config().fake_server_name.as_deref(),
            Some("parent.example.net"),
            "the server-accelerated child is skipped and the parent keeps serving"
        );

        let hit = select(&tree, "community.example.com/threads/1", Some("https")).unwrap();
        assert_eq!(
            hit.config().alias.as_deref(),
            Some("cdn.example.net"),
            "a child that works still wins"
        );
    }

    /// `DirectSuccess`/`DirectFailure` (wire values 2 and 3) exist in the
    /// original enum, but `AccelerateProjectDTO` fills `IPAddress`,
    /// `ForwardDestination` and `Destination` only for `Local`, `Redirect` and
    /// `ServerAccelerate`. These two therefore forward to the requested host:
    /// `ForwardDomainNames` must never become an alias, an address or a
    /// destination for them.
    #[test]
    fn direct_success_and_failure_forward_to_the_requested_host() {
        for kind in [ProxyType::DirectSuccess, ProxyType::DirectFailure] {
            let mut entry = project("direct.example.com", 0, None);
            entry.proxy_type = kind;
            entry.forward_domain_names = Some("cdn.example.net".to_string());
            entry.ip_address = vec![IpAddr::from([3, 3, 3, 3])];
            let tree = build(&[group(vec![entry])], "127.0.0.1");

            let hit = select(&tree, "direct.example.com/x", Some("https")).unwrap();
            assert!(
                hit.config().ips.is_empty(),
                "{kind:?} must not pin a manifest address"
            );
            assert_eq!(
                hit.config().alias,
                None,
                "{kind:?} must not dial ForwardDomainNames"
            );
            assert_eq!(hit.config().destination, None);
            assert!(!hit.is_server_side_proxy());
        }
    }

    /// The real built-in list's URL-scoped children win over their parent on
    /// the matching URL (the original's `RecursionMatchDomainConfig`), carrying
    /// the child's own alias, User-Agent and certificate rule.
    #[test]
    fn the_built_in_tree_selects_the_path_scoped_children() {
        let tree = build(&crate::data::built_in_groups(), "127.0.0.1");

        let steam = select(&tree, "steamcommunity.com/discussions", Some("https")).unwrap();
        assert_eq!(
            steam.config().alias.as_deref(),
            Some("steamimage.rmbgame.net")
        );
        assert!(steam
            .patterns()
            .iter()
            .any(|pattern| pattern.contains("steamcommunity.com/discussions")));

        let store = select(&tree, "store.steampowered.com/app/1", Some("https")).unwrap();
        assert_eq!(
            store.config().user_agent.as_deref(),
            Some("${origin} Googlebot/2.1 (+http://www.google.com/bot.html)")
        );
        assert!(store.config().ignore_cert);
    }

    /// A container without patterns is not an entry: its projects take its place,
    /// which is how Lite's built-in list is shaped.
    #[test]
    fn containers_are_descended_into() {
        let container = AccelerateProject {
            items: vec![
                project("b.example.com", 2, None),
                project("a.example.com", 1, None),
            ],
            three_state_enable: Some(true),
            ..Default::default()
        };
        let tree = build(&[group(vec![container])], "127.0.0.1");
        assert_eq!(tree.len(), 2);
        assert_eq!(tree[0].patterns(), ["a.example.com"]);
        assert_eq!(tree[1].patterns(), ["b.example.com"]);
    }

    /// `ThreeStateEnable != false` is the original's gate: an indeterminate box
    /// still accelerates, an off one is dropped together with its subtree.
    #[test]
    fn the_three_state_gate_is_not_false_but_absent() {
        let indeterminate = AccelerateProject {
            three_state_enable: None,
            ..project("may.example.com", 0, None)
        };
        let off = AccelerateProject {
            three_state_enable: Some(false),
            items: vec![project("child.example.com", 0, None)],
            ..project("off.example.com", 0, None)
        };
        let tree = build(&[group(vec![indeterminate, off])], "127.0.0.1");
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].patterns(), ["may.example.com"]);
        assert!(select(&tree, "child.example.com", None).is_none());
    }

    /// A group whose flag says "off" must not hide a project the user enabled:
    /// the original reads the projects, and the saved-selection restore can
    /// leave the derived group flag stale until the next recompute.
    #[test]
    fn a_group_flag_does_not_gate_its_projects() {
        let mut off_group = group(vec![
            project("on.example.com", 0, None),
            AccelerateProject {
                three_state_enable: Some(false),
                ..project("off.example.com", 1, None)
            },
        ]);
        off_group.three_state_enable = Some(false);
        let tree = build(&[off_group], "127.0.0.1");
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].patterns(), ["on.example.com"]);
    }

    /// The per-project field mapping the original does in `AccelerateProjectDTO`.
    #[test]
    fn one_entry_carries_the_addresses_alias_name_agent_and_destination() {
        let local_ip = AccelerateProject {
            forward_domain_names: Some("1.2.3.4".to_string()),
            ..project("ip.example.com", 0, None)
        };
        let local_alias = AccelerateProject {
            forward_domain_names: Some("CDN.Example.NET".to_string()),
            ..project("alias.example.com", 0, None)
        };
        let redirect = AccelerateProject {
            proxy_type: ProxyType::Redirect,
            forward_domain_names: Some("mirror.example.net".to_string()),
            port: 8443,
            ignore_ssl_cert_verification: true,
            fake_user_agent: Some("Watt/1.0 ${origin}".to_string()),
            ..project("red.example.com", 0, None)
        };
        let zero_port = AccelerateProject {
            proxy_type: ProxyType::Redirect,
            forward_domain_names: Some("Zero.Example.NET".to_string()),
            port: 0,
            ..project("zero.example.com", 0, None)
        };
        let tree = build(
            &[group(vec![local_ip, local_alias, redirect, zero_port])],
            "127.0.0.1",
        );
        assert_eq!(
            select(&tree, "ip.example.com", None).unwrap().config().ips,
            vec![IpAddr::from([1, 2, 3, 4])]
        );
        let alias = select(&tree, "alias.example.com", None).unwrap();
        assert_eq!(alias.config().alias.as_deref(), Some("cdn.example.net"));
        assert!(alias.config().ips.is_empty());
        let red = select(&tree, "red.example.com/x", None).unwrap();
        assert_eq!(
            red.config().destination,
            Some(("mirror.example.net".to_string(), 8443, false)),
            "only port 443 is an https destination"
        );
        assert!(red.config().ignore_cert);
        assert_eq!(
            red.config().user_agent.as_deref(),
            Some("Watt/1.0 ${origin}")
        );
        let zero = select(&tree, "zero.example.com/x", None).unwrap();
        assert_eq!(
            zero.config().destination,
            Some(("zero.example.net".to_string(), 0, false)),
            "port 0 is kept: the original dials http://host:0/ and fails"
        );
        assert_eq!(
            select_config(&tree, "red.example.com/x").unwrap(),
            red.config().clone()
        );
    }

    /// The hosts-file entries follow the original's `host.Split(' ')`: an entry
    /// may pin its own address, the first entry for a host wins, and a `*.` line
    /// is skipped (the original's verbatim hosts write leaves it inert).
    #[test]
    fn listen_entries_keep_their_pinned_address() {
        let proj = AccelerateProject {
            listen_domain_names:
                "1.2.3.4 pinned.example.com;*.plain.example.com;pinned.example.com".to_string(),
            ..project("l.example.com", 0, None)
        };
        let tree = build(&[group(vec![proj])], "127.0.0.1");
        assert_eq!(
            tree[0].listen(),
            &[("pinned.example.com".to_string(), "1.2.3.4".to_string())][..]
        );
    }
}

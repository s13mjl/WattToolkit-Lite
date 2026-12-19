//! Built-in acceleration project data and the acceleration scope filter.
//!
//! The built-in list mirrors the Steam and Github groups of the original's
//! current manifest (the vendor API's `accelerator/projectgroups`, snapshot
//! refreshed from the original's 2026-11-23 cache), field for field: patterns,
//! listen hosts, forwarding destination, fake SNI / User-Agent and the
//! per-item checked state. The runtime asks that API first and only falls back
//! to this snapshot (or the original's own cache) when the request fails.
//!
//! Only the Steam and Github services are in scope. Upstream files a few
//! third-party websites under those groups - YouTube cover images, Hugging
//! Face, Docker Hub, Greasy Fork - and lists every other service (Twitch,
//! Spotify, Google, cloud drives, ...) in groups of their own; none of them is
//! accelerated by this build, so they are absent here and [`scope_groups`]
//! strips them from any loaded manifest (API, local cache or the original's).

use crate::model::{AccelerateProject, AccelerateProjectGroup, ProxyType};

/// Readable construction of one manifest project. The manifest spells most
/// fields the same way for every entry; the builder keeps the data below close
/// to the original JSON.
struct Project(AccelerateProject);

impl Project {
    fn new(id: &str, name: &str, order: i32) -> Self {
        Self(AccelerateProject {
            id: id.to_string(),
            name: name.to_string(),
            order,
            proxy_type: ProxyType::Normal,
            match_domain_names: String::new(),
            forward_domain_names: None,
            ip_address: Vec::new(),
            ignore_ssl_cert_verification: false,
            port: 0,
            fake_server_name: None,
            fake_user_agent: None,
            listen_domain_names: String::new(),
            checked: false,
            three_state_enable: Some(false),
            items: Vec::new(),
        })
    }

    /// `MatchDomainNames`; `ListenDomainNames` defaults to the same text.
    fn domains(mut self, domains: &str) -> Self {
        self.0.match_domain_names = domains.to_string();
        self.0.listen_domain_names = domains.to_string();
        self
    }

    fn listen(mut self, listen: &str) -> Self {
        self.0.listen_domain_names = listen.to_string();
        self
    }

    /// `ForwardDomainNames` plus the manifest's `Port: 443`.
    fn forward(mut self, forward: &str) -> Self {
        self.0.forward_domain_names = Some(forward.to_string());
        self.0.port = 443;
        self
    }

    fn sni(mut self, sni: &str) -> Self {
        self.0.fake_server_name = Some(sni.to_string());
        self
    }

    fn user_agent(mut self, ua: &str) -> Self {
        self.0.fake_user_agent = Some(ua.to_string());
        self
    }

    fn ignore_cert(mut self, ignore: bool) -> Self {
        self.0.ignore_ssl_cert_verification = ignore;
        self
    }

    fn checked(mut self, checked: bool) -> Self {
        self.0.checked = checked;
        self.0.three_state_enable = Some(checked);
        self
    }

    fn children(mut self, items: Vec<AccelerateProject>) -> Self {
        self.0.items = items;
        self
    }

    fn redirect(mut self) -> Self {
        self.0.proxy_type = ProxyType::Redirect;
        self
    }

    fn done(self) -> AccelerateProject {
        self.0
    }
}

fn group(
    name: &str,
    order: i32,
    checked: bool,
    items: Vec<AccelerateProject>,
) -> AccelerateProjectGroup {
    AccelerateProjectGroup {
        name: name.to_string(),
        icon_url: None,
        order,
        three_state_enable: Some(checked),
        items,
    }
}

/// The built-in acceleration groups: Steam 服务 and Github, exactly the two
/// in-scope groups of the original's manifest.
pub fn built_in_groups() -> Vec<AccelerateProjectGroup> {
    let steam = vec![
        Project::new("bbd6dafa-c295-eb11-abaa-a0d3c1f2a15d", "Steam 图片", 32)
            .domains("steamcdn-a.akamaihd.net;steamuserimages-a.akamaihd.net;cdn.akamai.steamstatic.com;community.akamai.steamstatic.com;avatars.akamai.steamstatic.com;store.akamai.steamstatic.com;avatars.steamstatic.com")
            .forward("steamimage.rmbgame.net")
            .ignore_cert(true)
            .checked(true)
            .done(),
        Project::new(
            "e21aeaca-1641-4b53-a738-b49864b53c02",
            "Steam 静态资源",
            32,
        )
        .domains("community.steamstatic.com")
        .forward("steamstatic.rmbgame.net")
        .ignore_cert(true)
        .checked(true)
        .done(),
        Project::new("bcd6dafa-c295-eb11-abaa-a0d3c1f2a15d", "Steam 更新", 33)
            .domains("media.steampowered.com")
            .forward("steammedia.rmbgame.net")
            .ignore_cert(true)
            .checked(true)
            .done(),
        Project::new("abd6dafa-c295-eb11-abaa-a0d3c1f2a15d", "Steam 社区", 37)
            .domains("steamcommunity.com;www.steamcommunity.com")
            .forward("steamcommunity.rmbgame.net")
            .sni("steamstore-a.akamaihd.net")
            .user_agent("Chrome/150.0.6478.183; ${origin}")
            .ignore_cert(false)
            .checked(true)
            .children(vec![
                Project::new(
                    "163eb6b7-9be6-4b62-86c8-90a981ac151b",
                    "Steam 讨论/留言 (IPv6)",
                    30,
                )
                .domains("https://steamcommunity.com/comment;https://steamcommunity.com/forum;https://steamcommunity.com/discussions;https://steamcommunity.com/*/discussions;https://steamcommunity.com/tradingforum;https://steamcommunity.com/*/tradingforum;https://steamcommunity.com/eventcomments;https://steamcommunity.com/*/eventcomments")
                .listen("steamcommunity.com;www.steamcommunity.com")
                .forward("steamimage.rmbgame.net")
                .ignore_cert(true)
                .checked(true)
                .done(),
                Project::new(
                    "379bf61c-398c-444e-968a-1dccc3202e55",
                    "Steam 社区(解锁访问限制)",
                    35,
                )
                .domains("https://steamcommunity.com/*/discussions/")
                .listen("steamcommunity.com")
                .forward("steamuserimages-a.akamaihd.net.edgesuite.net")
                .sni("officecdn-microsoft-com.akamaized.net")
                .user_agent("${origin} Googlebot/2.1 (+http://www.google.com/bot.html)")
                .ignore_cert(false)
                .checked(true)
                .done(),
            ])
            .done(),
        Project::new("bdd6dafa-c295-eb11-abaa-a0d3c1f2a15d", "Steam 商店", 38)
            .domains("store.steampowered.com;api.steampowered.com;help.steampowered.com;login.steampowered.com;checkout.steampowered.com")
            .forward("steamstore.rmbgame.net")
            .sni("steamstore-a.akamaihd.net")
            .ignore_cert(false)
            .checked(true)
            .children(vec![Project::new(
                "2f3698d0-72c3-494f-b520-d65ec812bfe4",
                "Steam 商店(解锁访问限制)",
                34,
            )
            .domains("https://store.steampowered.com/app/*;https://store.steampowered.com/agecheck/*")
            .listen("store.steampowered.com")
            .forward("steamstore.rmbgame.net")
            .user_agent("${origin} Googlebot/2.1 (+http://www.google.com/bot.html)")
            .ignore_cert(true)
            .checked(true)
            .done()])
            .done(),
        Project::new(
            "fa00e37f-d42d-4c34-ad5c-78c8656af769",
            "Steam 白山云CDN 修复",
            99,
        )
        .domains("*.st.dl.eccdnx.com")
        .listen("shared.st.dl.eccdnx.com;clan.st.dl.eccdnx.com;store.st.dl.eccdnx.com;avatars.st.dl.eccdnx.com;media.st.dl.eccdnx.com;video.st.dl.eccdnx.com")
        .forward("store.cdn.queniuqe.com")
        .sni("store.cdn.queniuqe.com")
        .ignore_cert(false)
        .checked(false)
        .children(vec![
            Project::new(
                "53556a54-d8d9-4e5b-870b-0303bd1a46d0",
                "Steam 视频播放 修复项",
                99,
            )
            .domains("https://video.st.dl.eccdnx.com")
            .listen("video.st.dl.eccdnx.com")
            .forward("video.cdn.queniuqe.com")
            .redirect()
            .ignore_cert(true)
            .checked(false)
            .done(),
            Project::new(
                "48619cb8-373d-413c-858b-7bc805544dd9",
                "Steam 图片 修复项",
                99,
            )
            .domains("https://shared.st.dl.eccdnx.com")
            .listen("shared.st.dl.eccdnx.com")
            .forward("shared.akamai.steamstatic.com")
            .redirect()
            .ignore_cert(true)
            .checked(false)
            .done(),
            Project::new(
                "adc98902-7fe5-47f1-9f3b-c09f653c19a7",
                "Steam 静态资源 修复项",
                99,
            )
            .domains("https://store.st.dl.eccdnx.com")
            .listen("store.st.dl.eccdnx.com")
            .forward("store.cdn.queniuqe.com")
            .redirect()
            .ignore_cert(true)
            .checked(false)
            .done(),
            Project::new(
                "f3ce179e-7de7-4bc9-a81b-a0e3fdfee372",
                "Steam 头像 修复项",
                99,
            )
            .domains("https://avatars.st.dl.eccdnx.com")
            .listen("avatars.st.dl.eccdnx.com")
            .forward("avatars.akamai.steamstatic.com")
            .redirect()
            .ignore_cert(true)
            .checked(false)
            .done(),
            Project::new(
                "ec118c6d-4733-4cc9-b727-2258037e2418",
                "Steam 媒体 修复项",
                99,
            )
            .domains("https://media.st.dl.eccdnx.com")
            .listen("media.st.dl.eccdnx.com")
            .forward("media.cdn.queniuqe.com")
            .redirect()
            .ignore_cert(true)
            .checked(false)
            .done(),
            Project::new(
                "245eeba0-0c25-4630-b17a-4eee2acad14e",
                "Steam 图片 修复项2",
                99,
            )
            .domains("https://clan.st.dl.eccdnx.com")
            .listen("clan.st.dl.eccdnx.com")
            .forward("clan.cdn.queniuqe.com")
            .redirect()
            .ignore_cert(true)
            .checked(false)
            .done(),
        ])
        .done(),
    ];

    let github = vec![
        Project::new("c055cec0-d2fb-4de8-9ee1-10a75dbabb4f", "Github Dev", 66)
            .domains("github.dev")
            .forward("20.43.185.14")
            .ignore_cert(true)
            .checked(false)
            .done(),
        Project::new("bbe64f8e-9d3c-4700-964f-8d26e7e6de58", "Github Api", 68)
            .domains("api.github.com")
            .forward("githubapi.rmbgame.net")
            .ignore_cert(true)
            .checked(false)
            .done(),
        Project::new(
            "e8cdee27-225b-4a5f-a7dd-70723ccb3159",
            "Github Assets",
            69,
        )
        .domains("github.githubassets.com;support-assets.githubassets.com;")
        .forward("githubdocs.rmbgame.net")
        .ignore_cert(true)
        .checked(false)
        .done(),
        Project::new(
            "9317fb5b-2548-480c-9737-3439f7a6e6d4",
            "Github Education",
            69,
        )
        .domains("education.github.com")
        .forward("educationgithub.rmbgame.net")
        .ignore_cert(true)
        .checked(false)
        .done(),
        Project::new(
            "775a81da-45de-427e-b742-321db419d9b0",
            "Github Resources",
            69,
        )
        .domains("resources.github.com")
        .forward("resources.github.com")
        .ignore_cert(true)
        .checked(false)
        .done(),
        Project::new(
            "2d37acd0-5181-4163-9000-6bc9cef7d7e2",
            "Github Uploads",
            69,
        )
        .domains("uploads.github.com")
        .forward("uploads.github.com")
        .ignore_cert(true)
        .checked(false)
        .done(),
        Project::new(
            "ce4ab3b2-2961-4bcd-86c0-01e5ee67cdad",
            "Github Archiveprogram",
            69,
        )
        .domains("archiveprogram.github.com")
        .forward("archiveprogram.github.com")
        .ignore_cert(true)
        .checked(false)
        .done(),
        Project::new(
            "add6dafa-c295-eb11-abaa-a0d3c1f2a15d",
            "Github UserContent",
            70,
        )
        .domains("githubusercontent.com;raw.github.com;*.githubusercontent.com")
        .listen("raw.github.com;githubusercontent.com;raw.githubusercontent.com;camo.githubusercontent.com;cloud.githubusercontent.com;avatars.githubusercontent.com;avatars0.githubusercontent.com;avatars1.githubusercontent.com;avatars2.githubusercontent.com;avatars3.githubusercontent.com;user-images.githubusercontent.com;objects.githubusercontent.com;private-user-images.githubusercontent.com;github-releases.githubusercontent.com;release-assets.githubusercontent.com")
        .forward("23.235.37.133")
        .sni("Github")
        .ignore_cert(true)
        .checked(false)
        .children(vec![Project::new(
            "8684eea1-f292-48d1-95d2-8580b2ce64ae",
            "Github Pipelines Download",
            67,
        )
        .domains("https://pipelines.actions.githubusercontent.com")
        .forward("githubpipelines.rmbgame.net")
        .ignore_cert(true)
        .checked(false)
        .done()])
        .done(),
        Project::new(
            "d916433e-f36b-1410-8745-00bf2430ffa9",
            "Github 网站 (Git Push)",
            72,
        )
        .domains("github.com;pages.github.com;gist.github.com")
        .forward("20.207.73.82")
        .ignore_cert(true)
        .checked(false)
        .done(),
        Project::new("2b58c6ca-f776-4f28-ae57-eda1caa4130c", "Github App", 73)
            .domains("githubapp.com")
            .listen("githubapp.com;")
            .forward("140.82.112.29")
            .ignore_cert(true)
            .checked(false)
            .done(),
        Project::new("72ed0d0a-20ef-406f-9bf5-c1c60cfc7b17", "Github.io", 74)
            .domains("github.io;*.github.io")
            .listen("github.io;www.github.io")
            .forward("185.199.110.153")
            .ignore_cert(true)
            .checked(false)
            .done(),
    ];

    vec![
        group("Steam 服务", 1, true, steam),
        group("Github", 10, false, github),
    ]
}

/// The host suffixes this build accelerates: Steam's own services and GitHub.
const SUPPORTED_HOSTS: &[&str] = &[
    "steamcommunity.com",
    "steampowered.com",
    "steamstatic.com",
    "steamcdn-a.akamaihd.net",
    "steamuserimages-a.akamaihd.net",
    "st.dl.eccdnx.com",
    "github.com",
    "github.dev",
    "githubassets.com",
    "githubusercontent.com",
    "githubapp.com",
    "github.io",
];

/// The host of one `MatchDomainNames` entry: a bare host, a `*.host` wildcard or
/// a full URL (the manifest writes path-matched children as `https://...`).
fn pattern_host(pattern: &str) -> Option<String> {
    let mut host = pattern.trim();
    if let Some(rest) = host.strip_prefix("*.") {
        host = rest;
    }
    if let Some((_, rest)) = host.split_once("://") {
        host = rest;
    }
    let host = host.split(['/', '?', '#']).next()?.trim();
    let host = host.split(':').next().unwrap_or("").to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn host_supported(host: &str) -> bool {
    SUPPORTED_HOSTS.iter().any(|suffix| {
        host == *suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// A container (no patterns) belongs to its group and stays; every pattern of a
/// leaf must point at Steam or GitHub. A pattern whose host cannot be extracted
/// (a raw `/regex/` sub-pattern) cannot be proven in scope, so it drops the leaf.
fn project_supported(proj: &AccelerateProject) -> bool {
    proj.match_domain_names
        .split(';')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(|pattern| pattern_host(pattern).is_some_and(|host| host_supported(&host)))
        .all(|supported| supported)
}

/// `ListenDomainNames` restricted to Steam/GitHub hosts: an out-of-scope listen
/// host would write a hosts-file line (and be intercepted) for a site this
/// build must not touch.
fn scoped_listen(list: &str) -> String {
    list.split(';')
        .map(str::trim)
        .filter(|entry| {
            let host = match entry.split_once(' ') {
                Some((_, host)) => host.trim(),
                None => *entry,
            };
            let host = host.strip_prefix("*.").unwrap_or(host);
            pattern_host(host).is_some_and(|host| host_supported(&host))
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// `Steam 白山云CDN 修复` only works through its six `Redirect` children
/// (`https://<sub>.st.dl.eccdnx.com` -> per-subdomain mirror, which rewrites
/// `Host`). The parent alone is `ProxyType.Local` with
/// `ForwardDomainNames`/`FakeServerName` = `store.cdn.queniuqe.com`: it keeps
/// the original `Host` (`*.st.dl.eccdnx.com`), and that mirror answers every
/// such Host with `403` / `X-Tengine-Error: non-existent domain`. The live API
/// (2026-12-19) returns the entry with `Items: []`, so enabling it (a saved
/// selection or a group tick) turns every Steam China CDN request on a page
/// into a 403 and leaves the page without styles, scripts and images. Without
/// children the entry can only break things, so it is dropped and the hosts
/// stay direct; it returns by itself once the manifest carries the children
/// again.
fn is_childless_cdn_repair(proj: &AccelerateProject) -> bool {
    if !proj.items.is_empty() || proj.proxy_type != ProxyType::Normal {
        return false;
    }
    // A pinned IP (`ForwardDomainNames` parsing as one) or no forward at all is
    // a different shape: it keeps the original Host on purpose and can work.
    let Some(forward) = proj
        .forward_domain_names
        .as_deref()
        .map(str::trim)
        .filter(|forward| !forward.is_empty())
    else {
        return false;
    };
    if forward.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let mut patterns = proj
        .match_domain_names
        .split(';')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .peekable();
    patterns.peek().is_some()
        && patterns.all(|pattern| pattern_host(pattern).as_deref() == Some("st.dl.eccdnx.com"))
}

fn scope_project(mut proj: AccelerateProject) -> Option<AccelerateProject> {
    if !project_supported(&proj) || is_childless_cdn_repair(&proj) {
        return None;
    }
    proj.listen_domain_names = scoped_listen(&proj.listen_domain_names);
    proj.items = proj.items.into_iter().filter_map(scope_project).collect();
    Some(proj)
}

/// Keep only the Steam and Github groups, and inside them only the projects
/// whose patterns belong to Steam or GitHub. Applied to every manifest source
/// (API, local cache, the original's cache) so no other website is accelerated.
pub fn scope_groups(groups: Vec<AccelerateProjectGroup>) -> Vec<AccelerateProjectGroup> {
    let mut out = Vec::new();
    for mut grp in groups {
        let name = grp.name.to_lowercase();
        if !name.contains("steam") && !name.contains("github") {
            continue;
        }
        grp.items = grp.items.into_iter().filter_map(scope_project).collect();
        if !grp.items.is_empty() {
            out.push(grp);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_list_only_covers_steam_and_github() {
        let groups = built_in_groups();
        assert_eq!(
            groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            vec!["Steam 服务", "Github"]
        );
        fn check(proj: &AccelerateProject) {
            for pattern in proj.match_domain_names.split(';') {
                if pattern.trim().is_empty() {
                    continue;
                }
                let host = pattern_host(pattern).expect(pattern);
                assert!(host_supported(&host), "{host} via {pattern}");
            }
            for child in &proj.items {
                check(child);
            }
        }
        for group in &groups {
            for proj in &group.items {
                check(proj);
            }
        }
    }

    #[test]
    fn other_services_and_third_party_items_are_dropped() {
        let twitch = group(
            "Twitch 直播",
            3,
            false,
            vec![Project::new("t", "Twitch", 1)
                .domains("twitch.tv;*.twitch.tv")
                .done()],
        );
        let github = group(
            "Github",
            10,
            false,
            vec![
                Project::new("g", "Github", 1)
                    .domains("github.com;*.github.com")
                    .done(),
                Project::new("h", "huggingface.co", 2)
                    .domains("huggingface.co;*.huggingface.co")
                    .done(),
                Project::new("d", "Docker Hub", 3)
                    .domains("hub.docker.com")
                    .done(),
            ],
        );
        let scoped = scope_groups(vec![twitch, github]);
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].name, "Github");
        let ids: Vec<&str> = scoped[0].items.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["g"]);
    }

    /// `ListenDomainNames` is filtered with the same host rule as the match
    /// patterns: an out-of-scope listen host would otherwise write a hosts-file
    /// line (and be DNS-intercepted) for a site this build must not touch. An
    /// in-scope `{ip} {host}` entry keeps its pinned address verbatim.
    #[test]
    fn out_of_scope_listen_hosts_are_dropped() {
        let github = group(
            "Github",
            10,
            false,
            vec![Project::new("g", "Github", 1)
                .domains("github.com")
                .listen("github.com;img.youtube.com;1.2.3.4 raw.githubusercontent.com;*.github.com")
                .done()],
        );
        let scoped = scope_groups(vec![github]);
        assert_eq!(
            scoped[0].items[0].listen_domain_names,
            "github.com;1.2.3.4 raw.githubusercontent.com;*.github.com"
        );
    }

    /// The live API (2026-12-19) ships `Steam 白山云CDN 修复` with `Items: []`.
    /// The remaining parent keeps the original `Host` and dials
    /// `store.cdn.queniuqe.com`, which answers 403 for every
    /// `*.st.dl.eccdnx.com` Host, so enabling it strips the store page of its
    /// CSS/JS and images. The childless shape must be dropped; a manifest that
    /// still carries the `Redirect` children (the built-in snapshot, the
    /// original's cache) keeps the entry untouched.
    #[test]
    fn a_childless_cdn_repair_entry_is_dropped() {
        let repair = |children: Vec<AccelerateProject>| {
            Project::new(
                "fa00e37f-d42d-4c34-ad5c-78c8656af769",
                "Steam 白山云CDN 修复",
                99,
            )
            .domains("*.st.dl.eccdnx.com")
            .listen("media.st.dl.eccdnx.com")
            .forward("store.cdn.queniuqe.com")
            .sni("store.cdn.queniuqe.com")
            .checked(false)
            .children(children)
            .done()
        };
        let steam_group = |proj| group("Steam 服务", 1, true, vec![proj]);

        let scoped = scope_groups(vec![steam_group(repair(Vec::new()))]);
        assert!(
            scoped.is_empty(),
            "the childless repair cannot work and must be dropped"
        );

        let child = Project::new(
            "ec118c6d-4733-4cc9-b727-2258037e2418",
            "Steam 媒体 修复项",
            99,
        )
        .domains("https://media.st.dl.eccdnx.com")
        .listen("media.st.dl.eccdnx.com")
        .forward("media.cdn.queniuqe.com")
        .redirect()
        .ignore_cert(true)
        .done();
        let scoped = scope_groups(vec![steam_group(repair(vec![child]))]);
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].items.len(), 1);
        assert_eq!(scoped[0].items[0].items.len(), 1);

        // The built-in snapshot carries the six children, so scoping keeps it.
        let built_in = scope_groups(built_in_groups());
        let steam = built_in.iter().find(|g| g.name == "Steam 服务").unwrap();
        let cdn = steam
            .items
            .iter()
            .find(|p| p.name == "Steam 白山云CDN 修复")
            .unwrap();
        assert_eq!(cdn.items.len(), 6);

        // A redirect entry rewrites the Host and is not the broken shape.
        let redirect = Project::new("cdn", "Steam 白山云CDN 修复", 99)
            .domains("*.st.dl.eccdnx.com")
            .forward("store.cdn.queniuqe.com")
            .redirect()
            .done();
        assert_eq!(scope_groups(vec![steam_group(redirect)]).len(), 1);
    }

    #[test]
    fn url_and_wildcard_patterns_resolve_to_their_host() {
        assert_eq!(
            pattern_host("https://steamcommunity.com/*/discussions").as_deref(),
            Some("steamcommunity.com")
        );
        assert_eq!(
            pattern_host("*.st.dl.eccdnx.com").as_deref(),
            Some("st.dl.eccdnx.com")
        );
        assert_eq!(
            pattern_host("github.githubassets.com").as_deref(),
            Some("github.githubassets.com")
        );
        assert!(host_supported("raw.githubusercontent.com"));
        assert!(host_supported("cdn.akamai.steamstatic.com"));
        assert!(!host_supported("img.youtube.com"));
        assert!(!host_supported("github.com.evil.example"));
    }

    /// The 2026-11-23 manifest added one Steam CDN host and the GitHub
    /// UserContent wildcard (plus the two release hosts in its listen list).
    /// Losing any of them silently stops accelerating raw files, avatars,
    /// release assets and the extra avatar CDN.
    #[test]
    fn the_built_in_list_carries_the_latest_in_scope_hosts() {
        let groups = built_in_groups();
        let steam = groups.iter().find(|g| g.name == "Steam 服务").unwrap();
        let image = steam.items.iter().find(|p| p.name == "Steam 图片").unwrap();
        assert!(image
            .match_domain_names
            .split(';')
            .any(|h| h == "avatars.steamstatic.com"));

        let github = groups.iter().find(|g| g.name == "Github").unwrap();
        let content = github
            .items
            .iter()
            .find(|p| p.name == "Github UserContent")
            .unwrap();
        assert!(content
            .match_domain_names
            .split(';')
            .any(|h| h == "*.githubusercontent.com"));
        for host in [
            "github-releases.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ] {
            assert!(
                content.listen_domain_names.split(';').any(|h| h == host),
                "{host} missing from the listen list"
            );
        }

        // The same cache update still carries the six CDN repair redirects;
        // they are off by default but must come back with the parent.
        let cdn = steam
            .items
            .iter()
            .find(|p| p.name == "Steam 白山云CDN 修复")
            .unwrap();
        assert_eq!(cdn.items.len(), 6);
        assert!(cdn
            .items
            .iter()
            .all(|c| c.proxy_type == ProxyType::Redirect));
        assert!(cdn.items.iter().any(|c| c
            .forward_domain_names
            .as_deref()
            .is_some_and(|f| f == "video.cdn.queniuqe.com")));
    }

    /// The built-in snapshot must list every in-scope project the current
    /// original cache carries, children included - an accidental deletion (like
    /// the CDN repair children once were) silently stops accelerating them.
    #[test]
    fn the_built_in_snapshot_lists_every_in_scope_project() {
        fn push_name(proj: &AccelerateProject, out: &mut Vec<String>) {
            out.push(proj.name.clone());
            for child in &proj.items {
                push_name(child, out);
            }
        }
        let groups = built_in_groups();
        let mut got = Vec::new();
        for group in &groups {
            for proj in &group.items {
                push_name(proj, &mut got);
            }
        }
        assert_eq!(
            got.iter().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "Steam 图片",
                "Steam 静态资源",
                "Steam 更新",
                "Steam 社区",
                "Steam 讨论/留言 (IPv6)",
                "Steam 社区(解锁访问限制)",
                "Steam 商店",
                "Steam 商店(解锁访问限制)",
                "Steam 白山云CDN 修复",
                "Steam 视频播放 修复项",
                "Steam 图片 修复项",
                "Steam 静态资源 修复项",
                "Steam 头像 修复项",
                "Steam 媒体 修复项",
                "Steam 图片 修复项2",
                "Github Dev",
                "Github Api",
                "Github Assets",
                "Github Education",
                "Github Resources",
                "Github Uploads",
                "Github Archiveprogram",
                "Github UserContent",
                "Github Pipelines Download",
                "Github 网站 (Git Push)",
                "Github App",
                "Github.io",
            ]
        );
    }

    /// The live vendor manifest, filtered: only Steam/Github groups survive and
    /// every host is inside the allowlist. Ignored (network); run with
    /// `cargo test -p wtlite-core --lib -- --ignored --test-threads=1`.
    #[test]
    #[ignore = "network"]
    fn the_live_manifest_is_scoped_to_steam_and_github() {
        let groups = crate::manifest_api::fetch().expect("the live API answered");
        let scoped = scope_groups(groups);
        assert!(!scoped.is_empty(), "nothing in scope");
        fn check(proj: &AccelerateProject) {
            for pattern in proj.match_domain_names.split(';') {
                if pattern.trim().is_empty() {
                    continue;
                }
                let host = pattern_host(pattern).expect(pattern);
                assert!(host_supported(&host), "{host} via {pattern}");
            }
            for child in &proj.items {
                check(child);
            }
        }
        for group in &scoped {
            let name = group.name.to_lowercase();
            assert!(
                name.contains("steam") || name.contains("github"),
                "{}",
                group.name
            );
            for proj in &group.items {
                check(proj);
            }
        }
    }
}

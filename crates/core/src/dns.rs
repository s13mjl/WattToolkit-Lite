//! DNS resolution, mirroring the original DnsAnalysisService / DomainResolver.
//!
//! Supports DNS-over-HTTPS (DoH) and plain local/UDP DNS, with a switch that
//! picks the strategy based on proxy mode (mirrors DnsAnalysisServiceSwitchImpl).

use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The system DNS servers, in DnsClient's order of discovery: the IP Helper
/// view of operational, non-loopback adapters first (falling back to the
/// registry scan when the call fails), then the NRPT policy servers, then the
/// site-local/ANY filters `ResolveNameServers` applies.
///
/// `LookupClient` resolves its name servers once and re-checks them at most
/// every 60 seconds (`SkipWorker(60_000)` on each query); the cache below has
/// the same window and is cleared at every proxy start, when a fresh host (and
/// `LookupClient`) would be built. Network address changes clear it at once,
/// mirroring `NetworkChange.NetworkAddressChanged`.
pub fn system_dns_servers() -> Vec<IpAddr> {
    const SYSTEM_DNS_TTL: Duration = Duration::from_secs(60);
    start_system_dns_watcher();
    let mut cache = system_dns_cache().lock().unwrap();
    if let Some((at, servers)) = cache.as_ref() {
        if at.elapsed() < SYSTEM_DNS_TTL {
            return servers.clone();
        }
    }
    let servers = discover_system_dns_servers();
    *cache = Some((Instant::now(), servers.clone()));
    servers
}

fn system_dns_cache() -> &'static Mutex<Option<(Instant, Vec<IpAddr>)>> {
    static CACHE: OnceLock<Mutex<Option<(Instant, Vec<IpAddr>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn clear_system_dns_cache() {
    *system_dns_cache().lock().unwrap() = None;
}

/// `NetworkChange.NetworkAddressChanged`: DnsClient re-resolves its name
/// servers when the machine's address list changes. A blocking
/// `NotifyAddrChange` loop drops the cached list so the next query discovers
/// it immediately instead of waiting up to the 60 s window.
fn start_system_dns_watcher() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        std::thread::spawn(|| loop {
            use windows_sys::Win32::NetworkManagement::IpHelper::NotifyAddrChange;
            // Both arguments null: the call blocks until an address change.
            let rc = unsafe { NotifyAddrChange(std::ptr::null_mut(), std::ptr::null()) };
            if rc != 0 {
                log::debug!("[dns] NotifyAddrChange stopped: {rc}");
                return;
            }
            clear_system_dns_cache();
        });
    });
}

fn discover_system_dns_servers() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    // `DnsClient.NameServer.QueryNetworkInterfaces` reads the DNS addresses of
    // operational, non-loopback adapters; when the .NET NetworkInformation
    // call throws it falls back to the native IP Helper implementation. The IP
    // Helper call below is therefore the primary source, and the registry scan
    // stands in for that native fallback.
    if !active_interface_dns_servers(&mut out) {
        registry_dns_servers(&mut out);
    }
    // `NameServer.ResolveNameServers(skipIPv6SiteLocal: true)` drops the
    // deprecated IPv6 site-local range, and `ValidateNameServers` drops the
    // ANY address - but when every entry was ANY it throws and the caller
    // returns the unfiltered list, so that one case keeps the ANY entries.
    nrpt_dns_servers(&mut out);
    let filtered: Vec<IpAddr> = out
        .into_iter()
        .filter(|ip| !is_ipv6_site_local(ip))
        .collect();
    let usable: Vec<IpAddr> = filtered
        .iter()
        .copied()
        .filter(|ip| !ip.is_unspecified())
        .collect();
    if usable.is_empty() {
        filtered
    } else {
        usable
    }
}

/// The DNS servers `NetworkInterface.GetAllNetworkInterfaces()` would offer:
/// adapters that are up (or of unknown status), excluding the loopback and
/// "other/unknown" interface types. Returns `false` when the IP Helper call
/// fails, so the caller can use the registry fallback.
fn active_interface_dns_servers(out: &mut Vec<IpAddr>) -> bool {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, IF_TYPE_OTHER, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUnknown, IfOperStatusUp};
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    // The first call returns ERROR_BUFFER_OVERFLOW and the required size; a
    // few retries cover adapters appearing between calls. The buffer is a
    // `Vec<u64>` so the adapter structs inside it keep their 8-byte alignment.
    let mut size: u32 = 15_000;
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize + 7) / 8];
        size = (buf.len() * 8) as u32;
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != 0 {
            return false;
        }
        let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let a = unsafe { &*adapter };
            let operational = a.OperStatus == IfOperStatusUp || a.OperStatus == IfOperStatusUnknown;
            let unsupported_type =
                a.IfType == IF_TYPE_OTHER || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
            if operational && !unsupported_type {
                let mut server = a.FirstDnsServerAddress;
                while !server.is_null() {
                    let s = unsafe { &*server };
                    if let Some(ip) = unsafe { sockaddr_ip(&s.Address) } {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                    server = s.Next;
                }
            }
            adapter = a.Next;
        }
        return true;
    }
    false
}

/// The address inside one `SOCKET_ADDRESS`: a `sockaddr_in` keeps it at offset
/// 4 (after the 2-byte family and port), a `sockaddr_in6` at offset 8 (after
/// family, port and flow info).
unsafe fn sockaddr_ip(
    address: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS,
) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let sa = address.lpSockaddr;
    if sa.is_null() || address.iSockaddrLength < 2 {
        return None;
    }
    let family = std::ptr::read_unaligned(sa.cast::<u16>());
    if family == AF_INET && address.iSockaddrLength >= 8 {
        let mut octets = [0u8; 4];
        std::ptr::copy_nonoverlapping(sa.cast::<u8>().add(4), octets.as_mut_ptr(), 4);
        Some(IpAddr::from(octets))
    } else if family == AF_INET6 && address.iSockaddrLength >= 24 {
        let mut octets = [0u8; 16];
        std::ptr::copy_nonoverlapping(sa.cast::<u8>().add(8), octets.as_mut_ptr(), 16);
        Some(IpAddr::from(octets))
    } else {
        None
    }
}

/// The registry scan used when the IP Helper call fails: the DNS values of
/// every configured interface, static and DHCP alike.
fn registry_dns_servers(out: &mut Vec<IpAddr>) {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let ifaces = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces")
        .ok();
    if let Some(ifaces) = ifaces {
        for name in ifaces.enum_keys().filter_map(|r| r.ok()) {
            if let Ok(sub) = ifaces.open_subkey(&name) {
                for val in ["NameServer", "DhcpNameServer"] {
                    if let Ok(s) = sub.get_value::<String, _>(val) {
                        for part in s.split(|c: char| c == ',' || c == ' ' || c == ';') {
                            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                                if !out.contains(&ip) {
                                    out.push(ip);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `IPAddress.IsIPv6SiteLocal` (`fec0::/10`), not the link-local range.
fn is_ipv6_site_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            octets[0] == 0xfe && (octets[1] & 0xc0) == 0xc0
        }
        IpAddr::V4(_) => false,
    }
}

/// `NameResolutionPolicy.Resolve()` (DnsClient.NET): both NRPT registry roots
/// are scanned, a GUID present in the policy root wins over the parameters
/// root, and a rule contributes servers only when `Name` is a REG_MULTI_SZ
/// list containing a suffix entry (one starting with '.'). The servers are
/// semicolon-separated address strings. The original does not match them to
/// the queried suffix - every rule's servers join the global list - and this
/// mirrors that quirk.
fn nrpt_dns_servers(out: &mut Vec<IpAddr>) {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;
    const POLICY_ROOT: &str = r"Software\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    const PARAMETERS_ROOT: &str =
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    let policy = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(POLICY_ROOT, KEY_READ)
        .ok();
    let parameters = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(PARAMETERS_ROOT, KEY_READ)
        .ok();
    let mut guids: Vec<String> = Vec::new();
    for root in [policy.as_ref(), parameters.as_ref()].into_iter().flatten() {
        for guid in root.enum_keys().filter_map(|r| r.ok()) {
            if !guids.contains(&guid) {
                guids.push(guid);
            }
        }
    }
    for guid in guids {
        let rule = policy
            .as_ref()
            .and_then(|root| root.open_subkey(&guid).ok())
            .or_else(|| {
                parameters
                    .as_ref()
                    .and_then(|root| root.open_subkey(&guid).ok())
            });
        let Some(rule) = rule else {
            continue;
        };
        // `GetValue("Name") as string[]`: only a REG_MULTI_SZ list counts.
        let Ok(names) = rule.get_value::<Vec<String>, _>("Name") else {
            continue;
        };
        if !names.iter().any(|name| name.starts_with('.')) {
            continue;
        }
        for value in ["GenericDNSServers", "DirectAccessDNSServers"] {
            let Some(list) = registry_string(&rule, value) else {
                continue;
            };
            for part in list.split(';') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    if !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
}

/// `GetValue(...)?.ToString()` only yields a usable list for the string value
/// types: a REG_MULTI_SZ would stringify as a type name, never as IPs.
fn registry_string(key: &winreg::RegKey, name: &str) -> Option<String> {
    use winreg::enums::{REG_EXPAND_SZ, REG_SZ};
    use winreg::types::FromRegValue;
    let raw = key.get_raw_value(name).ok()?;
    if raw.vtype != REG_SZ && raw.vtype != REG_EXPAND_SZ {
        return None;
    }
    String::from_reg_value(&raw).ok()
}

/// Public DNS constants (copied from original IDnsAnalysisService.Constants).
pub mod dns_const {
    pub const DNS_ALI_DOH: &str = "https://dns.alidns.com/resolve";
    pub const DNS_ALI_DOH2: &str = "https://223.6.6.6/resolve";
    pub const DNS_ALI_DOH3: &str = "https://223.5.5.5/resolve";

    pub const DNSPOD_DOH: &str = "https://1.12.12.12/resolve";
    pub const DNSPOD_DOH2: &str = "https://doh.pub/resolve";
    pub const DNSPOD_DOH3: &str = "https://120.53.53.53/resolve";

    pub const GOOGLE_DOH: &str = "https://dns.google/resolve";
    pub const CLOUDFLARE_DOH: &str = "https://cloudflare-dns.com/resolve";
    pub const DOH_360: &str = "https://doh.360.cn/resolve";
    pub const TUNA_DOH: &str = "https://101.6.6.6:8443/resolve";

    pub const PRIMARY_ALI: &str = "223.5.5.5";
    pub const SECONDARY_ALI: &str = "223.6.6.6";
    pub const PRIMARY_DNSPOD: &str = "119.29.29.29";
    pub const SECONDARY_DNSPOD: &str = "182.254.116.116";
    pub const PRIMARY_114: &str = "114.114.114.114";
    pub const SECONDARY_114: &str = "114.114.115.115";
    pub const PRIMARY_GOOGLE: &str = "8.8.8.8";
    pub const SECONDARY_GOOGLE: &str = "8.8.4.4";
    pub const PRIMARY_CLOUDFLARE: &str = "1.1.1.1";
    pub const SECONDARY_CLOUDFLARE: &str = "1.0.0.1";
    pub const PRIMARY_BAIDU: &str = "180.76.76.76";

    /// IPv6-only DNS server and the test record that prove a dual-stack network
    /// is usable (original `PrimaryDNS_IPV6_Ali`, `IPV6_TESTDOMAIN` and
    /// `IPV6_TESTDOMAIN_SUCCESS`, where the success value *is* the server
    /// address): a query sent to `PRIMARY_IPV6_ALI` for the AAAA record of
    /// `IPV6_TEST_DOMAIN` only arrives and only answers like that when IPv6
    /// actually works.
    pub const PRIMARY_IPV6_ALI: &str = "2400:3200::1";
    pub const IPV6_TEST_DOMAIN: &str = "ipv6.rmbgame.net";
}

/// DoH address choices offered in the proxy settings.
pub fn doh_addresses() -> Vec<&'static str> {
    vec![
        dns_const::DNSPOD_DOH,
        dns_const::DNSPOD_DOH2,
        dns_const::DNSPOD_DOH3,
        dns_const::DNS_ALI_DOH,
        dns_const::DNS_ALI_DOH2,
        dns_const::DNS_ALI_DOH3,
        dns_const::GOOGLE_DOH,
        dns_const::CLOUDFLARE_DOH,
        dns_const::DOH_360,
        dns_const::TUNA_DOH,
    ]
}

/// The record the original resolves when it races the DNS candidates before
/// starting the proxy (`ProxyService.Operate.GetValidDNSAsync` L487). Only a
/// server that answers it with at least one address counts as usable; the answer
/// itself is thrown away.
pub const DNSCHECK_DOMAIN: &str = "dnscheck-test.steampp.net";

/// `GetFastestDNSAsync` (L512-L548): probe every candidate at the same time and
/// keep the one that finishes first.
///
/// The original awaits `Task.WhenAny` and then tests `delayMs > 0` on **that one
/// task**, so an invalid answer that happens to finish first - a server that
/// answers nothing, or one whose probe threw - makes the whole check return
/// null; the caller assigns it over the configured value, so the DoH leg falls
/// back to the built-in default endpoint and the plain leg to the mode-specific
/// resolver. Reproduced here, quirk included: dropping the set cancels the
/// rest, which is its `cts.CancelAsync()`.
///
/// `use_doh` picks the list and the transport, exactly like the original's two
/// branches: `DohAddress` over DNS-over-HTTPS, or `ProxyDNSs.Skip(1)` over
/// UDP/53 - the "System Default" entry is a setting, not a server to probe.
pub async fn fastest_dns(use_doh: bool) -> Option<String> {
    let candidates: Vec<&'static str> = if use_doh {
        doh_addresses()
    } else {
        dns_servers()[1..].to_vec()
    };
    let mut set = tokio::task::JoinSet::new();
    for candidate in candidates {
        set.spawn(async move { probe_candidate(candidate, use_doh).await });
    }
    let first_done = set.join_next().await?;
    drop(set);
    first_done.ok()?
}

/// One probe: `Some(candidate)` only when that server answered with an address.
/// Every failure - unparsable server, socket error, empty answer, the 3 s the
/// original puts on both the send and the receive - is an invalid result rather
/// than an error, matching `GetValidDNSAsync`'s `catch` that returns `0`.
async fn probe_candidate(candidate: &str, use_doh: bool) -> Option<String> {
    // Every probe is a live query: `TestDNSAsync` sends a fresh UDP packet and
    // `TestDNSOverHttpsAsync` builds a new `HttpClient`, so neither can be
    // shortened by a cache. Both honor a 3-second limit (UDP send/receive
    // timeouts of 3000 ms, the DoH client's `Timeout`).
    let answered = if use_doh {
        // `TestDNSOverHttpsAsync` queries the JSON API, not the resolver's
        // `DnsHttpClient` wire format.
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            doh_probe(DNSCHECK_DOMAIN, candidate),
        )
        .await
        .ok()?
    } else {
        let server = candidate.parse::<IpAddr>().ok()?;
        probe_udp_once(server).await?
    };
    answered.then(|| candidate.to_string())
}

/// `NetworkTestService.TestDNSAsync`: a raw, one-shot UDP query through a fresh
/// `UdpClient` - ephemeral source port, no EDNS record, no resolver cache and
/// no retries - with 3 s send/receive timeouts. The resolver path would add
/// EDNS, bind the interceptor-exempt port and cache the answer, so the probe
/// builds its own packet instead. Its response parser also reads the authority
/// and additional sections, like `DnsQueryUdpResponse`.
async fn probe_udp_once(server: IpAddr) -> Option<bool> {
    tokio::task::spawn_blocking(move || {
        use std::net::UdpSocket;
        let bind_addr = if server.is_ipv4() { "0.0.0.0" } else { "::" };
        let sock = UdpSocket::bind((bind_addr, 0)).ok()?;
        let timeout = Some(std::time::Duration::from_secs(3));
        sock.set_write_timeout(timeout).ok()?;
        sock.set_read_timeout(timeout).ok()?;
        let mut buf = [0u8; 512];
        // `Random.Shared.Next(0, 65536)`: the probe's XID may be 0.
        let id = (random_u64() & 0xffff) as u16;
        let packet = build_a_query_with_id(DNSCHECK_DOMAIN, id, QType::A, false, &mut buf).ok()?;
        // `new UdpClient(dnsServerIp, dnsServerPort)` connects the socket, so
        // only datagrams from that server are received.
        sock.connect(std::net::SocketAddr::new(server, 53)).ok()?;
        sock.send(&packet).ok()?;
        let n = sock.recv(&mut buf).ok()?;
        let answer = parse_probe_response(&buf[..n]).ok()?;
        Some(!answer.ips.is_empty())
    })
    .await
    .ok()?
}

/// Plain DNS server choices (mirrors ProxySettingsWindowViewModel.ProxyDNSs).
pub fn dns_servers() -> Vec<&'static str> {
    vec![
        "System Default",
        dns_const::PRIMARY_114,
        dns_const::PRIMARY_ALI,
        dns_const::PRIMARY_DNSPOD,
        dns_const::PRIMARY_BAIDU,
        dns_const::PRIMARY_GOOGLE,
        dns_const::PRIMARY_CLOUDFLARE,
    ]
}

/// Upper bound for how long an answer may stay fresh, mirroring the original
/// DoH cache (`DnsDohAnalysisService.TTL = TimeSpan.FromMinutes(9.9)`): the
/// response TTL is honoured, but never beyond this cap, so a flapping or
/// compromised resolver cannot pin a poisoned address for an unbounded time.
const CACHE_TTL_CAP: Duration = Duration::from_secs(594);

/// Hard bound on live entries. Nothing evicts on its own (there is no
/// background task), so a long-running proxy would otherwise grow this map
/// until the process exits; once the bound is hit, expired entries are dropped.
const CACHE_MAX_ENTRIES: usize = 1024;

/// Which record type a query asks for. The original picks between the two with
/// its `isIPv6` flag and keys its DoH cache by `host:queryType`.
#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug)]
pub enum QType {
    A,
    Aaaa,
}

impl QType {
    /// On-the-wire TYPE value (A = 1, AAAA = 28).
    fn code(self) -> u16 {
        match self {
            QType::A => 1,
            QType::Aaaa => 28,
        }
    }

    /// The `type=` value of the DoH JSON API.
    fn url_name(self) -> &'static str {
        match self {
            QType::A => "A",
            QType::Aaaa => "AAAA",
        }
    }
}

/// Which resolver produced an answer. Part of the cache key, so an answer from
/// one resolver is never served to a lookup that asked another one.
#[derive(PartialEq, Eq, Hash, Clone, Debug)]
enum CacheSource {
    /// The OS resolver (`Dns.GetHostAddressesAsync`); its answers carry no TTL
    /// and are never stored here.
    System,
    /// Plain DNS through `LookupClient`: its cache key is the question alone
    /// (`ResponseCache.GetCacheKey` = `name:class:type`), so the answering name
    /// server is deliberately not part of the key.
    Plain,
    /// DNS-over-HTTPS endpoint URL (the DoH service keys by endpoint too).
    Doh(String),
}

type CacheKey = (String, CacheSource, QType);
type CacheEntry = (Vec<IpAddr>, Instant, Duration);

static DNS_CACHE: OnceLock<Mutex<HashMap<CacheKey, CacheEntry>>> = OnceLock::new();

fn cache_table() -> &'static Mutex<HashMap<CacheKey, CacheEntry>> {
    DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Cache lifetime per source.
///
/// The original pins every DoH answer for exactly 9.9 minutes
/// (`DnsDohAnalysisService.TTL`, cache hit check at L175-L189) regardless of
/// the response TTL - GitHub's A records carry TTLs of tens of seconds, and
/// honouring them would re-query DoH on almost every page load. The plain legs
/// go through `LookupClient`'s default cache (`UseCache = true`), which keeps a
/// response for the smallest TTL among its records - a zero TTL is not cached
/// at all, and the system resolver reports no TTL.
fn cache_ttl(source: &CacheSource, min_ttl_secs: u32) -> Duration {
    match source {
        CacheSource::Doh(_) => CACHE_TTL_CAP,
        CacheSource::Plain => Duration::from_secs(u64::from(min_ttl_secs)),
        CacheSource::System => Duration::ZERO,
    }
}

/// The cached answer while it is still fresh; expired entries are dropped on
/// the way out.
fn cache_get(key: &CacheKey) -> Option<Vec<IpAddr>> {
    let mut table = cache_table().lock().unwrap();
    match table.get(key) {
        Some((ips, stored_at, ttl)) if stored_at.elapsed() < *ttl => Some(ips.clone()),
        Some(_) => {
            table.remove(key);
            None
        }
        None => None,
    }
}

/// Store a successful answer. An unanswered empty result is not cached, but a
/// response that answered the question without addresses (a CNAME-only A/AAAA
/// answer counts as answered to DnsClient) is, when the caller says so. A zero
/// lifetime (the system resolver reports no TTL) is never stored.
fn cache_put(key: CacheKey, ips: &[IpAddr], ttl: Duration, store_empty: bool) {
    if (ips.is_empty() && !store_empty) || ttl.is_zero() {
        return;
    }
    let mut table = cache_table().lock().unwrap();
    if table.len() >= CACHE_MAX_ENTRIES {
        let expired: Vec<CacheKey> = table
            .iter()
            .filter(|(_, (_, stored_at, ttl))| stored_at.elapsed() >= *ttl)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            table.remove(&k);
        }
        // The cap is a hard bound: with every entry still fresh the new answer
        // is simply not cached.
        if table.len() >= CACHE_MAX_ENTRIES {
            return;
        }
    }
    table.insert(key, (ips.to_vec(), Instant::now(), ttl));
}

/// Resolve a hostname to the addresses acceleration may dial (IPv4, plus IPv6
/// when the dual-stack probe says the network can carry it).
///
/// `use_doh` mirrors the original `UseDoh` switch, in that order too: DoH first,
/// the plain-DNS legs only behind it. An unset `doh_address` falls back to the
/// original's own default (`DnsDohAnalysisService.DefaultDohAddres =
/// Dnspod_DohAddres2`), not to plain DNS.
///
/// Deliberate deviation from the original: with `UseDoh` on, the original
/// resolves through DoH alone (`DnsAnalysisServiceSwitchImpl` ignores
/// `dnsServers`), so "every DoH endpoint blocked" yields no address at all and
/// acceleration is dead rather than degraded. Here the remaining known DoH
/// endpoints are raced first and plain DNS is the last resort - and that
/// downgrade is always warn logged, so it can never be silent.
///
/// Endpoints are probed against the real hostname (the original resolves the
/// actual host too); probing a fixed test domain instead would misjudge the
/// whole DoH set whenever that one name happens to fail. The dual-stack probe
/// below is the deliberate exception - it asks the original's own test domain,
/// because that is exactly how the original decides `isIPv6`.
pub async fn resolve_a(host: &str, dns: &str, use_doh: bool, doh_address: &str) -> Vec<IpAddr> {
    resolve_a_checked(host, dns, use_doh, doh_address).await.ips
}

/// A resolution plus the original's abort signal: the enumeration would have
/// thrown (a failed system lookup or a thrown plain query), so the dialling
/// stages after this one must not run.
pub struct Resolved {
    pub ips: Vec<IpAddr>,
    pub aborted: bool,
}

/// `resolve_a`, keeping the abort signal for the dialling stages.
pub async fn resolve_a_checked(
    host: &str,
    dns: &str,
    use_doh: bool,
    doh_address: &str,
) -> Resolved {
    resolve_a_with(host, dns, use_doh, doh_address, true).await
}

/// Cache-bypassing resolution for the second attempt of a dial sequence.
///
/// `DnsDohAnalysisDomainIpAsync` yields its cached answers and only then runs
/// the live query - lazily, when the enumeration advances past them, i.e. after
/// every cached endpoint failed to connect (`DnsDohAnalysisService` L175-L209).
/// The dialling legs reproduce that by asking again through this function once
/// the cached candidate list is exhausted; the live answer is written back to
/// the cache exactly as the original does.
///
/// The unconfigured plain leg has no lazy stage of its own: the first pass
/// already appends the DnsClient answers after the OS ones. This function
/// remains for direct callers and answers with the machine's DNS servers
/// (cache-aware, exactly like `QueryAsync`).
pub async fn resolve_a_live(
    host: &str,
    dns: &str,
    use_doh: bool,
    doh_address: &str,
) -> Vec<IpAddr> {
    resolve_a_live_checked(host, dns, use_doh, doh_address)
        .await
        .ips
}

/// `resolve_a_live`, keeping the abort signal for the dialling stages.
pub async fn resolve_a_live_checked(
    host: &str,
    dns: &str,
    use_doh: bool,
    doh_address: &str,
) -> Resolved {
    resolve_a_with(host, dns, use_doh, doh_address, false).await
}

async fn resolve_a_with(
    host: &str,
    dns: &str,
    use_doh: bool,
    doh_address: &str,
    use_cache: bool,
) -> Resolved {
    // A manifest `ForwardDestination` can be an IP literal (the live list uses
    // them for several GitHub entries). The original's resolver hands an
    // address straight back; without this the DoH legs would burn their
    // timeouts before the OS lookup returned the same value.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Resolved {
            ips: vec![ip],
            aborted: false,
        };
    }
    let v6 = ipv6_resolution_enabled() && is_support_ipv6().await;
    if !use_doh && !use_cache && !has_configured_servers(dns) {
        let (ips, aborted) = plain_system_servers(host, v6, true).await;
        return Resolved { ips, aborted };
    }
    resolve_a_for_family(host, dns, use_doh, doh_address, use_cache, v6).await
}

async fn resolve_a_for_family(
    host: &str,
    dns: &str,
    use_doh: bool,
    doh_address: &str,
    use_cache: bool,
    v6: bool,
) -> Resolved {
    let configured = parse_servers(dns);
    // DoH falls back to A only for empty AAAA answers; plain DNS queries both families.
    let qtype = if v6 { QType::Aaaa } else { QType::A };
    if use_doh {
        let doh = doh_endpoint(doh_address);
        // One log line per leg, with its elapsed time: on a real machine the
        // whole resolution used to be silent until the final "every DoH
        // endpoint failed" warn, so the ~10 s burned by a dead configured
        // endpoint and the 5 s race were invisible.
        let t0 = Instant::now();
        let ips = resolve_doh_typed(host, doh, qtype, use_cache).await;
        if !ips.is_empty() {
            log::info!(
                "[dns] {host} -> {} addrs via DoH {doh} in {:?}",
                ips.len(),
                t0.elapsed()
            );
            return Resolved {
                ips,
                aborted: false,
            };
        }
        log::warn!(
            "[dns] DoH {doh} gave nothing for {host} in {:?}; racing the other endpoints",
            t0.elapsed()
        );
        // The configured endpoint did not answer: race the endpoints that have
        // not been tried yet before giving up on DoH entirely. An explicitly
        // configured endpoint is authoritative - racing the built-in public
        // resolvers would leak the query to servers the user did not choose and
        // change the answer the configured endpoint just gave.
        if !doh_address_is_explicit(doh_address) {
            let t1 = Instant::now();
            let ips = race_doh(host, doh, qtype, use_cache).await;
            if !ips.is_empty() {
                log::info!(
                    "[dns] {host} -> {} addrs via raced DoH in {:?}",
                    ips.len(),
                    t1.elapsed()
                );
                return Resolved {
                    ips,
                    aborted: false,
                };
            }
        }
        log::warn!(
            "[dns] every DoH endpoint failed for {host} (configured {doh}, {:?}); UseDoh ignores the plain server list",
            t0.elapsed()
        );
        // `DnsAnalysisServiceSwitchImpl`: with `UseDoh` the DoH endpoint chain
        // answers and the plain server list is ignored, so a failed DoH lookup
        // is an empty answer - not a reason to query plain DNS.
        return Resolved {
            ips: Vec::new(),
            aborted: false,
        };
    }
    let (ips, aborted) = plain_then_system(host, &configured, v6, use_cache).await;
    log::info!("[dns] {host} -> {} addrs via plain DNS", ips.len());
    Resolved { ips, aborted }
}

/// The DoH endpoint a settings value selects.
///
/// `DnsDohAnalysisService.GetDohAddres` falls back to the original's default
/// (`DefaultDohAddres = Dnspod_DohAddres2`) when the value is blank **or**
/// `new Uri(value)` throws - i.e. anything that is not an absolute URI. The
/// scheme itself is not restricted (`new Uri` accepts non-HTTP schemes; the
/// request then simply fails), so the check only requires `scheme://host`.
fn doh_endpoint(doh_address: &str) -> &str {
    if doh_address_is_explicit(doh_address) {
        doh_address.trim()
    } else {
        dns_const::DNSPOD_DOH2
    }
}

/// Whether the setting names an absolute DoH endpoint (as opposed to empty or a
/// bare host, which falls back to the built-in default).
fn doh_address_is_explicit(doh_address: &str) -> bool {
    let trimmed = doh_address.trim();
    trimmed.split_once("://").is_some_and(|(scheme, rest)| {
        valid_scheme(scheme) && !rest.is_empty() && !rest.starts_with('/')
    })
}

/// RFC 3986 `scheme` (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`):
/// `new Uri` rejects anything else as not absolute, so the setting falls back
/// to the built-in default endpoint.
fn valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Whether the dialling legs still owe a second resolution pass for `host`.
///
/// The original's DoH enumeration serves its cached answers first and runs the
/// live query only once they are exhausted (`DnsDohAnalysisService` L175-L209),
/// so a fully cache-served resolution is exactly the case where the dialling
/// legs still owe that live continuation. When the cache has no entry, the
/// first resolution already queried the network and a second live pass would
/// only repeat it.
///
/// The plain legs are exhaustive on the first pass: configured servers are one
/// `LookupClient.QueryAsync` whose response is final, and the unconfigured
/// enumeration yields the OS answers and then the DnsClient answers (both
/// unconditionally, like `AnalysisDomainIpAsync`), so nothing is owed there.
/// The check and the resolution that follows it are not atomic - a concurrent
/// request can populate or expire an entry - which only decides whether one
/// extra pass runs on an all-endpoints-failed path.
pub async fn resolve_a_from_cache(
    host: &str,
    _dns: &str,
    use_doh: bool,
    doh_address: &str,
) -> bool {
    if !use_doh {
        return false;
    }
    let v6 = ipv6_resolution_enabled() && is_support_ipv6().await;
    let doh = doh_endpoint(doh_address);
    cache_get(&(
        host.to_string(),
        CacheSource::Doh(canonical_doh_endpoint(doh)),
        if v6 { QType::Aaaa } else { QType::A },
    ))
    .is_some()
}

/// `IDnsAnalysisService.DNS_Dnspods`: the two DNSPod resolvers
/// (`PrimaryDNS_Dnspod`/`SecondaryDNS_Dnspod`), used verbatim by the DNS
/// pollution guard (`HttpReverseProxyMiddleware` L104) and by the resolver in
/// hosts/DNS-intercept modes.
pub const DNSPOD_SERVERS: &str = "119.29.29.29,182.254.116.116";

/// Whether the settings string denotes at least one DNS server, using the same
/// parse `resolve_a` applies (a list is configured too, not just one IP).
pub fn has_configured_servers(dns: &str) -> bool {
    !parse_servers(dns).is_empty()
}

/// The DNS servers a settings string denotes: comma, semicolon or space
/// separated IPs (`119.29.29.29,182.254.116.116` for the original's DNSPods
/// list). `System Default`, an empty value or any unparsable token means "no
/// configured server" - the original's `IPAddress?` conversion is null then.
fn parse_servers(dns: &str) -> Vec<IpAddr> {
    let mut servers: Vec<IpAddr> = Vec::new();
    for token in dns
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        // `ReverseProxySettings.GetProxyDNS` runs `IPAddress2.TryParse`, where
        // the literal "localhost" (and "127.0.0.1") is the loopback address.
        let ip = if token.eq_ignore_ascii_case("localhost") || token == "127.0.0.1" {
            IpAddr::from([127, 0, 0, 1])
        } else {
            let Ok(ip) = token.parse::<IpAddr>() else {
                return Vec::new();
            };
            ip
        };
        if !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    servers
}

/// A loopback DoH endpoint that answers every query with a single A record for
/// `ip`, speaking the same wire format the resolver posts and parses
/// (`application/dns-message`, RFC 8484 / RFC 1035). Shared by the forwarding
/// legs' tests so a stubbed endpoint never falls through to a real resolver.
#[cfg(test)]
pub(crate) async fn doh_wire_stub(ip: std::net::Ipv4Addr) -> String {
    doh_stub_with(move |query| wire_a_response(query, ip)).await
}

/// A DoH stub that answers `ip` only for the exact query name; every other
/// name gets the empty (NXDOMAIN-shaped) answer, which the pollution guard
/// reads as a failed lookup. This is how a name carrying a host-port suffix is
/// told apart from the bare name.
#[cfg(test)]
pub(crate) async fn doh_named_stub(name: &'static str, ip: std::net::Ipv4Addr) -> String {
    doh_stub_with(move |query| {
        if wire_question_name(query).eq_ignore_ascii_case(name) {
            wire_a_response(query, ip)
        } else {
            wire_empty_response(query)
        }
    })
    .await
}

#[cfg(test)]
async fn doh_stub_with<F>(responder: F) -> String
where
    F: Fn(&[u8]) -> Vec<u8> + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut data = Vec::new();
            let mut buf = [0u8; 2048];
            let body_start = loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        data.extend_from_slice(&buf[..n]);
                        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(body_start) = body_start else {
                continue;
            };
            let head = String::from_utf8_lossy(&data[..body_start]).to_ascii_lowercase();
            let want = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while data.len() < body_start + want {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&buf[..n]),
                }
            }
            let query = &data[body_start..(body_start + want).min(data.len())];
            let answer = responder(query);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                answer.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&answer).await;
            let _ = sock.flush().await;
        }
    });
    format!("http://{addr}")
}

/// The query name a wire-format question carries, without the trailing root
/// label.
#[cfg(test)]
fn wire_question_name(query: &[u8]) -> String {
    let mut name = String::new();
    let mut i = 12usize;
    while i < query.len() && query[i] != 0 {
        let len = query[i] as usize;
        if i + 1 + len > query.len() {
            break;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&query[i + 1..i + 1 + len]));
        i += 1 + len;
    }
    name
}

/// Echo `query`'s id and question section with no answers (NXDOMAIN).
#[cfg(test)]
fn wire_empty_response(query: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if query.len() < 12 {
        return out;
    }
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&[0x81, 0x83]);
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    let mut i = 12usize;
    while i < query.len() && query[i] != 0 {
        i += 1 + query[i] as usize;
    }
    let q_end = (i + 5).min(query.len());
    out.extend_from_slice(&query[12..q_end]);
    out
}

/// Echo `query`'s id and question section, then one A record for `ip`.
#[cfg(test)]
fn wire_a_response(query: &[u8], ip: std::net::Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::new();
    if query.len() < 12 {
        return out;
    }
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&[0x81, 0x80]);
    out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
    let mut i = 12usize;
    while i < query.len() && query[i] != 0 {
        i += 1 + query[i] as usize;
    }
    let q_end = (i + 5).min(query.len());
    out.extend_from_slice(&query[12..q_end]);
    out.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&ip.octets());
    out
}

/// The plain-DNS legs, in the order the original yields them: AAAA first (only
/// when the probe says the network is dual-stack), then A - both families land
/// in the candidate list, so an unreachable IPv6 endpoint still falls through
/// to IPv4 instead of failing the whole request.
///
/// With configured servers only those are asked. Without any, the original's
/// `dnsServers == null` branch yields the **system resolver's** addresses first
/// (both families, no filter) and then always continues with the machine's DNS
/// servers through DnsClient - `AnalysisDomainIpAsync` does not return early -
/// so both legs are concatenated here too.
///
/// A thrown failure (socket/timeout errors exhausted on the last server, or a
/// truncated TCP answer) ends the enumeration: the later family is not queried,
/// while answers already yielded stay dialable - exactly like the original's
/// async iterator propagating the exception.
async fn plain_then_system(
    host: &str,
    configured: &[IpAddr],
    v6: bool,
    use_cache: bool,
) -> (Vec<IpAddr>, bool) {
    if !configured.is_empty() {
        let mut ips = Vec::new();
        if v6 {
            match plain_lookup(host, configured, QType::Aaaa, use_cache).await {
                PlainLookup::Served(found) => ips.extend(found),
                PlainLookup::NoAnswer => {}
                // A thrown failure ends the enumeration: the A query is never
                // issued (the addresses already yielded stay dialable).
                PlainLookup::Aborted => return (ips, true),
            }
        }
        match plain_lookup(host, configured, QType::A, use_cache).await {
            PlainLookup::Served(found) => ips.extend(found),
            PlainLookup::NoAnswer => {}
            PlainLookup::Aborted => return (ips, true),
        }
        return (ips, false);
    }
    let mut ips = match system_addresses(host).await {
        Ok(ips) => ips,
        // `Dns.GetHostAddressesAsync` throws on a failed lookup; the original's
        // enumeration aborts before any DnsClient query.
        Err(()) => return (Vec::new(), true),
    };
    // `AnalysisDomainIpAsync` does not stop at the OS answers: the DnsClient
    // leg (the machine's DNS servers, AAAA then A) always follows them.
    let (dns_ips, aborted) = plain_system_servers(host, v6, use_cache).await;
    ips.extend(dns_ips);
    (ips, aborted)
}

/// The machine's own resolver (`Dns.GetHostAddressesAsync`) without a family
/// filter or a cache: the original yields whatever the OS returns - both
/// families, in OS order - before any DnsClient query, and a failed lookup
/// throws (aborting the enumeration).
async fn system_addresses(host: &str) -> Result<Vec<IpAddr>, ()> {
    let host = host.to_string();
    tokio::task::spawn_blocking(move || -> Result<Vec<IpAddr>, ()> {
        match std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 443u16)) {
            Ok(addrs) => Ok(addrs.map(|a| a.ip()).collect()),
            Err(e) => {
                log::warn!("System resolve failed for {}: {}", host, e);
                Err(())
            }
        }
    })
    .await
    .unwrap_or(Err(()))
}

/// The DnsClient leg of the unconfigured plain enumeration: the machine's DNS
/// servers, AAAA first when the dual-stack probe passed, then A.
async fn plain_system_servers(host: &str, v6: bool, use_cache: bool) -> (Vec<IpAddr>, bool) {
    let mut ips = Vec::new();
    if v6 {
        match plain_lookup(host, &[], QType::Aaaa, use_cache).await {
            PlainLookup::Served(found) => ips.extend(found),
            PlainLookup::NoAnswer => {}
            PlainLookup::Aborted => return (ips, true),
        }
    }
    match plain_lookup(host, &[], QType::A, use_cache).await {
        PlainLookup::Served(found) => ips.extend(found),
        PlainLookup::NoAnswer => {}
        PlainLookup::Aborted => return (ips, true),
    }
    (ips, false)
}

/// `DomainResolver.isIpv6`: false until the Hosts/DNSIntercept listener setup
/// calls `CheckIpv6SupportAsync` (`ListenHttpsReverseProxy`). System/PAC only
/// start `ListenHttpProxy`, which never probes, so their resolver stays
/// A-only - exactly like the original.
static IPV6_RESOLUTION: AtomicBool = AtomicBool::new(false);

/// Result of this run's IPv6-support probe. A proxy start builds a fresh
/// service host (and a fresh `DomainResolver`), so the state is reset whenever a
/// run begins; only the current run reuses the answer.
#[derive(Clone, Copy)]
enum Ipv6Probe {
    NotStarted,
    Running,
    Done(bool),
}

static IPV6_PROBE: OnceLock<Mutex<Ipv6Probe>> = OnceLock::new();
/// Bumped on every start so a late probe from the previous run cannot fill the
/// new run's flag.
static IPV6_PROBE_GENERATION: AtomicU64 = AtomicU64::new(0);

fn ipv6_probe() -> &'static Mutex<Ipv6Probe> {
    IPV6_PROBE.get_or_init(|| Mutex::new(Ipv6Probe::NotStarted))
}

/// The listener-setup side of `CheckIpv6SupportAsync`: only the modes that bind
/// the HTTPS reverse proxy listener enable AAAA resolution.
pub fn set_ipv6_resolution(enabled: bool) {
    IPV6_RESOLUTION.store(enabled, Ordering::Relaxed);
    // `StartProxyCore` builds a new host for every start, and its
    // `ListenHttpsReverseProxy` probes `isIpv6` again; the previous run's
    // answer is never inherited.
    IPV6_PROBE_GENERATION.fetch_add(1, Ordering::Relaxed);
    *ipv6_probe().lock().unwrap() = Ipv6Probe::NotStarted;
}

fn ipv6_resolution_enabled() -> bool {
    IPV6_RESOLUTION.load(Ordering::Relaxed)
}

/// `DomainResolver.isIpv6`: false until `CheckIpv6SupportAsync` completes. That
/// call is `async void` (fire-and-forget) in the original listener setup, so
/// resolutions made while the probe is in flight are A-only and nobody waits
/// for it. This function has the same shape: the first call starts the probe in
/// the background and reports the current flag.
pub async fn is_support_ipv6() -> bool {
    let generation = IPV6_PROBE_GENERATION.load(Ordering::Relaxed);
    {
        let mut probe = ipv6_probe().lock().unwrap();
        match *probe {
            Ipv6Probe::Done(ok) => return ok,
            Ipv6Probe::Running => return false,
            Ipv6Probe::NotStarted => *probe = Ipv6Probe::Running,
        }
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        // No executor to run the probe on; the next caller retries.
        *ipv6_probe().lock().unwrap() = Ipv6Probe::NotStarted;
        return false;
    };
    handle.spawn(async move {
        let ok = tokio::task::spawn_blocking(probe_ipv6_support)
            .await
            .unwrap_or(false);
        if IPV6_PROBE_GENERATION.load(Ordering::Relaxed) == generation {
            *ipv6_probe().lock().unwrap() = Ipv6Probe::Done(ok);
        }
    });
    false
}

/// Probe whether this network can actually use IPv6, mirroring the original
/// `DnsAnalysisServiceImpl.GetIsIpv6SupportAsync`: ask the IPv6-only server
/// `PRIMARY_IPV6_ALI` for the AAAA record of `IPV6_TEST_DOMAIN` and require the
/// answer to be the server address itself. A network without IPv6 has no route
/// to that server, so the query fails; a v6-broken resolver returns another
/// address or nothing. The probe runs once per start.
fn probe_ipv6_support() -> bool {
    let Some(server) = dns_const::PRIMARY_IPV6_ALI.parse::<IpAddr>().ok() else {
        return false;
    };
    // `GetIsIpv6SupportAsync` owns a separate client: `Timeout = 1s`,
    // `Retries = 1` (two tries) and `UseCache = false`.
    match dns_query_udp_with(
        dns_const::IPV6_TEST_DOMAIN,
        server,
        QType::Aaaa,
        IPV6_PROBE_TIMEOUT,
        IPV6_PROBE_RETRIES,
    ) {
        Ok(answer) => answer.ips.contains(&server),
        // `UseTcpFallback` (the default) also applies to this client.
        Err(DnsQueryError::Truncated) => dns_query_tcp_with(
            dns_const::IPV6_TEST_DOMAIN,
            server,
            QType::Aaaa,
            IPV6_PROBE_TIMEOUT,
            IPV6_PROBE_RETRIES,
        )
        .map(|answer| answer.ips.contains(&server))
        .unwrap_or(false),
        Err(e) => {
            log::debug!("[dns] IPv6 support probe failed: {e:?}");
            false
        }
    }
}

/// `DnsQueryAndServerSettings.ShuffleNameServers`: `UseRandomNameServer`
/// defaults to true, so every query walks the servers in a fresh random order -
/// the configured order is not a preference.
fn shuffled_servers(servers: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = servers.to_vec();
    if out.len() < 2 {
        return out;
    }
    let mut seed = random_u64();
    for i in (1..out.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.swap(i, (seed % (i as u64 + 1)) as usize);
    }
    out
}

/// Result of a plain-DNS server chain: an answer (possibly empty for a
/// CNAME-only reply), no answer (the original returns an empty response), or a
/// thrown failure that ends the remaining legs of the enumeration.
enum PlainLookup {
    Served(Vec<IpAddr>),
    NoAnswer,
    Aborted,
}

/// Plain-DNS lookup that always uses the exempted fixed source port. With
/// configured servers only they are asked - the original's `dnsServers` branch
/// never falls back to the machine's own servers - in the per-query random
/// order `LookupClient` uses; without one the machine's DNS servers answer (the
/// `dnsServers == null` branch).
async fn plain_lookup(
    host: &str,
    configured: &[IpAddr],
    qtype: QType,
    use_cache: bool,
) -> PlainLookup {
    let (servers, kind) = if configured.is_empty() {
        let system = system_dns_servers();
        if system.is_empty() {
            // `LookupClient` with no resolvable name servers rejects every
            // query (`QueryInternal`: "List of configured name servers must
            // not be empty"); the original's enumeration aborts here instead
            // of reporting an empty answer.
            log::warn!("[dns] no DNS servers are configured on this machine");
            return PlainLookup::Aborted;
        }
        (shuffled_servers(&system), "system")
    } else {
        (shuffled_servers(configured), "configured")
    };
    // `ResolveQueryAsync` throws only when the *last* server's attempt ends in
    // a socket/timeout error (or a TCP parse error); an empty or RCODE answer is
    // returned, and the next family still runs.
    let mut last_failed = false;
    for srv in &servers {
        match resolve_udp_outcome(host, *srv, qtype, use_cache).await {
            UdpOutcome::Served(ips) => {
                log::debug!(
                    "[dns] plain lookup {host} ({}) via {kind} {srv} -> {ips:?}",
                    qtype.url_name()
                );
                return PlainLookup::Served(ips);
            }
            UdpOutcome::Miss => {
                last_failed = false;
                log::debug!(
                    "[dns] plain lookup {host} ({}) via {kind} {srv} -> no answer",
                    qtype.url_name()
                );
            }
            UdpOutcome::Failed => {
                last_failed = true;
                log::debug!(
                    "[dns] plain lookup {host} ({}) via {kind} {srv} -> failed",
                    qtype.url_name()
                );
            }
            UdpOutcome::Truncated => {
                // `QueryInternalAsync`: a truncated UDP response abandons the
                // UDP pass and re-runs the whole (same, shuffled) server list
                // over TCP.
                log::debug!(
                    "[dns] plain lookup {host} ({}) truncated via {kind} {srv}; retrying over TCP",
                    qtype.url_name()
                );
                return match resolve_tcp_outcome(host, &servers, qtype, use_cache).await {
                    TcpOutcome::Served(ips) => PlainLookup::Served(ips),
                    TcpOutcome::Empty => PlainLookup::NoAnswer,
                    TcpOutcome::Failed => PlainLookup::Aborted,
                };
            }
        }
    }
    if last_failed {
        PlainLookup::Aborted
    } else {
        PlainLookup::NoAnswer
    }
}

/// What the TCP fallback pass produced: an answer, an empty answer on the last
/// server (returned without throwing), or a thrown failure on the last server
/// (socket/timeout/parse), which ends the enumeration.
enum TcpOutcome {
    Served(Vec<IpAddr>),
    Empty,
    Failed,
}

/// The TCP fallback pass: every server again, in the same order, with the same
/// response handling (a CNAME-only answer counts as answered and is cached).
async fn resolve_tcp_outcome(
    host: &str,
    servers: &[IpAddr],
    qtype: QType,
    use_cache: bool,
) -> TcpOutcome {
    let mut last = TcpOutcome::Empty;
    for srv in servers {
        // `ResolveQueryAsync` consults the cache again for every server of the
        // TCP pass (a concurrent request may have filled it meanwhile).
        if use_cache {
            if let Some(ips) = cache_get(&(host.to_string(), CacheSource::Plain, qtype)) {
                return TcpOutcome::Served(ips);
            }
        }
        let srv = *srv;
        let host_owned = host.to_string();
        let result = tokio::task::spawn_blocking(move || {
            dns_query_tcp_with(
                &host_owned,
                srv,
                qtype,
                DNS_QUERY_TIMEOUT,
                DNS_QUERY_RETRIES,
            )
        })
        .await
        .unwrap_or_else(|e| Err(DnsQueryError::Failed(format!("dns task failed: {e}"))));
        match result {
            Ok(answer) => {
                if !answer.answered {
                    last = TcpOutcome::Empty;
                    continue;
                }
                let ttl = cache_ttl(&CacheSource::Plain, answer.min_ttl);
                let key: CacheKey = (host.to_string(), CacheSource::Plain, qtype);
                cache_put(
                    key,
                    &answer.ips,
                    ttl,
                    answer.answered && answer.ips.is_empty(),
                );
                log::debug!(
                    "[dns] TCP lookup {host} ({}) via {srv} -> {:?}",
                    qtype.url_name(),
                    answer.ips
                );
                return TcpOutcome::Served(answer.ips);
            }
            Err(DnsQueryError::Failed(e)) => {
                log::warn!("TCP DNS resolve failed for {} via {}: {}", host, srv, e);
                last = TcpOutcome::Failed;
            }
            Err(DnsQueryError::Aborted) => {
                // `Unexpected truncated result from TCP response`: the original
                // throws and the query ends instead of asking another server.
                log::warn!("TCP DNS response from {} was truncated", srv);
                return TcpOutcome::Failed;
            }
            Err(DnsQueryError::Rcode(code)) => {
                log::warn!("TCP DNS response from {} answered rcode {}", srv, code);
                last = TcpOutcome::Empty;
            }
            Err(DnsQueryError::Truncated) => {
                log::warn!("TCP DNS response from {} was truncated", srv);
                last = TcpOutcome::Failed;
            }
        }
    }
    last
}

/// Race the known DoH endpoints other than `skip` - the configured one, which
/// was already tried on its own - against `host`, and take the first non-empty
/// answer.
async fn race_doh(host: &str, skip: &str, qtype: QType, use_cache: bool) -> Vec<IpAddr> {
    // Race every DoH endpoint concurrently, but cap the whole thing at 5s:
    // if none has answered by then (all blocked/timeout in CN), give up so the
    // caller can fall through to plain DNS instead of blocking for up to 50s
    // (10 endpoints x 5s timeout each, awaited sequentially).
    let timeout = Duration::from_secs(5);
    tokio::time::timeout(timeout, async {
        // First non-empty answer wins; awaiting the handles in spawn order
        // would let one slow endpoint burn the whole budget.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<IpAddr>>(doh_addresses().len().max(1));
        for addr in doh_addresses() {
            if addr == skip {
                continue;
            }
            let host = host.to_string();
            let tx = tx.clone();
            tokio::spawn(async move {
                let ips = resolve_doh_typed(&host, addr, qtype, use_cache).await;
                let _ = tx.send(ips).await;
            });
        }
        drop(tx);
        while let Some(ips) = rx.recv().await {
            if !ips.is_empty() {
                return ips;
            }
        }
        Vec::new()
    })
    .await
    .unwrap_or_default()
}

/// DNS servers tried for TCP fallback, in order:
/// 1. the system's current DNS servers (always reachable on this LAN)
/// 2. the configured server (if it's a literal IP)
/// 3. well-known CN-friendly public resolvers
pub fn tcp_dns_servers(configured: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in system_dns_servers() {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    for token in configured
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if let Ok(ip) = token.parse() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    for s in [
        dns_const::PRIMARY_ALI,
        dns_const::PRIMARY_DNSPOD,
        dns_const::PRIMARY_114,
    ] {
        if let Ok(ip) = s.parse() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Resolve via DNS-over-HTTPS (JSON API), mirroring DnsDohAnalysisService.
///
/// Stays IPv4-only for callers that only want an A answer; `resolve_a` uses the
/// typed variant below so the dual-stack probe can select AAAA.
pub async fn resolve_doh(host: &str, doh_address: &str) -> Vec<IpAddr> {
    resolve_doh_typed(host, doh_address, QType::A, true).await
}

/// `qtype` mirrors the original's `isIPv6` choice, including its fallback: an
/// empty AAAA answer is retried as an A query on the same endpoint
/// (`DnsDohAnalysisDomainIpAsync`).
pub async fn resolve_doh_typed(
    host: &str,
    doh_address: &str,
    qtype: QType,
    use_cache: bool,
) -> Vec<IpAddr> {
    let ips = doh_query_once(host, doh_address, qtype, use_cache, true).await;
    if !ips.is_empty() || qtype == QType::A {
        return ips;
    }
    // The stand-in A query is not stored under the A key by the original; the
    // combined result is written under the AAAA key below instead.
    let fallback = doh_query_once(host, doh_address, QType::A, use_cache, false).await;
    // `DohAnalysisDomainIpAsync` stores the combined result - the A answers that
    // stood in for the empty AAAA response - under the original (AAAA) cache
    // key, so the next AAAA lookup hits without asking the endpoint again. The
    // live round writes its answer back exactly like the original's query does.
    if !fallback.is_empty() {
        cache_put(
            (
                host.to_string(),
                CacheSource::Doh(canonical_doh_endpoint(doh_address)),
                qtype,
            ),
            &fallback,
            CACHE_TTL_CAP,
            false,
        );
    }
    fallback
}

/// One DoH client per endpoint, cached for the process lifetime like
/// `DnsDohAnalysisService.dnsClients` (the original notes it never disposes
/// them). A cached `ureq` agent keeps its connection pool, so consecutive
/// queries to the same endpoint reuse the connection instead of paying a fresh
/// TCP+TLS handshake each time.
fn doh_agents() -> &'static Mutex<HashMap<String, ureq::Agent>> {
    static AGENTS: OnceLock<Mutex<HashMap<String, ureq::Agent>>> = OnceLock::new();
    AGENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// ureq's TLS roots: the Windows `ROOT` anchors the proxy legs verify against
/// (what .NET's `SslStream` uses), built once. An empty store leaves ureq's
/// webpki default in place.
fn doh_tls_config() -> ureq::tls::TlsConfig {
    use ureq::tls::{Certificate, RootCerts, TlsConfig};
    static CERTS: OnceLock<Option<Arc<Vec<Certificate<'static>>>>> = OnceLock::new();
    let certs = CERTS.get_or_init(|| {
        let certs: Vec<Certificate<'static>> = crate::cert::system_root_certs()
            .iter()
            .map(|der| Certificate::from_der(der.as_ref()).to_owned())
            .collect();
        (!certs.is_empty()).then(|| Arc::new(certs))
    });
    match certs {
        Some(certs) => TlsConfig::builder()
            .root_certs(RootCerts::Specific(certs.clone()))
            .build(),
        None => TlsConfig::builder().build(),
    }
}

fn doh_agent(doh_address: &str) -> ureq::Agent {
    let mut agents = doh_agents().lock().unwrap();
    agents
        .entry(canonical_doh_endpoint(doh_address))
        .or_insert_with(|| {
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(5)))
                // `DnsDohAnalysisService.GetDnsHttpClient`: `UseProxy = false`
                // with `Proxy = HttpNoProxy.Instance`. ureq's default config
                // would pick proxies up from the environment, which the
                // original never does.
                .proxy(None)
                // A plain `HttpClient` sends neither User-Agent nor Accept on
                // its own; ureq would add both. The request below still carries
                // the DoH Accept value explicitly.
                .user_agent("")
                .accept("")
                // `HttpClientHandler.MaxAutomaticRedirections` defaults to 50.
                .max_redirects(50)
                // `.NET SslStream` trusts the Windows ROOT store.
                .tls_config(doh_tls_config())
                .build()
                .into()
        })
        .clone()
}

/// One DoH query on a single endpoint, optionally answered from the cache.
/// `use_cache == false` is the original's live query, run only after the cached
/// answers failed at the dial layer; its answer still updates the cache.
async fn doh_query_once(
    host: &str,
    doh_address: &str,
    qtype: QType,
    use_cache: bool,
    store_cache: bool,
) -> Vec<IpAddr> {
    let key: CacheKey = (
        host.to_string(),
        CacheSource::Doh(canonical_doh_endpoint(doh_address)),
        qtype,
    );
    if use_cache {
        if let Some(ips) = cache_get(&key) {
            return ips;
        }
    }
    let url = doh_query_url(doh_address);
    let host_owned = host.to_string();
    let agent = doh_agent(doh_address);
    // `DnsHttpClient.Query`: POST the wire query as `application/dns-message`
    // and read the wire answer back. `ureq` is blocking: running it directly
    // inside a task would occupy a runtime worker for the whole request (up to
    // the 5s timeout), and the concurrent DoH probe launches several at once -
    // that starves the runtime and stalls unrelated connections.
    let body: Result<Vec<u8>, String> = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 512];
        let id = next_query_id();
        let query = build_a_query_with_id(&host_owned, id, qtype, false, &mut buf)
            .map_err(|e| e.to_string())?;
        let mut resp = agent
            .post(&url)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .send(query)
            .map_err(|e| e.to_string())?;
        resp.body_mut().read_to_vec().map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(format!("doh task failed: {e}")));
    let ips = match body {
        Ok(bytes) => match parse_doh_response(&bytes) {
            Ok(answer) => answer.ips,
            Err(e) => {
                log::warn!("DoH response parse failed for {}: {}", host, e);
                Vec::new()
            }
        },
        Err(e) => {
            log::warn!("DoH resolve failed for {}: {}", host, e);
            Vec::new()
        }
    };
    if store_cache {
        cache_put(key, &ips, CACHE_TTL_CAP, false);
    }
    ips
}

/// `NetworkTestService.TestDNSOverHttpsAsync`: the speed probe talks to the
/// JSON API (`{server}?name=...&type=A`) with a 3s `HttpClient.Timeout`, not to
/// the resolver's wire-format client. The stopwatch covers the request and the
/// full body read (`GetAsync(ResponseContentRead)`), not the JSON parse.
/// `TestDNSOverHttpsAsync` concatenates the query string onto the configured
/// server URL and lets `HttpClient`/`Uri` parse it. The path and query are kept
/// as configured (unlike the resolver client, which replaces the path), while
/// scheme, host case and default port are canonicalized like `new Uri`.
fn doh_probe_url(host: &str, doh_address: &str) -> String {
    let Some((scheme, rest)) = doh_address.split_once("://") else {
        return format!("{doh_address}?name={host}&type={}", QType::A.url_name());
    };
    let scheme = scheme.to_ascii_lowercase();
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = normalize_authority(&scheme, &rest[..end]);
    let tail = &rest[end..];
    format!(
        "{scheme}://{authority}{tail}?name={host}&type={}",
        QType::A.url_name()
    )
}

async fn doh_probe_text(host: &str, doh_address: &str) -> Result<String, String> {
    let url = doh_probe_url(host, doh_address);
    let body: Result<String, String> = tokio::task::spawn_blocking(move || {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(3)))
            // `TestDNSOverHttpsAsync` builds its own `HttpClientHandler` with
            // `UseProxy = false` and `Proxy = HttpNoProxy.Instance` too.
            .proxy(None)
            // Same plain `HttpClient` defaults: no User-Agent/Accept, 50
            // automatic redirects.
            .user_agent("")
            .accept("")
            .max_redirects(50)
            // The probe's own HttpClient also validates against the Windows
            // ROOT store.
            .tls_config(doh_tls_config())
            .build();
        let agent: ureq::Agent = config.into();
        let mut resp = agent.get(&url).call().map_err(|e| e.to_string())?;
        resp.body_mut().read_to_string().map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(format!("doh task failed: {e}")));
    body
}

/// The probe's JSON acceptance (its validity test: `GetValidDNSAsync` treats an
/// empty address list as invalid), mirroring `DnsQueryJsonResponse` with its
/// converter chain quirk for quirk:
///
/// - the document must deserialize: a non-object root, a non-array `Answer`, a
///   non-integer `Status`/`type`/`TTL`, a non-boolean flag or a mismatched
///   property kind fails the whole probe (`GetValidDNSAsync`'s catch);
/// - non-object answer elements, elements without a numeric `type` and types
///   other than A/AAAA/CNAME deserialize to null and are skipped;
/// - A/AAAA need a string `data` that parses as an IP - but a blank string, a
///   non-string/non-array value, a byte array of any length or a missing/null
///   `data` yields a null address that still occupies a list slot, and only the
///   slot count is checked;
/// - CNAME merely needs `data` to be a string when present.
///
/// The original takes every A/AAAA unchanged regardless of the queried type
/// and never looks at `Status`.
fn doh_json_answered(text: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    let Some(root) = value.as_object() else {
        return false;
    };
    fn integer(value: Option<&Value>) -> Option<Option<i64>> {
        match value {
            None => Some(None),
            Some(Value::Number(n)) => n.as_i64().map(Some),
            Some(_) => None,
        }
    }
    fn string_ok(value: Option<&Value>) -> bool {
        matches!(value, None | Some(Value::Null) | Some(Value::String(_)))
    }
    // `Status` is an int (with the flags as bools); a mismatched kind fails
    // the deserialization.
    match integer(root.get("Status")) {
        Some(Some(status)) if i32::try_from(status).is_ok() => {}
        Some(None) => {}
        _ => return false,
    }
    for flag in ["TC", "RD", "RA", "AD", "CD"] {
        match root.get(flag) {
            None | Some(Value::Bool(_)) => {}
            Some(_) => return false,
        }
    }
    let Some(items) = root.get("Answer").and_then(|a| a.as_array()) else {
        return false;
    };
    let mut slots = 0usize;
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(ty) = obj.get("type").and_then(|t| t.as_i64()) else {
            if obj.get("type").is_none() {
                continue;
            }
            return false;
        };
        if integer(obj.get("TTL")).is_none() {
            return false;
        }
        if !string_ok(obj.get("name")) {
            return false;
        }
        match ty {
            1 | 28 => {
                match obj.get("data") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(s)) if s.trim().is_empty() => {}
                    Some(Value::String(s)) => {
                        if s.parse::<IpAddr>().is_err() {
                            return false;
                        }
                    }
                    Some(Value::Array(bytes)) => {
                        for b in bytes {
                            if let Value::Number(n) = b {
                                let Some(i) = n.as_i64() else {
                                    return false;
                                };
                                if i32::try_from(i).is_err() {
                                    return false;
                                }
                            }
                        }
                    }
                    Some(_) => {}
                }
                slots += 1;
            }
            5 => match obj.get("data") {
                None | Some(Value::Null) | Some(Value::String(_)) => {}
                Some(_) => return false,
            },
            _ => {}
        }
    }
    slots > 0
}

async fn doh_probe(host: &str, doh_address: &str) -> bool {
    match doh_probe_text(host, doh_address).await {
        Ok(text) => doh_json_answered(&text),
        Err(_) => false,
    }
}

/// Resolve via plain UDP DNS query (or system resolver when no server).
pub async fn resolve_udp(host: &str, server: Option<IpAddr>) -> Vec<IpAddr> {
    resolve_udp_typed(host, server, QType::A, true).await
}

/// What one plain server gave us, mirroring `ProcessResponseMessage`: a response
/// that answers the question (for A/AAAA a CNAME in the answer section counts,
/// even without addresses), no usable answer (ask the next server), a failed
/// exchange (which throws on the last server), or the TC flag (switch the whole
/// query to TCP).
enum UdpOutcome {
    Served(Vec<IpAddr>),
    Miss,
    /// A socket/timeout failure: the original throws once the last server has
    /// exhausted its retries, aborting the rest of the enumeration.
    Failed,
    Truncated,
}

/// `qtype` selects the family asked of the server; the system-resolver branch
/// (`server == None`) filters the OS answers down to the same family, so one
/// cache entry never mixes record types.
async fn resolve_udp_typed(
    host: &str,
    server: Option<IpAddr>,
    qtype: QType,
    use_cache: bool,
) -> Vec<IpAddr> {
    let Some(srv) = server else {
        return system_lookup(host, qtype, use_cache).await;
    };
    match resolve_udp_outcome(host, srv, qtype, use_cache).await {
        UdpOutcome::Served(ips) => ips,
        UdpOutcome::Miss | UdpOutcome::Failed | UdpOutcome::Truncated => Vec::new(),
    }
}

/// One UDP server, cache included. The plain cache key is the question alone,
/// exactly like `ResponseCache.GetCacheKey`.
async fn resolve_udp_outcome(
    host: &str,
    server: IpAddr,
    qtype: QType,
    use_cache: bool,
) -> UdpOutcome {
    let key: CacheKey = (host.to_string(), CacheSource::Plain, qtype);
    if use_cache {
        if let Some(ips) = cache_get(&key) {
            return UdpOutcome::Served(ips);
        }
    }
    let host_owned = host.to_string();
    let result = tokio::task::spawn_blocking(move || {
        dns_query_udp_with(
            &host_owned,
            server,
            qtype,
            DNS_QUERY_TIMEOUT,
            DNS_QUERY_RETRIES,
        )
    })
    .await
    .unwrap_or_else(|e| Err(DnsQueryError::Failed(format!("dns task failed: {e}"))));
    match result {
        Ok(answer) => {
            let answered = answer.answered;
            let ttl = cache_ttl(&CacheSource::Plain, answer.min_ttl);
            cache_put(key, &answer.ips, ttl, answered && answer.ips.is_empty());
            if answered {
                UdpOutcome::Served(answer.ips)
            } else {
                UdpOutcome::Miss
            }
        }
        Err(DnsQueryError::Truncated) => UdpOutcome::Truncated,
        // Only the TCP path can abort; the UDP exchange maps it like any other
        // failed server.
        Err(DnsQueryError::Aborted) => UdpOutcome::Miss,
        // An RCODE error is returned as a response (no exception), so the next
        // server is asked.
        Err(DnsQueryError::Rcode(code)) => {
            log::debug!(
                "UDP DNS resolve for {} via {} answered rcode {}",
                host,
                server,
                code
            );
            UdpOutcome::Miss
        }
        Err(DnsQueryError::Failed(e)) => {
            log::warn!("UDP DNS resolve failed for {} via {}: {}", host, server, e);
            UdpOutcome::Failed
        }
    }
}

/// The machine's own resolver (`Dns.GetHostAddressesAsync`), filtered to the
/// asked family. It reports no TTL, so nothing is kept here.
async fn system_lookup(host: &str, qtype: QType, use_cache: bool) -> Vec<IpAddr> {
    let key: CacheKey = (host.to_string(), CacheSource::System, qtype);
    if use_cache {
        if let Some(ips) = cache_get(&key) {
            return ips;
        }
    }
    let host = host.to_string();
    let ips = tokio::task::spawn_blocking(move || -> Vec<IpAddr> {
        match std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 443u16)) {
            Ok(addrs) => addrs
                .map(|a| a.ip())
                .filter(|ip| family_matches(*ip, qtype))
                .collect(),
            Err(e) => {
                log::warn!("System resolve failed for {}: {}", host, e);
                Vec::new()
            }
        }
    })
    .await
    .unwrap_or_default();
    cache_put(key, &ips, Duration::ZERO, false);
    ips
}

/// An A query only yields IPv4 addresses and an AAAA query only IPv6 ones, so
/// filtering by family keeps every cache entry single-family.
fn family_matches(ip: IpAddr, qtype: QType) -> bool {
    match qtype {
        QType::A => matches!(ip, IpAddr::V4(_)),
        QType::Aaaa => matches!(ip, IpAddr::V6(_)),
    }
}

/// Minimal DNS query over UDP.
/// Source port used by our own DNS queries. The WinDivert interceptor filter
/// excludes this port (`udp.SrcPort != 53453`), so our own lookups bypass the
/// hook even for intercepted domains (UDP would otherwise be answered with
/// 127.0.0.1 and the proxy would connect to itself). Mirrors how the original
/// analysis service talks to its DNS servers directly.
pub const OURS_DNS_SRC_PORT: u16 = 53453;

/// A fresh random value from the OS-randomized `RandomState`, advanced through
/// a xorshift so callers get cheap, non-repeating entropy.
fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut seed = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
        | 1;
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    seed
}

/// `QueryId.NewId`: every query and every retry draws a fresh random 16-bit id
/// (`1..=65535`; zero is never used).
fn next_query_id() -> u16 {
    (random_u64() % 0xFFFF + 1) as u16
}

/// `DnsQueryOptions.Timeout` / `Retries` defaults of the original's
/// `LookupClient`: a 5-second operation per try and two retries (three tries)
/// per name server, only for transient failures.
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_QUERY_RETRIES: u32 = 2;
/// `GetIsIpv6SupportAsync` builds its own client with `Retries = 1` and
/// `Timeout = 1s`.
const IPV6_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const IPV6_PROBE_RETRIES: u32 = 1;

/// Why one attempt failed, mirroring `LookupClient`'s error handling: timeouts
/// and socket errors retry the same server, `ServerFailure` and `FormatError`
/// responses do too, any other RCODE moves to the next server. `Truncated`
/// asks the caller to repeat the whole server list over TCP; `Abort` ends the
/// query without trying another server (the original's thrown
/// `Unexpected truncated result from TCP response`).
enum DnsAttemptError {
    Transient(String),
    Response(u16),
    Truncated,
    Abort(String),
    Fatal(String),
}

/// A failed query: TC switches transports; `Aborted` stops the whole query
/// (and its remaining legs); `Rcode` is an error response the original returns
/// instead of throwing; the rest just moves on.
#[derive(Debug)]
enum DnsQueryError {
    Truncated,
    Aborted,
    Rcode(u16),
    Failed(String),
}

/// One parsed response: the addresses of the asked family, the TTL
/// `ResponseCache` would keep the response for, and whether the answer section
/// carried a CNAME (to DnsClient an A/AAAA response with one is answered even
/// without addresses).
struct ParsedAnswer {
    ips: Vec<IpAddr>,
    min_ttl: u32,
    cname: bool,
    /// `ProcessResponseMessage`: the answer section answers the question when a
    /// record is owned by the question name, or when any CNAME appears there.
    /// An answer section that only carries other owners is not served.
    answered: bool,
}

fn dns_query_udp_with(
    host: &str,
    server: IpAddr,
    qtype: QType,
    timeout: Duration,
    retries: u32,
) -> Result<ParsedAnswer, DnsQueryError> {
    with_retries(host, server, timeout, retries, |timeout| {
        dns_query_udp_once(host, server, qtype, timeout)
    })
}

fn dns_query_tcp_with(
    host: &str,
    server: IpAddr,
    qtype: QType,
    timeout: Duration,
    retries: u32,
) -> Result<ParsedAnswer, DnsQueryError> {
    with_retries(host, server, timeout, retries, |timeout| {
        dns_query_tcp_once(host, server, qtype, timeout)
    })
}

/// `ResolveQueryAsync`'s per-server loop: `Retries + 1` tries for transient
/// failures and `ServerFailure`/`FormatError` responses; anything else gives up
/// on this server and `plain_lookup` asks the next one.
fn with_retries(
    host: &str,
    server: IpAddr,
    timeout: Duration,
    retries: u32,
    mut attempt: impl FnMut(Duration) -> Result<ParsedAnswer, DnsAttemptError>,
) -> Result<ParsedAnswer, DnsQueryError> {
    let mut last_err = String::new();
    let mut last_error: Option<DnsQueryError> = None;
    for try_index in 0..=retries {
        match attempt(timeout) {
            Ok(answer) => return Ok(answer),
            Err(DnsAttemptError::Truncated) => return Err(DnsQueryError::Truncated),
            Err(DnsAttemptError::Abort(e)) => {
                log::warn!("[dns] {host} via {server} aborted: {e}");
                return Err(DnsQueryError::Aborted);
            }
            Err(DnsAttemptError::Fatal(e)) => return Err(DnsQueryError::Failed(e)),
            Err(DnsAttemptError::Response(code)) if !retry_same_server(code) => {
                // `HandleDnsResponseException` returns the error response; only
                // socket/timeout errors throw.
                return Err(DnsQueryError::Rcode(code));
            }
            Err(DnsAttemptError::Response(code)) => {
                last_err = format!("dns rcode {code}");
                last_error = Some(DnsQueryError::Rcode(code));
            }
            Err(DnsAttemptError::Transient(e)) => {
                last_err = e.clone();
                last_error = Some(DnsQueryError::Failed(e));
            }
        }
        if try_index < retries {
            log::debug!(
                "[dns] {host} via {server} failed ({last_err}); retrying {}/{}",
                try_index + 2,
                retries + 1
            );
        }
    }
    Err(last_error.unwrap_or_else(|| DnsQueryError::Failed(last_err)))
}

/// `HandleDnsResponseException`: with `ContinueOnDnsError` (the default) only
/// `ServerFailure` and `FormatError` are retried on the same server.
fn retry_same_server(rcode: u16) -> bool {
    rcode == 1 || rcode == 2
}

/// `DnsMessageHandler.IsTransientException`: timeouts and these socket errors
/// retry the same server; any other I/O error moves on to the next one.
fn io_attempt_error(e: std::io::Error) -> DnsAttemptError {
    let transient = matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
    );
    if transient {
        DnsAttemptError::Transient(e.to_string())
    } else {
        DnsAttemptError::Fatal(e.to_string())
    }
}

/// The shared UDP socket outbound DNS queries leave from. `SO_REUSEADDR` would
/// have to be set before `bind` to let sockets share the port (std cannot), so
/// the queries are serialized through one socket instead. A busy port fails the
/// query rather than falling back to an ephemeral one, because the WinDivert
/// exemption keys on the port number alone.
fn shared_dns_socket(
    ipv4: bool,
    timeout: Duration,
) -> Result<std::sync::MutexGuard<'static, Option<std::net::UdpSocket>>, DnsAttemptError> {
    static V4: std::sync::Mutex<Option<std::net::UdpSocket>> = std::sync::Mutex::new(None);
    static V6: std::sync::Mutex<Option<std::net::UdpSocket>> = std::sync::Mutex::new(None);
    let cell = if ipv4 { &V4 } else { &V6 };
    let mut guard = cell.lock().unwrap_or_else(|poison| poison.into_inner());
    if guard.is_none() {
        // One socket per family: an IPv4 socket cannot reach the IPv6 probe
        // server, and binding `[::]` would break IPv4 servers instead (Windows
        // keeps IPV6_V6ONLY on by default).
        let bind_addr = if ipv4 { "0.0.0.0" } else { "::" };
        let sock = std::net::UdpSocket::bind((bind_addr, OURS_DNS_SRC_PORT)).map_err(|e| {
            DnsAttemptError::Fatal(format!(
                "bind DNS source port {OURS_DNS_SRC_PORT} failed: {e}"
            ))
        })?;
        *guard = Some(sock);
    }
    guard
        .as_ref()
        .expect("initialised above")
        .set_read_timeout(Some(timeout))
        .map_err(|e| DnsAttemptError::Fatal(e.to_string()))?;
    Ok(guard)
}

fn dns_query_udp_once(
    host: &str,
    server: IpAddr,
    qtype: QType,
    timeout: Duration,
) -> Result<ParsedAnswer, DnsAttemptError> {
    // One long-lived socket per family, bound to `OURS_DNS_SRC_PORT`: the
    // WinDivert filter exempts exactly that source port, so a socket on any
    // other port would have its own queries intercepted and answered with
    // 127.0.0.1. Queries are serialized through the socket (they are
    // millisecond-scale) and responses are matched by XID below.
    let sock_guard = shared_dns_socket(server.is_ipv4(), timeout)?;
    let sock = sock_guard.as_ref().expect("initialised above");
    // The socket outlives individual queries; drop datagrams left over from a
    // timed-out query so "the first datagram is the response" still holds.
    let _ = sock.set_nonblocking(true);
    let mut stale = [0u8; 512];
    while sock.recv_from(&mut stale).is_ok() {}
    let _ = sock.set_nonblocking(false);

    let mut buf = [0u8; 4096];
    let id = next_query_id();
    let packet =
        build_a_query_with_id(host, id, qtype, true, &mut buf).map_err(DnsAttemptError::Fatal)?;
    let target = std::net::SocketAddr::new(server, 53);
    sock.send_to(&packet, target).map_err(io_attempt_error)?;
    let (n, _) = sock.recv_from(&mut buf).map_err(io_attempt_error)?;
    // `HandleDnsResponeParseException`: a malformed datagram that fits in 512
    // bytes is treated as a truncation and retried over TCP.
    if n < 12 {
        return Err(DnsAttemptError::Truncated);
    }
    // `ProcessResponseMessage` checks the TC flag before the XID and RCODE: a
    // truncated answer switches the whole list to TCP, whatever its ID.
    if buf[2] & 0x02 != 0 {
        return Err(DnsAttemptError::Truncated);
    }
    // `ValidateResponse` follows: the first datagram is the response, and a
    // different XID throws so the query is retried.
    let id_bytes = id.to_be_bytes();
    if buf[0] != id_bytes[0] || buf[1] != id_bytes[1] {
        return Err(DnsAttemptError::Transient("dns xid mismatch".into()));
    }
    let rcode = u16::from(buf[3] & 0x0F);
    if rcode != 0 {
        return Err(DnsAttemptError::Response(rcode));
    }
    match parse_a_response(&buf[..n], qtype) {
        Ok(answer) => Ok(answer),
        Err(e) => {
            // `HandleDnsResponeParseException`: a malformed UDP response is
            // retried over TCP - the truncated/fragmented shapes this parser
            // rejects are exactly that exception's case.
            log::debug!("[dns] UDP response parse failed: {e}");
            Err(DnsAttemptError::Truncated)
        }
    }
}

fn dns_query_tcp_once(
    host: &str,
    server: IpAddr,
    qtype: QType,
    timeout: Duration,
) -> Result<ParsedAnswer, DnsAttemptError> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let mut buf = [0u8; 512];
    let id = next_query_id();
    let query =
        build_a_query_with_id(host, id, qtype, true, &mut buf).map_err(DnsAttemptError::Fatal)?;
    let mut packet = Vec::with_capacity(query.len() + 2);
    packet.extend_from_slice(&(query.len() as u16).to_be_bytes());
    packet.extend_from_slice(query);
    let addr = std::net::SocketAddr::new(server, 53);
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(io_attempt_error)?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    sock.write_all(&packet).map_err(io_attempt_error)?;
    let mut len_bytes = [0u8; 2];
    sock.read_exact(&mut len_bytes).map_err(io_attempt_error)?;
    let len = usize::from(u16::from_be_bytes(len_bytes));
    if len < 12 {
        return Err(DnsAttemptError::Fatal("short tcp response".into()));
    }
    let mut response = vec![0u8; len];
    sock.read_exact(&mut response).map_err(io_attempt_error)?;
    let id_bytes = id.to_be_bytes();
    if response[0] != id_bytes[0] || response[1] != id_bytes[1] {
        return Err(DnsAttemptError::Transient("dns xid mismatch".into()));
    }
    if response[2] & 0x02 != 0 {
        return Err(DnsAttemptError::Abort("truncated tcp response".into()));
    }
    let rcode = u16::from(response[3] & 0x0F);
    if rcode != 0 {
        return Err(DnsAttemptError::Response(rcode));
    }
    parse_a_response(&response, qtype).map_err(DnsAttemptError::Fatal)
}

/// Build a DNS query packet for the requested record type. `with_edns` adds
/// the DnsClient-style OPT record (the original's DoH client sends none).
fn build_a_query_with_id<'a>(
    host: &str,
    id: u16,
    qtype: QType,
    with_edns: bool,
    buf: &'a mut [u8],
) -> Result<&'a [u8], String> {
    let mut w = 0usize;
    buf[w] = (id >> 8) as u8;
    w += 1;
    buf[w] = (id & 0xff) as u8;
    w += 1;
    buf[w] = 0x01;
    w += 1; // RD
    buf[w] = 0x00;
    w += 1;
    buf[w] = 0x00;
    w += 1;
    buf[w] = 0x01;
    w += 1; // QDCOUNT=1
    buf[w] = 0x00;
    w += 1;
    buf[w] = 0x00;
    w += 1; // ANCOUNT
    buf[w] = 0x00;
    w += 1;
    buf[w] = 0x00;
    w += 1; // NSCOUNT
    buf[w] = 0x00;
    w += 1;
    buf[w] = if with_edns { 0x01 } else { 0x00 };
    w += 1; // ARCOUNT (1 when EDNS0 is used)
            // A trailing dot is the standard FQDN spelling: `split('.')` would turn it
            // into an extra empty label, whose zero byte duplicates the terminator and
            // shifts QTYPE/QCLASS, so the answer no longer parses. .NET's `DnsQuery`
            // encodes `host.` exactly like `host`.
    let host = host.strip_suffix('.').unwrap_or(host);
    for label in host.split('.') {
        if w >= buf.len() {
            return Err("packet too large".into());
        }
        buf[w] = label.len() as u8;
        w += 1;
        for b in label.bytes() {
            if w >= buf.len() {
                return Err("packet too large".into());
            }
            buf[w] = b;
            w += 1;
        }
    }
    if w >= buf.len() {
        return Err("packet too large".into());
    }
    buf[w] = 0x00;
    w += 1;
    let ty = qtype.code().to_be_bytes();
    buf[w] = ty[0];
    w += 1;
    buf[w] = ty[1];
    w += 1; // QTYPE
    buf[w] = 0x00;
    w += 1;
    buf[w] = 0x01;
    w += 1; // QCLASS=IN

    if with_edns {
        // EDNS0 OPT: the original's DnsClient requests advertise a 4096-byte
        // UDP payload and leave DO unset (root NAME, TYPE=41, CLASS=4096,
        // TTL=0, no RDATA).
        if w + 11 > buf.len() {
            return Err("packet too large".into());
        }
        buf[w] = 0x00;
        w += 1; // NAME root
        buf[w] = 0x00;
        w += 1;
        buf[w] = 0x29;
        w += 1; // TYPE=OPT
        buf[w] = 0x10;
        w += 1;
        buf[w] = 0x00;
        w += 1; // CLASS=4096
        for _ in 0..4 {
            buf[w] = 0x00;
            w += 1; // TTL=0
        }
        buf[w] = 0x00;
        w += 1;
        buf[w] = 0x00;
        w += 1; // RDLENGTH=0
    }
    Ok(&buf[..w])
}

/// Resolve via DNS-over-TCP (port 53). TCP is NOT matched by the WinDivert
/// `udp.DstPort == 53` interceptor, so this works even for intercepted domains
/// (the UDP path would be answered with 127.0.0.1 and loop back to ourselves).
/// Mirrors DnsClient's TCP-mode support used by the original DnsAnalysisService.
pub async fn resolve_tcp(host: &str, server: IpAddr) -> Vec<IpAddr> {
    let host = host.to_string();
    tokio::task::spawn_blocking(move || {
        dns_query_tcp_with(&host, server, QType::A, Duration::from_secs(3), 0)
            .map(|answer| answer.ips)
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

/// Parse the answers of `qtype`, the TTL `ResponseCache.Add` would keep the
/// response for (the smallest TTL of every non-OPT record in all three
/// sections), and whether the answer section carried a CNAME. Addresses still
/// come only from the answer section and only from the queried family, so no
/// address leaks across families.
///
/// A declared section or RDATA that runs past the datagram is an error
/// (`HandleDnsResponeParseException`), not a partial answer.
fn parse_a_response(buf: &[u8], qtype: QType) -> Result<ParsedAnswer, String> {
    parse_response(buf, Some(qtype), false)
}

/// `DohAnalysisDomainIpAsync` keeps **every** `DnsIpAddressResource` in the
/// answer section - A and AAAA alike - regardless of the query type, while the
/// plain leg filters by the type it asked for.
fn parse_doh_response(buf: &[u8]) -> Result<ParsedAnswer, String> {
    parse_response(buf, None, false)
}

/// `DnsQueryUdpResponse` (the speed probe) runs its record parser over the
/// answer, authority **and** additional sections and keeps every A/AAAA it
/// meets, whatever the queried type. Its own parser desyncs on unsupported
/// record types in non-answer sections; that quirk is not reproduced.
fn parse_probe_response(buf: &[u8]) -> Result<ParsedAnswer, String> {
    parse_response(buf, None, true)
}

/// Decode one (possibly compressed) name to lowercase dotted ASCII. The
/// returned index is where the name at `start` ends (two bytes for a pointer).
fn read_name_canonical(buf: &[u8], start: usize) -> Result<(Vec<u8>, usize), String> {
    let mut i = start;
    let mut end = None;
    let mut jumps = 0;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let Some(&first) = buf.get(i) else {
            return Err("truncated name".into());
        };
        if first == 0 {
            return Ok((out, end.unwrap_or(i + 1)));
        }
        if first & 0xC0 == 0xC0 {
            let Some(&low) = buf.get(i + 1) else {
                return Err("truncated name".into());
            };
            if end.is_none() {
                end = Some(i + 2);
            }
            jumps += 1;
            if jumps > 8 {
                return Err("compression loop".into());
            }
            i = ((usize::from(first & 0x3F)) << 8) | usize::from(low);
            continue;
        }
        let len = usize::from(first);
        if len > 63 || i + 1 + len > buf.len() {
            return Err("truncated name".into());
        }
        if !out.is_empty() {
            out.push(b'.');
        }
        for &byte in &buf[i + 1..i + 1 + len] {
            out.push(byte.to_ascii_lowercase());
        }
        i += 1 + len;
    }
}

fn parse_response(
    buf: &[u8],
    only: Option<QType>,
    all_sections: bool,
) -> Result<ParsedAnswer, String> {
    if buf.len() < 12 {
        return Err("short packet".into());
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let nscount = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let arcount = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let mut i = 12usize;
    let mut question_name: Vec<u8> = Vec::new();
    while i < buf.len() && buf[i] != 0 {
        let len = usize::from(buf[i]);
        if len > 63 || i + 1 + len > buf.len() {
            return Err("truncated question".into());
        }
        if !question_name.is_empty() {
            question_name.push(b'.');
        }
        for &byte in &buf[i + 1..i + 1 + len] {
            question_name.push(byte.to_ascii_lowercase());
        }
        i += 1 + len;
    }
    if i + 5 > buf.len() {
        return Err("truncated question".into());
    }
    i += 5;
    let mut owner_answered = false;
    let want_a = only.is_none() || only == Some(QType::A);
    let want_aaaa = only.is_none() || only == Some(QType::Aaaa);
    let mut out = Vec::new();
    let mut min_ttl = u32::MAX;
    let mut cname = false;
    for section in 0..(ancount + nscount + arcount) {
        let in_answers = section < ancount;
        if i >= buf.len() {
            return Err("truncated record".into());
        }
        let (owner, next) = read_name_canonical(buf, i)?;
        i = next;
        if i + 10 > buf.len() {
            return Err("truncated record".into());
        }
        let rtype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        // NAME(已跳过) TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) -> TTL 在 i+4..i+8。
        let ttl = u32::from_be_bytes([buf[i + 4], buf[i + 5], buf[i + 6], buf[i + 7]]);
        let rdlen = u16::from_be_bytes([buf[i + 8], buf[i + 9]]) as usize;
        i += 10;
        if i + rdlen > buf.len() {
            return Err("truncated rdata".into());
        }
        // OPT 记录（TYPE 41）的 TTL 字段不是寿命，`ResponseCache` 不计入。
        if rtype != 41 {
            min_ttl = min_ttl.min(ttl);
        }
        if in_answers && rtype == 5 {
            cname = true;
        }
        if in_answers && owner == question_name {
            owner_answered = true;
        }
        if in_answers || all_sections {
            if want_a && rtype == 1 && rdlen == 4 && i + 4 <= buf.len() {
                out.push(IpAddr::from([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]));
            } else if want_aaaa && rtype == 28 && rdlen == 16 && i + 16 <= buf.len() {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[i..i + 16]);
                out.push(IpAddr::from(octets));
            }
        }
        i += rdlen;
    }
    // 没有记录时 min_ttl 仍是 MAX，用 0 表示"响应未给出 TTL"。
    Ok(ParsedAnswer {
        ips: out,
        min_ttl: if min_ttl == u32::MAX { 0 } else { min_ttl },
        cname,
        answered: owner_answered || cname,
    })
}

/// `DnsHttpClient` posts to `HttpClient.BaseAddress` with the request path
/// replaced by `DnsHttpClientOptions.Path` (`/dns-query`): the configured
/// endpoint only contributes scheme, host and port. `new Uri` lowercases the
/// scheme and host and drops the scheme's default port, so the request line and
/// `Host` header carry the normalized forms.
fn doh_query_url(doh_address: &str) -> String {
    let (scheme, rest) = doh_address
        .split_once("://")
        .unwrap_or(("https", doh_address));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let scheme = scheme.to_ascii_lowercase();
    let authority = normalize_authority(&scheme, authority);
    format!("{scheme}://{authority}/dns-query")
}

/// The authority after `System.Uri` canonicalization: host lowercased and the
/// scheme's default port (`80`/`443`) removed. A bracketed IPv6 literal keeps
/// its brackets; an unbracketed IPv6 address is a host, not host:port.
fn normalize_authority(scheme: &str, authority: &str) -> String {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((address, after)) => match after.strip_prefix(':') {
                Some(port) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                    (format!("[{address}]"), Some(port))
                }
                _ => (authority.to_string(), None),
            },
            None => (authority.to_string(), None),
        }
    } else if authority.matches(':').count() == 1 {
        match authority.split_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (host.to_string(), Some(port))
            }
            _ => (authority.to_string(), None),
        }
    } else {
        (authority.to_string(), None)
    };
    let host = host.to_ascii_lowercase();
    match (scheme, port) {
        ("https", Some("443")) | ("http", Some("80")) => host,
        (_, Some(port)) => format!("{host}:{port}"),
        (_, None) => host,
    }
}

/// `new Uri(...).ToString()` for the shapes a DoH endpoint takes: scheme and
/// host lowercased, the scheme's default port removed, and an empty path (or a
/// bare query/fragment) written with the leading "/". Path, query and fragment
/// keep their spelling; percent-encoding and dot segments are not rewritten.
fn canonical_doh_endpoint(doh_address: &str) -> String {
    let Some((scheme, rest)) = doh_address.split_once("://") else {
        return doh_address.to_string();
    };
    let scheme = scheme.to_ascii_lowercase();
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path_start = rest.find('/').unwrap_or(end);
    let split = path_start.min(end);
    let authority = normalize_authority(&scheme, &rest[..split]);
    let tail = &rest[split..];
    let tail = if tail.starts_with(['?', '#']) {
        format!("/{tail}")
    } else if tail.is_empty() {
        "/".to_string()
    } else {
        tail.to_string()
    };
    format!("{scheme}://{authority}{tail}")
}

/// `TestDNSOverHttpsAsync`: a JSON query with a 3s timeout. The elapsed time is
/// taken right after the body has been read (`GetAsync(ResponseContentRead)`,
/// before the JSON parse), like the original's stopwatch; a failed or
/// address-less probe is `None` (`GetValidDNSAsync` treats it as invalid).
pub async fn doh_latency(host: &str, doh_address: &str) -> Option<u128> {
    let start = Instant::now();
    let text = doh_probe_text(host, doh_address).await.ok()?;
    let elapsed = start.elapsed().as_millis();
    doh_json_answered(&text).then_some(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe lists are the original's, in its order: `ProxyDNSs.Skip(1)` for
    /// the plain branch (the "System Default" entry is a setting, not a server to
    /// probe) and the ten `DohAddress` entries for the DoH branch.
    #[test]
    fn the_fastest_dns_probe_lists_match_the_original() {
        let servers = dns_servers();
        assert_eq!(servers[0], "System Default");
        assert_eq!(
            &servers[1..],
            &[
                "114.114.114.114",
                "223.5.5.5",
                "119.29.29.29",
                "180.76.76.76",
                "8.8.8.8",
                "1.1.1.1",
            ][..]
        );
        let doh = doh_addresses();
        assert_eq!(doh.len(), 10);
        assert_eq!(doh[0], "https://1.12.12.12/resolve");
        assert_eq!(doh[9], "https://101.6.6.6:8443/resolve");
    }

    /// A candidate that cannot be probed is an invalid result rather than an error:
    /// `GetValidDNSAsync` catches everything and reports a delay of `0`.
    #[tokio::test]
    async fn an_unprobeable_candidate_is_simply_invalid() {
        assert_eq!(probe_candidate("System Default", false).await, None);
    }

    /// `IPAddress.IsIPv6SiteLocal` is `fec0::/10` only; link-local
    /// `fe80::/10` and global addresses remain usable name servers.
    #[test]
    fn only_the_deprecated_site_local_range_is_filtered() {
        for site_local in ["fec0::1", "fed0::1", "feff::1"] {
            assert!(
                is_ipv6_site_local(&site_local.parse().unwrap()),
                "{site_local}"
            );
        }
        for usable in ["fe80::1", "2400:3200::1", "1.1.1.1", "::1"] {
            assert!(!is_ipv6_site_local(&usable.parse().unwrap()), "{usable}");
        }
    }

    /// The interface discovery runs on this machine: every entry is unique and
    /// outside the deprecated site-local range (the IP Helper path and the
    /// registry fallback both feed the same filters).
    #[test]
    fn the_system_dns_servers_are_deduplicated_and_filtered() {
        let servers = system_dns_servers();
        let mut seen: Vec<IpAddr> = Vec::new();
        for ip in servers {
            assert!(!is_ipv6_site_local(&ip), "{ip}");
            assert!(!seen.contains(&ip), "duplicate {ip}");
            seen.push(ip);
        }
    }

    /// Whatever the network does, the check answers: either the first candidate that
    /// produced an address, or nothing at all - and then the caller keeps the
    /// configured server, exactly like the original's `return null`.
    #[tokio::test]
    async fn the_fastest_dns_check_always_answers() {
        let winner = tokio::time::timeout(std::time::Duration::from_secs(20), fastest_dns(false))
            .await
            .expect("the probe set must answer within its own bounds");
        if let Some(winner) = winner {
            assert!(
                dns_servers()[1..].contains(&winner.as_str()),
                "unexpected winner {winner}"
            );
        }
    }

    /// 手工拼一个 DNS 响应：问题区 + 指针压缩的回答（NAME 用 `0xC0 0x0C` 指回问题区）。
    /// 每条记录给出 (`TTL`, `TYPE`, `RDATA`)，RDLENGTH 取 RDATA 长度，因此 A/AAAA
    /// 之外的记录类型也能拼出来。
    fn response_with(records: &[(u32, u16, &[u8])]) -> Vec<u8> {
        response_sections(records, &[], &[])
    }

    fn response_sections(
        answers: &[(u32, u16, &[u8])],
        authorities: &[(u32, u16, &[u8])],
        additionals: &[(u32, u16, &[u8])],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x12, 0x34]); // ID
        b.extend_from_slice(&[0x81, 0x80]); // 标准响应
        b.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        b.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        b.extend_from_slice(&(authorities.len() as u16).to_be_bytes()); // NSCOUNT
        b.extend_from_slice(&(additionals.len() as u16).to_be_bytes()); // ARCOUNT
        for label in ["www", "example", "com"] {
            b.push(label.len() as u8);
            b.extend_from_slice(label.as_bytes());
        }
        b.push(0);
        b.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        for (ttl, rtype, rdata) in answers.iter().chain(authorities).chain(additionals) {
            b.extend_from_slice(&[0xC0, 0x0C]); // NAME 指针
            b.extend_from_slice(&rtype.to_be_bytes()); // TYPE
            b.extend_from_slice(&[0x00, 0x01]); // CLASS=IN
            b.extend_from_slice(&ttl.to_be_bytes());
            b.extend_from_slice(&(rdata.len() as u16).to_be_bytes()); // RDLENGTH
            b.extend_from_slice(rdata);
        }
        b
    }

    /// `ProcessResponseMessage`: an answer section must answer the question.
    /// A record owned by another name is a miss (the next server is asked),
    /// while any CNAME in the answer section counts as answered.
    #[test]
    fn an_answer_for_another_owner_is_not_served() {
        let mut buf = response_with(&[(300, 1, &[1, 2, 3, 4])]);
        // header(12) + question name www.example.com(17) + qtype/qclass(4)
        let answer_at = 33;
        assert_eq!(&buf[answer_at..answer_at + 2], &[0xC0, 0x0C]);
        let other = [1u8, b'b', 4, b't', b'e', b's', b't', 0];
        buf.splice(answer_at..answer_at + 2, other.iter().copied());
        let parsed = parse_a_response(&buf, QType::A).unwrap();
        assert!(!parsed.answered);
        assert_eq!(parsed.ips, vec![IpAddr::from([1, 2, 3, 4])]);

        let cname = response_with(&[(30, 5, b"x")]);
        let parsed = parse_a_response(&cname, QType::A).unwrap();
        assert!(parsed.cname && parsed.answered);
    }

    #[test]
    fn parse_a_response_reports_the_lowest_ttl() {
        let buf = response_with(&[(300, 1, &[1, 2, 3, 4]), (60, 1, &[5, 6, 7, 8])]);
        let answer = parse_a_response(&buf, QType::A).unwrap();
        assert_eq!(
            answer.ips,
            vec![IpAddr::from([1, 2, 3, 4]), IpAddr::from([5, 6, 7, 8])]
        );
        assert_eq!(answer.min_ttl, 60);
        assert!(!answer.cname);

        // 没有任何回答时不报错，TTL 用 0 表示"未给出"。
        let empty = parse_a_response(&response_with(&[]), QType::A).unwrap();
        assert!(empty.ips.is_empty());
        assert_eq!(empty.min_ttl, 0);
        assert!(!empty.cname);
    }

    #[test]
    fn a_response_yields_only_the_family_that_was_asked_for() {
        let v6 = [0x24, 0x00, 0x32, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        // 每个查询收到的响应只含本族的记录，地址不得跨族混入。
        let a = parse_a_response(&response_with(&[(300, 1, &[1, 2, 3, 4])]), QType::A).unwrap();
        assert_eq!(a.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        assert_eq!(a.min_ttl, 300);
        let aaaa = parse_a_response(&response_with(&[(60, 28, &v6)]), QType::Aaaa).unwrap();
        assert_eq!(aaaa.ips, vec!["2400:3200::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(aaaa.min_ttl, 60);
        // CNAME 不产出地址，但 `ResponseCache.Add` 会把它计入最小 TTL，并把
        // 这个带 CNAME 的 A 应答视为已回答（不再询问下一台服务器）。
        let chain = parse_a_response(
            &response_with(&[(10, 5, b"target.example.com"), (300, 1, &[1, 2, 3, 4])]),
            QType::A,
        )
        .unwrap();
        assert_eq!(chain.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        assert_eq!(chain.min_ttl, 10);
        assert!(chain.cname);
        // 只有 CNAME 的 A 应答同样是"已回答"，只是没有地址；这种响应会被
        // DnsClient 按 CNAME 的 TTL 缓存。
        let cname_only =
            parse_a_response(&response_with(&[(10, 5, b"target.example.com")]), QType::A).unwrap();
        assert!(cname_only.ips.is_empty());
        assert_eq!(cname_only.min_ttl, 10);
        assert!(cname_only.cname);
    }

    /// `DohAnalysisDomainIpAsync` keeps every `DnsIpAddressResource` in the
    /// answer section whatever the query type; only the plain leg filters by
    /// the type it asked for.
    #[test]
    fn the_doh_parser_keeps_both_families_in_the_answers() {
        let v6 = [0x24, 0x00, 0x32, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let buf = response_with(&[(300, 1, &[1, 2, 3, 4]), (60, 28, &v6)]);
        let doh = parse_doh_response(&buf).unwrap();
        assert_eq!(
            doh.ips,
            vec![
                IpAddr::from([1, 2, 3, 4]),
                "2400:3200::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert_eq!(doh.min_ttl, 60);
        let a = parse_a_response(&buf, QType::A).unwrap();
        assert_eq!(a.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        let aaaa = parse_a_response(&buf, QType::Aaaa).unwrap();
        assert_eq!(aaaa.ips, vec!["2400:3200::1".parse::<IpAddr>().unwrap()]);
    }

    /// The speed probe parses all three record sections (`DnsQueryUdpResponse`
    /// runs `ParseRecords` over answers, authority and additional), so an
    /// address in the additional section still counts as an answer.
    #[test]
    fn the_probe_parser_collects_additional_addresses() {
        let name: &[u8] = b"\x04test\x00";
        let mut buf = Vec::new();
        // ID, QR|RD|RA, AN=0, NS=0, AR=1
        buf.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 1]);
        buf.extend_from_slice(name);
        buf.extend_from_slice(&[0, 1, 0, 1]);
        // Additional A record for the same name.
        buf.extend_from_slice(name);
        buf.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9]);
        let answer = parse_probe_response(&buf).unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([9, 9, 9, 9])]);
        // The answer-only parsers ignore the additional section.
        assert!(parse_a_response(&buf, QType::A).unwrap().ips.is_empty());
        assert!(parse_doh_response(&buf).unwrap().ips.is_empty());
    }

    #[test]
    fn the_cache_ttl_covers_every_section_but_skips_opt() {
        // `AllRecords` 是回答 + 权威 + 附加三个区段，最小 TTL 来自任一记录。
        let buf = response_sections(
            &[(300, 1, &[1, 2, 3, 4])],
            &[(30, 2, b"ns.example.com")],
            &[(20, 1, &[5, 6, 7, 8])],
        );
        let answer = parse_a_response(&buf, QType::A).unwrap();
        // 附加区的 A 记录不是回答，不产出地址，但 TTL 20 照样压短缓存。
        assert_eq!(answer.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        assert_eq!(answer.min_ttl, 20);
        assert!(!answer.cname);

        // OPT（TYPE 41）的 TTL 字段不是寿命，不得把缓存寿命压成 0。
        let opt = response_sections(&[(300, 1, &[1, 2, 3, 4])], &[], &[(0, 41, &[])]);
        assert_eq!(parse_a_response(&opt, QType::A).unwrap().min_ttl, 300);
    }

    /// A record whose RDATA runs past the datagram is a parse error, not a
    /// partial answer (`HandleDnsResponeParseException` maps this to the TCP
    /// retry on the UDP path); a truncated question is rejected too.
    #[test]
    fn a_truncated_response_is_a_parse_error() {
        let mut buf = response_with(&[(60, 1, &[1, 2, 3, 4])]);
        buf.truncate(buf.len() - 2);
        assert!(parse_a_response(&buf, QType::A).is_err());

        let mut question = response_with(&[]);
        question.truncate(13);
        assert!(parse_a_response(&question, QType::A).is_err());
    }

    /// `HandleDnsResponseException`: only SERVFAIL/FORMERR retry the same server.
    #[test]
    fn dnsclient_retries_servfail_and_formerr_on_the_same_server() {
        assert!(retry_same_server(1)); // FormatError
        assert!(retry_same_server(2)); // ServerFailure
        assert!(!retry_same_server(0)); // NoError 不是错误
        assert!(!retry_same_server(3)); // NXDOMAIN
        assert!(!retry_same_server(5)); // Refused
    }

    /// `IsTransientException`: only the listed socket errors retry on the same
    /// server.
    #[test]
    fn dnsclient_retries_only_transient_socket_errors() {
        use std::io::{Error, ErrorKind};
        assert!(matches!(
            io_attempt_error(Error::from(ErrorKind::TimedOut)),
            DnsAttemptError::Transient(_)
        ));
        assert!(matches!(
            io_attempt_error(Error::from(ErrorKind::ConnectionReset)),
            DnsAttemptError::Transient(_)
        ));
        assert!(matches!(
            io_attempt_error(Error::from(ErrorKind::ConnectionRefused)),
            DnsAttemptError::Fatal(_)
        ));
    }

    /// A TCP-truncated response aborts the query (`Unexpected truncated result
    /// from TCP response`) instead of retrying or trying the next server.
    #[test]
    fn an_aborted_attempt_stops_the_server_loop() {
        let calls = std::cell::Cell::new(0u32);
        let result = with_retries(
            "abort.test",
            "127.0.0.1".parse().unwrap(),
            Duration::from_secs(1),
            2,
            |_| {
                calls.set(calls.get() + 1);
                Err(DnsAttemptError::Abort("truncated tcp response".into()))
            },
        );
        assert!(matches!(result, Err(DnsQueryError::Aborted)));
        assert_eq!(calls.get(), 1);
    }

    /// A non-retryable RCODE is an error *response*, not a thrown failure: the
    /// original returns it (so the next family still runs), while socket and
    /// timeout failures end the enumeration on the last server.
    #[test]
    fn an_rcode_error_is_returned_not_thrown() {
        let result = with_retries(
            "rcode.test",
            "127.0.0.1".parse().unwrap(),
            Duration::from_secs(1),
            0,
            |_| Err(DnsAttemptError::Response(3)),
        );
        assert!(matches!(result, Err(DnsQueryError::Rcode(3))));
    }

    /// `QueryId.NewId` never yields zero and does not hand out a countable
    /// sequence.
    #[test]
    fn query_ids_are_fresh_random_values() {
        let ids: Vec<u16> = (0..64).map(|_| next_query_id()).collect();
        assert!(ids.iter().all(|&id| id != 0));
        assert!(ids.windows(2).any(|w| w[0] != w[1]));
    }

    /// `ShuffleNameServers` keeps the set, not the order (`UseRandomNameServer`
    /// defaults to true).
    #[test]
    fn dnsclient_walks_the_servers_in_a_fresh_random_order() {
        let servers: Vec<IpAddr> = ["119.29.29.29", "182.254.116.116", "223.5.5.5"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut shuffled = shuffled_servers(&servers);
        shuffled.sort();
        assert_eq!(shuffled, servers);
        assert_eq!(shuffled_servers(&servers[..1]), servers[..1].to_vec());
    }

    /// The packet carries the question and the EDNS0 OPT record the original's
    /// `DnsMessageHandler.GetRequestData` appends (4096-byte UDP payload, DO
    /// unset).
    #[test]
    fn a_query_packet_carries_the_requested_type() {
        let mut buf = [0u8; 256];
        let a = build_a_query_with_id("www.example.com", 1, QType::A, true, &mut buf).unwrap();
        // header(12) + labels+root(17) + QTYPE/QCLASS(4) + OPT(11).
        assert_eq!(a.len(), 33 + 11);
        assert_eq!(&a[10..12], &[0x00, 0x01]); // ARCOUNT=1 (OPT)
        assert_eq!(&a[29..31], &[0x00, 0x01]); // QTYPE=A
        assert_eq!(&a[31..33], &[0x00, 0x01]); // QCLASS=IN
        assert_eq!(
            &a[33..],
            &[0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        let mut buf = [0u8; 256];
        let aaaa =
            build_a_query_with_id("www.example.com", 1, QType::Aaaa, true, &mut buf).unwrap();
        assert_eq!(&aaaa[29..31], &[0x00, 0x1C]); // QTYPE=AAAA
                                                  // The original's DoH client (Ae.Dns) sends no OPT record.
        let mut buf = [0u8; 256];
        let bare = build_a_query_with_id("www.example.com", 1, QType::A, false, &mut buf).unwrap();
        assert_eq!(bare.len(), 33);
        assert_eq!(&bare[10..12], &[0x00, 0x00]); // ARCOUNT=0
    }

    /// `GetDohAddres`: blank or non-absolute values fall back to the built-in
    /// default; any absolute URI is used as written (the scheme itself is not
    /// restricted, but it must be a syntactically valid RFC 3986 scheme).
    #[test]
    fn an_unset_or_non_absolute_doh_address_falls_back_to_the_default() {
        assert_eq!(doh_endpoint(""), dns_const::DNSPOD_DOH2);
        assert_eq!(doh_endpoint("   "), dns_const::DNSPOD_DOH2);
        assert_eq!(doh_endpoint("doh.pub/resolve"), dns_const::DNSPOD_DOH2);
        assert_eq!(doh_endpoint("/resolve"), dns_const::DNSPOD_DOH2);
        assert_eq!(doh_endpoint("https://"), dns_const::DNSPOD_DOH2);
        assert_eq!(doh_endpoint("https:///resolve"), dns_const::DNSPOD_DOH2);
        assert_eq!(
            doh_endpoint("  https://doh.pub/resolve  "),
            "https://doh.pub/resolve"
        );
        // `new Uri` accepts any absolute URI, not just http(s), but throws on a
        // malformed scheme.
        assert_eq!(
            doh_endpoint("ftp://example/resolve"),
            "ftp://example/resolve"
        );
        assert_eq!(
            doh_endpoint("h+t-t.p://doh.pub/resolve"),
            "h+t-t.p://doh.pub/resolve"
        );
        assert_eq!(
            doh_endpoint("1https://doh.pub/resolve"),
            dns_const::DNSPOD_DOH2
        );
        assert_eq!(
            doh_endpoint("ht_tps://doh.pub/resolve"),
            dns_const::DNSPOD_DOH2
        );
    }

    #[test]
    fn cache_ttl_pins_doh_and_follows_the_record_ttl_for_plain_dns() {
        // `DnsDohAnalysisService.TTL` is a fixed window; the response TTL is
        // not consulted for its cache lifetime at all.
        let doh = CacheSource::Doh("https://doh.test/resolve".to_string());
        assert_eq!(cache_ttl(&doh, 60), CACHE_TTL_CAP);
        assert_eq!(cache_ttl(&doh, 3600), CACHE_TTL_CAP);
        assert_eq!(cache_ttl(&doh, 0), CACHE_TTL_CAP);
        // `LookupClient`'s cache honours the response's TTL; a zero TTL is not
        // kept and the system resolver's answers (no TTL) never enter it.
        let plain = CacheSource::Plain;
        assert_eq!(cache_ttl(&plain, 60), Duration::from_secs(60));
        assert_eq!(cache_ttl(&plain, 3600), Duration::from_secs(3600));
        assert_eq!(cache_ttl(&plain, 0), Duration::ZERO);
        let system = CacheSource::System;
        assert_eq!(cache_ttl(&system, 3600), Duration::ZERO);
    }

    #[test]
    fn a_fresh_answer_is_served_and_an_empty_one_is_not_stored() {
        let key: CacheKey = ("a-fresh.test".to_string(), CacheSource::Plain, QType::A);
        assert!(cache_get(&key).is_none());
        cache_put(
            key.clone(),
            &[IpAddr::from([9, 9, 9, 9])],
            Duration::from_secs(60),
            false,
        );
        assert_eq!(cache_get(&key), Some(vec![IpAddr::from([9, 9, 9, 9])]));

        // 空回答（解析失败）不进缓存，避免把一次超时变成数分钟的解析黑洞。
        let empty: CacheKey = ("a-empty.test".to_string(), CacheSource::System, QType::A);
        cache_put(empty.clone(), &[], Duration::from_secs(60), false);
        assert!(cache_get(&empty).is_none());

        // 但"CNAME-only 的 A 应答"是已回答、只是没有地址：DnsClient 会按
        // CNAME 的 TTL 缓存它，下次直接命中空结果而不再查询。
        let answered_empty: CacheKey = (
            "a-cname-only.test".to_string(),
            CacheSource::Plain,
            QType::A,
        );
        cache_put(answered_empty.clone(), &[], Duration::from_secs(60), true);
        assert_eq!(cache_get(&answered_empty), Some(Vec::new()));
    }

    #[test]
    fn an_expired_answer_and_another_source_both_miss() {
        let expired: CacheKey = (
            "expired.test".to_string(),
            CacheSource::Doh("https://doh.test/resolve".to_string()),
            QType::A,
        );
        cache_put(
            expired.clone(),
            &[IpAddr::from([1, 1, 1, 1])],
            Duration::ZERO,
            false,
        );
        assert!(cache_get(&expired).is_none());

        // 同一个 host 由不同解析器给出，互不顶替（DoH 按端点、明文按问题域分键）。
        let plain: CacheKey = ("src.test".to_string(), CacheSource::Plain, QType::A);
        cache_put(
            plain.clone(),
            &[IpAddr::from([2, 2, 2, 2])],
            Duration::from_secs(60),
            false,
        );
        let doh: CacheKey = (
            "src.test".to_string(),
            CacheSource::Doh("https://doh.test/resolve".to_string()),
            QType::A,
        );
        assert_eq!(cache_get(&plain), Some(vec![IpAddr::from([2, 2, 2, 2])]));
        assert!(cache_get(&doh).is_none());

        // 同一个 host、同一个解析器，但查询族不同也不得顶替（DoH 地址, host:类型）。
        let aaaa: CacheKey = ("src.test".to_string(), CacheSource::Plain, QType::Aaaa);
        assert!(cache_get(&aaaa).is_none());
    }

    /// `DnsHttpClient` posts to the base address with the path replaced by
    /// `DnsHttpClientOptions.Path` (`/dns-query`).
    #[test]
    fn doh_posts_to_dns_query_like_the_original_client() {
        assert_eq!(
            doh_query_url("https://doh.pub/resolve"),
            "https://doh.pub/dns-query"
        );
        assert_eq!(
            doh_query_url("https://101.6.6.6:8443/resolve"),
            "https://101.6.6.6:8443/dns-query"
        );
        assert_eq!(
            doh_query_url("https://dns.google/resolve?x=1"),
            "https://dns.google/dns-query"
        );
        // `new Uri` canonicalization: lowercase scheme/host, default port
        // removed, non-default port kept, IPv6 brackets preserved.
        assert_eq!(
            doh_query_url("HTTPS://DOH.PUB:443/resolve"),
            "https://doh.pub/dns-query"
        );
        assert_eq!(
            doh_query_url("http://Doh.Pub:80/x"),
            "http://doh.pub/dns-query"
        );
        assert_eq!(
            doh_query_url("HTTPS://Doh.Pub:8443/x"),
            "https://doh.pub:8443/dns-query"
        );
        assert_eq!(
            doh_query_url("https://[2400:3200::1]:443/resolve"),
            "https://[2400:3200::1]/dns-query"
        );
    }

    /// The JSON probe keeps the configured path/query but canonicalizes the
    /// scheme, host and default port the way `Uri` does.
    #[test]
    fn the_json_probe_url_keeps_the_path_and_normalizes_the_origin() {
        assert_eq!(
            doh_probe_url("a.test", "HTTPS://DOH.PUB:443/resolve"),
            "https://doh.pub/resolve?name=a.test&type=A"
        );
        assert_eq!(
            doh_probe_url("a.test", "https://doh.pub:8443/x"),
            "https://doh.pub:8443/x?name=a.test&type=A"
        );
        assert_eq!(
            doh_probe_url("a.test", "doh.pub/resolve"),
            "doh.pub/resolve?name=a.test&type=A"
        );
    }

    /// `new Uri(...).ToString()`: lowercase scheme/host, default port removed,
    /// empty path written as "/", path/query/fragment kept verbatim.
    #[test]
    fn the_endpoint_key_uses_the_canonical_uri_form() {
        assert_eq!(
            canonical_doh_endpoint("HTTPS://DOH.PUB:443"),
            "https://doh.pub/"
        );
        assert_eq!(
            canonical_doh_endpoint("https://Doh.Pub:8443/x?y=1#z"),
            "https://doh.pub:8443/x?y=1#z"
        );
        assert_eq!(
            canonical_doh_endpoint("https://doh.pub?y=1"),
            "https://doh.pub/?y=1"
        );
        assert_eq!(canonical_doh_endpoint("doh.pub/resolve"), "doh.pub/resolve");
    }

    /// 测速探针走 JSON API：`DnsQueryJsonResponse.GetAddresses` 收下答案区
    /// 所有 A/AAAA（不按所查询类型过滤），也不看 `Status`；任何反序列化失败
    /// 都会让整个探针无效。
    #[test]
    fn the_json_probe_takes_every_address_family() {
        assert!(doh_json_answered(
            r#"{"Status":0,"Answer":[
                {"name":"a.test","type":1,"TTL":300,"data":"1.2.3.4"},
                {"name":"a.test","type":28,"TTL":10,"data":"::1"}]}"#
        ));
        assert!(!doh_json_answered(r#"{"Status":2}"#));
        // CNAME-only (or any non-A/AAAA type) leaves no address slot.
        assert!(!doh_json_answered(
            r#"{"Status":0,"Answer":[{"name":"a.test","type":5,"TTL":60,"data":"b.test."}]}"#
        ));
        // Any A/AAAA slot counts, even when the address degrades to null.
        assert!(doh_json_answered(
            r#"{"Status":0,"Answer":[{"name":"a.test","type":1,"TTL":300,"data":""}]}"#
        ));
        assert!(doh_json_answered(
            r#"{"Status":0,"Answer":[{"name":"a.test","type":28,"TTL":1,"data":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]}]}"#
        ));
        // A bad address string or a bad type fails the whole deserialization.
        assert!(!doh_json_answered(
            r#"{"Status":0,"Answer":[{"name":"a.test","type":1,"TTL":300,"data":"not-an-ip"}]}"#
        ));
        assert!(!doh_json_answered(
            r#"{"Status":0,"Answer":[{"name":"a.test","type":"A","TTL":300,"data":"1.2.3.4"}]}"#
        ));
    }

    /// 进程内日志捕获：“DoH 全失败回落明文时必须打 warn”这条要求的可验证出口。
    static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static LOGGER: CaptureLogger = CaptureLogger;

    struct CaptureLogger;

    impl log::Log for CaptureLogger {
        fn enabled(&self, _metadata: &log::Metadata) -> bool {
            true
        }

        fn log(&self, record: &log::Record) {
            if record.level() <= log::Level::Warn {
                CAPTURED.lock().unwrap().push(record.args().to_string());
            }
        }

        fn flush(&self) {}
    }

    fn install_capture() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = log::set_logger(&LOGGER);
            log::set_max_level(log::LevelFilter::Warn);
        });
    }

    /// 本地 DoH stub（RFC 8484 线格式）：读取 POST 的查询报文，按 QTYPE 选择
    /// A/AAAA 记录集，返回二进制 `application/dns-message` 响应；同时统计实际
    /// 到达的请求数，供缓存命中测试使用。每个测试用随机端口，缓存键互不干扰。
    async fn spawn_doh_wire(
        aaaa: &'static [(u32, u16, &'static [u8])],
        a: &'static [(u32, u16, &'static [u8])],
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                let mut buf = Vec::new();
                let mut head_end = None;
                let mut content_len = 0usize;
                let mut tmp = [0u8; 2048];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if head_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| {
                            w[0] == b'\r' && w[1] == b'\n' && w[2] == b'\r' && w[3] == b'\n'
                        }) {
                            head_end = Some(pos + 4);
                            content_len = String::from_utf8_lossy(&buf[..pos])
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                        }
                    }
                    if let Some(end) = head_end {
                        if buf.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let qtype = head_end
                    .and_then(|end| {
                        let body = buf.get(end..end + content_len)?;
                        (body.len() >= 4).then(|| {
                            u16::from_be_bytes([body[body.len() - 4], body[body.len() - 3]])
                        })
                    })
                    .unwrap_or(1);
                let records = if qtype == 28 { aaaa } else { a };
                let response = response_with(records);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&response).await;
                let _ = sock.flush().await;
            }
        });
        (format!("http://{addr}"), hits)
    }

    async fn doh_stub(
        aaaa: &'static [(u32, u16, &'static [u8])],
        a: &'static [(u32, u16, &'static [u8])],
    ) -> String {
        spawn_doh_wire(aaaa, a).await.0
    }

    /// Like `doh_stub`, but hands back the request counter so a test can tell a
    /// cache hit from a live query.
    async fn counted_doh_stub(
        aaaa: &'static [(u32, u16, &'static [u8])],
        a: &'static [(u32, u16, &'static [u8])],
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        spawn_doh_wire(aaaa, a).await
    }

    /// A manifest alias can be an IP literal; it resolves without any query
    /// (the DoH legs would otherwise time out before the OS lookup echoed it).
    #[tokio::test]
    async fn an_ip_literal_resolves_without_a_query() {
        let v4 = resolve_a_checked("203.0.113.7", "System Default", true, "").await;
        assert_eq!(v4.ips, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        assert!(!v4.aborted);
        let v6 = resolve_a_checked("2001:db8::1", "System Default", true, "").await;
        assert_eq!(v6.ips, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
        assert!(!v6.aborted);
    }

    /// `use_doh=true` 时 DoH 在明文之前被采用：`System Default` 一定能把
    /// `localhost` 解析成 127.0.0.1，所以返回 stub 给的 TEST-NET 地址即证明
    /// DoH 优先（旧的“明文优先”实现会返回 127.0.0.1）。
    #[tokio::test]
    async fn doh_answers_first_even_when_plain_dns_could_answer() {
        let doh = doh_stub(&[], &[(60, 1, &[203, 0, 113, 7])]).await;
        let ips = resolve_a("localhost", "System Default", true, &doh).await;
        assert_eq!(ips, vec![IpAddr::from([203, 0, 113, 7])]);
    }

    /// `DnsAnalysisServiceSwitchImpl`: `UseDoh` 开启时只走 DoH 端点链，明文
    /// 服务器列表被忽略。端点答空就是空结果，不能落到明文腿——用明文一定能
    /// 解析的 `localhost` 断言结果为空，直接证明没有回退（旧实现会回退到
    /// 127.0.0.1）。
    #[tokio::test]
    async fn every_doh_endpoint_failing_yields_an_empty_answer_with_use_doh() {
        install_capture();
        let host = "localhost";
        let doh = doh_stub(&[], &[]).await;
        let ips = resolve_a(host, "System Default", true, &doh).await;
        let logged = CAPTURED.lock().unwrap().clone();
        assert!(
            logged
                .iter()
                .any(|l| l.contains(host) && l.contains("every DoH endpoint failed")),
            "missing the every-endpoint-failed warning; captured: {logged:?}"
        );
        assert!(
            !logged
                .iter()
                .any(|l| l.contains(host) && l.contains("falling back to plain DNS")),
            "UseDoh must not fall back to plain DNS; captured: {logged:?}"
        );
        assert!(
            ips.is_empty(),
            "UseDoh must ignore the plain server list; got {ips:?}"
        );
    }

    /// “缓存只做先手、不阻断实时查询”：缓存命中时不发请求；拨号层在缓存端点
    /// 全部失败后走 `resolve_a_live`，必须真正再问一次端点（并把答案写回缓存）。
    #[tokio::test]
    async fn the_live_query_bypasses_a_fresh_doh_cache_entry() {
        let (doh, hits) = counted_doh_stub(&[], &[(60, 1, &[203, 0, 113, 9])]).await;
        let cached = resolve_doh_typed("live.test", &doh, QType::A, true).await;
        assert_eq!(cached, vec![IpAddr::from([203, 0, 113, 9])]);
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        // 缓存命中：不再触达端点。
        assert_eq!(
            resolve_doh_typed("live.test", &doh, QType::A, true).await,
            cached
        );
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        // 实时轮：绕开缓存重新查询，答案写回缓存。
        assert_eq!(
            resolve_doh_typed("live.test", &doh, QType::A, false).await,
            cached
        );
        assert_eq!(hits.load(Ordering::Relaxed), 2);
    }

    /// 原版把“AAAA 空 → A”的合并结果写在 AAAA 键下
    /// (`DohAnalysisDomainIpAsync` L189-L204)：第二次 AAAA 查询直接命中缓存，
    /// 不再触达端点。
    #[tokio::test]
    async fn an_aaaa_fallback_is_cached_under_the_aaaa_key() {
        let (doh, hits) = counted_doh_stub(&[], &[(60, 1, &[203, 0, 113, 11])]).await;
        let first = resolve_doh_typed("aaaa.test", &doh, QType::Aaaa, true).await;
        assert_eq!(first, vec![IpAddr::from([203, 0, 113, 11])]);
        // AAAA 查询与 A 回退各一次。
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        let second = resolve_doh_typed("aaaa.test", &doh, QType::Aaaa, true).await;
        assert_eq!(second, first);
        assert_eq!(hits.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn dual_stack_doh_stops_after_a_successful_aaaa_answer() {
        let (doh, hits) = counted_doh_stub(
            &[(
                60,
                28,
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
            )],
            &[],
        )
        .await;
        let host = "dual-stack-doh.test";
        let expected = vec!["2001:db8::9".parse::<IpAddr>().unwrap()];
        for (use_cache, requests) in [(true, 1), (true, 1), (false, 2)] {
            let ips = resolve_a_for_family(host, "", true, &doh, use_cache, true)
                .await
                .ips;
            assert_eq!(ips, expected);
            assert_eq!(hits.load(Ordering::Relaxed), requests);
        }
    }

    #[tokio::test]
    async fn dual_stack_doh_returns_the_a_fallback_once() {
        let (doh, hits) = counted_doh_stub(&[], &[(60, 1, &[203, 0, 113, 12])]).await;
        let host = "dual-stack-fallback.test";
        let expected = vec![IpAddr::from([203, 0, 113, 12])];
        for (use_cache, requests) in [(true, 2), (true, 2), (false, 4)] {
            let ips = resolve_a_for_family(host, "", true, &doh, use_cache, true)
                .await
                .ips;
            assert_eq!(ips, expected);
            assert_eq!(hits.load(Ordering::Relaxed), requests);
        }
        let ipv4 = resolve_a_for_family(host, "", true, &doh, false, false)
            .await
            .ips;
        assert_eq!(ipv4, expected);
        assert_eq!(hits.load(Ordering::Relaxed), 5);
    }

    /// 续查判据：DoH 端点键命中才算欠一次实时查询（空地址映射到内置默认端点）；
    /// 明文腿在首轮即穷尽（未配置时系统答案后无条件追加 DnsClient 腿，
    /// 配置时是一次 QueryAsync），任何明文形态都不再续查。
    #[tokio::test]
    async fn the_live_continuation_matches_the_original_legs() {
        let host = "precheck.test";
        let doh = "https://precheck.invalid/resolve";
        assert!(!resolve_a_from_cache(host, "", true, doh).await);
        cache_put(
            (
                host.to_string(),
                CacheSource::Doh(doh.to_string()),
                QType::A,
            ),
            &[IpAddr::from([203, 0, 113, 20])],
            CACHE_TTL_CAP,
            false,
        );
        assert!(resolve_a_from_cache(host, "", true, doh).await);
        // An unset address selects the built-in default endpoint, not this one.
        assert!(!resolve_a_from_cache(host, "", true, "").await);
        // The plain legs are exhaustive on the first pass, so no form owes a
        // continuation (the OS answers and the DnsClient answers arrive
        // together, and configured servers are a single `QueryAsync`).
        assert!(!resolve_a_from_cache("localhost", "", false, "").await);
        assert!(!resolve_a_from_cache("no-such-host-for-dns-a6f3.invalid", "", false, "").await);
        assert!(!resolve_a_from_cache(host, "1.1.1.1", false, "").await);
    }

    #[test]
    fn dns_servers_parse_as_an_ordered_list() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            parse_servers("119.29.29.29,182.254.116.116"),
            vec![ip("119.29.29.29"), ip("182.254.116.116")]
        );
        assert_eq!(
            parse_servers(" 8.8.8.8 ; 1.1.1.1 "),
            vec![ip("8.8.8.8"), ip("1.1.1.1")]
        );
        assert!(parse_servers("System Default").is_empty());
        assert!(parse_servers("").is_empty());
        assert!(parse_servers("1.1.1.1 bogus").is_empty());
        // `ReverseProxySettings.GetProxyDNS` runs `IPAddress2.TryParse`, which
        // reads the localhost literal as the loopback address.
        assert_eq!(parse_servers("localhost"), vec![ip("127.0.0.1")]);
        assert_eq!(parse_servers("LOCALHOST"), vec![ip("127.0.0.1")]);
        assert!(has_configured_servers("localhost"));
        assert!(has_configured_servers("119.29.29.29,182.254.116.116"));
        assert!(has_configured_servers("8.8.8.8"));
        assert!(!has_configured_servers("System Default"));
    }
}

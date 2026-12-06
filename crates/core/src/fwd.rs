//! Forward proxy (System / PAC mode), mirroring the original forward-proxy
//! behavior: CONNECT tunneling to the (accelerated-resolved) upstream,
//! absolute-URI HTTP forwarding, and the PAC file answered for every request
//! whose target is not an absolute URI.

use crate::dns;
use crate::http1;
use crate::model::ExternalProxyType;
use crate::settings::ProxySettings;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Shared runtime state for the forward proxy.
#[derive(Clone)]
pub struct FwdRuntime {
    pub config: Arc<RwLock<ProxySettings>>,
    /// Acceleration domains (lowercase). If a CONNECT target is in this set,
    /// the upstream is resolved via the configured DNS strategy.
    pub domains: Arc<RwLock<Vec<String>>>,
    pub stats: Arc<Mutex<crate::proxy::FlowStats>>,
    pub log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    /// Present when TLS termination is available (certificate ready). CONNECT
    /// requests for hosts with a substitute hostname are then MITM'd instead of
    /// being tunnelled, so the upstream SNI can differ from the requested host.
    pub mitm: Option<Arc<crate::mitm::MitmRuntime>>,
    /// The manifest as the original's domain-config tree. One lookup per request
    /// answers every upstream choice - addresses, alias, substitute SNI name,
    /// User-Agent, Redirect destination, certificate relaxation - because the
    /// original hands the middleware a single `IDomainConfig`.
    pub manifest: Arc<RwLock<Vec<crate::manifest::Node>>>,
    /// Idle plain-TCP origin connections, the equivalent of the original's
    /// `SocketsHttpHandler` pool on the forward-proxy leg.
    pub upstream_pool: Arc<PlainUpstreamPool>,
}

/// Idle plain-TCP upstream connections keyed by the dialled origin.
///
/// The original's `HttpClient` pools keep-alive connections across requests;
/// the forward-proxy leg here did not. Only plain (non-TLS, non-agent) origins
/// are pooled, and only idempotent requests may pick a connection up, so a
/// request whose bytes already left this process is never re-sent.
pub struct PlainUpstreamPool {
    idle: Arc<Mutex<PlainPoolState>>,
}

struct PlainPoolState {
    entries: std::collections::HashMap<
        (String, u16),
        Vec<(
            TcpStream,
            std::time::Instant,
            std::time::Instant,
            Option<std::time::Duration>,
        )>,
    >,
    /// Current handler generation per origin host (see `PLAIN_POOL_FIRST_AGE`).
    /// The original factory keys its handlers by `LifeTimeKey.Domain` =
    /// `Request.Host.Host`, without the port, so every port of a host shares
    /// one generation even though connections are pooled per host:port.
    generation: std::collections::HashMap<String, PlainGeneration>,
}

/// One handler generation for an origin: the factory replaces the
/// `LifetimeHttpHandler` when its timer fires (10 s for the first, 100 s for
/// every later one), and the next request uses the new, empty pool.
#[derive(Clone, Copy)]
struct PlainGeneration {
    started: std::time::Instant,
    deadline: std::time::Instant,
}

/// `SocketsHttpHandler.PooledConnectionIdleTimeout` default (1 minute), the same
/// idle rule the decrypting leg's pool follows.
const PLAIN_POOL_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
/// `LifetimeHttpHandler`'s steady-state lifetime: every handler after the first
/// lives 100 s, so the next request after its expiry dials a fresh connection.
const PLAIN_POOL_NEXT_AGE: std::time::Duration = std::time::Duration::from_secs(100);

/// The factory's first handler per origin only lives 10 s, measured from its
/// creation when the first request is sent - before the connection is dialled -
/// so the generation starts when a request first consults the pool, not when a
/// connection is returned.
const PLAIN_POOL_FIRST_AGE: std::time::Duration = std::time::Duration::from_secs(10);

/// Idle/generation rules shared by `take` and `put`: idle < 60 s, and the
/// connection must belong to the origin's current, unexpired handler
/// generation.
fn plain_reusable(
    returned: &std::time::Instant,
    created: &std::time::Instant,
    idle_limit: Option<std::time::Duration>,
    generation: Option<&PlainGeneration>,
    now: std::time::Instant,
) -> bool {
    if returned.elapsed() >= PLAIN_POOL_IDLE {
        return false;
    }
    if let Some(limit) = idle_limit {
        if returned.elapsed() >= limit {
            return false;
        }
    }
    match generation {
        Some(gen) => now < gen.deadline && *created >= gen.started,
        None => false,
    }
}
const PLAIN_POOL_PER_KEY: usize = 4;
const PLAIN_POOL_TOTAL: usize = 32;

impl Default for PlainUpstreamPool {
    fn default() -> Self {
        Self {
            idle: Arc::new(Mutex::new(PlainPoolState {
                entries: std::collections::HashMap::new(),
                generation: std::collections::HashMap::new(),
            })),
        }
    }
}

/// `LifetimeHttpHandlerCleaner` disposes an expired handler at its deadline and
/// closes its idle connections even when no request follows; schedule the same
/// cleanup per generation. The entries are only touched while this is still the
/// host's current generation - a request after the deadline rolls it over and
/// retires the old connections in `take`.
fn schedule_plain_generation_cleanup(
    inner: &Arc<Mutex<PlainPoolState>>,
    host: &str,
    deadline: std::time::Instant,
) {
    if deadline <= std::time::Instant::now() {
        return;
    }
    let weak = Arc::downgrade(inner);
    let host = host.to_string();
    std::thread::spawn(move || {
        std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
        let Some(inner) = weak.upgrade() else {
            return;
        };
        let mut state = inner.lock().unwrap();
        let still_current = state
            .generation
            .get(&host)
            .is_some_and(|gen| gen.deadline == deadline);
        if still_current && std::time::Instant::now() >= deadline {
            state.entries.retain(|(h, _), _| h.as_str() != host);
        }
    });
}

impl PlainUpstreamPool {
    /// Pop a live, idle connection for `host:port` from its current handler
    /// generation, with the time it was established so reuse can keep the
    /// pool's max-age.
    fn take(&self, host: &str, port: u16) -> Option<(TcpStream, std::time::Instant)> {
        let now = std::time::Instant::now();
        let mut state = self.idle.lock().unwrap();
        let key = (host.to_string(), port);
        // The factory creates the origin's first handler when its first
        // request is sent, whether or not that request ever returns a
        // connection to the pool; the 10 s first generation therefore starts
        // here, not on the first successful `put`.
        if !state.generation.contains_key(host) {
            let deadline = now + PLAIN_POOL_FIRST_AGE;
            state.generation.insert(
                host.to_string(),
                PlainGeneration {
                    started: now,
                    deadline,
                },
            );
            schedule_plain_generation_cleanup(&self.idle, host, deadline);
        } else if let Some(gen) = state.generation.get_mut(host) {
            // Past the generation's deadline the next request creates a fresh
            // handler: the new generation starts now and every connection of
            // the host - any port - is unreachable.
            if now >= gen.deadline {
                let deadline = now + PLAIN_POOL_NEXT_AGE;
                *gen = PlainGeneration {
                    started: now,
                    deadline,
                };
                state.entries.retain(|(h, _), _| h.as_str() != host);
                schedule_plain_generation_cleanup(&self.idle, host, deadline);
            }
        }
        let generation = state.generation.get(host).copied();
        let entries = state.entries.get_mut(&key)?;
        while let Some((stream, returned, created, idle_limit)) = entries.pop() {
            if plain_reusable(&returned, &created, idle_limit, generation.as_ref(), now)
                && connection_is_idle(&stream)
            {
                if entries.is_empty() {
                    state.entries.remove(&key);
                }
                return Some((stream, created));
            }
        }
        state.entries.remove(&key);
        None
    }

    /// Return a connection whose response was fully read and framed, and whose
    /// upstream did not ask for the connection to close.
    fn put(
        &self,
        host: &str,
        port: u16,
        stream: TcpStream,
        created_at: std::time::Instant,
        first_use_at: std::time::Instant,
        idle_limit: Option<std::time::Duration>,
    ) {
        let now = std::time::Instant::now();
        let mut state = self.idle.lock().unwrap();
        let key = (host.to_string(), port);
        if !state.generation.contains_key(host) {
            let deadline = first_use_at + PLAIN_POOL_FIRST_AGE;
            state.generation.insert(
                host.to_string(),
                PlainGeneration {
                    started: first_use_at,
                    deadline,
                },
            );
            schedule_plain_generation_cleanup(&self.idle, host, deadline);
        } else if state
            .generation
            .get(host)
            .is_some_and(|gen| now >= gen.deadline)
        {
            // The handler that sent this request expired while it was in
            // flight; its connections are retired with it, so this one is not
            // pooled for the successor. The next request advances the origin
            // to the 100 s generation in `take`.
            state.entries.retain(|(h, _), _| h.as_str() != host);
            return;
        }
        let PlainPoolState {
            entries,
            generation,
        } = &mut *state;
        entries.retain(|(entry_host, _), list| {
            let gen = generation.get(entry_host).copied();
            list.retain(|(_, returned, created, limit)| {
                plain_reusable(returned, created, *limit, gen.as_ref(), now)
            });
            !list.is_empty()
        });
        let Some(gen) = generation.get(host).copied() else {
            return;
        };
        // A connection created under an expired generation (a slow dial across
        // the deadline) belongs to the retired handler.
        if now >= gen.deadline || created_at < gen.started {
            return;
        }
        let total: usize = entries.values().map(Vec::len).sum();
        if total >= PLAIN_POOL_TOTAL {
            return;
        }
        let list = entries.entry(key).or_default();
        if list.len() < PLAIN_POOL_PER_KEY {
            list.push((stream, now, created_at, idle_limit));
        }
    }
}

/// A pooled connection must have no unread bytes and must not be closed;
/// `WouldBlock` is the healthy idle state.
fn connection_is_idle(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 1];
    matches!(
        stream.try_read(&mut buf),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
    )
}

impl FwdRuntime {
    pub fn send_log(&self, msg: String) {
        // Mirror to the terminal as well as the in-app log panel, so the same
        // events are visible from a console run.
        log::info!(target: "wtlite_core::proxy", "{msg}");
        let _ = self.log_tx.send(msg);
    }
}

/// Start the forward proxy listener.
pub async fn run_forward_proxy(bind: SocketAddr, rt: FwdRuntime) -> Result<(), String> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| format!("bind {bind} failed: {e}"))?;
    run_forward_proxy_on(listener, rt).await
}

/// Run the accept loop on an already-bound listener (binding is done by the
/// caller so startup errors surface before the UI reports "running").
pub async fn run_forward_proxy_on(listener: TcpListener, rt: FwdRuntime) -> Result<(), String> {
    let local = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    rt.send_log(format!("Forward proxy listening on {local}"));
    loop {
        match listener.accept().await {
            Ok((tcp, _peer)) => {
                // The client-facing socket matches Kestrel, whose
                // `SocketTransportOptions.NoDelay` defaults to true; upstream
                // dials keep .NET's default (no `NoDelay`), see
                // `http1::connect_upstream`.
                let _ = tcp.set_nodelay(true);
                let rt = rt.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(tcp, rt).await {
                        log::debug!("forward conn error: {e}");
                    }
                });
            }
            Err(e) => rt.send_log(format!("listener error: {e}")),
        }
    }
}

/// Start the DNS-interception 443 listener in bare-tunnel mode.
///
/// `DnsIntercept` steers accelerated domains to `127.0.0.1`, so this listener
/// serves the clients the hook sent here. Decrypting them is only sound while the
/// system trusts the root certificate; with the gate closed the connection is
/// relayed end to end instead - the same trade-off PAC / System mode makes. The
/// listener stays bound either way, because an OS cache can still hold the
/// `127.0.0.1` answer from a previous run and keep steering clients here.
///
/// Binding is done by the caller so startup failures surface before the UI reports
/// "running".
pub async fn run_steered_tunnel_on(listener: TcpListener, rt: FwdRuntime) -> Result<(), String> {
    let local = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let decrypt_enabled = rt.config.read().unwrap().enable_tls_decryption;
    rt.send_log(format!(
        "443 裸中继监听 {local}（{}）",
        crate::proxy::local_decryption_fallback_warning(
            crate::proxy::DecryptionSite::DnsIntercept443,
            decrypt_enabled,
        )
    ));
    loop {
        match listener.accept().await {
            Ok((tcp, _peer)) => {
                // Client-facing socket: Kestrel's `NoDelay` default applies.
                let _ = tcp.set_nodelay(true);
                let rt = rt.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_steered_tunnel(tcp, rt).await {
                        log::debug!("steered tunnel error: {e}");
                    }
                });
            }
            Err(e) => rt.send_log(format!("listener error: {e}")),
        }
    }
}

/// Read the request head exactly once and dispatch.
///
/// The request head must be consumed here (not merely peeked) and handed to the
/// handler: re-reading it later would block whenever a client pipelines another
/// request or delivers the head in several TCP segments, which makes browsers
/// retry the PAC fetch forever.
async fn handle_conn(mut tcp: TcpStream, rt: FwdRuntime) -> Result<(), String> {
    // `HttpProxyMiddleware` only pre-parses the connection's **first** request;
    // after the input rewind Kestrel owns the connection and parses every later
    // keep-alive request itself, so their rejects are Kestrel's, not the bare
    // middleware 400.
    let mut first_request = true;
    loop {
        // Kestrel answers `Expect: 100-continue` when the application starts
        // reading the body; the forwarding leg does that in `transmit_http`.
        let parsed = if first_request {
            http1::read_proxy_request_head_measured(&mut tcp).await
        } else {
            http1::read_request_head_without_100_measured(&mut tcp).await
        };
        first_request = false;
        let (req, framing, http10, header_wire) = match parsed {
            Some(parts) => parts,
            None => return Ok(()),
        };
        let client_close = http1::request_forces_close(&req, http10);
        let method = req.method.clone();
        let target = req.path.clone();

        // HTTP method tokens are case-sensitive: `connect` is an unknown method,
        // not the CONNECT tunnel (the proxy middleware's enum comparison is exact).
        if method == "CONNECT" {
            return handle_connect(tcp, &target, &rt).await;
        }
        // The original `HttpProxyPacMiddleware` answers **every** request whose
        // target is not an absolute URI (`ProxyProtocol.None`) with the PAC file -
        // it tests neither the path nor the method - while every absolute URI is
        // forwarded, even when its path happens to be `/pac`.
        if !is_absolute_http_target(&target) {
            let keep_alive = serve_pac(&mut tcp, &req, &rt, http10, client_close).await?;
            if client_close || !keep_alive {
                return Ok(());
            }
            // The PAC answer did not read the request body; drain it before
            // parsing the next request (Kestrel drains unread bodies too).
            if http1::drain_request_body(
                &mut tcp,
                Some(framing),
                http1::trailer_allowance_wire(&req.headers, header_wire),
            )
            .await
            .is_err()
            {
                return Ok(());
            }
            continue;
        }
        // Every absolute-form request is forwarded, whatever its method: the
        // original Kestrel/YARP pipeline has no method allowlist, and a proxy that
        // answered PUT/PATCH/DELETE/OPTIONS with 400 would break APIs that use them.
        let keep_alive = handle_http_body(
            &mut tcp,
            req,
            Some(framing),
            &rt,
            http10,
            client_close,
            Some(header_wire),
        )
        .await?;
        // Kestrel keeps an HTTP/1.1 connection open for the next request unless
        // the client sent `Connection: close` or the response closed it. The local
        // PAC/302/500 answers carry a length and report true; a 502 keeps the
        // connection when the request body was bodyless or drained, and closes
        // otherwise.
        if client_close || !keep_alive {
            return Ok(());
        }
    }
}

/// CONNECT tunnel: reply 200, then either terminate TLS locally or relay bytes
/// to the upstream (the original `HttpProxyMiddleware → UseTls →
/// TunnelMiddleware` chain).
async fn handle_connect(mut tcp: TcpStream, target: &str, rt: &FwdRuntime) -> Result<(), String> {
    // Answer the CONNECT immediately, exactly like the original
    // HttpProxyMiddleware does (`AdvanceTo(consumed)` then write 200) before
    // TunnelMiddleware connects upstream. Connecting first would leave the
    // browser waiting for the CONNECT response while DNS resolution and the
    // per-candidate connect timeouts run, so it would give up and the tunnel
    // would never be established.
    tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    // `HttpProxyMiddleware` stores the CONNECT authority as a `HostString`;
    // `TunnelMiddleware` reads it back through `Host` (`GetParts`) and `Port`
    // (`int.TryParse` with `NumberStyles.None`, a null port meaning 443). The
    // parse itself cannot fail - a malformed port is simply ignored - so the
    // 200 above always goes out first.
    let (host, raw_port) = connect_host_port(target);
    // The decrypted pipeline re-derives the destination port from the Host
    // header, so only the plain tunnel needs the CONNECT port; an out-of-range
    // one fails there like `DnsEndPoint`'s constructor.
    let port = match raw_port {
        Some(p) if p <= u16::MAX as u32 => p as u16,
        _ => 443,
    };
    // `0x16 0x03` is the TLS handshake record the original `TlsInvadeMiddleware`
    // looks for: such a connection is decrypted here instead of tunnelled, which
    // is what gives the upstream SNI control, upstream certificate verification
    // and endpoint fallback. Only a non-TLS tunnel is relayed verbatim, exactly
    // as `TunnelMiddleware` does.
    let head = peek_client_head(&tcp).await;
    if head.len() == 2 && head[0] == 0x16 && head[1] == 0x03 {
        match rt.mitm.clone() {
            Some(mitm) => {
                rt.send_log(format!("[TUNNEL] CONNECT {host}:{port} (mitm/tls)"));
                return crate::mitm::handle_tunnel(tcp, port, (*mitm).clone()).await;
            }
            // No trusted certificate (or decryption switched off): decrypting
            // here would hand the browser a certificate it rejects, so the
            // tunnel stays end to end. The log names the actual reason.
            None => {
                let decrypt_enabled = rt.config.read().unwrap().enable_tls_decryption;
                rt.send_log(format!(
                    "[TUNNEL] CONNECT {host}:{port} (tls, {})",
                    crate::proxy::local_decryption_fallback_warning(
                        crate::proxy::DecryptionSite::SystemOrPacForward,
                        decrypt_enabled,
                    )
                ))
            }
        }
    }
    rt.send_log(format!("[TUNNEL] CONNECT {host}:{port}"));

    if raw_port.is_some_and(|p| p > u16::MAX as u32) {
        // `DnsEndPoint`/`IPEndPoint` refuse a port above 65535, so the
        // enumeration throws before any endpoint is tried.
        rt.send_log(format!(
            "[TUNNEL] upstream connect failed: {host}:{raw_port:?} (port out of range)"
        ));
        answer_raw_400(&mut tcp).await;
        return Ok(());
    }
    let upstream = match dial_tunnel_upstream(&host, port, rt).await {
        Some(s) => s,
        None => {
            rt.send_log(format!("[TUNNEL] upstream connect failed: {host}:{port}"));
            // `CreateConnectionAsync` throws `AggregateException("Unable to
            // connect to ...")`; `HttpProxyMiddleware`'s catch answers the raw
            // 400 into the tunnel (after the 200) and drops the connection.
            answer_raw_400(&mut tcp).await;
            return Ok(());
        }
    };
    let (mut c_r, mut c_w) = tcp.into_split();
    let (mut u_r, mut u_w) = upstream.into_split();
    let (up, down) = relay(&mut c_r, &mut c_w, &mut u_r, &mut u_w).await;
    // `FlowAnalyzeStream` counts the tunnel's raw bytes like any other leg.
    let now = std::time::Instant::now();
    let mut s = rt.stats.lock().unwrap();
    s.on_flow(crate::proxy::FlowType::Read, up, now);
    s.on_flow(crate::proxy::FlowType::Write, down, now);
    s.note_domain(&host, up + down);
    Ok(())
}

/// The proxy middleware's raw 400, followed by a clean close. The client may
/// have sent bytes this side never reads (an early TLS hello or payload), and
/// closing a socket with unread data makes Windows send RST instead of FIN:
/// half-close the write side and drain what already arrived.
async fn answer_raw_400(tcp: &mut TcpStream) {
    let _ = tcp.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
    let _ = tcp.flush().await;
    let _ = tcp.shutdown().await;
    let mut sink = [0u8; 1024];
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), async {
        loop {
            match tcp.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
}

/// The upstream dial sequence both TLS entry points share: the CONNECT tunnel
/// (`handle_connect`) and the DNS-interception bare tunnel (`handle_steered_tunnel`).
///
/// `TunnelMiddleware.GetUpstreamEndPointsAsync` is the model for the direct
/// path: an IP literal is dialled as it is, a host the manifest matches is
/// resolved through the configured DoH chain, and every other host is handed to
/// the OS resolver. The manifest's `IPAddress`/`ForwardDestination` are **not**
/// consulted on this path - they belong to the HTTP forwarding pipeline.
///
/// A configured second-level agent still carries the tunnel itself (user
/// ruling keeps that deviation; the middleware opens a raw socket instead). Its
/// target is the requested host, as on the MITM leg. `None` means every dial
/// failed.
async fn dial_tunnel_upstream(host: &str, port: u16, rt: &FwdRuntime) -> Option<TcpStream> {
    let cfg = rt.config.read().unwrap().clone();
    let domains = rt.domains.read().unwrap().clone();
    if let Some(agent) = agent_config(&cfg) {
        rt.send_log(format!(
            "[TUNNEL] {host}:{port} via agent {}://{}:{}",
            agent.proxy_type.as_scheme(),
            agent.host,
            agent.port
        ));
        return dial_upstream(&cfg, &[], host, port).await;
    }
    // `IPAddress.TryParse` -> `IPEndPoint`: the literal is dialled directly.
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return http1::connect_upstream(&[addr]).await;
    }
    // `reverseProxyConfig.IsMatch(host)` -> `DomainResolver.ResolveAsync`: the
    // DoH-first chain answers for the requested host itself. The manifest lookup
    // here is `IReverseProxyConfig.TryGetDomainConfig`, which - unlike the
    // middleware's wrapper - has no `OnlyEnableProxyScript` gate.
    if is_accelerated(host, &domains) {
        let cache_served = dns::resolve_a_from_cache(
            host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        let resolved = dns::resolve_a_checked(
            host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        let ips = resolved.ips;
        rt.send_log(format!("[TUNNEL] {host}:{port} resolved to {ips:?}"));
        let addrs = http1::candidate_endpoints(&[], port, &ips);
        if let Some(stream) = http1::connect_upstream(&addrs).await {
            return Some(stream);
        }
        if resolved.aborted {
            // The original's enumeration threw, so its lazy live query never
            // runs.
            return None;
        }
        if !cache_served {
            // The first resolution already queried the network; the original's
            // lazy live query has nothing cached left to exhaust.
            return None;
        }
        // `DnsDohAnalysisDomainIpAsync` runs its live query lazily, only after
        // every cached answer has been consumed - here, after the cached
        // endpoints failed to connect. Ask again before giving up.
        let live = dns::resolve_a_live(
            host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        let fresh: Vec<IpAddr> = live.into_iter().filter(|ip| !ips.contains(ip)).collect();
        rt.send_log(format!(
            "[TUNNEL] {host}:{port} live DNS gave {} new endpoints",
            fresh.len()
        ));
        if fresh.is_empty() {
            return None;
        }
        let addrs = http1::candidate_endpoints(&[], port, &fresh);
        return http1::connect_upstream(&addrs).await;
    }
    // `TcpClient.ConnectAsync(new DnsEndPoint(host, port))`: the OS resolver.
    rt.send_log(format!(
        "[TUNNEL] {host}:{port} is not in the manifest, dialling it by name"
    ));
    dial_by_name(host, port).await
}

/// Handle one connection the DNS hook steered to `127.0.0.1:443` while the root
/// certificate is not trusted by the system.
///
/// The dial target is the `ClientHello` SNI, read with `peek` so the bytes stay
/// queued and reach the upstream untouched: TLS then runs between the client and
/// the real server, whose certificate the client itself verifies. Nothing is
/// decrypted here, so an untrusted root CA - which would make every decrypted
/// connection fail with a certificate error - cannot break the connection.
async fn handle_steered_tunnel(tcp: TcpStream, rt: FwdRuntime) -> Result<(), String> {
    // A peer that opens the connection and stalls must not hold the task open
    // forever: the same connect budget every dial uses bounds the peek.
    let sni = tokio::time::timeout(http1::CONNECT_TIMEOUT, peek_client_sni(&tcp))
        .await
        .ok()
        .flatten();
    let Some(host) = sni else {
        rt.send_log(
            "443 裸中继：未取到 ClientHello 的 SNI，无法确定拨号目标，关闭连接".to_string(),
        );
        return Ok(());
    };
    let decrypt_enabled = rt.config.read().unwrap().enable_tls_decryption;
    rt.send_log(format!(
        "[TUNNEL] 443 (tls, {}) sni={host}",
        crate::proxy::local_decryption_fallback_warning(
            crate::proxy::DecryptionSite::DnsIntercept443,
            decrypt_enabled,
        )
    ));
    relay_bare(tcp, &host, 443, &rt).await;
    Ok(())
}

/// Dial `host:port` through the shared sequence and relay the bytes verbatim.
///
/// Split out of `handle_steered_tunnel` so the port is an argument: the listener
/// passes 443 (what the steered client connected to), which is also what an
/// offline test needs to point at a loopback stand-in upstream.
async fn relay_bare(tcp: TcpStream, host: &str, port: u16, rt: &FwdRuntime) {
    let Some(upstream) = dial_tunnel_upstream(host, port, rt).await else {
        rt.send_log(format!("[TUNNEL] upstream connect failed: {host}:{port}"));
        return;
    };
    let (mut c_r, mut c_w) = tcp.into_split();
    let (mut u_r, mut u_w) = upstream.into_split();
    let (up, down) = relay(&mut c_r, &mut c_w, &mut u_r, &mut u_w).await;
    let now = std::time::Instant::now();
    let mut s = rt.stats.lock().unwrap();
    s.on_flow(crate::proxy::FlowType::Read, up, now);
    s.on_flow(crate::proxy::FlowType::Write, down, now);
    s.note_domain(host, up + down);
}

/// Poll interval while waiting for a client head that arrives in pieces (a
/// `ClientHello` normally arrives as a single segment, in which case the first
/// peek already sees both bytes).
const CLIENT_HEAD_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// The first two bytes the client sent after the CONNECT reply, read with
/// `peek` so they stay in the socket for whatever consumes them next.
///
/// Mirrors `TlsInvadeMiddleware.IsTlsConnectionAsync`, which awaits two readable
/// bytes and then rewinds them (`AdvanceTo(result.Buffer.Start)`). An empty
/// vector means the peer closed or errored before sending anything.
async fn peek_client_head(tcp: &TcpStream) -> Vec<u8> {
    let mut buf = [0u8; 2];
    loop {
        match tcp.peek(&mut buf).await {
            Ok(0) => return Vec::new(),
            Ok(n) if n >= 2 => return buf.to_vec(),
            // Only the first byte is buffered so far; the rest is still in flight.
            Ok(_) => tokio::time::sleep(CLIENT_HEAD_POLL).await,
            Err(_) => return Vec::new(),
        }
    }
}

/// Upper bound on a peeked `ClientHello`.
///
/// A real one is well under 2 KiB; the cap only stops a hostile peer from making
/// the peek loop buffer without end (past it the peer simply gets no tunnel).
const CLIENT_HELLO_MAX: usize = 16 * 1024;

/// The SNI of the peer's `ClientHello`, read with `peek` so the bytes stay in the
/// socket for the verbatim relay that follows.
///
/// rustls cannot be reused for this: the `ClientHello` it hands to a
/// `ResolvesServerCert` is only reachable from inside a handshake, and a handshake
/// consumes the bytes - nothing would be left to relay. `None` for a non-TLS peer
/// (no `0x16 0x03` record header), a message that never completes, or a
/// `ClientHello` without a `server_name` extension.
async fn peek_client_sni(tcp: &TcpStream) -> Option<String> {
    let mut buf = vec![0u8; CLIENT_HELLO_MAX];
    // TLS record header: type(1) + version(2) + length(2).
    let mut want = 5usize;
    loop {
        let have = match tcp.peek(&mut buf).await {
            // The peer closed before a whole `ClientHello` arrived.
            Ok(0) => return None,
            Err(_) => return None,
            // `peek` does not consume, so `n` is everything buffered so far.
            Ok(n) => n,
        };
        if have >= 5 {
            if buf[0] != 0x16 || buf[1] != 0x03 {
                return None;
            }
            want = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if want > CLIENT_HELLO_MAX {
                return None;
            }
        }
        if have >= want {
            return sni_from_client_hello(&buf[..have]);
        }
        // Like `peek_client_head`: only part of the message is buffered so far.
        tokio::time::sleep(CLIENT_HEAD_POLL).await;
    }
}

/// The `server_name` extension of a TLS `ClientHello`, or `None` when there is
/// none.
///
/// A minimal reader over the framing rustls would otherwise parse for us: record
/// header, handshake header, the fixed `ClientHello` prefix (version, random,
/// session id, cipher suites, compression methods) and then the extensions. Every
/// length is bounds checked, so a truncated or malformed message yields `None`
/// instead of a panic.
fn sni_from_client_hello(record: &[u8]) -> Option<String> {
    if record.len() < 5 || record[0] != 0x16 || record[1] != 0x03 {
        return None;
    }
    // Handshake message: msg_type(1) + length(3).
    let body = record.get(5..)?;
    if *body.first()? != 0x01 {
        return None;
    }
    let ch_len = ((*body.get(1)? as usize) << 16)
        | ((*body.get(2)? as usize) << 8)
        | (*body.get(3)? as usize);
    let ch = body.get(4..4 + ch_len)?;
    // ClientHello: version(2) random(32) session_id(1+n) cipher_suites(2+n)
    //              compression_methods(1+n) extensions(2+n).
    let mut i = 2 + 32;
    let sid = *ch.get(i)? as usize;
    i += 1 + sid;
    let suites = u16::from_be_bytes([*ch.get(i)?, *ch.get(i + 1)?]) as usize;
    i += 2 + suites;
    let methods = *ch.get(i)? as usize;
    i += 1 + methods;
    let exts_total = u16::from_be_bytes([*ch.get(i)?, *ch.get(i + 1)?]) as usize;
    i += 2;
    let exts = ch.get(i..i + exts_total)?;
    let mut j = 0usize;
    while j + 4 <= exts.len() {
        let ext_type = u16::from_be_bytes([exts[j], exts[j + 1]]);
        let ext_len = u16::from_be_bytes([exts[j + 2], exts[j + 3]]) as usize;
        let ext = exts.get(j + 4..j + 4 + ext_len)?;
        if ext_type == 0x0000 {
            // server_name: list length(2), then name_type(1) + length(2) + name.
            if *ext.get(2)? != 0 {
                return None;
            }
            let name_len = u16::from_be_bytes([*ext.get(3)?, *ext.get(4)?]) as usize;
            let name = std::str::from_utf8(ext.get(5..5 + name_len)?).ok()?;
            if name.is_empty() {
                return None;
            }
            return Some(name.to_string());
        }
        j += 4 + ext_len;
    }
    None
}

/// Relay bytes between two (read, write) stream pairs, one direction per pump.
///
/// The end of one direction is not the end of the tunnel: that direction half
/// closes the peer's write side, so the peer reads a FIN while whatever it still
/// sends keeps travelling the other way (a client that finished uploading must
/// still receive the whole answer). The tunnel is over once both directions are.
/// A read or write *error* is not a clean end: it wakes the other pump, so a
/// broken connection is still dropped on both sides at once, exactly as the
/// previous single loop did. The two pumps and their half closures mirror the
/// original `TunnelMiddleware`, which hands each direction to its own copy
/// (`CopyToAsync`), so that direction ends on its own EOF (P2-10b).
async fn relay<
    R1: AsyncReadExt + Unpin,
    W1: AsyncWriteExt + Unpin,
    R2: AsyncReadExt + Unpin,
    W2: AsyncWriteExt + Unpin,
>(
    r1: &mut R1,
    w1: &mut W1,
    r2: &mut R2,
    w2: &mut W2,
) -> (u64, u64) {
    let abort = tokio::sync::Notify::new();
    // `(r1 -> w2, r2 -> w1)` bytes written, so the caller can count the tunnel
    // like `FlowAnalyzeStream` counts every relayed byte.
    tokio::join!(pump(r1, w2, &abort), pump(r2, w1, &abort))
}

/// One direction of `relay`: copy `r` into `w` until `r` ends cleanly, then half
/// close `w` (a FIN on the peer's read side) instead of tearing the tunnel down.
async fn pump<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    r: &mut R,
    w: &mut W,
    abort: &tokio::sync::Notify,
) -> u64 {
    let mut moved = 0u64;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = tokio::select! {
            biased;
            // The other direction failed: this connection is broken, so drop it
            // without a half close.
            _ = abort.notified() => return moved,
            read = r.read(&mut buf) => match read {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => {
                    abort.notify_one();
                    return moved;
                }
            },
        };
        if w.write_all(&buf[..n]).await.is_err() {
            abort.notify_one();
            return moved;
        }
        moved += n as u64;
    }
    let _ = w.shutdown().await;
    moved
}

/// The subject the original matches its manifest patterns against.
///
/// `HttpReverseProxyMiddleware` L77 passes `url.Remove(0, Request.Scheme.Length +
/// 3)` to `TryGetDomainConfig`, i.e. `Request.GetDisplayUrl()` without the
/// scheme: `Request.Host.Value` + the path and query. `GetDisplayUrl` writes
/// the Host header's value verbatim (it does not normalise default ports), so
/// the authority carries a port **exactly when the client spelled one** -
/// `Host: github.com:443` yields `github.com:443/path` even though 443 is the
/// https default. `port` below is therefore the Host header's explicit port,
/// never a defaulted one. A pattern may be path-scoped (`github.com/assets`),
/// which a host-only comparison cannot express.
pub(crate) fn url_subject(host: &str, port: Option<u16>, path: &str) -> String {
    match port {
        Some(port) => format!("{host}:{port}{path}"),
        None => format!("{host}{path}"),
    }
}

/// Manifest pattern match, transcribed from `DomainPattern`
/// (`BD.Common/Net/DomainPattern.cs`, the FastGithub 2.1.4 original):
/// the pattern blob is split on `;`, and each sub-pattern becomes a
/// case-insensitive regex that is anchored at the **start only** -
/// `Regex.Escape(s).Replace("\\*", "[^\\.]*")`. So `*` cannot cross a dot (unlike
/// the PAC's `shExpMatch`, and unlike the certificate rule in `mitm::san_covers_domain`),
/// while a plain pattern also matches any longer subject that merely starts with
/// it (a path-scoped entry, or - as in the original - an unrelated longer host).
/// A sub-pattern that starts with `/` is taken as a raw regular expression.
pub(crate) fn pattern_matches(pattern: &str, subject: &str) -> bool {
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<String, Vec<regex::Regex>>>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(cached) = cache.read().unwrap().get(pattern) {
        return cached.iter().any(|re| re.is_match(subject));
    }
    let built = build_pattern_regex(pattern);
    let accepted = built.iter().any(|re| re.is_match(subject));
    // `DomainPattern` is built once per manifest, so an unparsable pattern fails at
    // that point in the original; here it is remembered as "never matches" rather
    // than retried on every request.
    cache.write().unwrap().insert(pattern.to_string(), built);
    accepted
}

fn build_pattern_regex(blob: &str) -> Vec<regex::Regex> {
    blob.split(';')
        .filter(|item| !item.is_empty())
        .filter_map(|item| {
            let source = if let Some(raw) = item.strip_prefix('/') {
                raw.to_string()
            } else {
                format!("^{}", regex::escape(item).replace("\\*", "[^.]*"))
            };
            regex::RegexBuilder::new(&source)
                .case_insensitive(true)
                .build()
                .ok()
        })
        .collect()
}

/// `DomainPattern.CompareTo` (L54-L92): the `Order` set by the manifest first, then
/// fewer dot-separated segments first, then the segments compared from the rightmost
/// towards the left with `*` ordered above every other character. This is the order
/// the original's `SortedDictionary` enumerates patterns in, and therefore decides
/// which pattern wins when several match one subject.
pub(crate) fn compare_domain_patterns(a: &str, b: &str) -> std::cmp::Ordering {
    let sx: Vec<&str> = a.split('.').collect();
    let sy: Vec<&str> = b.split('.').collect();
    match sx.len().cmp(&sy.len()) {
        std::cmp::Ordering::Equal => {}
        other => return other,
    }
    for (x, y) in sx.iter().rev().zip(sy.iter().rev()) {
        let xp = x.replace('*', "\u{10FFFF}");
        let yp = y.replace('*', "\u{10FFFF}");
        match xp.cmp(&yp) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// `RequestLoggingMiddleware` L49: one line per request the reverse proxy handled
/// for itself, written when the response has been handed over (the middleware's
/// `finally`). Its three parts come from the **client's** request -
/// `request.Scheme`, `request.Host`, `request.Path` - because the destination
/// rewrite happens inside the forwarder and never touches them, and Kestrel's
/// `Path` carries no query. `DisableRequestLogging()` at the pipeline's end is what
/// leaves the requests that fall through unlogged: the original narrates only what
/// it forwarded itself.
pub(crate) fn request_log_line(
    method: &str,
    scheme: &str,
    host: &str,
    target: &str,
    status: u16,
    elapsed: std::time::Duration,
) -> String {
    // `RequestLoggingMiddleware` logs `{Scheme}://{Host}{Path}`: Kestrel's
    // decoded path (no query; an escaped `%3F` stays inside the path).
    let path = crate::http1::decoded_path_only(target);
    format!(
        "{method} {scheme}://{host}{path} responded {status} in {} ms",
        elapsed.as_secs_f64() * 1000.0
    )
}

/// The original's first pipeline stage (`HttpLocalRequestMiddleware` L39-L43): a
/// Private-Network-Access preflight is answered with
/// `Access-Control-Allow-Private-Network: true` whichever request carried it, and
/// the request then keeps going down the pipeline - the header is added, not
/// returned (https://wicg.github.io/private-network-access/). Without it Chrome
/// blocks a page that reaches a private address through this proxy, which is what
/// an accelerated host looks like to the browser.
pub(crate) fn allow_private_network(req: &http1::HttpRequest) -> bool {
    req.method.eq_ignore_ascii_case("OPTIONS")
        && req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Access-Control-Request-Private-Network"))
}

/// `context.Response.Headers[...] = "true"` presets the value *before* the
/// forwarder runs; YARP's header copy then concatenates the origin's own
/// values after it (`RequestUtilities.Concat(existing, incoming)`), and
/// Kestrel writes every value on its own line. The wire therefore carries the
/// preset `true` first, followed by whatever the origin answered.
pub(crate) fn apply_private_network_header(head: &mut http1::ResponseHead, allowed: bool) {
    if !allowed {
        return;
    }
    const NAME: &str = "Access-Control-Allow-Private-Network";
    if let Some(pos) = head
        .headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case(NAME))
    {
        head.headers
            .insert(pos, (NAME.to_string(), "true".to_string()));
    } else {
        head.headers.push((NAME.to_string(), "true".to_string()));
    }
}

/// True when the manifest accelerates this host.
///
/// This is the original's `IReverseProxyConfig.IsMatch(x)` - which is
/// `TryGetDomainConfig(x)` over the dictionary's keys, i.e.
/// `DomainPattern.IsMatch`: `^` + the escaped pattern with `*` replaced by
/// `[^\.]*`, case-insensitive, **no end anchor** - and the original applies it to
/// the bare host in exactly two places, `TunnelMiddleware`'s resolver choice
/// (L104) and `DnsInterceptor`'s answer decision (L112). Both of those used a
/// looser suffix rule here, which is how `notgithub.com` counted as accelerated
/// while the original hands it to the real resolver.
pub(crate) fn is_accelerated(host: &str, domains: &[String]) -> bool {
    let host = host.trim();
    domains.iter().any(|blob| pattern_matches(blob, host))
}
/// The manifest entry that answers for `subject`, or nothing while the original's
/// `OnlyEnableProxyScript` hides the manifest (`TryGetDomainConfig` skips the whole
/// lookup there).
///
/// One call per request: the original selects a single `IDomainConfig` and reads
/// every field of it, so the addresses, the connect alias, the substitute SNI
/// name, the User-Agent, the Redirect destination and the certificate relaxation
/// always come from the same entry.
pub(crate) fn select_manifest(
    cfg: &ProxySettings,
    tree: &[crate::manifest::Node],
    subject: &str,
    scheme: Option<&str>,
) -> Option<crate::manifest::Selection> {
    if cfg.only_enable_proxy_script {
        return None;
    }
    crate::manifest::select(tree, subject, scheme).map(|node| node.config().clone())
}

/// Expands a manifest `FakeServerName` the way the original's `TlsSniPattern`
/// does: `@domain` becomes the requested host and `@random` a varying tick, both
/// replaced case-insensitively (`WithDomain` / `WithRandom`, TlsSniPattern.cs
/// L58-L94). `@ipaddress` stays in place here: the original substitutes it per
/// connect attempt (`WithIPAddress`), so `mitm::dial_targets` expands it against
/// each endpoint address. A resulting IP-literal name makes rustls omit the SNI
/// extension and verify the IP SANs, which is what .NET does for an IP
/// `TargetHost` as well.
pub(crate) fn expand_sni_template(template: &str, domain: &str) -> String {
    // `TlsSniPattern.WithRandom` substitutes `Environment.TickCount64` - millis
    // since the machine booted, not the epoch.
    let ticks = {
        #[cfg(windows)]
        {
            unsafe { GetTickCount64() }.to_string()
        }
        #[cfg(not(windows))]
        {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis().to_string())
                .unwrap_or_default()
        }
    };
    let with_domain = replace_ignore_case(template, "@domain", domain);
    replace_ignore_case(&with_domain, "@random", &ticks)
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    /// `Environment.TickCount64`.
    fn GetTickCount64() -> u64;
}

/// Rewrite the outgoing request's `User-Agent` from the manifest template,
/// mirroring `HttpReverseProxyMiddleware` L134-L137 exactly:
/// `Request.Headers.UserAgent = domainConfig.UserAgent.Replace("${origin}",
/// Request.Headers.UserAgent, OrdinalIgnoreCase)` - the header value is
/// replaced wholesale, and `${origin}` matches case-insensitively.
pub(crate) fn apply_fake_user_agent(req: &mut http1::HttpRequest, template: &str) {
    // `Request.Headers.UserAgent` is a `StringValues`: its implicit string form
    // (`StringValues.ToString`) joins the non-empty values with a comma, and
    // the assignment replaces every line with that one rewritten value.
    let origin = req
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("user-agent"))
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let value = replace_ignore_case(template, "${origin}", &origin);
    let mut replaced = false;
    let mut i = 0;
    while i < req.headers.len() {
        if !req.headers[i].0.eq_ignore_ascii_case("user-agent") {
            i += 1;
            continue;
        }
        if replaced {
            req.headers.remove(i);
            continue;
        }
        // The header keeps the first line's spelling and position.
        req.headers[i].1 = value.clone();
        replaced = true;
        i += 1;
    }
    if !replaced {
        req.headers.push(("User-Agent".to_string(), value));
    }
}

pub(crate) fn replace_ignore_case(hay: &str, needle: &str, with: &str) -> String {
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    let mut out = String::with_capacity(hay.len());
    let mut i = 0usize;
    while i < h.len() {
        if i + n.len() <= h.len() && h[i..i + n.len()].eq_ignore_ascii_case(n) {
            out.push_str(with);
            i += n.len();
        } else {
            let ch = hay[i..]
                .chars()
                .next()
                .expect("byte index at char boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// The second-level agent as configured, or `None` while the feature is off.
///
/// Mirrors the `WebProxy` the original `ReverseProxyHttpClientFactory` builds from
/// `TwoLevelAgentEnable` (L36-L45): the type selects the scheme, the address and
/// port come from the same settings, and credentials are attached only when the
/// user name or the password is set (`!string.IsNullOrEmpty(...)` of either).
pub(crate) struct AgentConfig {
    pub proxy_type: ExternalProxyType,
    pub host: String,
    pub port: u16,
    pub credentials: Option<(String, String)>,
}

/// Read the agent settings, or `None` while the agent is off or unusable.
///
/// Deliberate deviation: an empty address is treated as "no agent" and warned
/// about, instead of building a `WebProxy` on an empty host that fails every
/// dial the way the original would - the address is free text in B's UI, and a
/// stray character there must not take the whole proxy down.
pub(crate) fn agent_config(cfg: &ProxySettings) -> Option<AgentConfig> {
    if !cfg.two_level_agent_enable {
        return None;
    }
    let text = cfg.two_level_agent_ip.trim();
    if text.is_empty() {
        log::warn!(
            target: "wtlite_core::proxy",
            "[AGENT] 二级代理已启用但地址为空，本次按未启用处理"
        );
        return None;
    }
    // `ProxyService.Operate.cs` hands the subprocess
    // `ReverseProxySettings.GetTwoLevelAgentIp(...)`, never the raw text: the
    // literal "localhost" and "127.0.0.1" become the loopback address, any
    // other IP keeps its canonical `IPAddress.ToString()` spelling, and
    // anything that is not an IP silently becomes loopback, so the agent
    // endpoint is never resolved by name.
    let host = if text.eq_ignore_ascii_case("localhost") || text == "127.0.0.1" {
        "127.0.0.1".to_string()
    } else {
        match text.parse::<IpAddr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => "127.0.0.1".to_string(),
        }
    };
    let credentials =
        if cfg.two_level_agent_user.is_empty() && cfg.two_level_agent_password.is_empty() {
            None
        } else {
            Some((
                cfg.two_level_agent_user.clone(),
                cfg.two_level_agent_password.clone(),
            ))
        };
    Some(AgentConfig {
        proxy_type: cfg.two_level_agent_type,
        host,
        port: cfg.two_level_agent_port,
        credentials,
    })
}

/// The agent endpoint as addresses to dial. `agent_config` applies the
/// original's `GetTwoLevelAgentIp` mapping first, so the host already is an IP
/// literal - the agent endpoint is never resolved by name.
async fn agent_addrs(_cfg: &ProxySettings, agent: &AgentConfig) -> Vec<SocketAddr> {
    agent
        .host
        .parse::<IpAddr>()
        .map(|ip| vec![SocketAddr::new(ip, agent.port)])
        .unwrap_or_default()
}

/// Turn a fresh connection to the agent into a tunnel to `target_host:target_port`.
///
/// The target is handed over as a **name** whenever there is one, so the agent
/// resolves it with its own resolver (HTTP `CONNECT`, SOCKS4a, SOCKS5 ATYP 3) and
/// no address B guessed is ever pasted in. One `CONNECT_TIMEOUT` covers the
/// connect *and* the handshake per endpoint, the per-attempt budget
/// `ConnectCallback` applies on the direct path. `None` means every agent
/// endpoint failed.
async fn connect_agent(
    cfg: &ProxySettings,
    agent: &AgentConfig,
    target_host: &str,
    target_port: u16,
) -> Option<TcpStream> {
    let addrs = agent_addrs(cfg, agent).await;
    let credentials = agent
        .credentials
        .as_ref()
        .map(|(user, password)| (user.as_str(), password.as_str()));
    for addr in &addrs {
        let attempt = async {
            let mut stream = TcpStream::connect(addr).await.ok()?;
            crate::agent::handshake(
                &mut stream,
                agent.proxy_type,
                target_host,
                target_port,
                credentials,
            )
            .await
            .ok()?;
            Some(stream)
        };
        if let Ok(Some(stream)) = tokio::time::timeout(http1::CONNECT_TIMEOUT, attempt).await {
            return Some(stream);
        }
    }
    None
}

/// Dial the upstream TCP leg: through the second-level agent when one is
/// configured, through the candidate sequence otherwise.
///
/// Mirrors the original `ConnectCallback` (L258-L263): as soon as the web proxy is
/// not `NoProxy`, **every** dial goes to `ConnectThroughProxyAsync`, so an
/// accelerated host uses the agent exactly like an unmatched one. While the agent
/// is on, `addrs` (the manifest addresses plus B's own DNS answers) is not dialled
/// at all - the original never reaches `GetIPEndPointsAsync` on that path either.
///
/// `target_host` follows the caller's dial name: the MITM upstream leg passes
/// the current SNI candidate, whose first entry is the requested host (or the
/// manifest's `fake_server_name`). That is the name the original hands over
/// (`context.DnsEndPoint.Host`, its `ConnectThroughProxyAsync` sends
/// `CONNECT {DnsEndPoint.Host}:{port}`), so that leg matches the original. The
/// bare tunnel calls this helper only while the second-level agent is
/// configured (user ruling), handing over the requested host.
pub(crate) async fn dial_upstream(
    cfg: &ProxySettings,
    addrs: &[SocketAddr],
    target_host: &str,
    target_port: u16,
) -> Option<TcpStream> {
    match agent_config(cfg) {
        None => http1::connect_upstream(addrs).await,
        Some(agent) => connect_agent(cfg, &agent, target_host, target_port).await,
    }
}

/// Dial a host the manifest does not cover through the system resolver.
///
/// Mirrors the original `TunnelMiddleware` branch that hands an unmatched
/// `ConnectHost` to `TcpClient.ConnectAsync(new DnsEndPoint(host, port))`: the
/// name is resolved by the OS, and an IP literal passes through `ToSocketAddrs`
/// without a lookup, covering the `IPEndPoint` branch too. One `CONNECT_TIMEOUT`
/// bounds the connect, like every other dial on this path.
///
/// `handle_http`'s unmatched leg dials the addresses the DomainResolver chain
/// produced; it only falls back to this name dial when that list is empty - the
/// guard never resolved the name (an IP literal or a dotless name,
/// `is_domain_form` keeps those out of it, and `OnlyEnableProxyScript` skips it),
/// or its chain answered nothing. The tunnel path has no other source:
/// `TunnelMiddleware` hands an unmatched `ConnectHost` to `DnsEndPoint`.
///
/// Deliberately used only for hosts the manifest does not know (see the gate in
/// `handle_connect`): resolving an accelerated host through the system resolver
/// would be answered by B's own hook in DNS-interception mode (see the note in
/// http1.rs), and with the second-level agent on every dial goes through the
/// agent instead (`dial_upstream`).
async fn dial_by_name(host: &str, port: u16) -> Option<TcpStream> {
    let attempt = async {
        let stream = TcpStream::connect((host, port)).await.ok()?;
        Some(stream)
    };
    tokio::time::timeout(http1::CONNECT_TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
}

/// `ConnectSocks4Proxy` hands the proxy an address, not a name
/// (`GetIPEndPointsAsync(...).FirstAsync()`: the manifest address, then the
/// alias answers, then the request host). The caller builds that candidate list
/// even on the agent path; HTTP and SOCKS5 carry the URI host instead.
fn socks4_agent_target(cfg: &ProxySettings, addrs: &[SocketAddr]) -> Option<String> {
    if cfg.two_level_agent_type != ExternalProxyType::Socks4 {
        return None;
    }
    addrs.first().map(|addr| addr.ip().to_string())
}

/// `dial_upstream`, plus the upstream TLS handshake on top of the tunnel.
///
/// `sni` is the TLS server name; `agent_target` is what the second-level agent is
/// asked to reach. HTTP and SOCKS5 receive the URI host there, exactly like
/// `ConnectThroughProxyAsync`'s `context.DnsEndPoint.Host`; SOCKS4 receives the
/// first resolved candidate address (`socks4_agent_target`).
/// The certificate check is decided by the **connector the caller passes**:
/// strict system-root verification by default; an accepting connector when the
/// second-level agent is on, mirroring the original, which disables verification
/// on exactly that path (`ReverseProxyHttpClientHandler.cs` L103-L114, `=> true`).
pub(crate) async fn dial_upstream_tls(
    cfg: &ProxySettings,
    addrs: &[SocketAddr],
    sni: &str,
    agent_target: &str,
    port: u16,
    connector: &tokio_rustls::TlsConnector,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    match agent_config(cfg) {
        None => http1::connect_upstream_tls(addrs, sni, connector).await,
        Some(agent) => {
            let target =
                socks4_agent_target(cfg, addrs).unwrap_or_else(|| agent_target.to_string());
            let stream = connect_agent(cfg, &agent, &target, port).await?;
            let dns_name = rustls::pki_types::ServerName::try_from(sni.to_string()).ok()?;
            // One connect budget for the TLS step as well, so a stalled handshake
            // cannot hold a request open (the original applies no connect budget
            // at all on this path).
            tokio::time::timeout(http1::CONNECT_TIMEOUT, connector.connect(dns_name, stream))
                .await
                .ok()?
                .ok()
        }
    }
}

/// `dial_upstream_tls`, but without sending SNI (original `TlsSniPattern.None`).
///
/// The certificate is still verified - by the connector's custom verifier,
/// against `verify_host` (the requested domain). `target_host` is what the
/// second-level agent is asked to connect to - the URI host, the same name
/// `ConnectThroughProxyAsync` sends for HTTP and SOCKS5, or the first resolved
/// address for SOCKS4; SNI is never sent on the TLS leg, whether direct or
/// through the agent.
pub(crate) async fn dial_upstream_tls_no_sni(
    cfg: &ProxySettings,
    addrs: &[SocketAddr],
    _verify_host: &str,
    target_host: &str,
    port: u16,
    connector: &tokio_rustls::TlsConnector,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    match agent_config(cfg) {
        None => http1::connect_upstream_tls_no_sni(addrs, connector).await,
        Some(agent) => {
            let target = socks4_agent_target(cfg, addrs).unwrap_or_else(|| target_host.to_string());
            let stream = connect_agent(cfg, &agent, &target, port).await?;
            // The agent is a TCP endpoint; an IP ServerName suppresses SNI, and
            // the connector verifies the certificate against `verify_host`.
            let ip = stream.peer_addr().ok()?.ip();
            let dns_name = rustls::pki_types::ServerName::IpAddress(ip.into());
            tokio::time::timeout(http1::CONNECT_TIMEOUT, connector.connect(dns_name, stream))
                .await
                .ok()?
                .ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{select_config, test_tree};

    /// One line per handled request, in the original's own words and units:
    /// `{METHOD} {scheme}://{host}{path} responded {status} in {ms} ms`, with the
    /// client's path and no query (`request.Path` carries none).
    #[test]
    fn the_request_log_line_is_the_originals_text() {
        use std::time::Duration;
        assert_eq!(
            request_log_line(
                "GET",
                "https",
                "github.com",
                "/foo/bar?token=1",
                200,
                Duration::from_millis(12),
            ),
            "GET https://github.com/foo/bar responded 200 in 12 ms"
        );
        // An absolute-form target - the forward proxy's plain leg - contributes only
        // its path, because the scheme and authority are already spelled above.
        assert_eq!(
            request_log_line(
                "GET",
                "http",
                "example.com",
                "http://example.com/a/b?x=1",
                404,
                Duration::from_micros(1500),
            ),
            "GET http://example.com/a/b responded 404 in 1.5 ms"
        );
        // A target with no path still reports `/`.
        assert_eq!(
            request_log_line(
                "GET",
                "http",
                "example.com",
                "http://example.com",
                200,
                Duration::ZERO,
            ),
            "GET http://example.com/ responded 200 in 0 ms"
        );
    }

    /// The preflight answer is a header added to the real response rather than a
    /// response of its own: the preset `true` precedes the origin's own value
    /// (YARP concatenates), every other header stays, and a request without the
    /// hint is left exactly as it arrived.
    #[test]
    fn a_private_network_preflight_answers_with_a_header() {
        let preflight = http1::HttpRequest {
            method: "OPTIONS".to_string(),
            path: "http://example.com/p".to_string(),
            headers: vec![(
                "Access-Control-Request-Private-Network".to_string(),
                "true".to_string(),
            )],
            body: Vec::new(),
        };
        assert!(allow_private_network(&preflight));

        let mut head = http1::ResponseHead {
            status: 204,
            reason: "No Content".to_string(),
            headers: vec![
                ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
                (
                    "access-control-allow-private-network".to_string(),
                    "false".to_string(),
                ),
            ],
            http10: false,
            wire_len: 0,
        };
        apply_private_network_header(&mut head, allow_private_network(&preflight));
        assert_eq!(
            head.headers,
            vec![
                ("Access-Control-Allow-Origin".to_string(), "*".to_string()),
                (
                    "Access-Control-Allow-Private-Network".to_string(),
                    "true".to_string()
                ),
                (
                    "access-control-allow-private-network".to_string(),
                    "false".to_string()
                ),
            ]
        );

        // A GET carrying the hint is not a preflight, and a preflight without the
        // hint gets nothing added.
        let mut other = preflight.clone();
        other.method = "GET".to_string();
        assert!(!allow_private_network(&other));
        let mut untouched = http1::ResponseHead {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![("Content-Length".to_string(), "0".to_string())],
            http10: false,
            wire_len: 0,
        };
        apply_private_network_header(&mut untouched, false);
        assert_eq!(untouched.headers.len(), 1);
    }

    /// `TlsSniPattern` substitutes `@domain` (case-insensitively) with the request
    /// host and `@random` with a varying tick; `@ipaddress` is per connect attempt
    /// and is not expanded here.
    #[test]
    fn the_sni_template_expands_domain_and_random() {
        assert_eq!(
            expand_sni_template("SNI.@DOMAIN.example", "api.github.com"),
            "SNI.api.github.com.example"
        );
        let expanded = expand_sni_template("@random.example", "a.test");
        let tick = expanded.trim_end_matches(".example");
        assert!(
            tick.parse::<u128>().is_ok(),
            "unexpected @random expansion: {expanded}"
        );
        assert_eq!(
            expand_sni_template("@ipaddress.example", "a.test"),
            "@ipaddress.example"
        );
    }

    #[test]
    fn the_fake_user_agent_template_replaces_the_origin_case_insensitively() {
        let mut req = http1::HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![(
                "User-Agent".to_string(),
                "Chrome/150.0.6478.183".to_string(),
            )],
            body: Vec::new(),
        };
        apply_fake_user_agent(&mut req, "Watt/1.0 ${OrIgIn} ext");
        assert_eq!(
            req.header("User-Agent"),
            Some("Watt/1.0 Chrome/150.0.6478.183 ext")
        );

        // No inbound header at all: `${origin}` expands to the empty string,
        // and the header is created.
        let mut bare = http1::HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        apply_fake_user_agent(&mut bare, "Only ${origin}");
        assert_eq!(bare.header("User-Agent"), Some("Only "));
    }

    /// Multiple `User-Agent` lines are one `StringValues` to the original: the
    /// template sees the non-empty values comma-joined (`StringValues.ToString`)
    /// and the assignment collapses them into a single rewritten line.
    #[test]
    fn multiple_user_agent_lines_join_and_collapse() {
        let mut req = http1::HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("User-Agent".to_string(), "first".to_string()),
                ("X-Middle".to_string(), "1".to_string()),
                ("User-Agent".to_string(), String::new()),
                ("User-Agent".to_string(), "second".to_string()),
            ],
            body: Vec::new(),
        };
        apply_fake_user_agent(&mut req, "W[${origin}]");
        let agents: Vec<&str> = req
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(agents, vec!["W[first,second]"]);
        let names: Vec<&str> = req.headers.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(names, vec!["Host", "User-Agent", "X-Middle"]);
    }

    #[test]
    fn wildcard_matching() {
        let domains = vec![
            "*.pdx01.abs.hls.ttvnw.net".to_string(),
            "store.steampowered.com".to_string(),
        ];
        assert!(is_accelerated(
            "video-edge-1.pdx01.abs.hls.ttvnw.net",
            &domains
        ));
        assert!(is_accelerated("store.steampowered.com", &domains));
        assert!(!is_accelerated("store.steamstatic.com", &domains));
        assert!(!is_accelerated("example.com", &domains));
        // A manifest key is a `;`-separated blob (`DomainPattern.GeneralSeparator`),
        // and every sub-pattern of it is tested - the same split the PAC script
        // writes out.
        let blob = vec!["github.com;*.github.com".to_string()];
        assert!(is_accelerated("github.com", &blob));
        assert!(is_accelerated("codeload.github.com", &blob));
        assert!(!is_accelerated("notgithub.com", &blob));
        // The missing end anchor is the original's own looseness: a longer host
        // that merely starts with the pattern matches it.
        assert!(is_accelerated("github.com.evil.test", &blob));
        // A bare entry covers sub-domains only through its `*.` companion - which
        // is why the built-in data spells both (`create_pac` writes patterns as
        // spelled, and so does the original's script).
        let bare = vec!["githubusercontent.com".to_string()];
        assert!(is_accelerated("githubusercontent.com", &bare));
        assert!(!is_accelerated("avatars.githubusercontent.com", &bare));
        let both = vec!["githubusercontent.com;*.githubusercontent.com".to_string()];
        assert!(is_accelerated("avatars.githubusercontent.com", &both));
    }
    /// An absolute target's authority follows `Uri`: the scheme's default port
    /// fills in when none is written, and a bracketed IPv6 literal lands as the
    /// bare host.
    #[test]
    fn absolute_targets_take_the_scheme_default_port() {
        assert_eq!(
            absolute_host_port("example.com", 80),
            Some(("example.com".to_string(), 80))
        );
        assert_eq!(
            absolute_host_port("example.com:8080", 80),
            Some(("example.com".to_string(), 8080))
        );
        assert_eq!(
            absolute_host_port("[::1]", 443),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(
            absolute_host_port("[::1]:8443", 443),
            Some(("::1".to_string(), 8443))
        );
        // `Uri` reads a written-but-empty port as the scheme's default one;
        // "host:8080:" carries a colon in the host and is no URI at all.
        assert_eq!(
            absolute_host_port("example.com:", 80),
            Some(("example.com".to_string(), 80))
        );
        assert_eq!(
            absolute_host_port("[::1]:", 443),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(absolute_host_port("example.com:8080:", 80), None);
    }

    /// `TunnelMiddleware` reads the CONNECT authority back out of the
    /// `HostString` the proxy middleware stored: `Host` is `GetParts`' host
    /// half (brackets kept, a bare multi-colon value wrapped whole) and `Port`
    /// is `int.TryParse` with `NumberStyles.None` - anything else means 443.
    #[test]
    fn connect_targets_are_read_back_like_host_string() {
        assert_eq!(
            connect_host_port("example.com"),
            ("example.com".to_string(), None)
        );
        assert_eq!(
            connect_host_port("example.com:8080"),
            ("example.com".to_string(), Some(8080))
        );
        // A malformed port is ignored, not fatal.
        assert_eq!(
            connect_host_port("example.com:abc"),
            ("example.com".to_string(), None)
        );
        assert_eq!(
            connect_host_port("example.com:"),
            ("example.com".to_string(), None)
        );
        // `int.TryParse` rejects an overflow, so the port falls back to 443.
        assert_eq!(
            connect_host_port("example.com:99999999999"),
            ("example.com".to_string(), None)
        );
        // Valid int but outside the socket range: kept for the caller to
        // refuse like `DnsEndPoint`.
        assert_eq!(
            connect_host_port("example.com:99999"),
            ("example.com".to_string(), Some(99999))
        );
        // Brackets stay on the host half, so the result is not an IP literal.
        assert_eq!(
            connect_host_port("[::1]:8443"),
            ("[::1]".to_string(), Some(8443))
        );
        assert_eq!(connect_host_port("[::1]"), ("[::1]".to_string(), None));
        assert_eq!(connect_host_port("[::1]:abc"), ("[::1]".to_string(), None));
        // A bare multi-colon value is wrapped whole and has no port.
        assert_eq!(connect_host_port("::1"), ("[::1]".to_string(), None));
        assert_eq!(
            connect_host_port("a:b:c:443"),
            ("[a:b:c:443]".to_string(), None)
        );
        assert_eq!(connect_host_port(""), (String::new(), None));
    }

    /// A manifest project as the tests need it: patterns and order only.
    fn project(pattern: &str, order: i32) -> crate::model::AccelerateProject {
        crate::model::AccelerateProject {
            three_state_enable: Some(true),
            match_domain_names: pattern.to_string(),
            order,
            ..Default::default()
        }
    }

    /// A one-entry tree that pins `ip` for `pattern` - the original's
    /// `ReverseProxyConfig.IPAddress`.
    fn ip_tree(pattern: &str, ip: IpAddr) -> Vec<crate::manifest::Node> {
        test_tree(vec![crate::model::AccelerateProject {
            three_state_enable: Some(true),
            match_domain_names: pattern.to_string(),
            ip_address: vec![ip],
            ..Default::default()
        }])
    }

    /// A local project whose `ForwardDomainNames` is a hostname, i.e. the
    /// original's `ForwardDestination` alias.
    fn alias_project(pattern: &str, alias: &str) -> crate::model::AccelerateProject {
        crate::model::AccelerateProject {
            forward_domain_names: Some(alias.to_string()),
            ..project(pattern, 0)
        }
    }

    /// The addresses come from the entry the tree selects, and `*.example.com`
    /// needs the dot: neither the bare domain nor a two-label sub-domain is
    /// covered, which is `DomainPattern`'s `[^.]*\.example\.com` - narrower than
    /// the PAC's `shExpMatch` and than the certificate rule.
    #[test]
    fn configured_addresses_come_from_the_selected_entry() {
        let tree = test_tree(vec![crate::model::AccelerateProject {
            ip_address: vec![IpAddr::from([1, 1, 1, 1])],
            ..project("*.example.com", 0)
        }]);
        assert_eq!(
            select_config(&tree, "sub.example.com/x?y=1").unwrap().ips,
            vec![IpAddr::from([1, 1, 1, 1])]
        );
        // `*.example.com` requires the dot, so the bare domain has no entry at all -
        // the original forwards it under the default domain config, which carries no
        // addresses.
        assert!(select_config(&tree, "example.com").is_none());
        // `*` does not cross a dot, so a two-label sub-domain has no entry at all.
        assert!(select_config(&tree, "a.b.example.com").is_none());
        assert!(select_config(&tree, "other.test").is_none());
    }

    /// The connect alias is read from the same selection, and when two entries
    /// match one URL the sorted first one answers - the original enumerates its
    /// `SortedDictionary` and takes the first match.
    #[test]
    fn the_connect_alias_comes_from_the_selected_entry() {
        let tree = test_tree(vec![
            alias_project("*.example.com", "cdn.example.net"),
            alias_project("api.example.com", "api.example.net"),
        ]);
        // `api.example.com` sorts before `*.example.com`, so it answers for itself.
        assert_eq!(
            select_config(&tree, "api.example.com")
                .unwrap()
                .alias
                .as_deref(),
            Some("api.example.net")
        );
        assert_eq!(
            select_config(&tree, "www.example.com")
                .unwrap()
                .alias
                .as_deref(),
            Some("cdn.example.net")
        );
        assert!(select_config(&tree, "example.com").is_none());
    }

    /// The alias attempt owns every endpoint it was given; the requested host's
    /// answers only contribute addresses the alias (or manifest) did not cover.
    #[test]
    fn the_host_fallback_skips_endpoints_already_tried() {
        let mut tried = vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([2, 2, 2, 2])];
        let fresh = fresh_host_endpoints(
            &[
                IpAddr::from([2, 2, 2, 2]),
                IpAddr::from([3, 3, 3, 3]),
                IpAddr::from([1, 1, 1, 1]),
            ],
            &mut tried,
            443,
        );
        assert_eq!(
            fresh,
            vec![SocketAddr::new(IpAddr::from([3, 3, 3, 3]), 443)]
        );
        assert_eq!(tried.len(), 3);
        // A second pass over the same answers finds nothing new.
        assert!(fresh_host_endpoints(&[IpAddr::from([3, 3, 3, 3])], &mut tried, 443).is_empty());
    }

    /// The manifest's own pattern rule (`DomainPattern`): `*` cannot cross a dot,
    /// the match is anchored at the start only, it is case-insensitive, and a
    /// pattern that begins with `/` is a raw regular expression.
    #[test]
    fn manifest_patterns_are_prefix_anchored_wildcards() {
        assert!(pattern_matches("*.example.com", "www.example.com/keep"));
        // `*` stands for one label only, so a deeper name is not covered - unlike
        // the PAC's `shExpMatch` and the certificate rule in `domain_matches`.
        assert!(!pattern_matches("*.example.com", "a.b.example.com"));
        // The bare domain is not covered either: the pattern needs the dot.
        assert!(!pattern_matches("*.example.com", "example.com"));
        // No end anchor: a path-scoped pattern matches under its prefix, and so
        // does a plain pattern match a longer subject (the original behaves the
        // same way, however surprising that is).
        assert!(pattern_matches(
            "example.com/assets",
            "example.com/assets/x.js"
        ));
        assert!(pattern_matches("example.com", "example.com.evil.test/x"));
        assert!(pattern_matches("EXAMPLE.com", "example.com/x"));
        // `/`-prefixed sub-patterns are regular expressions, `;` separates them.
        assert!(pattern_matches("/^api\\.", "api.example.com"));
        assert!(!pattern_matches("/^api\\.", "www.example.com"));
        assert!(pattern_matches("a.com;b.com", "b.com/x"));
        // An empty blob matches nothing, as an empty `DomainPattern` throws there.
        assert!(!pattern_matches("", "example.com"));
    }

    /// `DomainPattern.CompareTo`: `Order` first, then fewer segments, then the
    /// segments from the right with `*` above every other character - which is why
    /// an exact key enumerates before the wildcard that also matches it.
    #[test]
    fn patterns_sort_by_order_then_by_shape() {
        use std::cmp::Ordering;
        assert_eq!(
            compare_domain_patterns("api.example.com", "*.example.com"),
            Ordering::Less
        );
        assert_eq!(
            compare_domain_patterns("example.com", "*.example.com"),
            Ordering::Less,
            "a literal label sorts below `*`"
        );
        assert_eq!(
            compare_domain_patterns("com", "a.com"),
            Ordering::Less,
            "fewer segments sort first"
        );
        assert_eq!(
            compare_domain_patterns("*.example.com", "*.example.com"),
            Ordering::Equal
        );
    }

    /// The subject is the URL minus the scheme (`GetDisplayUrl` semantics): the
    /// Host header's value verbatim - a port is there exactly when the client
    /// wrote one, a written default port included - then the path and query.
    #[test]
    fn the_match_subject_carries_the_authority_and_the_path() {
        assert_eq!(
            url_subject("example.com", None, "/x?y=1"),
            "example.com/x?y=1"
        );
        assert_eq!(
            url_subject("example.com", Some(443), "/x?y=1"),
            "example.com:443/x?y=1",
            "GetDisplayUrl keeps a written default port"
        );
        assert_eq!(url_subject("example.com", Some(80), "/"), "example.com:80/");
        assert_eq!(
            url_subject("example.com", Some(8443), ""),
            "example.com:8443",
            "a non-default port stays in the authority"
        );
    }

    #[test]
    fn only_plain_http_targets_are_redirect_candidates() {
        assert!(is_plain_http("http://example.com/a?b=1"));
        assert!(is_plain_http("HTTP://example.com/"));
        assert!(!is_plain_http("https://example.com/"));
        assert!(!is_plain_http("example.com/"));
        // A target whose first seven bytes are not a char boundary must not panic.
        assert!(!is_plain_http("日本語.example.com"));
    }

    #[test]
    fn the_pollution_guard_mirrors_the_original_is_domain_and_loopback_test() {
        // `IsDomain`: a dotted name needs a lookup and is guarded; an IP literal or
        // a dotless name is not - `localhost` is exactly the case a local
        // developer hits, and the original never guard-refuses it.
        assert!(is_domain_form("poisoned.test"));
        assert!(!is_domain_form("127.0.0.1"));
        assert!(!is_domain_form("::1"));
        assert!(!is_domain_form("localhost"));
        // The guard's offline fixtures are dotted names the DoH stubs decide;
        // carrying a dot and not parsing as an IP is what puts them in front of
        // the guard.
        assert!(is_domain_form("localhost."));
        // `ip == null || IPAddress.IsLoopback(ip)`: an empty answer is poisoned
        // (the chain could not resolve, or every endpoint failed).
        assert!(is_dns_poisoned(&[]));
        assert!(is_dns_poisoned(&[IpAddr::from([127, 0, 0, 1])]));
        assert!(is_dns_poisoned(&["::1".parse::<IpAddr>().unwrap()]));
        // The whole 127.0.0.0/8 counts, like `IPAddress.IsLoopback`.
        assert!(is_dns_poisoned(&[IpAddr::from([127, 5, 6, 7])]));
        // A public answer passes ...
        assert!(!is_dns_poisoned(&[IpAddr::from([203, 0, 113, 7])]));
        // ... and only the *first* answer decides, exactly as `FirstOrDefaultAsync`
        // does: of `203.0.113.7` then `127.0.0.1`, the leading public address wins.
        assert!(!is_dns_poisoned(&[
            IpAddr::from([203, 0, 113, 7]),
            IpAddr::from([127, 0, 0, 1])
        ]));
    }

    /// Drive the forward proxy over a real loopback socket pair and return the
    /// raw response bytes (the redirect, the forwarded answer and the 502 path
    /// all end offline).
    async fn proxy_response(
        accelerated: bool,
        enable_redirect: bool,
        only_enable_proxy_script: bool,
        tree: Vec<crate::manifest::Node>,
        target: &str,
    ) -> String {
        let cfg = ProxySettings {
            enable_http_proxy_to_https: enable_redirect,
            only_enable_proxy_script,
            ..Default::default()
        };
        let mut domains = Vec::new();
        if accelerated {
            domains.push("store.steampowered.com".to_string());
        }
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            config: Arc::new(RwLock::new(cfg)),
            domains: Arc::new(RwLock::new(domains)),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
            manifest: Arc::new(RwLock::new(tree)),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        // Kestrel requires the Host header of an absolute-form request to match
        // the target authority.
        let host = if target.starts_with("http://") || target.starts_with("https://") {
            http1::absolute_target_authority(target).unwrap_or_else(|| "127.0.0.1".to_string())
        } else {
            "127.0.0.1".to_string()
        };
        client
            .write_all(
                format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut buf),
        )
        .await
        .expect("the proxy did not answer within 5s")
        .unwrap();
        task.await.unwrap().unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    /// Real-network smoke test for the plain HTTP forward leg: an absolute-form
    /// request for github.com is dialled to the manifest's pinned address on
    /// port 80 and the origin's redirect is relayed. Ignored: needs the public
    /// network.
    #[tokio::test]
    #[ignore = "network"]
    async fn a_real_github_http_request_is_forwarded_by_the_plain_proxy() {
        let entry: crate::model::AccelerateProject = serde_json::from_str(
            r#"{"id":"gh","name":"GitHub","match_domain_names":"github.com",
                 "forward_domain_names":"20.207.73.82",
                 "ignore_ssl_cert_verification":true,"three_state_enable":true}"#,
        )
        .unwrap();
        let cfg = ProxySettings {
            enable_http_proxy_to_https: false,
            use_doh: false,
            ..Default::default()
        };
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            config: Arc::new(RwLock::new(cfg)),
            domains: Arc::new(RwLock::new(vec!["github.com".to_string()])),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
            manifest: Arc::new(RwLock::new(crate::manifest::test_tree(vec![entry]))),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                b"GET http://github.com/ HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            client.read_to_end(&mut buf),
        )
        .await
        .expect("the proxy did not answer within 15s")
        .unwrap();
        let head = String::from_utf8_lossy(&buf);
        assert!(
            head.starts_with("HTTP/1.1 301")
                || head.starts_with("HTTP/1.1 302")
                || head.starts_with("HTTP/1.1 200"),
            "{}",
            &head[..head.len().min(300)]
        );
        task.await.unwrap().unwrap();
    }

    /// Real-network smoke test for the System/PAC CONNECT leg: the plaintext
    /// proxy answers the CONNECT, sniffs the TLS record, hands the tunnel to the
    /// decrypting leg, and reaches the manifest's pinned GitHub address with a
    /// client that trusts the test CA. Ignored: needs the public network.
    #[tokio::test]
    #[ignore = "network"]
    async fn a_real_github_connect_tunnel_is_decrypted_and_forwarded() {
        let root = crate::cert::test_root();
        let entry: crate::model::AccelerateProject = serde_json::from_str(
            r#"{"id":"gh","name":"GitHub","match_domain_names":"github.com",
                 "forward_domain_names":"20.207.73.82",
                 "ignore_ssl_cert_verification":true,"three_state_enable":true}"#,
        )
        .unwrap();
        let tree = crate::manifest::test_tree(vec![entry]);
        let cfg = ProxySettings {
            use_doh: false,
            ..Default::default()
        };
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let (mitm_log_tx, _mitm_log_rx) = tokio::sync::mpsc::unbounded_channel();
        let mitm_rt = crate::mitm::MitmRuntime {
            cm: Arc::new(crate::cert::CertificateManager::with_root(root.clone())),
            cache: Arc::new(crate::cert::LeafCache::default()),
            root: root.clone(),
            config: Arc::new(RwLock::new(cfg.clone())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx: mitm_log_tx,
            domains: Arc::new(RwLock::new(Vec::new())),
            manifest: Arc::new(RwLock::new(tree.clone())),
        };
        let rt = FwdRuntime {
            config: Arc::new(RwLock::new(cfg)),
            domains: Arc::new(RwLock::new(vec!["github.com".to_string()])),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: Some(Arc::new(mitm_rt)),
            upstream_pool: Arc::default(),
            manifest: Arc::new(RwLock::new(tree)),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = client.read(&mut byte).await.unwrap();
            if n == 0 {
                break;
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        crate::mitm::ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("github.com").unwrap(),
                client,
            )
            .await
            .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        // The tunnel closes without a TLS `close_notify` after the response, which
        // rustls reports as `UnexpectedEof`; the bytes already read are the answer.
        let mut answer = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_secs(3), tls.read(&mut buf)).await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => answer.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&answer);
        assert!(
            text.starts_with("HTTP/1.1 200")
                || text.starts_with("HTTP/1.1 301")
                || text.starts_with("HTTP/1.1 302"),
            "{}",
            &text[..text.len().min(300)]
        );
        task.await.unwrap().unwrap();
    }

    /// Kestrel keeps an HTTP/1.1 proxy connection open for the next request;
    /// two absolute-form requests over one client connection must each be
    /// forwarded. The upstream here answers `Connection: close` with a
    /// `Content-Length` - that closes the upstream hop, not the client's:
    /// YARP strips the header and the client response must not carry it.
    #[tokio::test]
    async fn a_plain_proxy_connection_serves_two_requests_in_a_row() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            for body in [&b"one"[..], &b"two"[..]] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while sock.read(&mut byte).await.unwrap_or(0) == 1 {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                sock.write_all(body).await.unwrap();
                sock.flush().await.unwrap();
            }
        });

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (server, _) = proxy.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));

        let cases: [(&str, &[u8]); 2] = [("/a", b"one"), ("/b", b"two")];
        for (path, expected) in cases {
            client
                .write_all(
                    format!(
                        "GET http://127.0.0.1:{}{path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                        up_addr.port(),
                        up_addr.port()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let read =
                    tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut byte))
                        .await
                        .expect("no response within 5s")
                        .unwrap();
                assert!(read != 0, "the proxy closed before {path}");
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).to_string();
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
            assert!(!text.contains("Connection: close"), "{text}");
            let mut body = [0u8; 3];
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.read_exact(&mut body),
            )
            .await
            .expect("no body within 5s")
            .unwrap();
            assert_eq!(&body[..], expected, "wrong body for {path}");
        }

        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("the proxy did not finish within 5s")
            .unwrap()
            .unwrap();
        upstream.await.unwrap();
    }

    /// The plain leg keeps idle keep-alive connections like the original's
    /// `HttpClient`: a second client connection to the same origin reuses the
    /// first one's upstream socket instead of dialling again.
    #[tokio::test]
    async fn a_second_request_reuses_the_pooled_upstream_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let accepted = Arc::new(Mutex::new(0usize));
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let accepted_srv = accepted.clone();
        let seen_srv = seen.clone();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            *accepted_srv.lock().unwrap() += 1;
            for body in ["one", "two"] {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while sock.read(&mut byte).await.unwrap_or(0) == 1 {
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                seen_srv
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).to_string());
                sock.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{body}").as_bytes(),
                )
                .await
                .unwrap();
                sock.flush().await.unwrap();
            }
        });

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let accept_rt = rt.clone();
        let accept = tokio::spawn(async move {
            for _ in 0..2 {
                let (client, _) = proxy.accept().await.unwrap();
                let rt = accept_rt.clone();
                tokio::spawn(async move {
                    let _ = handle_conn(client, rt).await;
                });
            }
        });

        for (path, expected, name) in [("/a", "one", "/a"), ("/b", "two", "/b")] {
            let mut client = TcpStream::connect(proxy_addr).await.unwrap();
            client
                .write_all(
                    format!(
                        "GET http://127.0.0.1:{}{path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                        up_addr.port(),
                        up_addr.port()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut answer = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.read_to_end(&mut answer),
            )
            .await
            .expect("no answer within 5s")
            .unwrap();
            let text = String::from_utf8_lossy(&answer);
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
            assert!(text.ends_with(expected), "{name}: {text}");
        }

        accept.await.unwrap();
        server.await.unwrap();
        assert_eq!(
            *accepted.lock().unwrap(),
            1,
            "the second request dialled a new upstream"
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen[0].starts_with("GET /a HTTP/1.1\r\n"), "{}", seen[0]);
        assert!(seen[1].starts_with("GET /b HTTP/1.1\r\n"), "{}", seen[1]);
    }

    /// Handler generations: the first handler lives 10 s from its first use, and
    /// a request after the deadline starts a new generation whose pool is empty -
    /// the old connection is not reused even though it is young.
    #[tokio::test]
    async fn an_expired_handler_generation_retires_its_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let pool = super::PlainUpstreamPool::default();
        let now = std::time::Instant::now();
        // The first generation began 15 s ago; its 10 s window is over, so the
        // connection (created 5 s ago) belongs to a retired handler.
        pool.put(
            "generation.test",
            addr.port(),
            client,
            now - std::time::Duration::from_secs(5),
            now - std::time::Duration::from_secs(15),
            None,
        );
        assert!(pool.take("generation.test", addr.port()).is_none());

        // A connection established under the current generation is reusable.
        let client = TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let fresh = std::time::Instant::now();
        pool.put("generation.test", addr.port(), client, fresh, fresh, None);
        assert!(pool.take("generation.test", addr.port()).is_some());
    }

    /// A pooled connection can die between the liveness check and the write.
    /// An idempotent request must then redial and succeed once, like
    /// `SocketsHttpHandler`; the client never sees the stale attempt.
    #[tokio::test]
    async fn a_stale_pooled_connection_is_replaced_for_an_idempotent_request() {
        // The real origin.
        let real = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real.local_addr().unwrap();
        let real_seen = tokio::spawn(async move {
            let (mut sock, _) = real.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        // A pooled connection that looks idle until it is written to, then dies.
        let stale = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stale_addr = stale.local_addr().unwrap();
        let stale_task = tokio::spawn(async move {
            let (mut sock, _) = stale.accept().await.unwrap();
            let mut byte = [0u8; 1];
            let _ = sock.read(&mut byte).await;
        });
        let stale_conn = TcpStream::connect(stale_addr).await.unwrap();

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        // Keyed as if it belonged to the real origin.
        rt.upstream_pool.put(
            "127.0.0.1",
            real_addr.port(),
            stale_conn,
            std::time::Instant::now(),
            std::time::Instant::now(),
            None,
        );

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (server, _) = proxy.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    real_addr.port(),
                    real_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut answer),
        )
        .await
        .expect("no answer within 5s")
        .unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("ok"), "{text}");

        task.await.unwrap().unwrap();
        stale_task.await.unwrap();
        let seen = real_seen.await.unwrap();
        assert!(seen.starts_with("GET /x HTTP/1.1\r\n"), "{seen}");
    }

    #[tokio::test]
    async fn an_accelerated_plain_http_request_is_redirected_to_https() {
        // The port is dropped and the path + query are kept, like
        // `Redirect("https://" + Request.Host.Host + RawUrl())`.
        let answer = proxy_response(
            true,
            true,
            false,
            Vec::new(),
            "http://store.steampowered.com:8080/foo?x=1",
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 302 Found\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("\r\nLocation: https://store.steampowered.com/foo?x=1\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("\r\nConnection: close\r\n"),
            "unexpected answer: {answer}"
        );
    }

    /// `Response.Redirect` appends `RawUrl()`: the decoded path of the target,
    /// so `%66oo` appears as `foo` in the Location.
    #[tokio::test]
    async fn an_accelerated_redirect_uses_the_decoded_location() {
        let answer = proxy_response(
            true,
            true,
            false,
            Vec::new(),
            "http://store.steampowered.com/%66oo?x=1",
        )
        .await;
        assert!(
            answer.contains("\r\nLocation: https://store.steampowered.com/foo?x=1\r\n"),
            "unexpected answer: {answer}"
        );
    }

    /// `RequestLoggingMiddleware` logs Kestrel's decoded `Path` without the
    /// query, and an absolute target loses its authority on the way.
    #[test]
    fn the_request_log_uses_the_decoded_path() {
        assert_eq!(
            request_log_line(
                "GET",
                "https",
                "github.com",
                "/a%41?x=1",
                200,
                std::time::Duration::ZERO
            ),
            "GET https://github.com/aA responded 200 in 0 ms"
        );
        assert_eq!(
            request_log_line(
                "GET",
                "http",
                "h",
                "http://h/b%2Fc?q",
                302,
                std::time::Duration::ZERO
            ),
            "GET http://h/b/c responded 302 in 0 ms"
        );
        // Origin-form runs the same `PathNormalizer` as h2: decodes and removes
        // dot segments (probed); only an absolute target goes through
        // `Uri.LocalPath`, which collapses them as well.
        assert_eq!(
            request_log_line(
                "GET",
                "http",
                "h",
                "/a/../b?x=1",
                200,
                std::time::Duration::ZERO
            ),
            "GET http://h/b responded 200 in 0 ms"
        );
        assert_eq!(
            request_log_line(
                "GET",
                "http",
                "h",
                "http://h/a/../b",
                200,
                std::time::Duration::ZERO
            ),
            "GET http://h/b responded 200 in 0 ms"
        );
    }

    /// The middleware presets `true` before YARP's concatenating copy: the
    /// preset line comes first and the origin's own value(s) follow.
    #[test]
    fn the_pna_preset_precedes_the_origin_values() {
        let mut head = http1::ResponseHead {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![(
                "Access-Control-Allow-Private-Network".to_string(),
                "origin".to_string(),
            )],
            http10: false,
            wire_len: 0,
        };
        apply_private_network_header(&mut head, true);
        let values: Vec<&str> = head
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Access-Control-Allow-Private-Network"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(values, vec!["true", "origin"]);

        // Without the preflight nothing is preset, and the origin value stays.
        let mut head = http1::ResponseHead {
            status: 200,
            reason: "OK".to_string(),
            headers: vec![(
                "Access-Control-Allow-Private-Network".to_string(),
                "origin".to_string(),
            )],
            http10: false,
            wire_len: 0,
        };
        apply_private_network_header(&mut head, false);
        assert_eq!(head.headers.len(), 1);
    }

    #[tokio::test]
    async fn an_unmatched_host_is_not_redirected() {
        // A dotless name is outside the original's default-config scope
        // (`IsDomain` needs a dot), so no redirect applies. The target is a
        // local port with nothing listening, so the unmatched request takes the
        // dial-by-name branch (P2-9b) and is answered offline: the dial is refused
        // and the answer is the 502. `localhost` is resolved by the system
        // resolver itself, so the test touches no network.
        let answer = proxy_response(false, true, false, Vec::new(), "http://localhost:1/foo").await;
        assert!(
            answer.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(!answer.contains("Location:"), "unexpected answer: {answer}");
    }

    /// The original's default config covers every domain-like host (`IsDomain`
    /// needs a dot): once the guard has passed, a plain-http request is
    /// redirected exactly like a manifested one.
    #[tokio::test]
    async fn an_unmatched_clean_domain_is_redirected_when_http_proxy_to_https_is_on() {
        let doh = doh_stub("192.0.2.9").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        };
        let answer = handle_http_answer(cfg, "http://clean.example./a?x=1").await;
        assert!(
            answer.starts_with("HTTP/1.1 302 Found\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("\r\nLocation: https://clean.example./a?x=1\r\n"),
            "unexpected answer: {answer}"
        );
    }

    /// `Request.Scheme` is the *connection's* scheme, so an absolute `https://`
    /// target on the plain proxy is redirected too - the original answers it a
    /// 302 to the very same URL.
    #[tokio::test]
    async fn an_absolute_https_target_on_the_plain_proxy_is_redirected_too() {
        let doh = doh_stub("192.0.2.9").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        };
        let answer = handle_http_answer(cfg, "https://clean.example./x").await;
        assert!(
            answer.starts_with("HTTP/1.1 302 Found\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("\r\nLocation: https://clean.example./x\r\n"),
            "unexpected answer: {answer}"
        );
    }

    #[tokio::test]
    async fn an_unmatched_domain_with_a_loopback_doh_answer_is_refused_with_500() {
        // `HttpReverseProxyMiddleware` L100-L111 runs the guard through
        // `DnsAnalysisServiceSwitchImpl`: with `UseDoh` the DoH endpoint answers
        // and the server list is ignored, so a loopback (or empty) DoH answer is
        // the polluted shape and gets the 500 before anything is dialled.
        let doh = doh_stub("127.0.0.1").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        };
        let answer = handle_http_answer(cfg, "http://blocked.example./foo").await;
        assert!(
            answer.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(answer.contains("DNS 污染"), "unexpected answer: {answer}");
        // Kestrel's `WriteAsync` sets no Content-Type/Length: the 1.1 body is
        // chunked and the unknown PNA header would follow the known block.
        assert!(
            answer.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(!answer.contains("Content-Type:"), "{answer}");
        assert!(!answer.contains("Content-Length:"), "{answer}");
    }

    #[tokio::test]
    async fn an_unmatched_domain_dials_the_doh_answer() {
        // The stub answers `0.0.0.0`, which the guard accepts (it is not a
        // loopback literal) and `DomainResolver`'s default branch dials: the port
        // is closed, so the attempt is refused and answered 502.
        let doh = doh_stub("0.0.0.0").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            // The plain-http -> https redirect defaults on and would answer a
            // clean domain-like target with 302 before any dial.
            enable_http_proxy_to_https: false,
            ..Default::default()
        };
        let answer = handle_http_answer(cfg, "http://probe.example.:1/foo").await;
        assert!(
            answer.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(!answer.contains("DNS 污染"), "unexpected answer: {answer}");
    }

    #[tokio::test]
    async fn an_unmatched_domain_answered_with_a_public_address_is_not_guard_refused() {
        // The guard must not over-block: a domain-like host outside the manifest
        // whose DoH answer is public passes it and is forwarded as usual. The
        // target is the machine's own name with a trailing dot, so the name is
        // domain-like. The second-level agent makes the forwarding observable
        // offline: it is handed the name and relays to the loopback marker
        // upstream, so nothing is dialled at the machine's own addresses.
        let name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .expect("no machine name in the environment");
        let (agent_addr, _captured) = fake_http_agent(marker_upstream().await).await;
        let doh = doh_stub("203.0.113.7").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            enable_http_proxy_to_https: false,
            ..agent_enabled(agent_addr)
        };
        let answer = handle_http_answer(cfg, &format!("http://{name}.:8080/foo")).await;
        assert!(
            !answer.starts_with("HTTP/1.1 500 "),
            "the guard refused a publicly answered name: {answer}"
        );
        assert!(answer.contains("via-agent"), "unexpected answer: {answer}");
    }

    /// The guard is handed `Request.Host.Value` - the raw Host header, port
    /// included - so `host:8080` finds no answer and answers the 500, while the
    /// bare name resolves and redirects.
    #[tokio::test]
    async fn the_guard_queries_the_host_header_with_its_port() {
        let doh =
            crate::dns::doh_named_stub("clean.example", std::net::Ipv4Addr::new(192, 0, 2, 9))
                .await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        };
        let answer = handle_http_answer(cfg, "http://clean.example:8080/foo").await;
        assert!(
            answer.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(answer.contains("DNS 污染"), "unexpected answer: {answer}");

        let doh =
            crate::dns::doh_named_stub("clean.example", std::net::Ipv4Addr::new(192, 0, 2, 9))
                .await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        };
        let answer = handle_http_answer(cfg, "http://clean.example/foo").await;
        assert!(
            answer.starts_with("HTTP/1.1 302 Found\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("\r\nLocation: https://clean.example/foo\r\n"),
            "unexpected answer: {answer}"
        );
    }

    /// `Request.Host.Value` is empty for an HTTP/1.0 absolute-form request
    /// without a Host header: the guard queries the empty name, and the empty
    /// answer is the pollution 500 - there is no fallback to the target host.
    #[tokio::test]
    async fn a_guard_without_a_host_header_queries_the_empty_name() {
        let doh =
            crate::dns::doh_named_stub("probe.example", std::net::Ipv4Addr::new(192, 0, 2, 9))
                .await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        };
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(cfg)),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let req = http1::HttpRequest {
            method: "GET".to_string(),
            path: "http://probe.example.:9/x".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let task = tokio::spawn(async move {
            handle_http(&mut server, req, &rt).await.unwrap();
        });
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut buf),
        )
        .await
        .expect("the guard never answered")
        .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "{text}"
        );
        assert!(text.contains("DNS 污染"), "{text}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_unmatched_domain_is_forwarded_at_the_doh_answer() {
        // `DomainResolver`'s default branch reads the DoH stub, which answers
        // `127.0.0.1`: the stand-in origin listens there and the dial reaches
        // it locally. A dotless host keeps the pollution guard out of the way
        // (it only covers domain-like names); no second-level agent is on.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nvia-doh-answer",
                    )
                    .await;
                let _ = sock.flush().await;
            }
        });
        let doh = doh_stub("127.0.0.1").await;
        let answer = handle_http_with(
            ProxySettings {
                use_doh: true,
                custom_doh_address: doh,
                enable_http_proxy_to_https: false,
                ..Default::default()
            },
            // The interception set makes the name accelerated, so the guard steps
            // aside; there is no manifest entry, and the unmatched dial reads the
            // DoH answer (`127.0.0.1`) instead of the OS resolver.
            vec!["probe.example.".to_string()],
            Vec::new(),
            &format!("http://probe.example.:{port}/foo"),
            std::time::Duration::from_secs(20),
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("via-doh-answer"),
            "unexpected answer: {answer}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn an_accelerated_domain_is_not_guard_refused() {
        // The guard's first gate factor (`!accelerated`): an accelerated host is
        // resolved through B's own DoH chain and never reaches the guard, so even an
        // answer the guard refuses for an unmatched name (`127.0.0.1` here) is
        // forwarded as usual. The accelerated set is seeded with `localhost.` on
        // purpose: the system answer for that name *is* loopback, so a guard that
        // wrongly applied to it would answer 500 and this case would fail - which
        // keeps it offline and discriminating, unlike a real accelerator name whose
        // system answer is unknown and would have to be looked up for real. The
        // plain-http -> https redirect is switched off (it defaults on, and an
        // accelerated plain-http target would be answered with 302 *before* any
        // lookup); the redirect has its own case.
        let doh = doh_stub("127.0.0.1").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            enable_http_proxy_to_https: false,
            ..Default::default()
        };
        let domains = vec!["localhost.".to_string()];
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nvia-accelerated",
                    )
                    .await;
                let _ = sock.flush().await;
            }
        });
        let answer = handle_http_with(
            cfg,
            domains,
            Vec::new(),
            &format!("http://localhost.:{port}/foo"),
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("via-accelerated"),
            "unexpected answer: {answer}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn a_configured_address_keeps_the_guard_out_of_the_way() {
        // The guard's gate is the manifest lookup: a name the manifest does
        // configure is the original's configured config, not its default one,
        // so the guard does not apply. The name is `localhost.` - the very
        // target the 500 case above refuses, because its system answer is
        // loopback - so a guard that applied anyway would answer 500 here
        // rather than reach the configured origin. No lookup happens on this
        // path at all (`!accelerated` keeps B's DoH chain out, and the
        // configured address is the whole candidate sequence). The redirect is
        // switched off: a manifested plain-http target would otherwise be
        // answered 302 before any dial, exactly like the original.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nvia-configured",
                    )
                    .await;
                let _ = sock.flush().await;
            }
        });
        let configured = ip_tree("localhost.", IpAddr::from([127, 0, 0, 1]));
        let answer = handle_http_with(
            ProxySettings {
                enable_http_proxy_to_https: false,
                ..Default::default()
            },
            Vec::new(),
            configured,
            &format!("http://localhost.:{port}/foo"),
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("via-configured"),
            "unexpected answer: {answer}"
        );
        fake.abort();
    }

    #[tokio::test]
    async fn an_agent_does_not_bypass_the_pollution_guard() {
        // The guard runs *before* the agent branch, as the original reaches its
        // guard for a domain-like host whatever its agent setting is (only a
        // non-domain host takes its agent branch). The name resolves to loopback,
        // so the guard refuses it and the agent is never handed anything - a
        // second-level agent must not make a poisoned name reachable.
        let (agent_addr, _captured) = fake_http_agent(marker_upstream().await).await;
        // The analysis chain reads DoH (UseDoh) or the configured plain
        // servers, never the OS hosts file; a stub answering loopback is the
        // guard's exact shape, entirely offline.
        let doh = doh_stub("127.0.0.1").await;
        let cfg = ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..agent_enabled(agent_addr)
        };
        let answer = handle_http_answer(cfg, "http://localhost.:8080/foo").await;
        assert!(
            answer.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            !answer.contains("via-agent"),
            "the agent was used: {answer}"
        );
    }

    #[tokio::test]
    async fn an_unmatched_ip_literal_target_is_forwarded_upstream() {
        // P2-9b: the manifest knows nothing about this host, which used to mean an
        // empty candidate sequence and a 502 for every http request. An IP literal
        // needs no lookup at all (`ToSocketAddrs` passes it straight through), so
        // the request now reaches the origin - checked against a loopback upstream,
        // entirely offline.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nvia-ip-addr",
            )
            .await
            .unwrap();
        });
        let target = format!("http://127.0.0.1:{upstream_port}/foo");
        let answer = handle_http_answer(ProxySettings::default(), &target).await;
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("via-ip-addr"),
            "unexpected answer: {answer}"
        );
        fake.await.unwrap();
    }

    /// Drive `handle_http` directly under a configuration of the test's choosing
    /// and return the answer (`proxy_response` fixes the settings, this does not).
    async fn handle_http_answer(cfg: ProxySettings, target: &str) -> String {
        handle_http_with(
            cfg,
            Vec::new(),
            Vec::new(),
            target,
            std::time::Duration::from_secs(5),
        )
        .await
    }

    /// `handle_http_answer` with the manifest tables and the answer budget as
    /// arguments: `domains` seeds the accelerated set and `configured` the manifest
    /// addresses (`handle_http_answer` leaves both empty, and `proxy_response` sets
    /// neither settings nor tables). The budget is a parameter because a test that
    /// dials the *system* answer of a name spends one connect attempt per endpoint
    /// the OS yields, and an unreachable link-local endpoint costs about two
    /// seconds - enough to sit uncomfortably close to the fixed five.
    /// A `Redirect` destination is dialled in place of the requested host, with the
    /// destination's own authority in the `Host` header and the path kept - the
    /// plaintext (port other than 443) half of the original's `UriBuilder`, which
    /// this leg can serve in the clear.
    #[tokio::test]
    async fn a_redirect_destination_is_dialled_with_its_own_authority() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let seen = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = format!("received:{seen}");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        let tree = test_tree(vec![crate::model::AccelerateProject {
            three_state_enable: Some(true),
            match_domain_names: "src.test".to_string(),
            proxy_type: crate::model::ProxyType::Redirect,
            forward_domain_names: Some("127.0.0.1".to_string()),
            port,
            ..Default::default()
        }]);
        let answer = handle_http_full(
            ProxySettings {
                // The plain-http -> https redirect would answer the manifested
                // target with 302 before the destination is ever consulted.
                enable_http_proxy_to_https: false,
                ..Default::default()
            },
            Vec::new(),
            tree,
            "http://src.test/foo",
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            answer.contains("GET /foo HTTP/1.1\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("Host: 127.0.0.1\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            !answer.contains("src.test"),
            "the destination must replace the requested host: {answer}"
        );
        fake.abort();
    }

    async fn handle_http_with(
        cfg: ProxySettings,
        domains: Vec<String>,
        tree: Vec<crate::manifest::Node>,
        target: &str,
        limit: std::time::Duration,
    ) -> String {
        handle_http_full(cfg, domains, tree, target, limit).await
    }

    /// `handle_http_full` and the flow that run reported.
    async fn handle_http_and_flow(
        cfg: ProxySettings,
        tree: Vec<crate::manifest::Node>,
        target: &str,
    ) -> (String, crate::proxy::FlowStatistics) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let stats = Arc::new(Mutex::new(crate::proxy::FlowStats::default()));
        let rt = FwdRuntime {
            config: Arc::new(RwLock::new(cfg)),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: stats.clone(),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
            manifest: Arc::new(RwLock::new(tree)),
        };
        // Kestrel requires the Host header of an absolute-form request to match
        // the target authority, and the middleware's guard queries
        // `Request.Host.Value`: a synthesized request must carry that authority,
        // not the local listener's address.
        let host = if target.starts_with("http://") || target.starts_with("https://") {
            http1::absolute_target_authority(target).unwrap_or_else(|| "127.0.0.1".to_string())
        } else {
            "127.0.0.1".to_string()
        };
        let req = http1::HttpRequest {
            method: "GET".to_string(),
            path: target.to_string(),
            headers: vec![("Host".to_string(), host)],
            body: Vec::new(),
        };
        let task = tokio::spawn(async move {
            handle_http(&mut server, req, &rt).await.unwrap();
        });
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut buf),
        )
        .await
        .expect("the handler did not answer within its budget")
        .unwrap();
        task.await.unwrap();
        let flow = stats.lock().unwrap().statistics(std::time::Instant::now());
        (String::from_utf8_lossy(&buf).to_string(), flow)
    }

    /// The counters follow the bytes rather than an estimate: everything handed to
    /// the client is the download, and the request that came off it is the upload.
    #[tokio::test]
    async fn the_forward_leg_reports_the_bytes_it_relays() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
                let _ = sock.flush().await;
            }
        });
        let tree = test_tree(vec![crate::model::AccelerateProject {
            three_state_enable: Some(true),
            match_domain_names: "src.test".to_string(),
            proxy_type: crate::model::ProxyType::Redirect,
            forward_domain_names: Some("127.0.0.1".to_string()),
            port,
            ..Default::default()
        }]);
        let (answer, flow) = handle_http_and_flow(
            ProxySettings {
                enable_http_proxy_to_https: false,
                ..Default::default()
            },
            tree,
            "http://src.test/foo",
        )
        .await;
        assert!(answer.contains("hello"), "unexpected answer: {answer}");
        assert_eq!(
            flow.total_write,
            answer.len() as u64,
            "the download is exactly what the client was handed"
        );
        assert!(flow.total_read > 0, "the request went uncounted");
        assert_eq!(flow.read_rate, flow.total_read as f64 / 5.0);
        assert_eq!(flow.write_rate, flow.total_write as f64 / 5.0);
        fake.abort();
    }

    /// `handle_http_with` with a manifest tree in hand.
    async fn handle_http_full(
        cfg: ProxySettings,
        domains: Vec<String>,
        tree: Vec<crate::manifest::Node>,
        target: &str,
        limit: std::time::Duration,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            config: Arc::new(RwLock::new(cfg)),
            domains: Arc::new(RwLock::new(domains)),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
            manifest: Arc::new(RwLock::new(tree)),
        };
        // Kestrel requires the Host header of an absolute-form request to match
        // the target authority, and the middleware's guard queries
        // `Request.Host.Value`: a synthesized request must carry that authority,
        // not the local listener's address.
        let host = if target.starts_with("http://") || target.starts_with("https://") {
            http1::absolute_target_authority(target).unwrap_or_else(|| "127.0.0.1".to_string())
        } else {
            "127.0.0.1".to_string()
        };
        let req = http1::HttpRequest {
            method: "GET".to_string(),
            path: target.to_string(),
            headers: vec![("Host".to_string(), host)],
            body: Vec::new(),
        };
        let task = tokio::spawn(async move {
            handle_http(&mut server, req, &rt).await.unwrap();
        });
        let mut buf = Vec::new();
        tokio::time::timeout(limit, client.read_to_end(&mut buf))
            .await
            .expect("the handler did not answer within its budget")
            .unwrap();
        task.await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    /// Drive the forward proxy with a raw request line and return the answer.
    /// `proxy_response` always sends `GET`, so a test that needs another method
    /// or an origin-form target uses this instead.
    async fn proxy_answer(request_line: &str) -> String {
        proxy_answer_with_headers(request_line, &[]).await
    }

    async fn proxy_answer_with_headers(request_line: &str, headers: &[(&str, &str)]) -> String {
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        // Kestrel requires the Host header of an absolute-form request to match
        // the target authority, so the helper derives it from the request line.
        let target = request_line.split(' ').nth(1).unwrap_or("/");
        let host = if target.starts_with("http://") || target.starts_with("https://") {
            http1::absolute_target_authority(target).unwrap_or_else(|| "127.0.0.1".to_string())
        } else {
            "127.0.0.1".to_string()
        };
        let mut request = format!("{request_line}\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut buf),
        )
        .await
        .expect("the proxy did not answer within 5s")
        .unwrap();
        task.await.unwrap().unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    /// The plain-forward leg's half of the streaming work: when the body is still
    /// on the client connection, `read_request_head` leaves it there and
    /// `pump_request_body` hands it to the upstream as it arrives.
    #[tokio::test]
    async fn a_streamed_upload_reaches_the_upstream() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let mut body = [0u8; 5];
            sock.read_exact(&mut body).await.unwrap();
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nok-ok",
            )
            .await
            .unwrap();
            (String::from_utf8_lossy(&head).to_string(), body)
        });

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(async move {
            let (req, framing, _) = http1::read_request_head(&mut server).await.unwrap();
            assert_eq!(framing, http1::BodyFraming::Length(5));
            handle_http_body(&mut server, req, Some(framing), &rt, false, false, None)
                .await
                .unwrap();
        });
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{up_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nContent-Length: 5\r\n\r\nhello"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut answer),
        )
        .await
        .expect("the proxy did not answer within 5s")
        .unwrap();
        task.await.unwrap();
        let (head, body) = seen.await.unwrap();
        assert!(head.starts_with("POST /upload HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Content-Length: 5\r\n"), "{head}");
        assert_eq!(&body, b"hello");
        assert!(String::from_utf8_lossy(&answer).contains("200 OK"));
    }

    #[tokio::test]
    async fn an_origin_form_request_is_answered_with_the_pac_file() {
        // The original `HttpProxyPacMiddleware` answers **every** request whose
        // target is not an absolute URI with the PAC file - `ProxyProtocol.None`
        // is the whole condition, with no path or method test - so an origin-form
        // GET *and* an origin-form POST are PAC fetches, not 400s or a socket
        // closed with nothing written.
        for line in ["GET /foo HTTP/1.1", "POST /bar HTTP/1.1"] {
            let answer = proxy_answer(line).await;
            assert!(
                answer.starts_with("HTTP/1.1 200 OK\r\n"),
                "unexpected answer for {line}: {answer}"
            );
            assert!(
                answer.contains("Content-Type: application/x-ns-proxy-autoconfig"),
                "unexpected answer for {line}: {answer}"
            );
            assert!(
                answer.contains("FindProxyForURL"),
                "unexpected answer for {line}: {answer}"
            );
            assert!(
                answer.contains("\r\nConnection: close\r\n"),
                "the client asked to close: {answer}"
            );
        }
    }

    /// Only the connection's first head is pre-parsed by `HttpProxyMiddleware`;
    /// once the input is rewound, Kestrel owns the connection and answers a
    /// later keep-alive request's syntax error itself (status line + headers),
    /// not with the middleware's bare 400.
    #[tokio::test]
    async fn a_second_proxy_request_is_rejected_by_kestrel_not_the_middleware() {
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(b"GET /pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nGARBAGE\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut answer),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("HTTP/1.1 200 OK"), "{text}");
        assert!(
            text.contains("HTTP/1.1 400 Bad Request\r\nContent-Length: 0"),
            "the second request must get Kestrel's header-bearing 400: {text}"
        );
        task.await.unwrap().unwrap();
    }

    /// An absolute-form request is never a PAC fetch, whatever its path: the
    /// original only serves the PAC file for `ProxyProtocol.None`, so
    /// `GET http://host/pac` goes through the proxy pipeline to the origin.
    #[tokio::test]
    async fn an_absolute_pac_path_is_forwarded_not_answered_locally() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nvia-origin",
            )
            .await
            .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });

        let answer = proxy_answer(&format!("GET http://127.0.0.1:{up_port}/pac HTTP/1.1")).await;
        assert!(
            answer.contains("via-origin"),
            "the absolute target must reach the origin: {answer}"
        );
        assert!(
            !answer.contains("FindProxyForURL"),
            "an absolute PAC path is not a PAC fetch: {answer}"
        );
        let head = fake.await.unwrap();
        assert!(head.starts_with("GET /pac HTTP/1.1\r\n"), "{head}");
    }

    /// A chunked origin response reaches the client re-chunked, without the
    /// origin's chunk extensions or trailer fields (Kestrel's h1 output has no
    /// response-trailer feature, so YARP hands it the decoded body).
    #[tokio::test]
    async fn a_chunked_upstream_response_is_rechunked_for_the_client() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nX-T: 1\r\n\r\n",
            )
            .await
            .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });

        let answer = proxy_answer(&format!("GET http://127.0.0.1:{up_port}/x HTTP/1.1")).await;
        assert!(
            answer.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{answer}"
        );
        assert!(
            answer.ends_with("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"),
            "{answer}"
        );
        assert!(!answer.contains("x=y"), "{answer}");
        assert!(!answer.contains("X-T"), "{answer}");
        let head = fake.await.unwrap();
        assert!(head.starts_with("GET /x HTTP/1.1\r\n"), "{head}");
    }

    /// A client body that ends early is YARP's `RequestBodyClient` failure:
    /// the proxy answers 400, not a generic 502 or a silent close.
    #[tokio::test]
    async fn a_short_client_body_is_a_400_request_body_client() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let mut rest = [0u8; 8];
            let forwarded = sock.read(&mut rest).await.unwrap_or(0);
            (String::from_utf8_lossy(&head).to_string(), forwarded)
        });

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{up_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhe"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // End the request body early: the client half-closes its write side.
        client.shutdown().await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut answer),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text}");
        assert!(text.contains("RequestBodyClient:"), "{text}");
        let _ = task.await;
        let (head, forwarded) = fake.await.unwrap();
        assert!(head.starts_with("POST /upload HTTP/1.1\r\n"), "{head}");
        assert_eq!(forwarded, 2, "the proxy forwarded the bytes it had");
    }

    /// A stalled body is answered with the side the copy was waiting for, and
    /// YARP's `HandleRequestBodyFailure` clears the pre-set PNA header.
    #[tokio::test]
    async fn a_body_stall_is_blamed_on_the_side_it_waited_for() {
        for (failure, status, error_name) in [
            (http1::PumpFailure::ClientTimedOut, 408, "RequestBodyClient"),
            (
                http1::PumpFailure::UpstreamTimedOut,
                504,
                "RequestBodyDestination",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
            let mut client = TcpStream::connect(addr).await.unwrap();
            let mut server = accept.await.unwrap();

            let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
            let rt = FwdRuntime {
                manifest: Arc::new(RwLock::new(Vec::new())),
                config: Arc::new(RwLock::new(ProxySettings::default())),
                domains: Arc::new(RwLock::new(Vec::new())),
                stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
                log_tx,
                mitm: None,
                upstream_pool: Arc::default(),
            };
            let req = http1::HttpRequest {
                method: "OPTIONS".to_string(),
                path: "/".to_string(),
                headers: vec![
                    ("Host".to_string(), "example.com".to_string()),
                    (
                        "Access-Control-Request-Private-Network".to_string(),
                        "1".to_string(),
                    ),
                ],
                body: Vec::new(),
            };
            let outcome = answer_pump_failure(
                &mut server,
                &rt,
                &req,
                "example.com",
                "OPTIONS",
                "http",
                std::time::Instant::now(),
                false,
                failure,
            )
            .await;
            assert!(matches!(outcome, TransmitOutcome::Done { keep: false, .. }));

            let mut answer = Vec::new();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline && !answer.ends_with(b"0\r\n\r\n") {
                let mut buf = [0u8; 4096];
                match tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
                    .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => answer.extend_from_slice(&buf[..n]),
                }
            }
            drop(server);
            let text = String::from_utf8_lossy(&answer).to_string();
            assert!(text.starts_with(&format!("HTTP/1.1 {status} ")), "{text}");
            assert!(text.contains(&format!("{error_name}:")), "{text}");
            assert!(text.contains(http1::REQUEST_BODY_FAILED_MESSAGE), "{text}");
            assert!(
                !text
                    .to_ascii_lowercase()
                    .contains("access-control-allow-private-network"),
                "{text}"
            );
        }
    }

    /// The plain leg forwards `Expect: 100-continue` to the origin (YARP copies
    /// the header) and starts the body once the origin answers 100.
    #[tokio::test]
    async fn a_plain_upstream_sees_expect_and_gets_the_body_after_its_100() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .unwrap();
            let mut body = [0u8; 5];
            sock.read_exact(&mut body).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            (String::from_utf8_lossy(&head).to_string(), body)
        });

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{up_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\nhello"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut answer),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("HTTP/1.1 100 Continue"), "{text}");
        assert!(text.contains("200 OK") && text.contains("ok"), "{text}");
        let (head, body) = fake.await.unwrap();
        assert!(head.contains("Expect: 100-continue"), "{head}");
        assert_eq!(&body, b"hello");
        let _ = task.await;
    }

    /// A locally answered request with an unread body still keeps the
    /// connection: the body is drained before the next request (Kestrel
    /// probe-confirmed for small, chunked and 2 MB bodies).
    #[tokio::test]
    async fn a_locally_answered_body_is_drained_for_keep_alive() {
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(b"POST /pac HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        client
            .write_all(b"GET /pac HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert_eq!(
            text.matches("FindProxyForURL").count(),
            2,
            "both requests must be answered: {text}"
        );
        task.await.unwrap().unwrap();
    }

    /// `HttpLocalRequestMiddleware` sets the PNA header before the PAC
    /// middleware writes, so even the locally generated PAC response carries
    /// it; previously only relayed upstream heads did.
    #[tokio::test]
    async fn a_private_network_preflight_pac_fetch_carries_the_header() {
        let answer = proxy_answer_with_headers(
            "OPTIONS /pac HTTP/1.1",
            &[("Access-Control-Request-Private-Network", "1")],
        )
        .await;
        assert!(
            answer.starts_with("HTTP/1.1 200 OK\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(
            answer.contains("\r\nAccess-Control-Allow-Private-Network: true\r\n"),
            "unexpected answer: {answer}"
        );
        assert!(answer.contains("FindProxyForURL"), "{answer}");
    }

    /// Both the original Kestrel and its YARP client use UTF-8 header
    /// encodings, so a non-ASCII request header value is forwarded as its
    /// UTF-8 bytes instead of failing with a 502 (probe-confirmed).
    #[tokio::test]
    async fn a_non_ascii_header_is_forwarded_as_utf8() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            head
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Test: café\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{answer:?}"
        );
        let head = seen.await.unwrap();
        assert!(
            head.windows(b"X-Test: caf\xc3\xa9\r\n".len())
                .any(|window| window == b"X-Test: caf\xc3\xa9\r\n"),
            "{head:?}"
        );
        task.await.unwrap().unwrap();
    }

    /// The outbound request line carries YARP's rebuilt absolute-form path:
    /// `Uri.LocalPath` decodes `%2F` into a separator and dot segments are
    /// normalized, so `/x/../a%2Fb` reaches the upstream as `/a/b`.
    #[tokio::test]
    async fn the_upstream_path_is_rebuilt_like_yarp() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x/../a%2Fb HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        task.await.unwrap().unwrap();
        let head = seen.await.unwrap();
        assert!(
            head.starts_with("GET /a/b HTTP/1.1\r\n"),
            "unexpected head: {head}"
        );
    }

    /// An absolute URI with no path still carries its raw query: Kestrel's
    /// `Uri.LocalPath` is "/" and the span from '?' follows it.
    #[tokio::test]
    async fn a_query_only_url_keeps_its_query() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        task.await.unwrap().unwrap();
        let head = seen.await.unwrap();
        assert!(
            head.starts_with("GET /?x=1 HTTP/1.1\r\n"),
            "unexpected head: {head}"
        );
    }

    /// .NET canonicalizes known header names in both directions; unknown names
    /// keep the casing they arrived with.
    #[tokio::test]
    async fn known_header_names_are_canonicalized_on_the_wire() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\netag: \"x\"\r\nx-custom: v\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await
            .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nuser-agent: vv\r\nx-custom: vv\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("\r\nContent-Type: text/plain\r\n"), "{text}");
        assert!(text.contains("\r\nETag: \"x\"\r\n"), "{text}");
        assert!(text.contains("\r\nx-custom: v\r\n"), "{text}");
        task.await.unwrap().unwrap();
        let head = seen.await.unwrap();
        assert!(head.contains("\r\nUser-Agent: vv\r\n"), "{head}");
        assert!(head.contains("\r\nx-custom: vv\r\n"), "{head}");
    }

    /// An absolute target's `user:pass@` prefix is not part of `Uri.Host`: the
    /// request is dialled at the bare host and the origin sees no credentials.
    #[tokio::test]
    async fn absolute_userinfo_is_not_dialled() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://user:pass@127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        task.await.unwrap().unwrap();
        let head = seen.await.unwrap();
        assert!(head.starts_with("GET /x HTTP/1.1\r\n"), "{head}");
        assert!(!head.to_lowercase().contains("authorization"), "{head}");
    }

    /// Duplicate or non-numeric origin Content-Length values make YARP's
    /// Kestrel header copy throw a `ResponseHeaders` 502 with its message.
    #[tokio::test]
    async fn invalid_origin_content_length_becomes_a_responseheaders_502() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello!",
            )
            .await
            .unwrap();
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let body = "ResponseHeaders:Invalid Content-Length: \"5,6\". Value must be a positive integral number.";
        assert!(
            text.contains(&format!("\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len())),
            "{text}"
        );
        task.await.unwrap().unwrap();
        upstream_task.await.unwrap();
    }

    /// `CreateRequestMessageAsync`'s header copy rejects a non-token header
    /// name before any dial: `RequestCreation` carrying FormatException's text.
    #[tokio::test]
    async fn a_non_token_request_header_name_is_a_requestcreation_502() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX(Bad: v\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.contains("RequestCreation:The header name format is invalid."),
            "{text}"
        );
        task.await.unwrap().unwrap();
        // The request never reached the origin.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), upstream.accept())
                .await
                .is_err()
        );
    }

    /// An HTTP/1.0 client's chunked body cannot be forwarded chunked: .NET
    /// buffers the content and sends it with a Content-Length.
    #[tokio::test]
    async fn an_http10_chunked_body_is_forwarded_with_a_length() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let mut body = [0u8; 5];
            sock.read_exact(&mut body).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            (String::from_utf8_lossy(&head).to_string(), body)
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "POST http://127.0.0.1:{}/x HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        task.await.unwrap().unwrap();
        let (head, body) = seen.await.unwrap();
        assert!(head.starts_with("POST /x HTTP/1.0\r\n"), "{head}");
        assert!(head.contains("\r\nContent-Length: 5\r\n"), "{head}");
        assert!(!head.to_lowercase().contains("transfer-encoding"), "{head}");
        assert_eq!(&body, b"hello");
    }

    /// A forward failure with an unread request body drains it and keeps the
    /// connection, so the next request is served (Kestrel drains unread bodies).
    #[tokio::test]
    async fn a_body_bearing_502_drains_and_keeps_the_connection() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                b"POST http://127.0.0.1:1/x HTTP/1.1\r\nHost: 127.0.0.1:1\r\nContent-Length: 5\r\n\r\nhello",
            )
            .await
            .unwrap();
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.contains("HTTP/1.1 200 OK\r\n"), "{text}");
        assert_eq!(text.matches("HTTP/1.1 ").count(), 2, "{text}");
        assert!(text.ends_with("ok"), "{text}");
        task.await.unwrap().unwrap();
        let head = seen.await.unwrap();
        assert!(head.starts_with("GET /ok HTTP/1.1\r\n"), "{head}");
    }

    /// A response head over HttpClient's 64 KiB limit becomes its exact 502.
    #[tokio::test]
    async fn an_oversized_response_head_becomes_the_httpclient_502() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let big = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n", "a".repeat(70_000));
            sock.write_all(big.as_bytes()).await.unwrap();
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        let body =
            "Request:The HTTP response headers length exceeded the set limit of 65536 bytes.";
        assert!(
            text.contains(&format!("\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len())),
            "{text}"
        );
        task.await.unwrap().unwrap();
        upstream_task.await.unwrap();
    }

    /// Kestrel's `ResponseHeaderEncodingSelector` is UTF-8 in the original
    /// service, so a non-ASCII origin header is relayed as its UTF-8 bytes
    /// (probe-confirmed) instead of becoming Kestrel's empty 500.
    #[tokio::test]
    async fn a_non_ascii_origin_header_is_relayed_as_utf8() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                "HTTP/1.1 200 OK\r\nX-Out: café\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .as_bytes(),
            )
            .await
            .unwrap();
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port(),
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(
            answer
                .windows(b"X-Out: caf\xc3\xa9\r\n".len())
                .any(|window| window == b"X-Out: caf\xc3\xa9\r\n"),
            "{answer:?}"
        );
        assert!(answer.ends_with(b"ok"), "{answer:?}");
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{answer:?}");
        task.await.unwrap().unwrap();
        upstream_task.await.unwrap();
    }

    /// Kestrel's 502 is chunked and keeps the HTTP/1.1 connection, so the next
    /// request is served from the same client connection.
    #[tokio::test]
    async fn a_failed_forward_keeps_the_client_connection_alive() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));

        // A port nothing listens on: the dial is refused before any origin is
        // contacted, so the answer is the forwarder's 502.
        let closed_port = {
            let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = held.local_addr().unwrap().port();
            drop(held);
            port
        };
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{closed_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut first = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let read = client.read(&mut byte).await.unwrap();
            assert!(read != 0, "the proxy closed after the 502");
            first.push(byte[0]);
            if first.ends_with(b"\r\n0\r\n\r\n") {
                break;
            }
        }
        let first = String::from_utf8_lossy(&first);
        assert!(first.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{first}");
        assert!(
            first.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{first}"
        );
        assert!(!first.contains("Connection: close"), "{first}");

        let target = format!("http://127.0.0.1:{}/x", up_addr.port());
        client
            .write_all(
                format!(
                    "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        let text = String::from_utf8_lossy(&rest);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("ok"), "{text}");
        task.await.unwrap().unwrap();
        seen.await.unwrap();
    }

    /// The plain proxy leg relays a protocol upgrade (WebSocket): the 101 keeps
    /// `Upgrade`/`Connection: Upgrade`, and from then on the two connections
    /// are one pipe, exactly like YARP's handling on the original.
    #[tokio::test]
    async fn an_upgraded_plain_proxy_connection_becomes_a_pipe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while sock.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
            String::from_utf8_lossy(&head).to_string()
        });

        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let (server, _) = proxy.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        let request = format!(
            "GET http://127.0.0.1:{}/ws HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            up_addr.port(),
            up_addr.port()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut byte))
                    .await
                    .expect("no upgrade answer within 5s")
                    .unwrap();
            if read == 0 {
                break;
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(
            text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{text}"
        );
        assert!(text.contains("Upgrade: websocket\r\n"), "{text}");
        assert!(text.contains("Connection: Upgrade\r\n"), "{text}");

        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut echo),
        )
        .await
        .expect("the pipe did not carry the echo within 5s")
        .unwrap();
        assert_eq!(&echo, b"ping");

        // The pipe ends when either side closes; the client is dropped first so
        // the proxy task can observe EOF instead of waiting on this test.
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("the upgraded leg did not finish within 5s")
            .unwrap()
            .unwrap();
        let seen = seen.await.unwrap();
        assert!(seen.contains("Upgrade: websocket\r\n"), "{seen}");
        assert!(seen.contains("Connection: Upgrade\r\n"), "{seen}");
    }

    #[tokio::test]
    async fn an_https_absolute_target_is_forwarded_instead_of_being_closed() {
        // An absolute-URI target is forwarded whatever its scheme: the redirect
        // applies to plain-HTTP targets only (see the deviation note in
        // `handle_http`), so an `https://` target reaches the origin rather than
        // the connection being closed with no response at all.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nvia-ip-addr",
            )
            .await
            .unwrap();
        });
        let configured = ip_tree("other.test", IpAddr::from([127, 0, 0, 1]));
        let target = format!("https://other.test:{upstream_port}/foo");
        let answer = proxy_response(false, false, false, configured, &target).await;
        assert!(
            answer.contains("via-ip-addr"),
            "unexpected answer: {answer}"
        );
        fake.await.unwrap();
    }

    /// A truncated chunked origin body arrives after bytes were already relayed,
    /// so the response has started: YARP's `ResetOrAbort` aborts the client and
    /// no error text or terminating chunk follows.
    #[tokio::test]
    async fn a_truncated_chunked_upstream_is_aborted() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
            )
            .await
            .unwrap();
        });
        let target = format!("http://127.0.0.1:{upstream_port}/x");
        let answer = proxy_response(false, false, false, Vec::new(), &target).await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.ends_with("5\r\nhello\r\n"), "{answer}");
        assert!(!answer.contains("ResponseBody"), "{answer}");
        fake.await.unwrap();
    }

    /// A reasonless origin status line parses to `""`, YARP copies it, and the
    /// client sees the empty phrase with its trailing space kept.
    #[tokio::test]
    async fn a_reasonless_status_line_reaches_the_client_empty() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"HTTP/1.1 200\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let target = format!("http://127.0.0.1:{upstream_port}/x");
        let answer = proxy_response(false, false, false, Vec::new(), &target).await;
        assert!(answer.starts_with("HTTP/1.1 200 \r\n"), "{answer}");
        fake.await.unwrap();
    }

    /// Kestrel's `RejectInvalidHeaderForNonBodyResponse` on the plain-forward
    /// leg: a 204 carrying a nonzero `Content-Length` never reaches the client;
    /// the completion-time validation answers Kestrel's own empty 500
    /// (`Content-Length: 0` + `Date`, no text).
    #[tokio::test]
    async fn a_204_with_a_nonzero_length_is_refused_like_kestrel() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let target = format!("http://127.0.0.1:{upstream_port}/x");
        let answer = proxy_response(false, false, false, Vec::new(), &target).await;
        assert!(
            answer.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "{answer}"
        );
        assert!(answer.contains("Content-Length: 0\r\n"), "{answer}");
        assert!(!answer.contains("Setting the header"), "{answer}");
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn an_origin_form_target_gets_an_explicit_400_from_the_absolute_uri_handler() {
        // `handle_conn` never routes an origin-form target here (it is answered
        // with the PAC file), so the branch is only reachable if the dispatch
        // changes. Driving `handle_http` directly keeps it honest: it must still
        // answer rather than close the connection with nothing written.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let req = http1::HttpRequest {
            method: "GET".to_string(),
            path: "/foo".to_string(),
            headers: vec![("Host".to_string(), "127.0.0.1".to_string())],
            body: Vec::new(),
        };
        let task = tokio::spawn(async move {
            handle_http(&mut server, req, &rt).await.unwrap();
        });
        let mut buf = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut buf),
        )
        .await
        .expect("the handler did not answer within 5s")
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&buf),
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_connect_to_a_host_outside_the_manifest_is_dialled_by_name() {
        // `TunnelMiddleware` reaches an unmatched host through the system resolver
        // (`DnsEndPoint`), which is what this checks. A loopback echo upstream
        // stands in for it, and `127.0.0.1` is an IP literal, so `ToSocketAddrs`
        // resolves it without touching any resolver: the test stays offline.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // The CONNECT reply comes first: the original `HttpProxyMiddleware`
        // answers before the tunnel is dialled.
        let mut head = [0u8; 39];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut head),
        )
        .await
        .expect("the CONNECT was never answered")
        .unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        // The payload is `0x68 0x65`, not a TLS record, so the tunnel is relayed
        // verbatim - which only gets that far once the host was dialled by name.
        client.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut back),
        )
        .await
        .expect("the tunnel was not established")
        .unwrap();
        assert_eq!(&back, b"hello");
        // The tunnel now lives until *both* directions are ended (P2-10b), so the
        // client has to close its own end for `handle_conn` to return - exactly
        // what a browser does once it sees the FIN the relay forwards from the
        // upstream. Leaving it open would keep the task (and both sockets) alive
        // with nothing left to relay.
        client.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
        echo.await.unwrap();
    }

    /// A CONNECT whose tunnel cannot be dialled still received its 200 first;
    /// `TunnelMiddleware`'s failure then reaches `HttpProxyMiddleware`'s catch,
    /// which writes the raw `400 Bad Request` into the stream and closes.
    #[tokio::test]
    async fn a_failed_connect_dial_answers_the_raw_400() {
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        // Port 1 refuses the connection immediately, so the dial fails fast.
        client
            .write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 39];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut head),
        )
        .await
        .expect("the CONNECT was never answered")
        .unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        // The TLS peek needs client bytes; a non-TLS payload takes the plain
        // tunnel, whose dial then fails.
        client.write_all(b"hello").await.unwrap();
        let mut first = [0u8; 28];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut first),
        )
        .await
        .expect("the failed tunnel was never answered")
        .unwrap();
        assert_eq!(&first, b"HTTP/1.1 400 Bad Request\r\n\r\n");
        // Everything after that is a clean close.
        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut rest),
        )
        .await
        .expect("the failed tunnel stayed open");
        assert!(matches!(read, Ok(_)));
        assert!(rest.is_empty(), "{rest:?}");
        task.await.unwrap().unwrap();
    }

    /// A CONNECT port above 65535 never reaches a socket: the original's
    /// `IPEndPoint`/`DnsEndPoint` construction throws, which is the same 400.
    #[tokio::test]
    async fn an_out_of_range_connect_port_answers_the_raw_400() {
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = tokio::spawn(handle_conn(server, rt));
        client
            .write_all(b"CONNECT 127.0.0.1:99999 HTTP/1.1\r\nHost: 127.0.0.1:99999\r\n\r\n")
            .await
            .unwrap();
        let mut head = [0u8; 39];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut head),
        )
        .await
        .expect("the CONNECT was never answered")
        .unwrap();
        assert_eq!(&head, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        client.write_all(b"hello").await.unwrap();
        let mut first = [0u8; 28];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut first),
        )
        .await
        .expect("the refused port was never answered")
        .unwrap();
        assert_eq!(&first, b"HTTP/1.1 400 Bad Request\r\n\r\n");
        task.await.unwrap().unwrap();
    }

    /// Drive `relay` over two loopback socket pairs and hand back the two peer
    /// ends (`browser`, `origin`) plus the relay task; the relay owns the other
    /// end of each pair. Nothing is dialled by name here, so the test is offline.
    async fn relay_pair() -> (TcpStream, TcpStream, tokio::task::JoinHandle<()>) {
        let browser_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(browser_listener.local_addr().unwrap())
            .await
            .unwrap();
        let upstream = TcpStream::connect(origin_listener.local_addr().unwrap())
            .await
            .unwrap();
        let (browser, _) = browser_listener.accept().await.unwrap();
        let (origin, _) = origin_listener.accept().await.unwrap();
        let (mut c_r, mut c_w) = client.into_split();
        let (mut u_r, mut u_w) = upstream.into_split();
        let task = tokio::spawn(async move {
            relay(&mut c_r, &mut c_w, &mut u_r, &mut u_w).await;
        });
        (browser, origin, task)
    }

    #[tokio::test]
    async fn a_client_half_close_half_closes_the_upstream_write_and_the_answer_still_arrives() {
        // A browser that finished uploading sends a FIN. The relay must pass that
        // end on to the upstream write side (so the origin sees the end of the
        // request) and still carry the answer the origin writes afterwards. The
        // previous single loop returned on the first EOF, dropped both sockets and
        // lost that answer (P2-10b, acceptance 1).
        let (mut browser, mut origin, task) = relay_pair().await;

        browser.write_all(b"upload").await.unwrap();
        browser.shutdown().await.unwrap();

        // The origin reads the upload and then the FIN the relay wrote for it.
        let mut seen = Vec::new();
        origin.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"upload");

        origin.write_all(b"answer-after-fin").await.unwrap();
        origin.shutdown().await.unwrap();

        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            browser.read_to_end(&mut answer),
        )
        .await
        .expect("the answer written after the client's FIN never arrived")
        .unwrap();
        assert_eq!(answer, b"answer-after-fin");

        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("the relay did not finish after both sides closed")
            .unwrap();
    }

    #[tokio::test]
    async fn an_upstream_half_close_half_closes_the_client_write_and_the_upload_still_arrives() {
        // The mirror image: the origin answers and half closes its own write side
        // first. The relay must pass that end on to the client write side and keep
        // reading whatever the browser sends afterwards (P2-10b, acceptance 2).
        let (mut browser, mut origin, task) = relay_pair().await;

        origin.write_all(b"early-fin").await.unwrap();
        origin.shutdown().await.unwrap();

        // The browser reads the whole answer and then the FIN the relay wrote.
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            browser.read_to_end(&mut answer),
        )
        .await
        .expect("the answer written before the upstream's FIN never arrived")
        .unwrap();
        assert_eq!(answer, b"early-fin");

        browser.write_all(b"upload-after-fin").await.unwrap();
        browser.shutdown().await.unwrap();

        // The origin still reads that upload: only its write side was closed.
        let mut seen = Vec::new();
        origin.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"upload-after-fin");

        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("the relay did not finish after both sides closed")
            .unwrap();
    }

    /// A minimal TLS `ClientHello` record carrying `sni`, or no `server_name`
    /// extension at all when it is `None`.
    fn client_hello_record(sni: Option<&str>) -> Vec<u8> {
        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // legacy_version
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session_id
        ch.extend_from_slice(&[0x00, 0x02]); // cipher_suites length
        ch.extend_from_slice(&[0x13, 0x01]); // one suite
        ch.push(1); // compression_methods length
        ch.push(0); // null compression
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut server_name = Vec::new();
            server_name.extend_from_slice(&((3 + name.len()) as u16).to_be_bytes());
            server_name.push(0); // name_type = host_name
            server_name.extend_from_slice(&(name.len() as u16).to_be_bytes());
            server_name.extend_from_slice(name.as_bytes());
            exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
            exts.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
            exts.extend_from_slice(&server_name);
        }
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut handshake = Vec::new();
        handshake.push(0x01); // client_hello
        handshake.extend_from_slice(&(ch.len() as u32).to_be_bytes()[1..]); // 3-byte length
        handshake.extend_from_slice(&ch);

        let mut record = Vec::new();
        record.push(0x16); // handshake record
        record.extend_from_slice(&[0x03, 0x01]); // legacy record version
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn the_client_hello_sni_is_extracted() {
        let record = client_hello_record(Some("steamcommunity.com"));
        assert_eq!(
            sni_from_client_hello(&record).as_deref(),
            Some("steamcommunity.com")
        );
    }

    #[test]
    fn a_client_hello_without_a_server_name_extension_has_no_sni() {
        // A `ClientHello` that omits the extension carries no name at all.
        assert_eq!(sni_from_client_hello(&client_hello_record(None)), None);
    }

    #[test]
    fn a_non_tls_peer_or_a_truncated_client_hello_has_no_sni() {
        // A plain HTTP request is not a TLS record; an empty buffer and a record
        // that lost its last byte are not readable as a name either.
        assert_eq!(sni_from_client_hello(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(sni_from_client_hello(&[]), None);
        let record = client_hello_record(Some("example.test"));
        assert_eq!(sni_from_client_hello(&record[..record.len() - 1]), None);
    }

    #[tokio::test]
    async fn the_sni_peek_leaves_the_client_hello_in_the_socket() {
        // The gate-closed tunnel reads the SNI with `peek` precisely so that the
        // bytes are still queued for the relay that follows: consuming them here
        // would break the end-to-end handshake the client performs.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let hello = client_hello_record(Some("steamcommunity.com"));
        client.write_all(&hello).await.unwrap();
        assert_eq!(
            peek_client_sni(&server).await.as_deref(),
            Some("steamcommunity.com")
        );
        let mut seen = vec![0u8; hello.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server.read_exact(&mut seen),
        )
        .await
        .expect("the peeked ClientHello was consumed instead of staying in the socket")
        .unwrap();
        assert_eq!(seen, hello);
    }

    #[tokio::test]
    async fn a_steered_client_hello_reaches_the_upstream_undecrypted() {
        // Gate-closed DNS-interception path: the hook steered the client to
        // `127.0.0.1:443` and the root certificate is not trusted, so the listener
        // relays instead of decrypting. The stand-in upstream is addressed as an IP
        // literal, so `dial_by_name` resolves it without any lookup (offline).
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let hello = client_hello_record(Some("steamcommunity.com"));
        let expected = hello.clone();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            // Echoing what arrived proves the upstream saw the real ClientHello.
            let mut seen = vec![0u8; expected.len()];
            sock.read_exact(&mut seen).await.unwrap();
            sock.write_all(&seen).await.unwrap();
        });
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = FwdRuntime {
            manifest: Arc::new(RwLock::new(Vec::new())),
            config: Arc::new(RwLock::new(ProxySettings::default())),
            domains: Arc::new(RwLock::new(Vec::new())),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            mitm: None,
            upstream_pool: Arc::default(),
        };
        // The browser end of a loopback pair; the accepted end stands in for the
        // socket `run_steered_tunnel_on` would have handed to the handler.
        let browser_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut browser = TcpStream::connect(browser_listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = browser_listener.accept().await.unwrap();
        let task = {
            let rt = rt.clone();
            tokio::spawn(async move {
                relay_bare(server, "127.0.0.1", upstream_port, &rt).await;
            })
        };
        browser.write_all(&hello).await.unwrap();
        let mut back = vec![0u8; hello.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            browser.read_exact(&mut back),
        )
        .await
        .expect("the steered ClientHello was not relayed")
        .unwrap();
        // Byte for byte: nothing was terminated locally and no request was
        // decrypted on the way through.
        assert_eq!(back, hello);
        browser.shutdown().await.unwrap();
        origin.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), task)
            .await
            .expect("the bare tunnel did not finish after both sides closed")
            .unwrap();
    }

    /// `OnlyEnableProxyScript` hides the whole manifest: the original's
    /// `TryGetDomainConfig` returns the default domain config without looking
    /// anything up, so no entry answers at all - addresses, alias, substitute name
    /// and User-Agent alike. The gate belongs to the selection, not to the
    /// individual fields.
    #[test]
    fn the_manifest_gate_skips_the_selection_entirely() {
        let tree = test_tree(vec![crate::model::AccelerateProject {
            three_state_enable: Some(true),
            match_domain_names: "*.example.com".to_string(),
            forward_domain_names: Some("cdn.example.net".to_string()),
            fake_server_name: Some("sni.example.net".to_string()),
            fake_user_agent: Some("Watt/1.0 ${origin}".to_string()),
            ..Default::default()
        }]);
        let on = ProxySettings::default();
        let entry = select_manifest(&on, &tree, "www.example.com/", Some("https")).unwrap();
        assert_eq!(entry.alias.as_deref(), Some("cdn.example.net"));
        assert_eq!(entry.fake_server_name.as_deref(), Some("sni.example.net"));
        assert_eq!(entry.user_agent.as_deref(), Some("Watt/1.0 ${origin}"));

        let script_only = ProxySettings {
            only_enable_proxy_script: true,
            ..Default::default()
        };
        assert!(select_manifest(&script_only, &tree, "www.example.com/", Some("https")).is_none());
    }

    /// One entry answers for every field at once - which the previous per-table
    /// lookups could not promise, since each table was matched separately.
    #[test]
    fn one_entry_carries_the_substitute_name_and_the_certificate_rule_together() {
        let tree = test_tree(vec![
            crate::model::AccelerateProject {
                fake_server_name: Some("cdn.other.net".to_string()),
                ignore_ssl_cert_verification: true,
                ..project("other.example.com", 0)
            },
            crate::model::AccelerateProject {
                fake_server_name: Some("CDN.Example.NET".to_string()),
                ..project("*.example.com", 0)
            },
        ]);
        let entry = select_config(&tree, "other.example.com").unwrap();
        assert_eq!(entry.fake_server_name.as_deref(), Some("cdn.other.net"));
        assert!(entry.ignore_cert);
        let entry = select_config(&tree, "www.example.com").unwrap();
        assert_eq!(entry.fake_server_name.as_deref(), Some("cdn.example.net"));
        assert!(!entry.ignore_cert);
        assert!(select_config(&tree, "unrelated.test").is_none());
    }

    #[tokio::test]
    async fn only_enable_proxy_script_ignores_configured_addresses() {
        // A live loopback upstream stands in for the manifest-configured address of
        // the target host. The target is an IP literal, so neither branch needs a
        // lookup and the whole test stays offline: the configured address is the
        // only way of reaching the upstream, and the host's own address is a
        // loopback port with nothing listening.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let fake = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nvia-ip-addr",
            )
            .await
            .unwrap();
        });
        let configured = ip_tree("127.0.0.2", IpAddr::from([127, 0, 0, 1]));
        let target = format!("http://127.0.0.2:{upstream_port}/foo");

        // Default: `ReverseProxyConfig.IPAddress` applies and the request is
        // forwarded to the configured address.
        let answer = proxy_response(false, false, false, configured.clone(), &target).await;
        assert!(
            answer.contains("via-ip-addr"),
            "unexpected answer: {answer}"
        );
        fake.await.unwrap();

        // `OnlyEnableProxyScript` on: the manifest lookup is skipped, so the
        // configured address is not dialled - the request falls through to the
        // dial-by-name branch (P2-9b) and the host's own address refuses it.
        let answer = proxy_response(false, false, true, configured, &target).await;
        assert!(
            answer.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected answer: {answer}"
        );
        // The body is the original's `{ForwarderError}:{exception message}`
        // chunked by Kestrel; the HttpClient-wrapped connect failure carries the
        // destination authority.
        let body = format!(
            "Request:Could not find any IP that can be successfully connected. (127.0.0.2:{upstream_port})"
        );
        assert!(
            answer.contains(&format!("\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len())),
            "unexpected answer: {answer}"
        );
    }

    /// Proxy settings with the agent enabled and pointed at a loopback agent.
    fn agent_enabled(agent_addr: SocketAddr) -> ProxySettings {
        ProxySettings {
            two_level_agent_enable: true,
            two_level_agent_type: ExternalProxyType::Http,
            two_level_agent_ip: agent_addr.ip().to_string(),
            two_level_agent_port: agent_addr.port(),
            ..Default::default()
        }
    }

    /// Loopback stand-in for the second-level agent: answers an HTTP `CONNECT`,
    /// hands back the request head it was asked for, then relays to `upstream`.
    /// Relaying to a fixed local address stands in for the resolution the real
    /// agent performs on the name it was handed.
    async fn fake_http_agent(
        upstream: SocketAddr,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, captured) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut head: Vec<u8> = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client.read_exact(&mut byte).await.is_err() {
                    return;
                }
                head.push(byte[0]);
            }
            let _ = tx.send(head);
            let _ = client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await;
            let Ok(mut origin) = TcpStream::connect(upstream).await else {
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut client, &mut origin).await;
        });
        (addr, captured)
    }

    /// The upstream a fake agent relays to: answers one request with a marker body
    /// so a test can tell "reached through the agent" from "reached directly".
    async fn marker_upstream() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nvia-agent",
                    )
                    .await;
                let _ = sock.flush().await;
            }
        });
        addr
    }

    /// Send one request over a dialled stream and return the answer.
    async fn exchange(stream: &mut TcpStream) -> String {
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: target.test\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut answer),
        )
        .await
        .expect("the tunnel never answered")
        .unwrap();
        String::from_utf8_lossy(&answer).to_string()
    }

    /// A loopback DoH endpoint that answers every query with one A record for
    /// `ip` in the wire format the resolver speaks.
    async fn doh_stub(ip: &'static str) -> String {
        crate::dns::doh_wire_stub(ip.parse().unwrap()).await
    }

    /// A loopback TLS upstream presenting a self-signed certificate, i.e. one the
    /// webpki roots cannot know.
    async fn untrusted_tls_upstream() -> SocketAddr {
        crate::mitm::ensure_crypto_provider();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["upstream.test".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(sock).await;
                });
            }
        });
        addr
    }

    #[test]
    fn the_agent_settings_are_read_into_a_usable_agent() {
        // Off by default: the original builds `HttpNoProxy.Instance` in that case.
        assert!(agent_config(&ProxySettings::default()).is_none());

        let cfg = ProxySettings {
            two_level_agent_enable: true,
            two_level_agent_type: ExternalProxyType::Socks4,
            two_level_agent_ip: "  agent.example.com  ".to_string(),
            two_level_agent_port: 1080,
            ..Default::default()
        };
        let agent = agent_config(&cfg).expect("the agent should be configured");
        assert_eq!(agent.proxy_type, ExternalProxyType::Socks4);
        // Not an IP: the original's `GetTwoLevelAgentIp` silently maps it to
        // loopback before the settings ever reach the proxy subprocess.
        assert_eq!(agent.host, "127.0.0.1");
        assert_eq!(agent.port, 1080);
        // Neither field set: the original leaves `Credentials` unset.
        assert_eq!(agent.credentials, None);

        // The original attaches credentials when either field is non-empty.
        let with_user = ProxySettings {
            two_level_agent_user: "Aladdin".to_string(),
            ..cfg.clone()
        };
        assert_eq!(
            agent_config(&with_user).unwrap().credentials,
            Some(("Aladdin".to_string(), String::new()))
        );
        let with_password = ProxySettings {
            two_level_agent_password: "open sesame".to_string(),
            ..cfg.clone()
        };
        assert_eq!(
            agent_config(&with_password).unwrap().credentials,
            Some((String::new(), "open sesame".to_string()))
        );

        // An empty address is treated as "no agent" instead of an empty target.
        let empty = ProxySettings {
            two_level_agent_ip: "   ".to_string(),
            ..cfg
        };
        assert!(agent_config(&empty).is_none());
    }

    #[tokio::test]
    async fn a_literal_agent_address_is_dialled_without_a_lookup() {
        let cfg = ProxySettings {
            two_level_agent_enable: true,
            two_level_agent_ip: "127.0.0.1".to_string(),
            two_level_agent_port: 1080,
            ..Default::default()
        };
        let agent = agent_config(&cfg).unwrap();
        assert_eq!(
            agent_addrs(&cfg, &agent).await,
            vec![SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 1080)]
        );
    }

    /// `ProxyService.Operate.cs` maps the agent address with
    /// `ReverseProxySettings.GetTwoLevelAgentIp` before the settings reach the
    /// proxy subprocess: "localhost" and "127.0.0.1" become the loopback
    /// address, any other IP keeps its canonical `IPAddress.ToString()` spelling,
    /// and text that is not an IP silently becomes loopback - the endpoint is
    /// never resolved by name.
    #[tokio::test]
    async fn an_agent_address_is_mapped_like_get_two_level_agent_ip() {
        for (text, expected) in [
            ("localhost", "127.0.0.1"),
            ("LOCALHOST", "127.0.0.1"),
            ("127.0.0.1", "127.0.0.1"),
            ("10.1.2.3", "10.1.2.3"),
            ("0:0::1", "::1"),
            ("agent.wtlite.invalid", "127.0.0.1"),
        ] {
            let cfg = ProxySettings {
                two_level_agent_enable: true,
                two_level_agent_ip: text.to_string(),
                two_level_agent_port: 7890,
                ..Default::default()
            };
            let agent = agent_config(&cfg).expect("the agent should be configured");
            assert_eq!(agent.host, expected, "{text}");
            assert_eq!(
                agent_addrs(&cfg, &agent).await,
                vec![SocketAddr::new(expected.parse().unwrap(), 7890)],
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn an_enabled_agent_carries_the_dial_instead_of_the_candidate_sequence() {
        let upstream = marker_upstream().await;
        let (agent_addr, captured) = fake_http_agent(upstream).await;
        let cfg = agent_enabled(agent_addr);
        // No direct candidate at all: only the agent can reach an upstream, so an
        // answer proves the tunnel went through it (`ConnectCallback` hands every
        // dial to the proxy in the same way).
        let mut stream = dial_upstream(&cfg, &[], "target.test", 443)
            .await
            .expect("the agent tunnel was not used");
        assert!(exchange(&mut stream).await.contains("via-agent"));
        // The target was handed over as a name, never as an address B resolved.
        let head = String::from_utf8_lossy(&captured.await.unwrap()).to_string();
        assert!(
            head.starts_with("CONNECT target.test:443 HTTP/1.1\r\n"),
            "unexpected agent request: {head}"
        );
    }

    #[tokio::test]
    async fn a_disabled_agent_leaves_the_direct_dial_in_place() {
        let upstream = marker_upstream().await;
        let (agent_addr, captured) = fake_http_agent(upstream).await;
        let mut cfg = agent_enabled(agent_addr);
        cfg.two_level_agent_enable = false;
        // The candidate sequence is what is dialled, exactly as before: an empty
        // sequence still fails ...
        assert!(dial_upstream(&cfg, &[], "target.test", 443).await.is_none());
        // ... and the live candidate is the one that reaches the upstream.
        let mut stream = dial_upstream(&cfg, &[upstream], "target.test", 443)
            .await
            .expect("the direct dial was not used");
        assert!(exchange(&mut stream).await.contains("via-agent"));
        // The agent was never dialled.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), captured)
                .await
                .is_err(),
            "the agent was dialled although the feature is off"
        );
    }

    /// The agent tunnel is established and the upstream certificate outside the
    /// webpki roots is then **accepted**: the original turns certificate validation
    /// off on exactly this path (`ReverseCertificateValidationCallback = (…), … =>
    /// true`, ReverseProxyHttpClientHandler.cs L111), and the 1:1 rewrite does the
    /// same via `insecure_tls_connector`. Without the agent the same certificate is
    /// still refused by the strict connector.
    #[tokio::test]
    async fn an_upstream_certificate_is_trusted_through_the_agent_like_the_original() {
        let tls = untrusted_tls_upstream().await;
        let (agent_addr, captured) = fake_http_agent(tls).await;
        let cfg = agent_enabled(agent_addr);
        let dialed = dial_upstream_tls(
            &cfg,
            &[],
            "upstream.test",
            "upstream.test",
            443,
            &crate::mitm::insecure_tls_connector(),
        )
        .await;
        assert!(
            dialed.is_some(),
            "the agent path must accept the upstream certificate, as the original does"
        );
        // The tunnel itself was established through the agent.
        let head = String::from_utf8_lossy(&captured.await.unwrap()).to_string();
        assert!(
            head.starts_with("CONNECT upstream.test:443 HTTP/1.1\r\n"),
            "unexpected agent request: {head}"
        );

        // Unchanged without the agent: the same untrusted upstream is dialled
        // directly and refused by the strict webpki connector.
        let off = ProxySettings::default();
        assert!(dial_upstream_tls(
            &off,
            &[tls],
            "upstream.test",
            "upstream.test",
            443,
            &crate::mitm::tls_connector()
        )
        .await
        .is_none());
    }
}

/// SOCKS4 carries an address, not a name: the first resolved candidate is sent
/// (`ConnectSocks4Proxy`'s `GetIPEndPointsAsync(...).FirstAsync()`); HTTP and
/// SOCKS5 carry the URI host and keep this helper out of their way.
#[test]
fn socks4_agent_target_is_the_first_resolved_address() {
    let mut cfg = ProxySettings {
        two_level_agent_enable: true,
        ..Default::default()
    };
    let addrs = [
        std::net::SocketAddr::from(([10, 0, 0, 1], 443)),
        std::net::SocketAddr::from(([10, 0, 0, 2], 443)),
    ];
    cfg.two_level_agent_type = ExternalProxyType::Socks4;
    assert_eq!(
        socks4_agent_target(&cfg, &addrs).as_deref(),
        Some("10.0.0.1")
    );
    cfg.two_level_agent_type = ExternalProxyType::Socks5;
    assert_eq!(socks4_agent_target(&cfg, &addrs), None);
    cfg.two_level_agent_type = ExternalProxyType::Http;
    assert_eq!(socks4_agent_target(&cfg, &addrs), None);
}

/// True for an absolute-URI request whose scheme is plain HTTP
/// (case-insensitive, like the original `Request.Scheme == Uri.UriSchemeHttp`).
fn is_plain_http(target: &str) -> bool {
    matches!(target.get(..7), Some(p) if p.eq_ignore_ascii_case("http://"))
}

/// True for an absolute-URI request target (`http://…` or `https://…`, scheme
/// matched case-insensitively): the requests the original `HttpProxyMiddleware`
/// recognises as proxied (`ProxyProtocol.Proxy`) instead of answering with the
/// PAC file.
fn is_absolute_http_target(target: &str) -> bool {
    is_plain_http(target)
        || matches!(target.get(..8), Some(p) if p.eq_ignore_ascii_case("https://"))
}

/// The original's `IsDomain` (`HttpReverseProxyMiddleware` L223):
/// `!IPAddress.TryParse(host, out _) && host.Contains('.')`. Only a name that
/// needs a DNS lookup is the pollution guard's business - an IP literal, or a
/// dotless name such as `localhost`, never is (the original hands those to
/// `next(context)` / its agent instead of the guard).
pub(crate) fn is_domain_form(host: &str) -> bool {
    host.parse::<IpAddr>().is_err() && host.contains('.')
}

/// The original's pollution test (`HttpReverseProxyMiddleware` L105):
/// `ip == null || IPAddress.IsLoopback(ip)`, where `ip` is the *first* address
/// the analysis yields. An empty answer counts as poisoned, so a name the chain
/// cannot resolve is refused rather than forwarded.
pub(crate) fn is_dns_poisoned(ips: &[IpAddr]) -> bool {
    match ips.first() {
        Some(ip) => ip.is_loopback(),
        None => true,
    }
}

/// The `HostString` a CONNECT's authority is stored as (`FromUriComponent` is
/// IDN mapping only and never fails), read back the way `TunnelMiddleware`
/// does: `HostString.Host` is `GetParts`' host half - brackets and even a
/// second-colon bracket wrapper included, so a bracketed IPv6 literal is not
/// an `IPAddress` here - and `Port` is `int.TryParse` with
/// `NumberStyles.None`, where anything else (a letter, an empty tail, an
/// overflow) simply means "no port" and the dial falls back to 443.
fn connect_host_port(value: &str) -> (String, Option<u32>) {
    if let Some(end) = value.find(']') {
        let host = value[..=end].to_string();
        let port = if end + 2 < value.len() && value.as_bytes()[end + 1] == b':' {
            connect_authority_port(&value[end + 2..])
        } else {
            None
        };
        return (host, port);
    }
    if let Some(num) = value.find(':') {
        if num < value.len() - 1 && value[num + 1..].contains(':') {
            return (format!("[{value}]"), None);
        }
        return (
            value[..num].to_string(),
            connect_authority_port(&value[num + 1..]),
        );
    }
    (value.to_string(), None)
}

fn connect_authority_port(port: &str) -> Option<u32> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    port.parse::<i64>()
        .ok()
        .filter(|value| *value <= i32::MAX as i64)
        .map(|value| value as u32)
}

/// Split an absolute target's `host[:port]` component, falling back to
/// `default_port` when no port is present. The scheme decides the default - an
/// `http://host/path` request without an explicit port must reach port 80, not
/// 443. IPv6 literals are accepted in their bracketed URL form (`[::1]:8080`)
/// and land without the brackets, which is `Uri.Host`.
fn absolute_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    let t = target.trim().trim_end_matches('/');
    if let Some(rest) = t.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            // `Uri` reads "host:" as the default port, not as a parse failure.
            Some(p) if p.trim().is_empty() => default_port,
            Some(p) => p.trim().parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some((host, port));
    }
    match t.rsplit_once(':') {
        Some((host, port)) if port.is_empty() => {
            // "host:" is the same URI as "host"; "host:8080:" is not a URI
            // (`Uri` reports a bad port), which the reader has already refused.
            if host.contains(':') {
                return None;
            }
            Some((host.to_string(), default_port))
        }
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            Some((host.to_string(), port.parse().ok()?))
        }
        _ => Some((t.to_string(), default_port)),
    }
}

/// Serve the PAC file.
///
/// The PROXY host in the PAC mirrors the original
/// `HttpProxyPacMiddleware.CreateProxyPac`, which uses the client-facing
/// request Host (`context.Request.Host`) so the browser can reach the local
/// forward proxy. Fall back to `127.0.0.1:{port}` when no Host header is
/// present (the PAC URL always points at 127.0.0.1).
async fn serve_pac(
    tcp: &mut TcpStream,
    req: &http1::HttpRequest,
    rt: &FwdRuntime,
    http10: bool,
    client_close: bool,
) -> Result<bool, String> {
    let cfg = rt.config.read().unwrap().clone();
    let domains = rt.domains.read().unwrap().clone();
    let host_hdr = req.header("Host").unwrap_or("").trim().to_string();
    let proxy_host = if host_hdr.is_empty() {
        format!("127.0.0.1:{}", cfg.system_proxy_port)
    } else {
        host_hdr
    };
    let pac = crate::sysproxy::create_pac(&proxy_host, &domains);
    let body = pac.as_bytes();
    // `HttpProxyPacMiddleware` sets ContentType and the unknown
    // `Content-Disposition`, then writes with `Response.WriteAsync`; that sets
    // neither Content-Length nor a second Content-Type, so Kestrel frames the
    // body with chunked coding on HTTP/1.1 and a closing connection on HTTP/1.0,
    // while a HEAD response carries no body. Unknown headers follow the known
    // block in insertion order - the PNA one was added before the middleware ran.
    let pna = if allow_private_network(req) {
        "Access-Control-Allow-Private-Network: true\r\n"
    } else {
        ""
    };
    let bodyless = req.method.eq_ignore_ascii_case("HEAD");
    let close_after = !bodyless && http10;
    let connection = if close_after {
        "Connection: close\r\n".to_string()
    } else {
        http1::connection_header(http10, client_close)
            .map(|value| format!("Connection: {value}\r\n"))
            .unwrap_or_default()
    };
    let framing_header = if bodyless || http10 {
        ""
    } else {
        "Transfer-Encoding: chunked\r\n"
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\n{connection}Content-Type: application/x-ns-proxy-autoconfig\r\nDate: {}\r\n{framing_header}{pna}Content-Disposition: attachment;filename=proxy.pac\r\n\r\n",
        http1::http_date_now()
    );
    tcp.write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !bodyless {
        if http10 {
            tcp.write_all(body).await.map_err(|e| e.to_string())?;
        } else {
            tcp.write_all(format!("{:x}\r\n", body.len()).as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            tcp.write_all(body).await.map_err(|e| e.to_string())?;
            tcp.write_all(b"\r\n0\r\n\r\n")
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    tcp.flush().await.ok();
    Ok(!close_after)
}

/// Absolute-URI HTTP request whose body is already in `req.body`.
#[cfg(test)]
async fn handle_http(
    tcp: &mut TcpStream,
    req: http1::HttpRequest,
    rt: &FwdRuntime,
) -> Result<(), String> {
    handle_http_body(tcp, req, None, rt, false, false, None)
        .await
        .map(|_| ())
}

/// Absolute-URI HTTP request, forwarded to the origin.
///
/// `framing = Some(..)`: the body is still on `tcp` and is pumped straight to
/// the upstream, the way the original's YARP forwarder copies it through.
/// `None`: the body already sits in `req.body`.
async fn handle_http_body(
    tcp: &mut TcpStream,
    req: http1::HttpRequest,
    framing: Option<http1::BodyFraming>,
    rt: &FwdRuntime,
    http10: bool,
    client_close: bool,
    header_wire: Option<usize>,
) -> Result<bool, String> {
    // The original's request span begins in `RequestLoggingMiddleware`, i.e.
    // once the request has been parsed; the manifest lookup, the dialling and
    // the body copy are all inside the time it reports.
    let started = std::time::Instant::now();
    // Kestrel writes the interim 100 only once the application starts reading
    // the request body; `transmit_http` does so after the origin's 100 or the
    // 1 s window, and never for an early final response.
    let client_continue =
        !http10 && http1::expects_continue(&req) && http1::framing_has_body(framing);
    let uri = req.path.trim();
    // Scheme matching is case-insensitive (the original compares
    // `Request.Scheme`, which Kestrel normalizes to lower case).
    let rest = if is_plain_http(uri) {
        uri.get(7..)
    } else if matches!(uri.get(..8), Some(p) if p.eq_ignore_ascii_case("https://")) {
        uri.get(8..)
    } else {
        None
    };
    // Only an absolute URI reaches this handler (`handle_conn` answers everything
    // else with the PAC file, mirroring `HttpProxyPacMiddleware`). The branch is
    // kept explicit so a non-absolute target gets a definite answer instead of
    // the connection being closed with nothing written.
    let Some(r) = rest else {
        let _ = tcp
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(false);
    };
    // The authority YARP dials is `Uri.Host`: any `user:pass@` prefix is not
    // part of it and is dropped (the origin gets no Authorization either).
    let hostpart = r
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_string();
    // The scheme decides the default port: http://host/path is port 80, and an
    // https:// absolute target is port 443. The old default of 443 made every
    // portless plain-HTTP proxy request dial the TLS port and fail.
    let default_port = if is_plain_http(uri) { 80 } else { 443 };
    let (mut host, mut port) = absolute_host_port(&hostpart, default_port)
        .unwrap_or_else(|| (hostpart.clone(), default_port));
    // `Uri.LocalPath` is "/" when the URL has no path, but its raw query span
    // still follows it: `http://host?x=1` forwards as `/?x=1`. The fragment is
    // never forwarded (see `absolute_target_path`).
    let path = http1::absolute_target_path(r);
    let mut req2 = req.clone();
    req2.path = path;
    // Kestrel's header count sees the wire fields; `FakeUserAgent` rewrites the
    // clone later, so the trailer budget is captured first. The streaming leg
    // measures the header section's raw bytes; a caller that only has the
    // parsed request falls back to the re-serialized estimate.
    let trailers = match header_wire {
        Some(wire) => http1::trailer_allowance_wire(&req.headers, wire),
        None => http1::trailer_allowance(&req.headers),
    };
    // A 502 can keep the connection only when the next request can start
    // cleanly: a body still on the stream is not drained here. A declared zero
    // length leaves nothing to read, so it counts as bodyless like Kestrel's
    // empty request body.
    let bodyless_request = req2.body.is_empty() && !http1::framing_has_body(framing);

    let cfg = rt.config.read().unwrap().clone();
    let domains = rt.domains.read().unwrap().clone();
    let accelerated = is_accelerated(&host, &domains);
    // The manifest tables are keyed on the *requested* host: the original selects
    // its domain config from the request host (`HttpReverseProxyMiddleware` L77)
    // and only rewrites the request URI afterwards (L124-L132), so a `Redirect`
    // destination must not feed the other lookups.
    let req_host = host.clone();
    // The manifest patterns are matched against the request URL, not the host:
    // `TryGetDomainConfig` receives `host[:port]/path?query` (L77), built from
    // Kestrel's decoded path and the raw query (`Request.GetDisplayUrl`). Its
    // authority is the Host header's value, so a written default port stays.
    let subject = url_subject(
        &req_host,
        req.host_port_hint(),
        &crate::http1::redirect_raw_path(&req.path),
    );

    // The one entry the original would forward with. `TryGetDomainConfig` is
    // consulted before the guard and the redirect, so the selection moves up
    // with them; `UserAgent`, the Redirect destination, the configured
    // addresses and the certificate rule are all read from it under the same
    // `OnlyEnableProxyScript` gate that hides the whole manifest.
    let selection = select_manifest(&cfg, &rt.manifest.read().unwrap(), &subject, Some("http"));
    // The original refuses a domain-like host the manifest does not know when
    // its own DNS analysis answers nothing or a loopback address
    // (`HttpReverseProxyMiddleware` L100-L111: `ip == null ||
    // IPAddress.IsLoopback(ip)` -> 500, the shape an ISP-poisoned name takes -
    // it points back at the machine). The guard runs when the manifest lookup
    // missed (the original's `defaultDomainConfig` path) and is skipped while
    // `OnlyEnableProxyScript` is on, which is the original's own second half of
    // that condition. It runs before any dial and before the redirect, so a
    // second-level agent does not make a poisoned name reachable either - the
    // original reaches the guard for a domain-like host whatever its agent
    // setting is, because only a non-domain host takes its agent branch.
    //
    // The guard asks the original's own analysis chain
    // (`DnsAnalysisServiceSwitchImpl`): with `UseDoh` the DoH endpoint answers
    // and the server list is ignored, otherwise the plain DnsClient query runs
    // against `DNS_Dnspods`. The unmatched dial below still takes the OS
    // resolver (`dial_by_name`, P2-9b), which is `DomainResolver`'s system
    // branch; with `UseDoh` on the original's dial would read DoH too, so that
    // pair stays a registered deviation. The system list is fetched after the
    // guard and is what the dial leg spends.
    let mut system_ips: Vec<IpAddr> = Vec::new();
    if !accelerated && selection.is_none() && is_domain_form(&host) && !cfg.only_enable_proxy_script
    {
        // `AnalysisDomainIpAsync(context.Request.Host.Value!, ...)` is handed
        // the raw Host header - port included when the client sent one. A name
        // like `host:8080` has no DNS answer and lands in the 500 below, which
        // is the original's own behaviour; only the message uses the bare host
        // (`Request.Host.Host`).
        // `Request.Host.Value` is empty when the client sent no Host header
        // (HTTP/1.0 absolute form): the guard still queries that empty name -
        // there is no fallback to the parsed authority.
        let guard_name = req.header("Host").unwrap_or("");
        let guard = dns::resolve_a_checked(
            guard_name,
            dns::DNSPOD_SERVERS,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        if is_dns_poisoned(&guard.ips) {
            rt.send_log(format!(
                "[HTTP] {host}:{port} resolved to {:?}, answering 500 (DNS pollution guard)",
                guard.ips
            ));
            // Same message (and same UTF-8 body) the original writes.
            let body =
                format!("域名 {host} 可能已经被 DNS 污染，如果域名为本机域名，请解析为非回环 IP。");
            // `HttpResponseWritingExtensions.WriteAsync(string, Encoding)` sets
            // neither Content-Type nor Content-Length, so Kestrel frames the body
            // itself: chunked on HTTP/1.1, close-delimited on HTTP/1.0, and a HEAD
            // response carries no body. Unknown headers (the PNA one) are written
            // after the known block, in insertion order.
            let bodyless = req2.method.eq_ignore_ascii_case("HEAD");
            let close_after = !bodyless && http10;
            let connection = if close_after {
                "Connection: close\r\n".to_string()
            } else {
                http1::connection_header(http10, client_close)
                    .map(|value| format!("Connection: {value}\r\n"))
                    .unwrap_or_default()
            };
            let framing_header = if bodyless || http10 {
                ""
            } else {
                "Transfer-Encoding: chunked\r\n"
            };
            let pna = if allow_private_network(&req2) {
                "Access-Control-Allow-Private-Network: true\r\n"
            } else {
                ""
            };
            let head = format!(
                "HTTP/1.1 500 Internal Server Error\r\n{connection}Date: {}\r\n{framing_header}{pna}\r\n",
                http1::http_date_now()
            );
            tcp.write_all(head.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            if !bodyless {
                if http10 {
                    tcp.write_all(body.as_bytes())
                        .await
                        .map_err(|e| e.to_string())?;
                } else {
                    tcp.write_all(format!("{:x}\r\n", body.len()).as_bytes())
                        .await
                        .map_err(|e| e.to_string())?;
                    tcp.write_all(body.as_bytes())
                        .await
                        .map_err(|e| e.to_string())?;
                    tcp.write_all(b"\r\n0\r\n\r\n")
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
            // `RequestLoggingMiddleware` wraps the reverse middleware, so its
            // finally block narrates the guard's own 500 like any other answer
            // the middleware produced (the PAC answer runs earlier, unlogged).
            rt.send_log(request_log_line(
                &req2.method,
                "http",
                req2.header("Host").unwrap_or(req_host.as_str()),
                &req2.path,
                500,
                started.elapsed(),
            ));
            // The guarded answer did not read the request body; drain it so the
            // connection can serve the next request (a close-delimited 500 on
            // HTTP/1.0 cannot keep it alive).
            if !close_after
                && !client_close
                && http1::drain_request_body(tcp, framing, trailers)
                    .await
                    .is_err()
            {
                return Ok(false);
            }
            return Ok(!close_after);
        }
        // `DomainResolver`'s chain, with the settings the start-up seeder
        // prepares: a configured / mode-defaulted server list (hosts and
        // DNS-intercept modes seed `DNS_Dnspods`), otherwise the unconfigured
        // branch - the OS answers followed by the default-client query. `UseDoh`
        // sends either list through the DoH endpoint instead.
        system_ips = dns::resolve_a_checked(
            &host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await
        .ips;
    }
    // Plain-HTTP requests are answered with a redirect before any upstream work,
    // mirroring the original `HttpReverseProxyMiddleware` L118-L121: for an http
    // request to a known host it replies
    // `Redirect("https://" + Request.Host.Host + RawUrl())`, i.e. the scheme is
    // swapped, the port is dropped and the path + query are preserved - and it
    // uses the *request* host, not any destination the config might rewrite to.
    // The scope is the original's: any manifested host (the selection above) or
    // any domain-like host (the default config, which had to pass the guard).
    // The predicate is the *connection* scheme - Kestrel drops the `https://` of
    // an absolute request line (`HttpProtocol.cs` L402-L408) - so an absolute
    // `https://` target on this plain listener is redirected too, which is
    // exactly what the original does (a client that keeps using absolute form
    // over the plain proxy would loop there; no real client sends that shape).
    if cfg.enable_http_proxy_to_https && (selection.is_some() || is_domain_form(&host)) {
        // `Redirect("https://" + Request.Host.Host + RawUrl())`: the Location
        // carries the decoded path and the raw query span, not the raw target.
        // `Response.Redirect` feeds that value to Kestrel's header validation,
        // which throws on a control byte - the connection then aborts without
        // a response instead of emitting a split head.
        let raw_url = crate::http1::redirect_raw_path(&req.path);
        if raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Ok(false);
        }
        let location = format!("https://{req_host}{raw_url}");
        let pna = if allow_private_network(&req2) {
            "Access-Control-Allow-Private-Network: true\r\n"
        } else {
            ""
        };
        let connection = http1::connection_header(http10, client_close)
            .map(|value| format!("Connection: {value}\r\n"))
            .unwrap_or_default();
        // `Response.Redirect` sets Location and completes with no body, so
        // Kestrel writes `Content-Length: 0`; Location is a known header and the
        // PNA header (unknown) follows the known block.
        let head = format!(
            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n{connection}Date: {}\r\nLocation: {location}\r\n{pna}\r\n",
            http1::http_date_now()
        );
        tcp.write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        rt.send_log(request_log_line(
            &req.method,
            "http",
            req2.header("Host").unwrap_or(req_host.as_str()),
            &req2.path,
            302,
            started.elapsed(),
        ));
        // The redirect did not read the request body; drain it for keep-alive.
        if !client_close
            && http1::drain_request_body(tcp, framing, trailers)
                .await
                .is_err()
        {
            return Ok(false);
        }
        return Ok(true);
    }

    if let Some(template) = selection
        .as_ref()
        .and_then(|entry| entry.user_agent.as_deref())
    {
        apply_fake_user_agent(&mut req2, template);
    }

    // `ProxyType::Redirect`: the original rewrites the forward target to
    // `destinationPrefix` (GetDestinationPrefix L232-L243) and the upstream
    // handler then sets `Host` to the destination authority
    // (ReverseProxyHttpClientHandler.cs L38) - resolution, dial and Host all
    // follow the destination, the path/query do not change.
    let mut redirect_https = false;
    if let Some((dest_host, dest_port, https)) = selection
        .as_ref()
        .and_then(|entry| entry.destination.clone())
    {
        host = dest_host;
        port = dest_port;
        redirect_https = https;
    }
    // The transport follows the destination's scheme, which the original gives
    // https only for port 443 (`UriBuilder` in `AccelerateProjectDTO`). Without a
    // destination the prefix is built from the *connection* scheme - Kestrel
    // reports http for a plain proxy connection even when the request line is
    // absolute (`HttpProtocol.cs` L402-L408) - so an absolute-form `https://`
    // target is still forwarded in the clear here, exactly like the original.
    let upstream_tls = redirect_https;

    let preferred: Vec<IpAddr> = selection
        .as_ref()
        .map(|entry| entry.ips.clone())
        .unwrap_or_default();
    // `GetIPEndPointsAsync` dials a matched target through the entry's
    // `ForwardDestination` alias before the requested host: the manifest
    // addresses, then the alias answers, then - only after every alias endpoint
    // failed - the host's own answers. `Selection.alias` only carries a
    // `ProxyType::Normal` alias, so the Redirect destination merged into `host`
    // above is never overridden.
    let alias = selection.as_ref().and_then(|entry| entry.alias.clone());
    let connect_host = alias.as_deref().unwrap_or(host.as_str());
    // Only an accelerated host is resolved through B's own DoH-first chain. Every
    // other host is dialled by name below (P2-9b), the same way the CONNECT path
    // answers an unmatched host, so the two paths finally agree.
    // Whether that first resolution is answered entirely from the cache decides
    // whether the dial layer still owes the original's lazy live query.
    let initial_served = if accelerated {
        dns::resolve_a_from_cache(
            connect_host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await
    } else {
        false
    };
    let mut resolution_aborted = false;
    let ips = if accelerated {
        let resolved = dns::resolve_a_checked(
            connect_host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        resolution_aborted = resolved.aborted;
        resolved.ips
    } else {
        Vec::new()
    };
    rt.send_log(format!("[MITM] {connect_host}:{port} resolved to {ips:?}"));
    let addrs = http1::candidate_endpoints(&preferred, port, &ips);
    let mut tried_ips: Vec<IpAddr> = preferred.clone();
    for addr in &addrs {
        if !tried_ips.contains(&addr.ip()) {
            tried_ips.push(addr.ip());
        }
    }
    // `CreateRequestMessageAsync` copies the headers onto the
    // `HttpRequestMessage` before any dial: a name that is not an RFC token
    // throws `FormatException` there, reported as `RequestCreation` with a
    // 502. The manifest lookup, 302 and guard above ran first, like the
    // middleware.
    if !http1::header_names_are_tokens(&req2.headers) {
        let keep = send_forwarder_error(
            tcp,
            http1::ForwarderError::RequestCreation,
            http1::INVALID_HEADER_NAME_MESSAGE,
            allow_private_network(&req2),
            http10,
            client_close,
            true,
            req2.method.eq_ignore_ascii_case("HEAD"),
        )
        .await;
        if keep
            && http1::drain_request_body(tcp, framing, trailers)
                .await
                .is_err()
        {
            return Ok(false);
        }
        return Ok(keep);
    }
    // Same rule as the CONNECT tunnel: with the agent on, the candidate sequence
    // is bypassed and the agent is asked to reach the target itself.
    if let Some(agent) = agent_config(&cfg) {
        rt.send_log(format!(
            "[HTTP] {host}:{port} via agent {}://{}:{}",
            agent.proxy_type.as_scheme(),
            agent.host,
            agent.port
        ));
    }
    // `SocketsHttpHandler` keeps idle keep-alive connections per origin; reuse
    // one for an idempotent request when this leg is a direct plain-TCP dial.
    let agent_on = agent_config(&cfg).is_some();
    let pool_key: Option<(String, u16)> =
        (!upstream_tls && !agent_on).then(|| (host.clone(), port));
    let idempotent = matches!(
        req.method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    );
    let mut upstream_created_at = std::time::Instant::now();
    let mut upstream = if idempotent {
        pool_key.as_ref().and_then(|(pool_host, pool_port)| {
            match rt.upstream_pool.take(pool_host, *pool_port) {
                Some((stream, created_at)) => {
                    upstream_created_at = created_at;
                    rt.send_log(format!(
                        "[HTTP] {pool_host}:{pool_port} reusing pooled upstream"
                    ));
                    Some(stream)
                }
                None => None,
            }
        })
    } else {
        None
    };
    let from_pool = upstream.is_some();
    if upstream.is_none() {
        upstream = dial_http_upstream(
            &cfg,
            &addrs,
            connect_host,
            &host,
            initial_served,
            resolution_aborted,
            port,
            &mut tried_ips,
            &system_ips,
            accelerated,
            agent_on,
            rt,
        )
        .await;
        upstream_created_at = std::time::Instant::now();
    }
    let mut upstream = match upstream {
        Some(s) => s,
        None => {
            // HttpClient surfaces the ConnectCallback's aggregate with the
            // destination authority appended: `{message} ({host}:{port})`.
            let keep = send_forwarder_error(
                tcp,
                http1::ForwarderError::Request,
                &format!(
                    "Could not find any IP that can be successfully connected. ({host}:{port})"
                ),
                allow_private_network(&req2),
                http10,
                client_close,
                true,
                req2.method.eq_ignore_ascii_case("HEAD"),
            )
            .await;
            // Kestrel drains an unread request body so the 502 can keep the
            // connection; a drain that stalls closes it instead.
            if keep
                && http1::drain_request_body(tcp, framing, trailers)
                    .await
                    .is_err()
            {
                return Ok(false);
            }
            return Ok(keep);
        }
    };
    // The destination's scheme picks the transport, exactly as YARP dials the
    // scheme of `destinationPrefix`: an https target gets the TLS handshake on top
    // of the (possibly agent-provided) TCP connection, with the same certificate
    // rules as the decrypting path.
    if upstream_tls {
        let cert_relaxed = selection.as_ref().is_some_and(|entry| entry.ignore_cert);
        let connector = crate::mitm::upstream_connector(agent_config(&cfg).is_some(), cert_relaxed);
        let dns_name = match rustls::pki_types::ServerName::try_from(host.to_string()) {
            Ok(name) => name,
            Err(_) => {
                let keep = send_forwarder_error(
                    tcp,
                    http1::ForwarderError::Request,
                    "The requested URI host is not a valid DNS name.",
                    allow_private_network(&req2),
                    http10,
                    client_close,
                    true,
                    req2.method.eq_ignore_ascii_case("HEAD"),
                )
                .await;
                // Kestrel drains an unread request body so the 502 can keep the
                // connection; a drain that stalls closes it instead.
                if keep
                    && http1::drain_request_body(tcp, framing, trailers)
                        .await
                        .is_err()
                {
                    return Ok(false);
                }
                return Ok(keep);
            }
        };
        // One connect budget for the handshake, as on every other TLS leg.
        let handshake = tokio::time::timeout(
            http1::CONNECT_TIMEOUT,
            connector.connect(dns_name, upstream),
        )
        .await;
        match handshake {
            Ok(Ok(tls)) => {
                let mut tls = tls;
                match transmit_http(
                    &mut tls,
                    tcp,
                    rt,
                    &req2,
                    &host,
                    port,
                    &req.method,
                    "http",
                    started,
                    framing,
                    http10,
                    client_close,
                    trailers,
                    client_continue,
                )
                .await?
                {
                    TransmitOutcome::Done { keep, .. } => Ok(keep),
                    TransmitOutcome::NoResponse => {
                        let keep = answer_no_response(
                            tcp,
                            rt,
                            &req2,
                            &host,
                            port,
                            &req.method,
                            "http",
                            started,
                            http10,
                            client_close,
                            bodyless_request,
                        )
                        .await;
                        Ok(keep)
                    }
                    TransmitOutcome::ClientBroken => Ok(false),
                }
            }
            _ => {
                rt.send_log(format!("[HTTP] {host}:{port} TLS handshake failed"));
                let keep = send_forwarder_error(
                    tcp,
                    http1::ForwarderError::Request,
                    "The SSL connection could not be established, see inner exception.",
                    allow_private_network(&req2),
                    http10,
                    client_close,
                    true,
                    req2.method.eq_ignore_ascii_case("HEAD"),
                )
                .await;
                // Kestrel drains an unread request body so the 502 can keep the
                // connection; a drain that stalls closes it instead.
                if keep
                    && http1::drain_request_body(tcp, framing, trailers)
                        .await
                        .is_err()
                {
                    return Ok(false);
                }
                Ok(keep)
            }
        }
    } else {
        let mut attempt = 0;
        loop {
            let outcome = transmit_http(
                &mut upstream,
                tcp,
                rt,
                &req2,
                &host,
                port,
                &req.method,
                "http",
                started,
                framing,
                http10,
                client_close,
                trailers,
                client_continue,
            )
            .await?;
            match outcome {
                TransmitOutcome::Done {
                    keep,
                    reusable,
                    idle_limit,
                } => {
                    if reusable {
                        if let Some((pool_host, pool_port)) = &pool_key {
                            rt.upstream_pool.put(
                                pool_host,
                                *pool_port,
                                upstream,
                                upstream_created_at,
                                started,
                                idle_limit,
                            );
                        }
                    }
                    return Ok(keep);
                }
                TransmitOutcome::ClientBroken => return Ok(false),
                TransmitOutcome::NoResponse => {
                    // `SocketsHttpHandler` retries an idempotent request on a
                    // fresh connection when the pooled one turns out to be
                    // stale - but only while the request body has not been
                    // streamed; a replay cannot rewind it.
                    if attempt == 0 && from_pool && idempotent && bodyless_request {
                        attempt += 1;
                        rt.send_log(format!(
                            "[HTTP] {host}:{port} pooled connection failed before a response, redialling"
                        ));
                        match dial_http_upstream(
                            &cfg,
                            &addrs,
                            connect_host,
                            &host,
                            initial_served,
                            resolution_aborted,
                            port,
                            &mut tried_ips,
                            &system_ips,
                            accelerated,
                            agent_on,
                            rt,
                        )
                        .await
                        {
                            Some(fresh) => {
                                upstream = fresh;
                                upstream_created_at = std::time::Instant::now();
                                continue;
                            }
                            None => {
                                let keep = answer_no_response(
                                    tcp,
                                    rt,
                                    &req2,
                                    &host,
                                    port,
                                    &req.method,
                                    "http",
                                    started,
                                    http10,
                                    client_close,
                                    bodyless_request,
                                )
                                .await;
                                return Ok(keep);
                            }
                        }
                    }
                    let keep = answer_no_response(
                        tcp,
                        rt,
                        &req2,
                        &host,
                        port,
                        &req.method,
                        "http",
                        started,
                        http10,
                        client_close,
                        bodyless_request,
                    )
                    .await;
                    return Ok(keep);
                }
            }
        }
    }
}

/// Answer a request the way a failed forward is answered upstream: the 502 YARP
/// has already started, plus `HandleErrorAsync`'s `{error}:{message}` body.
#[allow(clippy::too_many_arguments)]
async fn send_forwarder_error(
    tcp: &mut TcpStream,
    error: http1::ForwarderError,
    message: &str,
    pna: bool,
    http10: bool,
    client_close: bool,
    bodyless: bool,
    head_request: bool,
) -> bool {
    send_forwarder_error_status(
        tcp,
        502,
        "Bad Gateway",
        error,
        message,
        pna,
        http10,
        client_close,
        bodyless,
        head_request,
    )
    .await
}

/// [`send_forwarder_error`] with the status YARP already put on the response
/// (502 for forwarder failures, 504 for `RequestTimedOut`).
#[allow(clippy::too_many_arguments)]
async fn send_forwarder_error_status(
    tcp: &mut TcpStream,
    status: u16,
    reason: &str,
    error: http1::ForwarderError,
    message: &str,
    pna: bool,
    http10: bool,
    client_close: bool,
    bodyless: bool,
    head_request: bool,
) -> bool {
    let _ = tcp
        .write_all(&http1::forwarder_error_with_status(
            status,
            reason,
            error,
            message,
            pna,
            http10,
            client_close,
            head_request,
        ))
        .await;
    http1::forwarder_error_keeps_alive(http10, client_close, bodyless)
}

/// Answer a request whose body copy failed: the status YARP reports for that
/// failure, `HandleErrorAsync`'s body, and the client connection closed
/// (nothing more of this request may be read or replayed).
#[allow(clippy::too_many_arguments)]
async fn answer_pump_failure(
    tcp: &mut TcpStream,
    rt: &FwdRuntime,
    req2: &http1::HttpRequest,
    host: &str,
    method: &str,
    scheme: &str,
    started: std::time::Instant,
    http10: bool,
    failure: http1::PumpFailure,
) -> TransmitOutcome {
    let (status, reason, error, message) = match failure {
        http1::PumpFailure::ClientTimedOut => (
            408,
            "Request Timeout",
            http1::ForwarderError::RequestBodyClient,
            http1::REQUEST_BODY_FAILED_MESSAGE,
        ),
        http1::PumpFailure::UpstreamTimedOut => (
            504,
            "Gateway Timeout",
            http1::ForwarderError::RequestBodyDestination,
            http1::REQUEST_BODY_FAILED_MESSAGE,
        ),
        http1::PumpFailure::ClientFailed => (
            400,
            "Bad Request",
            http1::ForwarderError::RequestBodyClient,
            http1::REQUEST_BODY_FAILED_MESSAGE,
        ),
        http1::PumpFailure::UpstreamFailed => (
            502,
            "Bad Gateway",
            http1::ForwarderError::RequestBodyDestination,
            http1::REQUEST_BODY_FAILED_MESSAGE,
        ),
    };
    let keep = send_forwarder_error_status(
        tcp,
        status,
        reason,
        error,
        message,
        // `HandleRequestBodyFailure` clears the response, dropping the PNA
        // header the local middleware had set.
        false,
        http10,
        true,
        false,
        method.eq_ignore_ascii_case("HEAD"),
    )
    .await;
    let _ = tcp.flush().await;
    rt.send_log(format!(
        "{}\n{}",
        request_log_line(
            method,
            scheme,
            req2.header("Host").unwrap_or(host),
            &req2.path,
            status,
            started.elapsed(),
        ),
        message,
    ));
    TransmitOutcome::Done {
        keep,
        reusable: false,
        idle_limit: None,
    }
}

/// Dial one plain upstream for `host:port`, including the unmatched-host
/// fallbacks, so a retry after a stale pooled connection follows the same
/// rules as the first attempt.
#[allow(clippy::too_many_arguments)]
async fn dial_forward_upstream(
    cfg: &ProxySettings,
    addrs: &[SocketAddr],
    system_ips: &[IpAddr],
    accelerated: bool,
    agent_on: bool,
    host: &str,
    port: u16,
    rt: &FwdRuntime,
) -> Option<TcpStream> {
    let mut upstream = dial_upstream(cfg, addrs, host, port).await;
    if upstream.is_none() && !accelerated && addrs.is_empty() && !agent_on {
        // The manifest knows nothing about this host. The original
        // `HttpReverseProxyMiddleware` hands such a request to its
        // `defaultDomainConfig` and forwards it anyway, resolving the name through
        // `DomainResolver`. B mirrors its own CONNECT path instead - the gate above
        // is the one in `handle_connect` - so an unmatched host is dialled by name
        // rather than answered with 502 (P2-9b).
        if system_ips.is_empty() {
            // A domain-like, guarded name whose analysis chain came back empty:
            // the original's ConnectCallback enumeration throws
            // (`AggregateException` -> `Request` 502), so no name dial happens.
            // Only names the guard never runs for - an IP literal, a dotless
            // host, or `OnlyEnableProxyScript` - fall back to a name dial.
            if is_domain_form(host) && !cfg.only_enable_proxy_script {
                return None;
            }
            rt.send_log(format!(
                "[HTTP] {host}:{port} is not in the manifest, dialling it by name"
            ));
            upstream = dial_by_name(host, port).await;
        } else {
            // The guard and this dial share the DomainResolver chain, so the
            // addresses the guard judged are the ones dialled: asking again could
            // yield a different answer, and a name that passed the guard would be
            // dialled somewhere the guard never saw.
            rt.send_log(format!(
                "[HTTP] {host}:{port} is not in the manifest, dialling the system answer {system_ips:?}"
            ));
            upstream = dial_upstream(
                cfg,
                &http1::candidate_endpoints(system_ips, port, &[]),
                host,
                port,
            )
            .await;
        }
    }
    upstream
}

/// Dial the plain-HTTP upstream in the original's endpoint order.
///
/// `DnsDohAnalysisDomainIpAsync` yields its cached answers first and runs the
/// live query only when the enumeration advances past them - after every cached
/// endpoint failed to connect - and `GetIPEndPointsAsync` lists the alias
/// (`ForwardDestination`) answers before the requested host's. The stages below
/// follow that order: alias live, host cached, host live; without an alias the
/// cached host answers were the first attempt, so only its live query remains.
/// `initial_served` says whether that first resolution was answered entirely
/// from the cache: a first attempt that already queried the network is the live
/// query itself, so no live stage is owed for that name. The requested host is
/// only ever resolved here, so the unmatched-host rules in
/// `dial_forward_upstream` keep judging the host the client asked for.
#[allow(clippy::too_many_arguments)]
async fn dial_http_upstream(
    cfg: &ProxySettings,
    addrs: &[SocketAddr],
    connect_host: &str,
    host: &str,
    initial_served: bool,
    resolution_aborted: bool,
    port: u16,
    tried_ips: &mut Vec<IpAddr>,
    system_ips: &[IpAddr],
    accelerated: bool,
    agent_on: bool,
    rt: &FwdRuntime,
) -> Option<TcpStream> {
    let mut upstream = dial_forward_upstream(
        cfg,
        addrs,
        system_ips,
        accelerated,
        agent_on,
        host,
        port,
        rt,
    )
    .await;
    if upstream.is_some() || agent_on || resolution_aborted {
        return upstream;
    }
    if connect_host != host {
        if initial_served {
            let (stream, stage_aborted) = dial_resolved(
                cfg,
                connect_host,
                true,
                host,
                port,
                tried_ips,
                system_ips,
                accelerated,
                agent_on,
                rt,
            )
            .await;
            upstream = stream;
            if upstream.is_some() || stage_aborted {
                return upstream;
            }
        }
        let host_served = dns::resolve_a_from_cache(
            host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        let (stream, stage_aborted) = dial_resolved(
            cfg,
            host,
            false,
            host,
            port,
            tried_ips,
            system_ips,
            accelerated,
            agent_on,
            rt,
        )
        .await;
        upstream = stream;
        if upstream.is_some() || stage_aborted {
            return upstream;
        }
        if host_served {
            let (stream, _aborted) = dial_resolved(
                cfg,
                host,
                true,
                host,
                port,
                tried_ips,
                system_ips,
                accelerated,
                agent_on,
                rt,
            )
            .await;
            upstream = stream;
        }
    } else if initial_served {
        let (stream, _aborted) = dial_resolved(
            cfg,
            host,
            true,
            host,
            port,
            tried_ips,
            system_ips,
            accelerated,
            agent_on,
            rt,
        )
        .await;
        upstream = stream;
    }
    upstream
}

/// Resolve `name` (cached or live) and dial the endpoints not tried yet.
#[allow(clippy::too_many_arguments)]
async fn dial_resolved(
    cfg: &ProxySettings,
    name: &str,
    live: bool,
    host: &str,
    port: u16,
    tried_ips: &mut Vec<IpAddr>,
    system_ips: &[IpAddr],
    accelerated: bool,
    agent_on: bool,
    rt: &FwdRuntime,
) -> (Option<TcpStream>, bool) {
    let resolved = if live {
        dns::resolve_a_live_checked(
            name,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await
    } else {
        dns::resolve_a_checked(
            name,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await
    };
    let stage_aborted = resolved.aborted;
    let fresh = fresh_host_endpoints(&resolved.ips, tried_ips, port);
    rt.send_log(format!(
        "[HTTP] {} {name} gave {} new endpoints",
        if live {
            "live DNS for"
        } else {
            "cached DNS for"
        },
        fresh.len()
    ));
    if fresh.is_empty() {
        return (None, stage_aborted);
    }
    let stream = dial_forward_upstream(
        cfg,
        &fresh,
        system_ips,
        accelerated,
        agent_on,
        host,
        port,
        rt,
    )
    .await;
    (stream, stage_aborted)
}

/// The requested host's answers that neither the manifest nor the alias attempt
/// has dialled yet; the original's endpoint enumeration never repeats an
/// address.
fn fresh_host_endpoints(
    host_ips: &[IpAddr],
    tried: &mut Vec<IpAddr>,
    port: u16,
) -> Vec<SocketAddr> {
    let mut fresh = Vec::new();
    for ip in host_ips {
        if !tried.contains(ip) {
            tried.push(*ip);
            fresh.push(SocketAddr::new(*ip, port));
        }
    }
    fresh
}

/// The 502 YARP answers with when the upstream never produced a response head,
/// plus `HandleErrorAsync`'s body (shared by every forward attempt).
#[allow(clippy::too_many_arguments)]
async fn answer_no_response(
    tcp: &mut TcpStream,
    rt: &FwdRuntime,
    req2: &http1::HttpRequest,
    host: &str,
    port: u16,
    method: &str,
    scheme: &str,
    started: std::time::Instant,
    http10: bool,
    client_close: bool,
    bodyless: bool,
) -> bool {
    // An upstream that accepts the request but stalls must not leave the client
    // hanging either: answer 502.
    rt.send_log(format!("[HTTP] no response from {host}:{port}"));
    // The failed forward is logged the way the original's middleware does it:
    // the same responded-line, with the exception appended.
    // HttpClient wraps a connection that dies before the response head in
    // `HttpRequestException("An error occurred while sending the request.")`.
    rt.send_log(format!(
        "{}\nAn error occurred while sending the request.",
        request_log_line(
            method,
            scheme,
            req2.header("Host").unwrap_or(host),
            &req2.path,
            502,
            started.elapsed(),
        ),
    ));
    send_forwarder_error(
        tcp,
        http1::ForwarderError::Request,
        "An error occurred while sending the request.",
        allow_private_network(req2),
        http10,
        // A request that carried a body never keeps the connection here; the
        // head says so too.
        client_close || !bodyless,
        bodyless,
        method.eq_ignore_ascii_case("HEAD"),
    )
    .await
}

/// Result of one upstream attempt.
enum TransmitOutcome {
    /// A response was read and relayed to the client. `idle_limit` is the
    /// origin's `Keep-Alive: timeout=N` cap on pooling this connection.
    Done {
        keep: bool,
        reusable: bool,
        idle_limit: Option<std::time::Duration>,
    },
    /// The upstream failed before a response head; nothing has been written to
    /// the client yet, so a replayable request may be retried on a fresh
    /// connection (what `SocketsHttpHandler` does for a stale pooled one).
    NoResponse,
    /// The client's body could not be pumped; the client leg is unusable.
    ClientBroken,
}

/// Write the forwarded request and stream the answer back.
///
/// Generic over the transport because a `Redirect` destination with an https
/// scheme is dialled over TLS while an ordinary plain target stays in the clear.
/// The request is written before the response is read and nothing is ever written
/// back to the upstream afterwards, so one stream handle serves both directions
/// here.
///
/// `started` and `scheme` belong to the request as the client sent them - the
/// span the original's logging middleware measures covers the dialling too, and
/// `request.Scheme` is the connection's, not the absolute target's.
#[allow(clippy::too_many_arguments)]
async fn transmit_http<S>(
    upstream: &mut S,
    tcp: &mut TcpStream,
    rt: &FwdRuntime,
    req2: &http1::HttpRequest,
    host: &str,
    port: u16,
    method: &str,
    scheme: &str,
    started: std::time::Instant,
    mut framing: Option<http1::BodyFraming>,
    http10: bool,
    client_close: bool,
    trailers: http1::TrailerAllowance,
    client_continue: bool,
) -> Result<TransmitOutcome, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // YARP forwards the URI it rebuilt from Kestrel's decoded path, not the
    // client's raw target; the manifest lookups and logs keep the raw one.
    // This leg only sees absolute-form targets, whose path comes from Uri.
    let mut outbound = {
        let mut outbound = req2.clone();
        outbound.path = http1::outbound_path_absolute(&req2.path);
        outbound
    };
    // HTTP/1.0 cannot carry chunked coding: SocketsHttpHandler buffers the
    // content and sends it with a Content-Length instead.
    let mut prebuffered: Option<Vec<u8>> = None;
    if http10 && framing == Some(http1::BodyFraming::Chunked) {
        let bytes =
            match http1::read_chunked_body_checked(tcp, trailers, http1::BODY_IDLE_TIMEOUT).await {
                Ok(bytes) => bytes,
                Err(failure) => {
                    return Ok(answer_pump_failure(
                        tcp, rt, req2, host, method, scheme, started, http10, failure,
                    )
                    .await)
                }
            };
        framing = Some(http1::BodyFraming::Length(bytes.len() as u64));
        prebuffered = Some(bytes);
        // Kestrel's TE+CL defence keeps the client's length as the custom
        // `X-Content-Length`; the pre-buffer just replaced the chunked framing,
        // so the writer's chunked-only derivation would miss it.
        let client_length = outbound
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Content-Length"))
            .map(|(_, value)| value.clone());
        if let Some(value) = client_length {
            outbound
                .headers
                .push(("X-Content-Length".to_string(), value));
        }
    }
    let (wire, streamed) = match framing {
        None => (
            http1::write_request_version(&outbound, host, port, false, http10, false),
            None,
        ),
        Some(framing) => (
            http1::write_request_head_version(
                &outbound,
                host,
                port,
                false,
                Some(framing),
                http10,
                false,
            ),
            Some(framing),
        ),
    };
    {
        let now = std::time::Instant::now();
        let sent = http1::request_wire_len(&outbound);
        let mut s = rt.stats.lock().unwrap();
        s.on_flow(crate::proxy::FlowType::Read, sent, now);
        s.note_domain(host, sent);
    }
    if upstream.write_all(&wire).await.is_err() || upstream.flush().await.is_err() {
        return Ok(TransmitOutcome::NoResponse);
    }
    // `Expect: 100-continue` is forwarded like YARP does, and the upstream leg
    // waits as long as `SocketsHttpHandler.Expect100ContinueTimeout` (1 s) for
    // the origin's interim reply before it starts the body. A final response
    // that arrives first follows `HttpConnection.ProcessResponse`: the body
    // is still sent unless the status is >= 300 for a body whose size is
    // unknown or above 1024 bytes (a 401 NTLM/Negotiate challenge excepted),
    // in which case it stays unsent and both connections are closed.
    // YARP's `ActivityTimeout` runs from `SendAsync`: a copied body resets it,
    // so the head keeps the full window; a bodyless request has spent its dial
    // time against the same 100 s.
    let body_had_bytes = prebuffered.is_some() || http1::framing_has_body(framing);
    let head_budget = http1::head_budget(started.elapsed(), body_had_bytes);
    let mut early_head: Option<http1::ResponseHead> = None;
    let mut early_error: Option<http1::HeadError> = None;
    // A head split by the 1 s Expect window is resumed from these carried
    // bytes instead of being restarted mid-line.
    let mut head_carry: Vec<u8> = Vec::new();
    // The request's single 64 KiB header budget: heads the gate reads - the
    // 100 Continue and any skipped informational response - are spent before
    // the final head and its trailers.
    let mut gate_charged = 0usize;
    // A final response that the payload still goes out with: status < 300, a
    // known length within the 1024-byte threshold, or a session challenge.
    let mut early_final_send = false;
    let known_length = match framing {
        Some(http1::BodyFraming::Length(n)) => Some(n),
        _ => None,
    };
    if http1::expects_continue(&outbound) && http1::framing_has_body(framing) {
        let deadline = tokio::time::Instant::now() + http1::EXPECT_100_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(
                left,
                http1::read_single_response_head_into(
                    upstream,
                    head_budget,
                    &mut head_carry,
                    http1::MAX_RESPONSE_HEADERS_LENGTH.saturating_sub(gate_charged),
                ),
            )
            .await
            {
                // The wait elapsed: send the body like SocketsHttpHandler does.
                Err(_) => break,
                Ok(Err(error)) => {
                    early_error = Some(error);
                    break;
                }
                Ok(Ok(head)) => {
                    gate_charged += head.wire_len;
                    // The origin is ready for the content.
                    if head.status == 100 {
                        break;
                    }
                    // Other informational responses are skipped, like the
                    // response reader does.
                    if (100..200).contains(&head.status) && head.status != 101 {
                        continue;
                    }
                    let mut head = head;
                    head.wire_len = gate_charged;
                    early_final_send = http1::early_final_send_body(&head, known_length);
                    early_head = Some(head);
                    break;
                }
            }
        }
    }
    let body_sent = early_error.is_none() && (early_head.is_none() || early_final_send);
    // Kestrel writes the interim reply when the application starts reading the
    // body, i.e. after the origin's 100 or the 1 s window; an early final
    // response (handled above) never gets one.
    if client_continue && body_sent {
        if tcp
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
            || tcp.flush().await.is_err()
        {
            return Ok(TransmitOutcome::ClientBroken);
        }
    }
    if body_sent {
        if let Some(bytes) = prebuffered {
            // The request body was read from the client before the head; it goes
            // out as one length-delimited write.
            // The pre-buffered content is copied by `StreamCopier` too: a write
            // or flush failure is `RequestBodyDestination`.
            if upstream.write_all(&bytes).await.is_err() || upstream.flush().await.is_err() {
                return Ok(answer_pump_failure(
                    tcp,
                    rt,
                    req2,
                    host,
                    method,
                    scheme,
                    started,
                    http10,
                    http1::PumpFailure::UpstreamFailed,
                )
                .await);
            }
        } else if let Some(framing) = streamed {
            // Each read/write may stall for YARP's 100 s `ActivityTimeout`; the
            // copy itself has no overall bound. Any pump failure ends this
            // request: a client read stall is `RequestBodyClient` (408), an
            // origin write stall `RequestBodyDestination` (504), other read
            // failures 400 `RequestBodyClient`, other write failures 502
            // `RequestBodyDestination`.
            match http1::pump_request_body_checked(
                tcp,
                upstream,
                framing,
                trailers,
                http1::BODY_IDLE_TIMEOUT,
            )
            .await
            {
                Ok(()) => {}
                Err(failure) => {
                    return Ok(answer_pump_failure(
                        tcp, rt, req2, host, method, scheme, started, http10, failure,
                    )
                    .await)
                }
            }
            // A flush that fails after the body moved is the same
            // `RequestBodyDestination` failure as a stalled pump.
            if upstream.flush().await.is_err() {
                return Ok(answer_pump_failure(
                    tcp,
                    rt,
                    req2,
                    host,
                    method,
                    scheme,
                    started,
                    http10,
                    http1::PumpFailure::UpstreamFailed,
                )
                .await);
            }
        }
    }
    let head_result = match early_head {
        Some(head) => Ok(head),
        None => match early_error {
            Some(error) => Err(error),
            None => {
                http1::read_response_head_checked_into_after(
                    upstream,
                    head_budget,
                    &mut head_carry,
                    gate_charged,
                )
                .await
            }
        },
    };
    let mut head = match head_result {
        Ok(head) => head,
        Err(http1::HeadError::TooLarge) => {
            // HttpClient's own limit, reported as a Request failure. The request
            // body was written before the response head was read.
            let message = format!(
                "The HTTP response headers length exceeded the set limit of {} bytes.",
                http1::MAX_RESPONSE_HEADERS_LENGTH
            );
            let keep = body_sent && !http10 && !client_close;
            let _ = tcp
                .write_all(&http1::forwarder_error(
                    http1::ForwarderError::Request,
                    &message,
                    allow_private_network(req2),
                    http10,
                    client_close || !body_sent,
                    method.eq_ignore_ascii_case("HEAD"),
                ))
                .await;
            let _ = tcp.flush().await;
            rt.send_log(request_log_line(
                method,
                scheme,
                req2.header("Host").unwrap_or(host),
                &req2.path,
                502,
                started.elapsed(),
            ));
            return Ok(TransmitOutcome::Done {
                keep,
                reusable: false,
                idle_limit: None,
            });
        }
        Err(http1::HeadError::TimedOut) => {
            // `HttpForwarder.ActivityTimeout` (100 s) elapsed before the
            // response head: YARP answers 504 with `RequestTimedOut`.
            let keep = send_forwarder_error_status(
                tcp,
                504,
                "Gateway Timeout",
                http1::ForwarderError::RequestTimedOut,
                http1::REQUEST_TIMED_OUT_MESSAGE,
                allow_private_network(req2),
                http10,
                client_close || !body_sent,
                body_sent,
                method.eq_ignore_ascii_case("HEAD"),
            )
            .await;
            let _ = tcp.flush().await;
            rt.send_log(format!(
                "{}\n{}",
                request_log_line(
                    method,
                    scheme,
                    req2.header("Host").unwrap_or(host),
                    &req2.path,
                    504,
                    started.elapsed(),
                ),
                http1::REQUEST_TIMED_OUT_MESSAGE,
            ));
            return Ok(TransmitOutcome::Done {
                keep,
                reusable: false,
                idle_limit: None,
            });
        }
        Err(http1::HeadError::Malformed) => return Ok(TransmitOutcome::NoResponse),
    };
    if let Some(message) = http1::response_head_rejection(&head) {
        // YARP copies the headers into Kestrel, whose Content-Length setter
        // rejects duplicate or non-numeric values with a 502 before the
        // response starts.
        let keep = body_sent && !http10 && !client_close;
        let _ = tcp
            .write_all(&http1::forwarder_error(
                http1::ForwarderError::ResponseHeaders,
                &message,
                // The `ResponseHeaders` catch clears the response, so the PNA
                // header set before proxying does not survive.
                false,
                http10,
                client_close || !body_sent,
                method.eq_ignore_ascii_case("HEAD"),
            ))
            .await;
        let _ = tcp.flush().await;
        rt.send_log(request_log_line(
            method,
            scheme,
            req2.header("Host").unwrap_or(host),
            &req2.path,
            502,
            started.elapsed(),
        ));
        return Ok(TransmitOutcome::Done {
            keep,
            reusable: false,
            idle_limit: None,
        });
    }
    // Kestrel rejects a 205 whose copied `Content-Length` is nonzero
    // (`RejectNonzeroContentLengthOn205Response`). The origin's 205 content is
    // empty, so YARP never writes a body and the response only starts when the
    // app completes (`appCompleted: true`): Kestrel logs the error and replaces
    // the headers with its own `Content-Length: 0` + `Date` 500 - HEAD and
    // non-HEAD alike. Nothing is appended.
    if http1::nonzero_content_length_on_205(&head) {
        // A failure before the body pump leaves the client stream
        // unserial; the connection only survives once the body was written.
        let keep = body_sent && !client_close && !http10;
        let connection = if keep {
            http1::connection_header(http10, client_close)
                .map(|value| format!("Connection: {value}\r\n"))
                .unwrap_or_default()
        } else {
            "Connection: close\r\n".to_string()
        };
        let _ = tcp
                .write_all(
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n{connection}Date: {}\r\n\r\n",
                        http1::http_date_now()
                    )
                    .as_bytes(),
                )
                .await;
        rt.send_log(request_log_line(
            method,
            scheme,
            req2.header("Host").unwrap_or(host),
            &req2.path,
            500,
            started.elapsed(),
        ));
        return Ok(TransmitOutcome::Done {
            keep,
            reusable: false,
            idle_limit: None,
        });
    }
    // Kestrel's `RejectInvalidHeaderForNonBodyResponse`: a 1xx or 204 response
    // whose copied `Content-Length` is nonzero is rejected the same way - the
    // kept headers are replaced by the error response's own `Content-Length: 0`
    // + `Date`, so there is no body and no appended text. Zero lengths were
    // dropped instead of rejected.
    if http1::nonzero_content_length_on_1xx_or_204(&head) {
        let keep = body_sent && !client_close && !http10;
        let connection = if keep {
            http1::connection_header(http10, client_close)
                .map(|value| format!("Connection: {value}\r\n"))
                .unwrap_or_default()
        } else {
            "Connection: close\r\n".to_string()
        };
        let _ = tcp
                .write_all(
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n{connection}Date: {}\r\n\r\n",
                        http1::http_date_now()
                    )
                    .as_bytes(),
                )
                .await;
        rt.send_log(request_log_line(
            method,
            scheme,
            req2.header("Host").unwrap_or(host),
            &req2.path,
            500,
            started.elapsed(),
        ));
        return Ok(TransmitOutcome::Done {
            keep,
            reusable: false,
            idle_limit: None,
        });
    }
    apply_private_network_header(&mut head, allow_private_network(req2));
    http1::append_server_product(&mut head);
    // The upstream connection can go back to the pool only when the body has a
    // length of its own and the origin did not ask to close it.
    let upstream_close = http1::origin_wants_close(&head);
    let mut reusable = body_sent && http1::response_is_framed(&head, method) && !upstream_close;
    if head.status == 101 {
        // WebSocket (or another Upgrade protocol) over the plain proxy: relay
        // the switching headers and then copy both directions. YARP does the
        // same for the original; before this branch the 101 was treated as a
        // bodyless response, which stripped `Upgrade` and closed the socket.
        if crate::mitm::write_upgrade_head(tcp, &head).await.is_err() {
            return Ok(TransmitOutcome::ClientBroken);
        }
        rt.send_log(format!(
            "[HTTP] {method} {host} upgraded to {}",
            head.reason
        ));
        if let Some((up, down)) = http1::copy_upgraded(tcp, upstream).await {
            let now = std::time::Instant::now();
            let mut s = rt.stats.lock().unwrap();
            s.on_flow(crate::proxy::FlowType::Read, up, now);
            s.on_flow(crate::proxy::FlowType::Write, down, now);
            s.note_domain(host, up + down);
        }
        rt.send_log(request_log_line(
            method,
            scheme,
            req2.header("Host").unwrap_or(host),
            &req2.path,
            head.status,
            started.elapsed(),
        ));
        return Ok(TransmitOutcome::Done {
            keep: false,
            reusable: false,
            idle_limit: None,
        });
    }
    // `HandleResponseBodyErrorAsync` answers a body failure before the first
    // byte with a fresh 502 (the origin head is cleared), so the responded
    // line carries 502 - the status the logging middleware sees after `next()`.
    let (keep, answered) = match http1::stream_response_body_for_client(
        upstream,
        tcp,
        &head,
        method,
        http10,
        client_close || !body_sent,
    )
    .await
    {
        Ok((keep, moved, origin_clean)) => {
            // Both directions on the client connection, like the original's
            // `FlowAnalyzeStream`: the request line plus headers we relayed
            // upstream is the upload, everything written back is the download.
            let now = std::time::Instant::now();
            let mut s = rt.stats.lock().unwrap();
            s.on_flow(crate::proxy::FlowType::Write, moved, now);
            s.note_domain(host, moved);
            // A mid-body origin failure leaves the upstream stream off a
            // message boundary: never reusable, whatever the head promised.
            if !origin_clean {
                reusable = false;
            }
            (keep, if origin_clean { head.status } else { 502 })
        }
        Err(()) => {
            // The relay stopped mid-body: the origin stream is not at a
            // message boundary, so it cannot go back to the pool. The origin
            // status was already on the wire.
            reusable = false;
            (false, head.status)
        }
    };
    rt.send_log(request_log_line(
        method,
        scheme,
        req2.header("Host").unwrap_or(host),
        &req2.path,
        answered,
        started.elapsed(),
    ));
    Ok(TransmitOutcome::Done {
        keep,
        reusable,
        idle_limit: http1::keep_alive_idle_limit(&head),
    })
}

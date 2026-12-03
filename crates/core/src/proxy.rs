//! Proxy manager: orchestrates the per-mode listeners, Hosts file edits,
//! system proxy / PAC registry writes, and the WinDivert DNS interceptor.

use crate::cert::CertificateManager;
use crate::fwd::{run_forward_proxy_on, run_steered_tunnel_on, FwdRuntime};
use crate::hosts;
use crate::mitm::{run_mitm_on, MitmRuntime};
use crate::model::{AccelerateProjectGroup, ProxyMode};
use crate::settings::ProxySettings;
use crate::sysproxy;
use crate::windivert::{DnsInterceptRuntime, DnsStopHandle, TcpStopHandle};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::SystemTime;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;

/// Per-domain flow statistics.
#[derive(Default)]
pub struct FlowStats {
    pub total_bytes: u64,
    pub by_domain: std::collections::HashMap<String, u64>,
    read: FlowWindow,
    write: FlowWindow,
}

/// Which way the bytes moved, relative to the browser - the original's
/// `FlowType`. `Read` is data taken off the client connection (the user's
/// upload), `Write` data handed to it (the download). `FlowAnalyzeStream`
/// reports every byte of both, so the totals are wire bytes rather than the
/// size of some parsed message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowType {
    Read,
    Write,
}

/// `FlowAnalyzer`'s window, `INTERVAL_SECONDS = 5`.
const FLOW_WINDOW_SECS: u64 = 5;

/// One direction's `FlowQueues`: a running total, and the entries still inside
/// the window. `GetRate` is the window's byte sum divided by the window length,
/// i.e. an average over the last five seconds rather than an instantaneous value.
#[derive(Default)]
pub struct FlowWindow {
    total_bytes: u64,
    items: std::collections::VecDeque<(std::time::Instant, u64)>,
}

impl FlowWindow {
    /// `CleanInvalidRecords`: drop from the head while the oldest entry has left
    /// the window. Its `cleaning` flag keeps a concurrent caller out of the queue,
    /// which the mutex around `FlowStats` already does here.
    fn prune(&mut self, now: std::time::Instant) {
        let window = std::time::Duration::from_secs(FLOW_WINDOW_SECS);
        while let Some(&(at, _)) = self.items.front() {
            if now.duration_since(at) < window {
                break;
            }
            self.items.pop_front();
        }
    }

    fn on_flow(&mut self, length: u64, now: std::time::Instant) {
        self.total_bytes += length;
        self.prune(now);
        self.items.push_back((now, length));
    }

    fn rate(&mut self, now: std::time::Instant) -> f64 {
        self.prune(now);
        self.items
            .iter()
            .map(|(_, length)| *length as f64)
            .sum::<f64>()
            / FLOW_WINDOW_SECS as f64
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// What the original reports to the client process: `FlowStatistics`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FlowStatistics {
    /// `TotalRead`: the upload the browser has sent through the proxy.
    pub total_read: u64,
    /// `TotalWrite`: the download handed back to it.
    pub total_write: u64,
    pub read_rate: f64,
    pub write_rate: f64,
}

impl FlowStats {
    /// `IFlowAnalyzer.OnFlow`, plus the per-domain totals this program's traffic
    /// list shows (the original has no per-domain breakdown).
    pub fn on_flow(&mut self, kind: FlowType, length: u64, now: std::time::Instant) {
        self.total_bytes += length;
        match kind {
            FlowType::Read => self.read.on_flow(length, now),
            FlowType::Write => self.write.on_flow(length, now),
        }
    }

    pub fn note_domain(&mut self, host: &str, length: u64) {
        if length == 0 {
            return;
        }
        *self.by_domain.entry(host.to_string()).or_insert(0) += length;
    }

    /// `IFlowAnalyzer.GetFlowStatistics`.
    pub fn statistics(&mut self, now: std::time::Instant) -> FlowStatistics {
        FlowStatistics {
            total_read: self.read.total_bytes,
            total_write: self.write.total_bytes,
            read_rate: self.read.rate(now),
            write_rate: self.write.rate(now),
        }
    }
}

/// The address the forward proxy listens on, mirroring `ProxyService.Operate`
/// (System and PAC branches), which narrows a wildcard `ProxyIp` to loopback on
/// Windows *before* both listening and advertising the proxy to the system:
///
/// ```text
/// if (OperatingSystem.IsWindows() && proxyIp_.Value.Equals(IPAddress.Any))
///     SetProxyIp(IPAddress.Loopback);
/// ```
///
/// So an install that never touched the setting (its default is `0.0.0.0`) does
/// not expose an unauthenticated forward proxy to the LAN: the narrowed value
/// is what the original's Kestrel listener binds too, because `proxyIp` and
/// `proxyIp_` are also what it hands to `ReverseProxySettings` (whose
/// `ProxyIp` is copied onto the service, and `ListenHttpProxy` binds that).
///
/// Two deliberate deviations from the original: the wildcard test is
/// `is_unspecified`, which also covers IPv6 `::` (the original compares
/// `IPAddress.Any` only), and an unparsable value falls back to loopback on
/// every platform. The original's fallback for a value that does not parse is
/// `IPAddress.Any` (`ReverseProxySettings.GetProxyIp(string?)`), which on
/// Windows its own branch then narrows to loopback anyway - so both agree
/// there; only off Windows does this differ, on the safe side.
fn proxy_bind_ip(configured: &str) -> IpAddr {
    let text = configured.trim();
    let loopback = IpAddr::from([127, 0, 0, 1]);
    match text.parse::<IpAddr>() {
        Ok(ip) if cfg!(windows) && ip.is_unspecified() => {
            log::warn!(
                target: "wtlite_core::proxy",
                "监听地址 {text} 在 Windows 上收窄为 {loopback}（与原项目一致：不向局域网暴露无鉴权正向代理）"
            );
            loopback
        }
        Ok(ip) => ip,
        Err(_) => {
            log::warn!(
                target: "wtlite_core::proxy",
                "监听地址 {text:?} 不是合法的 IP，已回退 {loopback}"
            );
            loopback
        }
    }
}

/// Serve the original `ListenHttpReverseProxy` role: a plain port-80 listener
/// that answers the reverse-proxy middleware's pipeline. Without it a user
/// typing `github.com` (browser defaults to http) lands on `127.0.0.1:80` and
/// gets a connection refused instead of the original's 302.
///
/// The scope is the original's `TryGetDomainConfig`: a manifested host (the
/// `accelerated` set) or - through `IsDomain` - any dotted name, which is the
/// default config. The default config first runs the DNS pollution guard
/// (`AnalysisDomainIpAsync` on the raw Host header, skipped while
/// `OnlyEnableProxyScript`); a poisoned answer is the original's 500 instead of
/// a redirect. Only an unmatched non-domain host (an IP literal or a dotless
/// name) falls through to the 404, unlogged like the original's
/// `DisableRequestLogging` fall-through.
async fn run_http_redirect_on(
    listener: tokio::net::TcpListener,
    domains: Arc<RwLock<Vec<String>>>,
    cfg: Arc<RwLock<ProxySettings>>,
    log_tx: tokio::sync::mpsc::UnboundedSender<String>,
) {
    loop {
        let (mut tcp, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let domains = domains.clone();
        let cfg = cfg.clone();
        let log_tx = log_tx.clone();
        tokio::spawn(async move {
            loop {
                // Kestrel parses this listener's requests (the original binds it
                // through `ListenHttpReverseProxy`), so the same grammar, limits
                // and Host rules apply; a rejected head has already been answered.
                let Some((req, framing, http10, header_wire)) =
                    crate::http1::read_request_head_without_100_measured(&mut tcp).await
                else {
                    break;
                };
                let started = std::time::Instant::now();
                let client_close = crate::http1::request_forces_close(&req, http10);
                // HTTP/1.1 requires a Host (validated above); HTTP/1.0 without
                // one has no name to redirect, so the connection closes silently
                // like the previous listener did.
                let Some((hostname, _)) = req.host_port() else {
                    break;
                };
                // `Request.RawUrl()` is the path and query, never the absolute
                // target's authority. `Response.Redirect` hands that value to
                // Kestrel's header validation, which throws on a control byte:
                // the connection aborts without a response rather than
                // emitting a split head.
                let raw_path = crate::http1::redirect_raw_path(&req.path);
                let accelerated = crate::fwd::is_accelerated(&hostname, &domains.read().unwrap());
                let dotted = crate::fwd::is_domain_form(&hostname);
                let mut guard_poisoned = false;
                if !accelerated && dotted {
                    let settings = cfg.read().unwrap().clone();
                    if !settings.only_enable_proxy_script {
                        // `AnalysisDomainIpAsync(Request.Host.Value!, ...)`: the
                        // raw Host header, port included; a name with a port has
                        // no DNS answer and lands in the 500.
                        // `Request.Host.Value` is empty when the client sent no
                        // Host header (HTTP/1.0); the guard queries that empty
                        // name - there is no fallback to the parsed authority.
                        let guard_name = req.header("Host").unwrap_or("");
                        let guard = crate::dns::resolve_a_checked(
                            guard_name,
                            crate::dns::DNSPOD_SERVERS,
                            settings.use_doh,
                            &settings.custom_doh_address,
                        )
                        .await;
                        guard_poisoned = crate::fwd::is_dns_poisoned(&guard.ips);
                    }
                }
                let redirect = accelerated || dotted;
                if redirect && raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    break;
                }
                // `HttpLocalRequestMiddleware`: an OPTIONS carrying
                // `Access-Control-Request-Private-Network` gets the allowance
                // header before any later middleware writes the response, so
                // every local answer carries it.
                let pna = if req.method.eq_ignore_ascii_case("OPTIONS")
                    && req.headers.iter().any(|(name, _)| {
                        name.eq_ignore_ascii_case("Access-Control-Request-Private-Network")
                    }) {
                    "Access-Control-Allow-Private-Network: true\r\n"
                } else {
                    ""
                };
                let mut status = 404;
                let response = if guard_poisoned {
                    // The guard's `WriteAsync` 500: the pollution text, chunked
                    // on HTTP/1.1, close-delimited on HTTP/1.0, no body for HEAD.
                    let body = format!(
                        "域名 {hostname} 可能已经被 DNS 污染，如果域名为本机域名，请解析为非回环 IP。"
                    );
                    let bodyless = req.method.eq_ignore_ascii_case("HEAD");
                    let close_after = !bodyless && http10;
                    let connection = if close_after {
                        "Connection: close\r\n".to_string()
                    } else {
                        crate::http1::connection_header(http10, client_close)
                            .map(|value| format!("Connection: {value}\r\n"))
                            .unwrap_or_default()
                    };
                    let framing_header = if bodyless || http10 {
                        ""
                    } else {
                        "Transfer-Encoding: chunked\r\n"
                    };
                    status = 500;
                    if bodyless {
                        format!(
                            "HTTP/1.1 500 Internal Server Error\r\n{connection}Date: {}\r\n{framing_header}{pna}\r\n",
                            crate::http1::http_date_now()
                        )
                    } else if http10 {
                        format!(
                            "HTTP/1.1 500 Internal Server Error\r\n{connection}Date: {}\r\n{framing_header}{pna}\r\n{body}",
                            crate::http1::http_date_now()
                        )
                    } else {
                        format!(
                            "HTTP/1.1 500 Internal Server Error\r\n{connection}Date: {}\r\n{framing_header}{pna}\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                            crate::http1::http_date_now(),
                            body.len()
                        )
                    }
                } else {
                    // Kestrel's local-answer shape: `Content-Length: 0`, the
                    // connection header, then `Date`, then the known `Location` /
                    // unknown PNA headers.
                    let connection = crate::http1::connection_header(http10, client_close)
                        .map(|value| format!("Connection: {value}\r\n"))
                        .unwrap_or_default();
                    if redirect {
                        status = 302;
                        format!(
                            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n{connection}Date: {}\r\nLocation: https://{hostname}{raw_path}\r\n{pna}\r\n",
                            crate::http1::http_date_now()
                        )
                    } else {
                        format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n{connection}Date: {}\r\n{pna}\r\n",
                            crate::http1::http_date_now()
                        )
                    }
                };
                let guard_close_after =
                    guard_poisoned && !req.method.eq_ignore_ascii_case("HEAD") && http10;
                if tcp.write_all(response.as_bytes()).await.is_err() {
                    break;
                }
                // `RequestLoggingMiddleware` wraps the reverse middleware: the
                // redirect and the guard's 500 are its answers and get the
                // standard line; the plain 404 stands in for the pipeline
                // falling through past `DisableRequestLogging`, so it stays
                // unlogged like the original.
                if status != 404 {
                    let _ = log_tx.send(crate::fwd::request_log_line(
                        &req.method,
                        "http",
                        req.header("Host").unwrap_or(hostname.as_str()),
                        &req.path,
                        status,
                        started.elapsed(),
                    ));
                }
                if guard_close_after || client_close {
                    break;
                }
                // The answer did not read a request body; Kestrel drains it so
                // the connection can serve the next request (a close-delimited
                // 500 on HTTP/1.0 cannot keep it alive).
                if crate::http1::drain_request_body(
                    &mut tcp,
                    Some(framing),
                    crate::http1::trailer_allowance_wire(&req.headers, header_wire),
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            let _ = tcp.shutdown().await;
        });
    }
}

/// The patterns of every entry that asks to tolerate an upstream name mismatch
/// (`ignore_ssl_cert_verification`, the original's `TlsIgnoreNameMismatch`), for
/// the startup log.
fn cert_relaxed_patterns(nodes: &[crate::manifest::Node]) -> Vec<String> {
    let mut patterns = Vec::new();
    for node in nodes {
        if node.config().ignore_cert {
            patterns.extend(node.patterns().iter().cloned());
        }
        patterns.extend(cert_relaxed_patterns(node.children()));
    }
    patterns
}

/// Which listener fell back to a bare tunnel. The warning differs per listener,
/// and, more importantly, per reason - see `local_decryption_fallback_warning`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum DecryptionSite {
    /// The forward proxy `System` / `Pac` mode listens with.
    SystemOrPacForward,
    /// The 443 listener of `DnsIntercept` mode.
    DnsIntercept443,
}

/// Whether `mode` listens through one of the decryption-capable listeners: the
/// forward proxies of `System` / `Pac` and the `DnsIntercept` 443 listener. This
/// is the mode set the gate has always been read with.
///
/// `Hosts` is deliberately not in it: its mechanism is "name -> 127.0.0.1 ->
/// decrypt", so a client that reaches its 443 listener can only be served by
/// decrypting. That listener decrypts unconditionally and is outside the switch
/// (registered legacy, recorded in the C-6 entry of the review report).
fn is_decrypting_mode(mode: ProxyMode) -> bool {
    matches!(
        mode,
        ProxyMode::System | ProxyMode::Pac | ProxyMode::DnsIntercept
    )
}

/// The single judgement behind every local TLS-termination point.
///
/// Every decryption decision point asks this one function, so that turning local
/// decryption off cannot leave a listener still decrypting: a point the switch
/// missed would make the setting lie about the behavior (the failure mode the
/// C-6 constraints rule out). The three conditions:
///
/// - the mode listens through a decryption-capable listener (`is_decrypting_mode`);
/// - local decryption is not switched off by the user - the setting is read once
///   at startup, so a change applies from the next start, not to a running proxy;
/// - the system trusts our root certificate. With an untrusted CA every decrypted
///   connection would fail with a certificate error instead of working through
///   the tunnel, so the probe is part of the judgement and not the listeners' own
///   logic.
///
/// With `decrypt_enabled` true this is the pre-switch judgement verbatim: the same
/// modes decrypt exactly when the trust-store probe succeeds.
fn should_decrypt_locally(mode: ProxyMode, decrypt_enabled: bool, cert_installed: bool) -> bool {
    is_decrypting_mode(mode) && decrypt_enabled && cert_installed
}

/// The warning for a listener that fell back to a bare tunnel.
///
/// Two reasons have to be told apart. A certificate the system does not trust
/// keeps the wording it had before the switch existed, verbatim - it is what the
/// user sees after installing the certificate without restarting (and it must not
/// change, a user's log line is what they search for). A switch the user turned
/// off themselves gets new wording, and must not claim the certificate is
/// untrusted; both also say that the setting is read at startup, so the user knows
/// a change needs a restart.
pub(crate) fn local_decryption_fallback_warning(
    site: DecryptionSite,
    decrypt_enabled: bool,
) -> &'static str {
    match (site, decrypt_enabled) {
        (DecryptionSite::SystemOrPacForward, true) => {
            "根证书未被系统信任：PAC / 系统代理模式的 TLS 不再本地解密，退回裸隧道（加速域名的 SNI 指定与上游证书校验不可用）。若刚刚安装证书，请重启本程序后生效。"
        }
        (DecryptionSite::SystemOrPacForward, false) => {
            "已在设置中关闭本地 TLS 解密：PAC / 系统代理模式的 TLS 不再本地解密，退回裸隧道（加速域名的 SNI 指定与上游证书校验不可用）。该开关在启动时读取，修改后需重启本程序生效。"
        }
        (DecryptionSite::DnsIntercept443, true) => {
            "根证书未被系统信任：DNS 拦截模式的 443 不再本地解密，退回裸中继（按 ClientHello 的 SNI 拨号，端到端 TLS）。若刚刚安装证书，请重启本程序后生效。"
        }
        (DecryptionSite::DnsIntercept443, false) => {
            "已在设置中关闭本地 TLS 解密：DNS 拦截模式的 443 不再本地解密，退回裸中继（按 ClientHello 的 SNI 拨号，端到端 TLS）。该开关在启动时读取，修改后需重启本程序生效。"
        }
    }
}

/// Gates interceptor threads spawned during `start` on that start's outcome.
///
/// The original's interceptor loops are hosted services whose `ExecuteAsync`
/// begins with `await Task.Yield()`, so they run only once the host is up and a
/// hook failure always reaches a *running* proxy, where it is answered by
/// `StopProxyAsync` (`InterceptHostedService`); it never races a start in
/// flight. A thread spawned here may fail while `start` is still wiring the
/// manager; waiting on this gate reproduces that ordering, and a start that
/// fails or a run that is stopped first opens the gate with `false` so the
/// loser exits silently.
struct StartSettle {
    state: Mutex<Option<bool>>,
    cv: Condvar,
}

impl StartSettle {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        })
    }

    /// Blocks until the start settles; `true` means it succeeded.
    fn wait(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        loop {
            if let Some(ok) = *state {
                return ok;
            }
            state = self.cv.wait(state).unwrap();
        }
    }

    fn settle(&self, ok: bool) {
        let mut state = self.state.lock().unwrap();
        if state.is_none() {
            *state = Some(ok);
            self.cv.notify_all();
        }
    }
}

/// The proxy manager (mirrors the original ProxyService + ReverseProxy).
#[derive(Clone)]
pub struct ProxyManager {
    inner: Arc<Mutex<Inner>>,
    pub cert: Arc<CertificateManager>,
    /// Sender kept for all proxy log lines.
    log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    /// Receiver taken once by the UI.
    log_rx: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<String>>>>,
}

struct Inner {
    running: bool,
    mode: Option<ProxyMode>,
    /// Runtime owned by the manager. It must outlive `start()`: the listeners
    /// are `tokio::spawn`ed tasks, so dropping the caller's temporary runtime
    /// would silently cancel every listener (UI shows "running" while nothing
    /// is actually bound).
    runtime: Option<Arc<tokio::runtime::Runtime>>,
    tasks: Vec<JoinHandle<()>>,
    windivert_stop: Option<DnsStopHandle>,
    /// Stop flag of the Hosts-mode re-apply poller (`HostsFileServiceImpl`'s
    /// `FileSystemWatcher` equivalent). The lock it shares with `stop`, the
    /// reset action and the poller lives in `hosts` so a reset can dispose it
    /// like the original's `ResetFile` does.
    hosts_watch_stop: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// One stop flag per running loopback port rewrite (`TcpInterceptHostedService`
    /// runs one interceptor per port pair, and they stop with the proxy).
    tcp_redirect_stop: Vec<TcpStopHandle>,
    log_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    pub stats: Arc<Mutex<FlowStats>>,
    pub config: Arc<RwLock<ProxySettings>>,
    /// The top-level manifest patterns, in the original's dictionary order: the PAC
    /// script returns on its first match, so the order is behaviour.
    pub domains: Arc<RwLock<Vec<String>>>,
    /// The manifest as the original's domain-config tree: the single source the
    /// upstream lookups read, so one request cannot mix two entries' fields.
    pub manifest: Arc<RwLock<Vec<crate::manifest::Node>>>,
    pub started_at: Option<SystemTime>,
    /// Stop channel of the certificate-renewal timer (`StopCertificateTimer`
    /// disposes it): dropping the sender ends the waiter thread.
    cert_timer_stop: Option<std::sync::mpsc::Sender<()>>,
    /// Bumped by every `start_blocking`; a certificate-renewal timer captured an
    /// older value does not restart a proxy that has since been restarted.
    start_generation: u64,
    /// Set while `start` is still wiring the manager; the interceptor threads
    /// wait on it before treating their own failure as fatal.
    settle: Option<Arc<StartSettle>>,
}

/// `IReverseProxyConfig.GetAvailableTcpPort`: the original takes the first TCP
/// port from `min` upwards that its listener snapshot does not know about, so a
/// busy 443 never stops the service - `TcpInterceptor` then redirects the loopback
/// traffic that still dials the standard port. Asking the OS by binding is the same
/// question with a stricter answer (it also sees ports held by sockets that are not
/// listening), and there is no listener table here to read.
/// The upper bound matches the original's `port < IPEndPoint.MaxPort`.
async fn bind_available(ip: IpAddr, min: u16) -> Result<(tokio::net::TcpListener, u16), String> {
    let mut last: Option<std::io::Error> = None;
    for port in min..u16::MAX {
        match tokio::net::TcpListener::bind(SocketAddr::new(ip, port)).await {
            Ok(listener) => return Ok((listener, port)),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => format!("{min}..{} 全部无法绑定: {e}", u16::MAX - 1),
        None => format!("端口 {min} 起无法绑定"),
    })
}
impl ProxyManager {
    /// `TcpInterceptor.InterceptAsync` for one listener whose standard port was
    /// taken: a loopback rewrite so a client dialling `127.0.0.1:{standard_port}`
    /// arrives at `bound_port` and gets its answers with the standard port as the
    /// source. Returns without starting anything when the listener kept the standard
    /// port, for the same reason the original returns at the top of that method.
    fn start_tcp_redirect(&self, standard_port: u16, bound_port: u16) {
        if standard_port == bound_port {
            return;
        }
        let (redirect, settle, generation) = {
            let mut g = self.inner.lock().unwrap();
            let Some(log_tx) = g.log_tx.clone() else {
                return;
            };
            let rt = std::sync::Arc::new(crate::windivert::TcpRedirectRuntime::new(
                standard_port,
                bound_port,
                log_tx,
            ));
            g.tcp_redirect_stop.push(rt.stop_handle());
            (rt, g.settle.clone(), g.start_generation)
        };
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            if redirect.run() {
                return;
            }
            let Some(settle) = settle else {
                return;
            };
            if !settle.wait() {
                return;
            }
            let current = {
                let g = this.inner.lock().unwrap();
                g.running && g.start_generation == generation
            };
            if current {
                // `InterceptHostedService.ExecuteAsync`: a failed interceptor
                // stops the whole proxy.
                log::error!(
                    target: "wtlite_core::proxy",
                    "InterceptAsync catch: 回环端口改写失败，停止代理"
                );
                this.stop();
            }
        });
    }

    pub fn new() -> Self {
        let stats = Arc::new(Mutex::new(FlowStats::default()));
        let config = Arc::new(RwLock::new(ProxySettings::default()));
        let domains = Arc::new(RwLock::new(Vec::new()));
        let manifest = Arc::new(RwLock::new(Vec::new()));
        let (log_tx, log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        Self {
            inner: Arc::new(Mutex::new(Inner {
                running: false,
                mode: None,
                runtime: None,
                tasks: Vec::new(),
                windivert_stop: None,
                hosts_watch_stop: None,
                tcp_redirect_stop: Vec::new(),
                log_tx: None,
                stats,
                config,
                domains,
                manifest,
                started_at: None,
                cert_timer_stop: None,
                start_generation: 0,
                settle: None,
            })),
            cert: Arc::new(CertificateManager::new()),
            log_tx,
            log_rx: Arc::new(Mutex::new(Some(log_rx))),
        }
    }

    pub fn stats(&self) -> Arc<Mutex<FlowStats>> {
        self.inner.lock().unwrap().stats.clone()
    }

    pub fn is_running(&self) -> bool {
        self.inner.lock().unwrap().running
    }

    /// When the current acceleration run started (`ProxyService._StartAccelerateTime`).
    pub fn started_at(&self) -> Option<SystemTime> {
        self.inner.lock().unwrap().started_at
    }

    pub fn current_mode(&self) -> Option<ProxyMode> {
        self.inner.lock().unwrap().mode
    }

    /// The current log sender (cloned for subscribers before start).
    pub fn log_sender(&self) -> Option<tokio::sync::mpsc::UnboundedSender<String>> {
        self.inner.lock().unwrap().log_tx.clone()
    }

    /// Take the log receiver (once) for the UI to drain.
    pub fn take_log_rx(&self) -> Option<tokio::sync::mpsc::UnboundedReceiver<String>> {
        self.log_rx.lock().unwrap().take()
    }

    /// Start the proxy on a runtime owned by this manager.
    ///
    /// This is the entry point used by the UI. The spawned listener tasks need
    /// a runtime that outlives the call, otherwise they are cancelled the moment
    /// the caller's temporary runtime is dropped.
    pub fn start_blocking(
        &self,
        mode: ProxyMode,
        settings: &ProxySettings,
        groups: &[AccelerateProjectGroup],
    ) -> Result<(), String> {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| format!("create tokio runtime failed: {e}"))?,
        );
        {
            let mut g = self.inner.lock().unwrap();
            g.runtime = Some(rt.clone());
        }
        let generation = {
            let mut g = self.inner.lock().unwrap();
            g.start_generation = g.start_generation.wrapping_add(1);
            g.start_generation
        };
        let res = rt.block_on(async { self.start(mode, settings, groups).await });
        if res.is_err() {
            // Roll back: drop the runtime and its listeners.
            let mut g = self.inner.lock().unwrap();
            g.runtime = None;
            // An error path may return before the end of `start`; release any
            // interceptor thread still waiting on the start gate.
            if let Some(settle) = g.settle.take() {
                settle.settle(false);
            }
        } else {
            self.schedule_certificate_renewal(generation, mode, settings, groups);
        }
        res
    }

    /// Start the proxy in the given mode.
    pub async fn start(
        &self,
        mode: ProxyMode,
        settings: &ProxySettings,
        groups: &[AccelerateProjectGroup],
    ) -> Result<(), String> {
        // `ProxyBeforeDNSCheck`, which the original defaults to on: race the DNS
        // candidates and use the fastest one for this run. It happens before the
        // manager lock is taken and before anything is bound, because the check is
        // a network probe - holding the lock across it would freeze the UI for the
        // duration. The winner is only handed to the proxy; the original keeps it in
        // a local and never writes it back to the settings.
        let mut settings = settings.clone();
        if settings.proxy_before_dns_check {
            let use_doh = settings.use_doh;
            let outcome = crate::dns::fastest_dns(use_doh).await;
            let msg = apply_dns_race(&mut settings, outcome, use_doh);
            log::info!(target: "wtlite_core::proxy", "{msg}");
            let _ = self.log_tx.send(msg);
        }
        let settings = &settings;

        let mut g = self.inner.lock().unwrap();
        if g.running {
            return Err("proxy already running".into());
        }
        // `StartProxyCore` builds a new service host, but the DNS analysis
        // services are registered on the IPC subprocess' root container
        // (`Program.ConfigureServices -> AddDnsAnalysisService`) and the
        // singleton `YarpReverseProxyServiceImpl` hands their process-wide
        // caches to every host. Stop/start therefore keeps the DnsClient/DoH
        // answers, the DoH clients and the 60 s name-server list, exactly like
        // the tool. Only the decrypting upstream pool is per host
        // (`AddReverseProxyHttpClient` runs on every start), so that is the one
        // cache cleared here.
        crate::mitm::clear_upstream_pool();

        // `DomainResolver.CheckIpv6SupportAsync` is called from the HTTPS
        // reverse proxy listener setup only (`ListenHttpsReverseProxy`, i.e.
        // Hosts/DNSIntercept). System/PAC start `ListenHttpProxy`, which never
        // probes, so their fresh resolver stays A-only. The original's probe is
        // fire-and-forget (`async void`); warming it here keeps the first page's
        // DNS resolution from paying the probe's ~1.5 s timeout. A start builds
        // a new host, so the answer is re-probed per run rather than inherited.
        let probes_ipv6 = matches!(mode, ProxyMode::Hosts | ProxyMode::DnsIntercept);
        crate::dns::set_ipv6_resolution(probes_ipv6);
        if probes_ipv6 {
            tokio::spawn(async {
                let _ = crate::dns::is_support_ipv6().await;
            });
        }

        // The original Hosts branch points entries at the configured proxy IP
        // (`IPAddress.Any`, i.e. IPv4 0.0.0.0, means loopback) and binds the 443
        // listener to that same IP. IPv6Any is *not* rewritten by
        // `GetProxyIp`/the hosts mapping, so `::` stays the entries' address -
        // and the listener binds `[::]` - keeping the two sides consistent.
        let configured_proxy_ip = settings.system_proxy_ip.trim().parse::<IpAddr>().ok();
        let hosts_default_ip = match configured_proxy_ip {
            Some(ip) if ip != IpAddr::from([0, 0, 0, 0]) => ip.to_string(),
            _ => "127.0.0.1".to_string(),
        };
        let hosts_bind_ip = configured_proxy_ip.unwrap_or(IpAddr::from([0, 0, 0, 0]));
        // The manifest as the original's domain-config tree: one entry per enabled
        // top-level project, sorted the way its `SortedDictionary` enumerates them,
        // with each project's children kept underneath it for the recursive match.
        // Everything the upstream legs read - the configured addresses, the connect
        // alias, the substitute SNI name, the User-Agent, the Redirect destination
        // and the certificate relaxation - is answered by the one entry that wins
        // for the request URL, exactly as `TryGetDomainConfig` hands the middleware
        // a single `IDomainConfig`.
        let manifest = crate::manifest::build(groups, &hosts_default_ip);
        // The interception and PAC set is the dictionary's keys
        // (`GetDomainPatterns() => domainConfigs.Keys.ToArray()`), i.e. the
        // **top-level** patterns only: a child is reached through its parent's entry,
        // not as a PAC line of its own. The order is kept because the PAC script
        // returns on its first `shExpMatch`, and a hash set would reshuffle the
        // script between two runs of the same manifest.
        let mut domains: Vec<String> = Vec::new();
        for node in &manifest {
            for pattern in node.patterns() {
                if !domains.iter().any(|seen| seen == pattern) {
                    domains.push(pattern.clone());
                }
            }
        }
        // `ListenDomainNames` feeds the hosts file, and the first entry per host
        // wins (`ToDictionaryIgnoreRepeat` in `ProxyService.Operate`).
        let mut hosts_entries: Vec<(String, String)> = Vec::new();
        {
            let mut seen: HashSet<String> = HashSet::new();
            for node in &manifest {
                for (host, ip) in node.listen() {
                    if seen.insert(host.clone()) {
                        hosts_entries.push((host.clone(), ip.clone()));
                    }
                }
            }
        }
        // Connect aliases and Redirect destinations need no interception: the
        // dial resolves them through the configured/DoH resolver, never the
        // hosts file, so a self-alias (an entry whose ForwardDestination is its
        // own match host, e.g. three Github items) stays accelerated exactly
        // like the original. (The empty-DNS case is covered by the pod servers
        // substituted above for the modes that write hosts.)
        //
        // `DomainResolver.ResolveAsync`'s server precedence: a configured server;
        // otherwise DNS_Dnspods in Hosts/DnsIntercept mode; otherwise the system
        // resolver. The setting is free text whose "System Default"/empty value
        // parses to none, so the pods stand in for these two modes here; System
        // and Pac keep none and `resolve_a` takes the system branch.
        let mut runtime_settings = (*settings).clone();
        if !crate::dns::has_configured_servers(&runtime_settings.proxy_master_dns)
            && matches!(mode, ProxyMode::Hosts | ProxyMode::DnsIntercept)
        {
            runtime_settings.proxy_master_dns = crate::dns::DNSPOD_SERVERS.to_string();
        }
        *g.domains.write().unwrap() = domains.clone();
        *g.manifest.write().unwrap() = manifest.clone();
        *g.config.write().unwrap() = runtime_settings;
        log::info!(
            target: "wtlite_core::proxy",
            "starting proxy: mode={mode:?} port={} domains={} manifest_entries={}",
            settings.system_proxy_port,
            domains.len(),
            manifest.len()
        );
        if domains.is_empty() {
            log::warn!(
                target: "wtlite_core::proxy",
                "no acceleration domains selected - the PAC will proxy nothing"
            );
        }

        let log_tx = self.log_tx.clone();
        g.log_tx = Some(log_tx.clone());
        // `IgnoreSSLCertVerification` / the original's `TlsIgnoreNameMismatch`:
        // the entries that ask for it tolerate a name mismatch only
        // (`ValidateServerCertificate`, L320-L334). Say so once at startup so the
        // relaxation is visible in the log.
        let relaxed = cert_relaxed_patterns(&manifest);
        if !relaxed.is_empty() {
            let msg = format!(
                "按清单放宽上游证书域名校验（ignore_ssl_cert_verification / 原项目 TlsIgnoreNameMismatch）：{} 等 {} 条模式仅容忍名称不匹配，证书链本身仍校验。",
                relaxed.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
                relaxed.len()
            );
            log::info!(target: "wtlite_core::proxy", "{msg}");
            let _ = log_tx.send(msg);
        }
        let stats = g.stats.clone();
        let config = g.config.clone();
        let domains_arc = g.domains.clone();
        let manifest_arc = g.manifest.clone();
        let cert = self.cert.clone();
        // `ReverseProxyServiceImpl.StartProxyAsync` L178 calls
        // `CheckRootCertificate` on every start: the root is generated when
        // missing and installed into the machine Root store. The Windows host
        // ignores a failed install and starts anyway; this program aborts
        // instead - a deliberate, stricter choice, since every locally
        // decrypted connection would fail with a certificate error.
        // `CheckRootCertificate` runs on every start and re-reads the stores;
        // drop the cached verdict so a certificate installed or removed while
        // this program is running is seen by this start, not only a restart.
        cert.reset_trust();
        if !cert.is_installed() {
            if let Err(e) = cert.install() {
                self.stop_inner();
                return Err(format!("根证书安装失败: {e}"));
            }
            log::info!(
                target: "wtlite_core::proxy",
                "根证书已安装到本地计算机的根存储"
            );
        }
        // Root cert is needed by the MITM path (Hosts + DnsIntercept modes).
        let root_for_mitm = cert.root().ok();

        // The interceptor threads spawned below wait on this gate before they
        // may report a failure: they run only once this start has settled, the
        // way the original's hosted services start with `Task.Yield`.
        let settle = StartSettle::new();
        g.settle = Some(settle.clone());
        let generation = g.start_generation;
        g.running = true;
        g.mode = Some(mode);
        g.started_at = Some(SystemTime::now());

        drop(g);

        // Shared TLS-termination runtime for the forward-proxy modes: a TLS
        // CONNECT is decrypted here (mirrors the original, whose proxy always
        // terminates TLS with its own certificate) so the upstream can be dialled
        // with a different SNI and a failing endpoint can be retried.
        //
        // Terminating TLS is only sound while the system actually trusts our root
        // certificate: with an untrusted CA every decrypted connection would fail
        // with a certificate error instead of working through the tunnel, so this
        // runtime is armed only when the trust-store probe succeeds.
        //
        // The judgement is `should_decrypt_locally` - the mode, the user's
        // local-decryption setting and that probe in one place - so a listener
        // cannot be left decrypting while the setting says otherwise. That setting
        // is read here, once per start: it applies from the next start, never to a
        // proxy that is already running.
        //
        // The forward proxy `System` / `Pac` mode listens with is judged by that
        // single judgement. With the gate closed `FwdRuntime.mitm` is `None`, so a
        // TLS CONNECT falls back to the plain tunnel - the very path these modes
        // take with their gate closed.
        //
        // `DnsIntercept` has no forward proxy: the original binds only the 443
        // listener (plus the optional 80 redirect) in that mode. Its 443 listener
        // asks the same judgement separately and reports its own fallback.
        let forward_proxy_mode = matches!(mode, ProxyMode::System | ProxyMode::Pac);
        let decrypt_enabled = settings.enable_tls_decryption;
        let mitm_armed = forward_proxy_mode
            && should_decrypt_locally(mode, decrypt_enabled, cert.is_installed());
        if forward_proxy_mode && !mitm_armed {
            let msg = local_decryption_fallback_warning(
                DecryptionSite::SystemOrPacForward,
                decrypt_enabled,
            );
            log::warn!(target: "wtlite_core::proxy", "{msg}");
            let _ = log_tx.send(msg.to_string());
        }
        let mitm_rt: Option<Arc<MitmRuntime>> = if mitm_armed {
            cert.root().ok().map(|root| {
                Arc::new(MitmRuntime {
                    cm: cert.clone(),
                    cache: Arc::new(crate::cert::LeafCache::default()),
                    root,
                    config: config.clone(),
                    stats: stats.clone(),
                    log_tx: log_tx.clone(),
                    domains: domains_arc.clone(),
                    manifest: manifest_arc.clone(),
                })
            })
        } else {
            None
        };

        match mode {
            ProxyMode::Hosts => {
                // 1. Ensure root certificate exists.
                let root = cert.root().map_err(|e| {
                    self.stop_inner();
                    e
                })?;
                // 2. Write hosts entries.
                if !hosts_entries.is_empty() {
                    // A previous run's ResetFile holds the watcher off; this
                    // start is an explicit write, so the hold is lifted.
                    hosts::clear_reset_requested();
                    if let Err(e) = hosts::update_hosts(&hosts_entries) {
                        self.stop_inner();
                        return Err(format!("update hosts failed: {e}"));
                    }
                    // `HostsFileServiceImpl` runs a `FileSystemWatcher` while the
                    // block is installed and re-applies it when another program
                    // rewrites the file (debounced). A 2 s polling check is the
                    // same guarantee without a directory handle; it stops with
                    // the proxy.
                    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let watch_lock = {
                        let mut g = self.inner.lock().unwrap();
                        g.hosts_watch_stop = Some(stop.clone());
                        hosts::watch_lock()
                    };
                    let entries = hosts_entries.clone();
                    std::thread::spawn(move || {
                        use std::sync::atomic::Ordering;
                        loop {
                            std::thread::sleep(std::time::Duration::from_millis(2000));
                            // The lock serialises this check-and-rewrite with
                            // `stop`'s removal: a block removed there is never
                            // written back afterwards.
                            let _guard = watch_lock.lock().unwrap();
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            // `ResetFile` disposed the watcher before writing
                            // its default content; the reset action asks for
                            // the same here, so the block is not re-applied
                            // behind the user's back.
                            if hosts::reset_requested() {
                                break;
                            }
                            if !hosts::block_is_intact(&entries) {
                                match hosts::update_hosts(&entries) {
                                    Ok(()) => log::info!(
                                        target: "wtlite_core::proxy",
                                        "hosts 被外部修改，已重新写入加速条目"
                                    ),
                                    Err(e) => log::warn!(
                                        target: "wtlite_core::proxy",
                                        "hosts 被外部修改，重写失败: {e}"
                                    ),
                                }
                            }
                        }
                    });
                }
                // 3. Start the MITM listener on 443 - or, exactly like the original,
                // on the first free TCP port from there, with the loopback rewrite
                // bringing the clients that were told `127.0.0.1:443` to it. So a
                // machine with something already on 443 still accelerates, which is
                // the behaviour that was missing here.
                let (mitm_listener, mitm_port) = match bind_available(hosts_bind_ip, 443u16).await {
                    Ok(pair) => pair,
                    Err(e) => {
                        self.stop_inner();
                        // The poller was already running while 443 was being
                        // bound; stop_inner set its flag, but an in-flight
                        // re-apply must finish before the block is removed or it
                        // could write the block back. Same serialisation as
                        // `stop`.
                        let _guard = hosts::watch_lock().lock().unwrap();
                        let _ = hosts::remove_by_tag();
                        return Err(format!("443 起无可用端口（可能需要管理员权限）: {e}"));
                    }
                };
                self.start_tcp_redirect(443u16, mitm_port);
                let rt = MitmRuntime {
                    cm: cert.clone(),
                    cache: Arc::new(crate::cert::LeafCache::default()),
                    root: root.clone(),
                    config: config.clone(),
                    stats: stats.clone(),
                    log_tx: log_tx.clone(),
                    domains: domains_arc.clone(),
                    manifest: manifest_arc.clone(),
                };
                let task = tokio::spawn(async move {
                    let _ = run_mitm_on(mitm_listener, rt).await;
                });
                // Mirrors `EnableHttpProxyToHttps` + `ListenHttpReverseProxy`:
                // plain-http requests to a mapped host are redirected, not
                // refused.
                let mut redirect_task = None;
                if settings.enable_http_proxy_to_https {
                    match bind_available(hosts_bind_ip, 80u16).await {
                        Ok((listener, port)) => {
                            self.start_tcp_redirect(80u16, port);
                            let domains = domains_arc.clone();
                            let redirect_cfg = config.clone();
                            let redirect_log = log_tx.clone();
                            redirect_task = Some(tokio::spawn(async move {
                                run_http_redirect_on(listener, domains, redirect_cfg, redirect_log)
                                    .await
                            }));
                        }
                        Err(e) => log::warn!(
                            target: "wtlite_core::proxy",
                            "80 端口监听绑定失败（http→https 重定向不可用）: {e}"
                        ),
                    }
                }
                let mut g = self.inner.lock().unwrap();
                g.tasks.push(task);
                g.tasks.extend(redirect_task);
            }
            ProxyMode::System => {
                let ip = proxy_bind_ip(&settings.system_proxy_ip);
                let bind: SocketAddr = (ip, settings.system_proxy_port).into();
                let listener = match tokio::net::TcpListener::bind(bind).await {
                    Ok(l) => l,
                    Err(e) => {
                        self.stop_inner();
                        return Err(format!(
                            "端口 {} 被占用或无法绑定，请检查是否已有其他程序在监听: {e}",
                            settings.system_proxy_port
                        ));
                    }
                };
                let rt = FwdRuntime {
                    config: config.clone(),
                    domains: domains_arc.clone(),
                    manifest: manifest_arc.clone(),
                    stats: stats.clone(),
                    log_tx: log_tx.clone(),
                    mitm: mitm_rt.clone(),
                    upstream_pool: Arc::default(),
                };
                let task = tokio::spawn(async move {
                    let _ = run_forward_proxy_on(listener, rt).await;
                });
                // Set the Windows system proxy (no elevation needed, HKCU).
                if let Err(e) =
                    sysproxy::set_system_proxy(true, &ip.to_string(), settings.system_proxy_port)
                {
                    // Roll back the whole start, not just the `running` flag: the
                    // listener spawned just above must be released (otherwise the
                    // immediate retry fails with "port in use") and the recorded
                    // mode must not survive, so `is_running() == false` and
                    // `current_mode()` agree. The original configures the system
                    // proxy *before* starting its service (`ProxyService.Operate`,
                    // System branch), so a failure there leaves nothing running.
                    let mut g = self.inner.lock().unwrap();
                    g.tasks.push(task);
                    drop(g);
                    self.stop_inner();
                    return Err(format!("set system proxy failed: {e}"));
                }
                log::info!(
                    target: "wtlite_core::proxy",
                    "system proxy = {}:{}",
                    ip,
                    settings.system_proxy_port
                );
                log::info!(
                    target: "wtlite_core::proxy",
                    "WinINET sees: {}",
                    sysproxy::describe_effective_proxy()
                );
                let mut g = self.inner.lock().unwrap();
                g.tasks.push(task);
            }
            ProxyMode::Pac => {
                let ip = proxy_bind_ip(&settings.system_proxy_ip);
                let bind: SocketAddr = (ip, settings.system_proxy_port).into();
                let listener = match tokio::net::TcpListener::bind(bind).await {
                    Ok(l) => l,
                    Err(e) => {
                        self.stop_inner();
                        return Err(format!(
                            "端口 {} 被占用或无法绑定，请检查是否已有其他程序在监听: {e}",
                            settings.system_proxy_port
                        ));
                    }
                };
                let rt = FwdRuntime {
                    config: config.clone(),
                    domains: domains_arc.clone(),
                    manifest: manifest_arc.clone(),
                    stats: stats.clone(),
                    log_tx: log_tx.clone(),
                    mitm: mitm_rt.clone(),
                    upstream_pool: Arc::default(),
                };
                let task = tokio::spawn(async move {
                    let _ = run_forward_proxy_on(listener, rt).await;
                });
                // Mirrors the original PAC branch: `http://{ip}:{port}/pac`.
                // IPv6 literals need brackets in a URL; the original's plain
                // `{ip}:{port}` interpolation only produced valid IPV4 URLs.
                let pac_url = format!(
                    "http://{}/pac",
                    sysproxy::format_host_port(&ip.to_string(), settings.system_proxy_port)
                );
                if let Err(e) = sysproxy::set_pac_proxy(true, &pac_url) {
                    // Same rollback as the System branch: release the listener and
                    // clear `running` / `mode` together, so a failed start leaves no
                    // bound port behind and no stale mode (`ProxyService.Operate`,
                    // PAC branch, sets the PAC URL before starting its service).
                    let mut g = self.inner.lock().unwrap();
                    g.tasks.push(task);
                    drop(g);
                    self.stop_inner();
                    return Err(format!("set PAC proxy failed: {e}"));
                }
                log::info!(
                    target: "wtlite_core::proxy",
                    "AutoConfigURL = {pac_url}"
                );
                log::info!(
                    target: "wtlite_core::proxy",
                    "WinINET sees: {}",
                    sysproxy::describe_effective_proxy()
                );
                let mut g = self.inner.lock().unwrap();
                g.tasks.push(task);
            }
            ProxyMode::DnsIntercept => {
                // DNS interception steers accelerated domains to 127.0.0.1, so a
                // listener on 443 is required to handle that traffic (mirrors the
                // original, which binds its 443 listener - plus the optional 80
                // redirect - in DNSIntercept mode and no forward proxy).
                //
                // Decrypting that traffic is only sound while the system trusts our
                // root certificate and local decryption is switched on - the same
                // judgement `System` / `Pac` mode makes, see `should_decrypt_locally`.
                // With an untrusted CA every decrypted connection would fail with a
                // certificate error, so the listener falls back to a bare end-to-end
                // tunnel. It stays bound either way: an OS cache can still hold
                // the `127.0.0.1` answer from a previous run and keep steering
                // clients here.
                // Same rule as the hosts mode: bind the first free port from 443
                // upwards and let the loopback rewrite cover the standard port.
                let (mitm_listener, mitm_port) =
                    match bind_available(IpAddr::from([127, 0, 0, 1]), 443u16).await {
                        Ok(pair) => pair,
                        Err(e) => {
                            self.stop_inner();
                            return Err(format!("443 起无可用端口（可能需要管理员权限）: {e}"));
                        }
                    };
                self.start_tcp_redirect(443u16, mitm_port);
                // The interceptor answers matched domains with loopback, so the
                // MITM's own upstream lookup goes through DoH (the original's
                // default `UseDoh`, and the only leg a `UseDoh=false` run could
                // not self-poison: its plain queries leave from ephemeral ports
                // the hook captures, while ours keep the exempt 53453).
                let mut intercept_cfg = config.read().unwrap().clone();
                intercept_cfg.use_doh = true;
                let intercept_cfg = Arc::new(RwLock::new(intercept_cfg));
                // AAAA answers point at ::1, so the 443 listener must exist on
                // both loopback families (the original Kestrel socket is
                // dual-stack). Failure to bind IPv6 is logged and does not abort
                // IPv4 acceleration.
                // The AAAA answers point at ::1, so the same port must exist on the
                // IPv6 loopback too (the original's Kestrel socket is dual-stack).
                let mut listeners_443 = vec![mitm_listener];
                match tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, mitm_port))
                    .await
                {
                    Ok(listener) => listeners_443.push(listener),
                    Err(e) => log::warn!(
                        target: "wtlite_core::proxy",
                        "IPv6 {mitm_port} 监听绑定失败（IPv6 加速可能不可用）: {e}"
                    ),
                }
                let decrypt_443 =
                    should_decrypt_locally(mode, decrypt_enabled, cert.is_installed());
                if !decrypt_443 {
                    // The gate above is closed - the root certificate is not trusted,
                    // or local decryption is switched off: decrypting here would hand
                    // every client a certificate it rejects, so the listener relays the
                    // connection end to end instead and dials the SNI it reads from the
                    // ClientHello (its own upstream lookup needs no plaintext DNS - the
                    // config above forces DoH).
                    let msg = local_decryption_fallback_warning(
                        DecryptionSite::DnsIntercept443,
                        decrypt_enabled,
                    );
                    log::warn!(target: "wtlite_core::proxy", "{msg}");
                    let _ = log_tx.send(msg.to_string());
                }
                let leaf_cache = Arc::new(crate::cert::LeafCache::default());
                let mut tasks_443 = Vec::new();
                for mitm_listener in listeners_443 {
                    let task = if decrypt_443 {
                        let rt = MitmRuntime {
                            cm: cert.clone(),
                            cache: leaf_cache.clone(),
                            root: root_for_mitm.clone().unwrap_or_else(|| {
                                Arc::new(crate::cert::RootCertificate {
                                    der: Vec::new(),
                                    key_pkcs8: Vec::new(),
                                    not_before: std::time::SystemTime::UNIX_EPOCH,
                                    not_after: std::time::SystemTime::UNIX_EPOCH,
                                })
                            }),
                            config: intercept_cfg.clone(),
                            stats: stats.clone(),
                            log_tx: log_tx.clone(),
                            domains: domains_arc.clone(),
                            manifest: manifest_arc.clone(),
                        };
                        tokio::spawn(async move {
                            let _ = run_mitm_on(mitm_listener, rt).await;
                        })
                    } else {
                        let rt = FwdRuntime {
                            config: intercept_cfg.clone(),
                            domains: domains_arc.clone(),
                            manifest: manifest_arc.clone(),
                            stats: stats.clone(),
                            log_tx: log_tx.clone(),
                            mitm: None,
                            upstream_pool: Arc::default(),
                        };
                        tokio::spawn(async move {
                            let _ = run_steered_tunnel_on(mitm_listener, rt).await;
                        })
                    };
                    tasks_443.push(task);
                }
                // Start the WinDivert DNS interceptor on a blocking thread.
                let wd = Arc::new(DnsInterceptRuntime::new(
                    domains_arc.clone(),
                    log_tx.clone(),
                ));
                let stop_handle = wd.stop_handle();
                let this = self.clone();
                tokio::task::spawn_blocking(move || {
                    if wd.run() {
                        return;
                    }
                    if !settle.wait() {
                        return;
                    }
                    let current = {
                        let g = this.inner.lock().unwrap();
                        g.running && g.start_generation == generation
                    };
                    if current {
                        log::error!(
                            target: "wtlite_core::proxy",
                            "InterceptAsync catch: DNS 拦截失败，停止代理"
                        );
                        this.stop();
                    }
                });
                // DNS answers point at loopback, so the plain-http redirect
                // listener covers both loopback families (same role as the
                // original `ListenHttpReverseProxy` when EnableHttpProxyToHttps).
                // The original registers `HttpInterceptor(80, HttpPort)` in this
                // mode regardless of `EnableHttpProxyToHttps` - only the listener
                // on `HttpPort` is gated by the flag. The loopback:80 rewrite
                // therefore always exists: with the flag it leads to the 302
                // listener, without it to a port nobody holds (so a busy 80
                // refuses instead of reaching whatever local server occupies
                // it), and a free 80 makes it a no-op (`standard == bound`).
                let mut redirect_tasks = Vec::new();
                match bind_available(IpAddr::from([127, 0, 0, 1]), 80u16).await {
                    Ok((listener, http_port)) => {
                        self.start_tcp_redirect(80u16, http_port);
                        if settings.enable_http_proxy_to_https {
                            let domains = domains_arc.clone();
                            let redirect_cfg = intercept_cfg.clone();
                            let redirect_log = log_tx.clone();
                            redirect_tasks.push(tokio::spawn(async move {
                                run_http_redirect_on(listener, domains, redirect_cfg, redirect_log)
                                    .await
                            }));
                            match tokio::net::TcpListener::bind((
                                std::net::Ipv6Addr::LOCALHOST,
                                http_port,
                            ))
                            .await
                            {
                                Ok(listener) => {
                                    let domains = domains_arc.clone();
                                    let redirect_cfg = intercept_cfg.clone();
                                    let redirect_log = log_tx.clone();
                                    redirect_tasks.push(tokio::spawn(async move {
                                        run_http_redirect_on(
                                            listener,
                                            domains,
                                            redirect_cfg,
                                            redirect_log,
                                        )
                                        .await
                                    }));
                                }
                                Err(e) => log::warn!(
                                    target: "wtlite_core::proxy",
                                    "IPv6 {http_port} 监听绑定失败（IPv6 http→https 重定向不可用）: {e}"
                                ),
                            }
                        } else {
                            // No listener without the flag; releasing the port is
                            // fine because a free `HttpPort` means 80 == bound and
                            // the rewrite returns immediately.
                            drop(listener);
                        }
                    }
                    Err(e) => log::warn!(
                        target: "wtlite_core::proxy",
                        "80 起无可用端口（http→https 重定向不可用）: {e}"
                    ),
                }
                let mut g = self.inner.lock().unwrap();
                g.tasks.extend(tasks_443);
                g.tasks.extend(redirect_tasks);
                g.windivert_stop = Some(stop_handle);
            }
        }
        // `AddFlowAnalyze` registers a fresh `IFlowAnalyzer` on every start's
        // WebApplication host, so the totals and 5 s rates the traffic page
        // reads begin at zero for each run. Reset only once the start has
        // succeeded: a failed start leaves the previous run's last values on
        // screen, like the original's null `GetFlowStatistics`.
        if let Some(settle) = self.inner.lock().unwrap().settle.take() {
            settle.settle(true);
        }
        *self.stats().lock().unwrap() = FlowStats::default();
        Ok(())
    }

    /// `YarpReverseProxyServiceImpl.CheckRootCertificate` L43-L85: a one-shot
    /// timer at the root's `NotAfter` re-checks/installs the certificate and
    /// restarts the proxy, so a long run stops signing leaves from an expired
    /// CA. Like the original it is armed only while the remaining lifetime fits
    /// `int.MaxValue` milliseconds; the waiter thread is released through
    /// `cert_timer_stop` (the original disposes the timer on stop) and the
    /// generation check guards a stale wake.
    fn schedule_certificate_renewal(
        &self,
        generation: u64,
        mode: ProxyMode,
        settings: &ProxySettings,
        groups: &[AccelerateProjectGroup],
    ) {
        // Check before touching the root: `cert.root()` can generate a new
        // certificate, and a run that has already ended must not trigger that.
        {
            let g = self.inner.lock().unwrap();
            if !g.running || g.start_generation != generation {
                return;
            }
        }
        let Ok(root) = self.cert.root() else {
            return;
        };
        let Some(wait) = renewal_wait(root.not_after) else {
            return;
        };
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        {
            let mut g = self.inner.lock().unwrap();
            // A stop may land between `start` returning and this call. The
            // original arms its timer while starting and `StopCertificateTimer`
            // disposes it on stop, so never arm one for a run that has already
            // ended (or been superseded) - the waiter would otherwise hold the
            // manager until the certificate's expiry.
            if !g.running || g.start_generation != generation {
                return;
            }
            g.cert_timer_stop = Some(stop_tx);
        }
        let this = self.clone();
        let settings = settings.clone();
        let groups = groups.to_vec();
        std::thread::spawn(move || {
            match stop_rx.recv_timeout(wait) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            {
                let g = this.inner.lock().unwrap();
                if !g.running || g.start_generation != generation {
                    return;
                }
            }
            // `CheckRootCertificate` in the timer callback: the expired root is
            // regenerated and installed before the proxy restarts. Regenerating
            // resets the cached trust verdict, so the restart's `is_installed`
            // probes and installs the fresh certificate.
            match this.cert.generate() {
                Ok(_) => log::info!(
                    target: "wtlite_core::proxy",
                    "根证书到期：已重新生成，安装后重启代理"
                ),
                Err(e) => log::warn!(
                    target: "wtlite_core::proxy",
                    "根证书到期：重新生成失败，按原证书重启: {e}"
                ),
            }
            this.stop();
            if let Err(e) = this.start_blocking(mode, &settings, &groups) {
                log::error!(
                    target: "wtlite_core::proxy",
                    "根证书轮换后重启代理失败: {e}"
                );
            }
        });
    }

    /// Stop the proxy and clean up any side effects.
    pub fn stop(&self) {
        let (mode, _) = {
            let g = self.inner.lock().unwrap();
            (g.mode, g.running)
        };
        // `StopProxyServiceCoreAsync` restores the per-mode side effects *before*
        // stopping the service, and a failed hosts restore aborts the stop: with
        // the domains still pointing at 127.0.0.1, shutting the listener down
        // would make them unreachable (the original returns the error and keeps
        // the proxy up). The system-proxy and PAC branches reset their entries
        // first for the same reason; `ContainsHostsByTag` guards the rewrite so a
        // hosts file without our block is not normalized just to stop.
        match mode {
            Some(ProxyMode::Hosts) => {
                // `HostsFileServiceImpl.RemoveHostsByTag` disposes the watcher
                // before editing the file; do the same and hold the poller's
                // lock so an in-flight re-apply cannot rewrite the block after
                // this removal.
                let watch_lock = {
                    let mut g = self.inner.lock().unwrap();
                    if let Some(flag) = g.hosts_watch_stop.take() {
                        flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    hosts::watch_lock()
                };
                let _guard = watch_lock.lock().unwrap();
                if hosts::contains_by_tag() {
                    if let Err(e) = hosts::remove_by_tag() {
                        log::warn!(
                            target: "wtlite_core::proxy",
                            "还原 hosts 失败，保持代理运行（停止会令已写入 hosts 的域名无法访问）: {e}"
                        );
                        return;
                    }
                }
            }
            Some(ProxyMode::System) => {
                let _ = sysproxy::set_system_proxy(false, "", 0);
            }
            Some(ProxyMode::Pac) => {
                let _ = sysproxy::set_pac_proxy(false, "");
            }
            _ => {}
        }
        self.stop_inner();
    }

    fn stop_inner(&self) {
        let mut g = self.inner.lock().unwrap();
        g.cert_timer_stop.take();
        if let Some(settle) = g.settle.take() {
            settle.settle(false);
        }
        let dns_hook = g.windivert_stop.take();
        if let Some(handle) = &dns_hook {
            handle.stop();
        }
        if let Some(f) = g.hosts_watch_stop.take() {
            f.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        for handle in g.tcp_redirect_stop.drain(..) {
            handle.stop();
        }
        // `DnsInterceptor.Dispose`: `sc stop WinDivert1.4` once the handle is
        // closed. Only the DNS-intercept mode ever registers that interceptor,
        // so a run without the hook does not touch the driver service.
        if dns_hook.is_some() {
            crate::windivert::stop_driver();
        }
        for t in g.tasks.drain(..) {
            t.abort();
        }
        // The DoH clients live on the IPC subprocess' root DnsDohAnalysisService,
        // not on the disposed WebApplication host: `StopProxyAsync` only tears
        // the host down, so the clients and their connections survive a stop.
        g.log_tx = None;
        g.running = false;
        g.mode = None;
        g.started_at = None;
        // Drop the manager-owned runtime so its listeners are released too.
        // `WebHost.UseShutdownTimeout(TimeSpan.FromSeconds(1))` gives in-flight
        // requests up to one second before the host is disposed; outside a
        // runtime that same wait applies here. Blocking shutdown is forbidden
        // on a runtime thread (a failed start calls this from inside
        // `block_on`), where the immediate background shutdown stays.
        if let Some(rt) = g.runtime.take() {
            if let Ok(rt) = Arc::try_unwrap(rt) {
                if tokio::runtime::Handle::try_current().is_ok() {
                    rt.shutdown_background();
                } else {
                    rt.shutdown_timeout(std::time::Duration::from_secs(1));
                }
            }
        }
    }
}

impl Default for ProxyManager {
    fn default() -> Self {
        Self::new()
    }
}

/// `CheckRootCertificate`'s timer condition: the original arms the timer only
/// while the root is still valid and its remaining lifetime fits
/// `DateTime.Now.AddMilliseconds(int.MaxValue)`; a longer wait is never
/// scheduled (the next start re-checks instead).
fn renewal_wait(not_after: SystemTime) -> Option<std::time::Duration> {
    let wait = not_after.duration_since(SystemTime::now()).ok()?;
    (wait.as_millis() <= i32::MAX as u128).then_some(wait)
}

/// `ProxyBeforeDNSCheck`: the fastest probe is used for this run only. The
/// original assigns the result over the configured value - including the
/// `null` a failed race returns, which clears the setting so the DoH leg uses
/// the built-in default endpoint and the plain leg falls back to the
/// mode-specific resolver (DNS_Dnspods for Hosts/DnsIntercept, the OS resolver
/// otherwise).
fn apply_dns_race(settings: &mut ProxySettings, outcome: Option<String>, use_doh: bool) -> String {
    let label = if use_doh { "DoH" } else { "DNS" };
    match outcome {
        Some(winner) => {
            if use_doh {
                settings.custom_doh_address = winner.clone();
            } else {
                settings.proxy_master_dns = winner.clone();
            }
            format!("启动前 {label} 竞速：{winner} 最先给出结果，本次运行使用它（不写回设置）")
        }
        None => {
            if use_doh {
                settings.custom_doh_address.clear();
            } else {
                settings.proxy_master_dns.clear();
            }
            let fallback = if use_doh {
                "内置默认 DoH 端点"
            } else {
                "按模式选择的解析器"
            };
            format!("启动前 {label} 竞速未取得有效结果，本次运行改用{fallback}（不写回设置）")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        is_decrypting_mode, local_decryption_fallback_warning, proxy_bind_ip,
        should_decrypt_locally, DecryptionSite, FlowStats, FlowType,
    };
    use crate::model::ProxyMode;
    use std::net::IpAddr;

    fn loopback() -> IpAddr {
        IpAddr::from([127, 0, 0, 1])
    }

    /// A timer must not be armed for a run that is not running (or whose
    /// generation was superseded): the stop-side cleanup has already run and
    /// would never collect a later sender.
    #[test]
    fn the_renewal_timer_is_not_armed_for_an_ended_run() {
        let manager = super::ProxyManager::new();
        manager.schedule_certificate_renewal(
            0,
            ProxyMode::System,
            &crate::settings::ProxySettings::default(),
            &[],
        );
        assert!(manager.inner.lock().unwrap().cert_timer_stop.is_none());
    }

    /// `CheckRootCertificate` arms the renewal timer only while the remaining
    /// lifetime fits `int.MaxValue` milliseconds; an expired root never does.
    #[test]
    fn renewal_wait_only_covers_the_int_millisecond_window() {
        let now = std::time::SystemTime::now();
        assert!(super::renewal_wait(now + std::time::Duration::from_secs(3600)).is_some());
        assert!(super::renewal_wait(
            now + std::time::Duration::from_millis(i32::MAX as u64 + 1000)
        )
        .is_none());
        assert!(super::renewal_wait(now - std::time::Duration::from_secs(1)).is_none());
    }

    /// A failed start-time DNS race clears the setting exactly like assigning
    /// the original's `null`: DoH falls back to the built-in endpoint, plain
    /// DNS to the mode-specific resolver; a winner is used for this run only.
    #[test]
    fn a_failed_dns_race_clears_the_setting_like_the_original() {
        let mut settings = crate::settings::ProxySettings::default();
        settings.custom_doh_address = "https://doh.example/resolve".to_string();
        settings.proxy_master_dns = "1.1.1.1".to_string();
        assert!(super::apply_dns_race(&mut settings, None, true).contains("默认"));
        assert!(settings.custom_doh_address.is_empty());
        assert_eq!(settings.proxy_master_dns, "1.1.1.1");
        assert!(super::apply_dns_race(&mut settings, None, false).contains("模式"));
        assert!(settings.proxy_master_dns.is_empty());
        super::apply_dns_race(&mut settings, Some("223.5.5.5".to_string()), false);
        assert_eq!(settings.proxy_master_dns, "223.5.5.5");
        assert!(settings.custom_doh_address.is_empty());
    }

    /// `FlowAnalyzer`'s arithmetic: the rate is the five-second window's byte sum
    /// divided by the window, while the total keeps counting after the window has
    /// moved on.
    #[test]
    fn the_flow_rate_averages_the_last_five_seconds() {
        let now = std::time::Instant::now();
        let mut stats = FlowStats::default();
        stats.on_flow(FlowType::Read, 100, now);
        stats.on_flow(FlowType::Write, 500, now);
        let first = stats.statistics(now);
        assert_eq!(first.total_read, 100);
        assert_eq!(first.total_write, 500);
        assert_eq!(first.read_rate, 20.0, "100 bytes over the 5 s window");
        assert_eq!(first.write_rate, 100.0);

        // Six seconds later the window is empty but the totals are not.
        let later = now + std::time::Duration::from_secs(6);
        let after = stats.statistics(later);
        assert_eq!(after.total_read, 100);
        assert_eq!((after.read_rate, after.write_rate), (0.0, 0.0));
    }

    /// The two directions never mix: each keeps its own total and its own window.
    #[test]
    fn the_two_directions_keep_separate_windows() {
        let now = std::time::Instant::now();
        let mut stats = FlowStats::default();
        stats.on_flow(FlowType::Read, 30, now);
        stats.on_flow(FlowType::Read, 30, now + std::time::Duration::from_secs(4));
        let mid = stats.statistics(now + std::time::Duration::from_secs(4));
        assert_eq!(mid.total_read, 60);
        assert_eq!(mid.read_rate, 12.0, "both entries are still in the window");
        // At the six-second mark only the second entry is still inside the window.
        let end = stats.statistics(now + std::time::Duration::from_secs(6));
        assert_eq!(end.read_rate, 6.0);
        assert_eq!(end.total_read, 60, "the total never forgets");
        assert_eq!(end.total_write, 0);
        assert_eq!(stats.total_bytes, 60, "the list total counts both ways");
    }

    /// The per-domain list is this program's own addition, so it is fed separately
    /// and ignores an empty chunk rather than creating a zero row.
    #[test]
    fn domain_totals_ignore_zero_length() {
        let now = std::time::Instant::now();
        let mut stats = FlowStats::default();
        stats.note_domain("github.com", 0);
        assert!(stats.by_domain.is_empty());
        stats.note_domain("github.com", 7);
        stats.note_domain("github.com", 3);
        stats.on_flow(FlowType::Write, 10, now);
        assert_eq!(stats.by_domain["github.com"], 10);
        assert_eq!(stats.statistics(now).write_rate, 2.0);
    }

    /// Mirrors `ProxyService.Operate`: the default `0.0.0.0` must not leave the
    /// unauthenticated forward proxy reachable from the LAN on Windows.
    #[test]
    fn a_wildcard_listen_address_is_narrowed_to_loopback() {
        let ip = proxy_bind_ip("0.0.0.0");
        if cfg!(windows) {
            assert_eq!(ip, loopback());
        } else {
            assert!(ip.is_unspecified());
        }
    }

    /// The wildcard test is `is_unspecified`, so IPv6 `::` is narrowed too (the
    /// original only compares `IPAddress.Any`).
    #[test]
    fn an_ipv6_wildcard_listen_address_is_narrowed_to_loopback_too() {
        let ip = proxy_bind_ip("::");
        if cfg!(windows) {
            assert_eq!(ip, loopback());
        } else {
            assert_eq!(ip, IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 0]));
        }
    }

    /// An explicit address is used as-is (surrounding whitespace is ignored).
    #[test]
    fn an_explicit_listen_address_is_kept() {
        assert_eq!(proxy_bind_ip(" 127.0.0.1 "), loopback());
        assert_eq!(
            proxy_bind_ip("192.168.1.10"),
            IpAddr::from([192, 168, 1, 10])
        );
    }

    /// The setting is free text here (the original binds it to an `IPAddress`),
    /// so an unusable value must fall back to the safe side.
    #[test]
    fn an_unusable_listen_address_falls_back_to_loopback() {
        for text in ["", "   ", "not an ip", "127.0.0.1:26561", "256.0.0.1"] {
            assert_eq!(proxy_bind_ip(text), loopback(), "{text:?}");
        }
    }

    /// The judgement every decryption decision point asks, over its whole input
    /// space: mode x local-decryption setting x trust-store probe, all sixteen
    /// combinations spelled out. Two halves matter:
    ///
    /// - with the switch on, `System` / `Pac` / `DnsIntercept` decrypt exactly when
    ///   the probe succeeds - the pre-switch judgement, mode for mode and verbatim,
    ///   so an install that never touches the setting behaves as it did before;
    /// - with the switch off, nothing decrypts, trusted certificate or not.
    #[test]
    fn the_decryption_gate_is_the_mode_the_switch_and_the_trust_store() {
        let table = [
            (ProxyMode::System, true, true, true),
            (ProxyMode::Pac, true, true, true),
            (ProxyMode::DnsIntercept, true, true, true),
            (ProxyMode::System, true, false, false),
            (ProxyMode::Pac, true, false, false),
            (ProxyMode::DnsIntercept, true, false, false),
            (ProxyMode::System, false, true, false),
            (ProxyMode::Pac, false, true, false),
            (ProxyMode::DnsIntercept, false, true, false),
            (ProxyMode::System, false, false, false),
            (ProxyMode::Pac, false, false, false),
            (ProxyMode::DnsIntercept, false, false, false),
            (ProxyMode::Hosts, true, true, false),
            (ProxyMode::Hosts, true, false, false),
            (ProxyMode::Hosts, false, true, false),
            (ProxyMode::Hosts, false, false, false),
        ];
        for (mode, decrypt_enabled, cert_installed, expected) in table {
            assert_eq!(
                should_decrypt_locally(mode, decrypt_enabled, cert_installed),
                expected,
                "{mode:?} / switch={decrypt_enabled} / cert trusted={cert_installed}"
            );
        }
    }

    /// The listener set the gate is read with, pinned including the mode that is
    /// **not** in it: `Hosts` decrypts its 443 listener unconditionally, so the
    /// switch cannot reach it (registered legacy, unchanged by this round).
    #[test]
    fn the_decrypting_listener_set_excludes_hosts_mode() {
        assert!(is_decrypting_mode(ProxyMode::System));
        assert!(is_decrypting_mode(ProxyMode::Pac));
        assert!(is_decrypting_mode(ProxyMode::DnsIntercept));
        assert!(!is_decrypting_mode(ProxyMode::Hosts));
    }

    /// The warning must name the reason it fell back, per listener. With the
    /// switch on it is the wording that existed before the switch did - asserted
    /// verbatim here, not merely "some message", because that text is what a user
    /// with an installed-but-untrusted root sees today. With the switch off the
    /// text must not blame the certificate, and must say that the setting is read
    /// at startup (so a change needs a restart).
    #[test]
    fn the_fallback_warning_tells_a_certificate_problem_from_a_disabled_switch() {
        let certificate_untrusted = [
            (
                DecryptionSite::SystemOrPacForward,
                "根证书未被系统信任：PAC / 系统代理模式的 TLS 不再本地解密，退回裸隧道（加速域名的 SNI 指定与上游证书校验不可用）。若刚刚安装证书，请重启本程序后生效。",
            ),
            (
                DecryptionSite::DnsIntercept443,
                "根证书未被系统信任：DNS 拦截模式的 443 不再本地解密，退回裸中继（按 ClientHello 的 SNI 拨号，端到端 TLS）。若刚刚安装证书，请重启本程序后生效。",
            ),
        ];
        for (site, wording) in certificate_untrusted {
            assert_eq!(
                local_decryption_fallback_warning(site, true),
                wording,
                "{site:?}"
            );
            let disabled = local_decryption_fallback_warning(site, false);
            assert_ne!(disabled, wording, "{site:?}");
            assert!(
                disabled.contains("已在设置中关闭本地 TLS 解密"),
                "{site:?}: {disabled}"
            );
            assert!(
                !disabled.contains("根证书未被系统信任"),
                "{site:?}: {disabled}"
            );
            assert!(
                disabled.contains("该开关在启动时读取，修改后需重启本程序生效"),
                "{site:?}: {disabled}"
            );
        }
    }

    #[tokio::test]
    async fn the_plain_http_listener_redirects_accelerated_hosts() {
        use std::sync::{Arc, RwLock};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let domains = Arc::new(RwLock::new(vec!["github.com".to_string()]));
        let doh = crate::dns::doh_wire_stub(std::net::Ipv4Addr::new(203, 0, 113, 9)).await;
        let cfg = Arc::new(RwLock::new(crate::settings::ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        }));
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(super::run_http_redirect_on(listener, domains, cfg, log_tx));

        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET /foo?x=1 HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 302 Found\r\n"), "{text}");
        assert!(
            text.contains("Location: https://github.com/foo?x=1\r\n"),
            "{text}"
        );

        // An absolute-form target without a path keeps its query in RawUrl:
        // Kestrel's Path is "/" and the QueryString still follows it.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"GET http://github.com?x=1 HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 302 Found\r\n"), "{text}");
        assert!(
            text.contains("Location: https://github.com/?x=1\r\n"),
            "{text}"
        );

        // An unmatched non-domain host (an IP literal) is the only 404 left:
        // `TryGetDomainConfig` carries no default config for it.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");

        // A dotted name the manifest does not know is the default config: the
        // guard passed (public stub answer), so it redirects like the original.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 302 Found\r\n"), "{text}");
        assert!(
            text.contains("Location: https://example.test/\r\n"),
            "{text}"
        );

        // Kestrel keeps the connection alive: two requests on one connection
        // (the second asks to close) both get their answer.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"GET /foo HTTP/1.1\r\nHost: github.com\r\n\r\n\
              GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert_eq!(text.matches("HTTP/1.1 302 Found").count(), 2, "{text}");
        assert_eq!(text.matches("HTTP/1.1 404 Not Found").count(), 0, "{text}");

        // Kestrel-level validation applies on this listener: an invalid Host is
        // answered with its 400 shape and the connection closes.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: bad host\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "unexpected answer: {text}"
        );

        // HTTP/1.0 without a Host has nothing to redirect; the connection closes
        // without an answer (registered edge).
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        assert!(answer.is_empty(), "{answer:?}");

        task.abort();

        // The default config's DNS pollution guard: a loopback answer is the
        // original's 500 with the warning text, not a redirect.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let doh = crate::dns::doh_wire_stub(std::net::Ipv4Addr::LOCALHOST).await;
        let cfg = Arc::new(RwLock::new(crate::settings::ProxySettings {
            use_doh: true,
            custom_doh_address: doh,
            ..Default::default()
        }));
        let domains = Arc::new(RwLock::new(vec!["github.com".to_string()]));
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(super::run_http_redirect_on(listener, domains, cfg, log_tx));
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: blocked.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        tcp.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(
            text.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "{text}"
        );
        assert!(text.contains("DNS 污染"), "{text}");
        assert!(text.contains("Transfer-Encoding: chunked"), "{text}");
        task.abort();
    }
}

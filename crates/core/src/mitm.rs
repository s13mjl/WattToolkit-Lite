//! MITM TLS server for Hosts mode.
//!
//! Listens on port 443, terminates TLS with dynamically generated per-SNI
//! leaf certificates (signed by our root CA), then forwards decrypted HTTP
//! requests to the real upstream. Mirrors the original HttpReverseProxyMiddleware
//! + UseTls (ListenOptionsExtensions) behavior.

use crate::cert::{CertificateManager, LeafCache, RootCertificate};
use crate::dns;
use crate::http1;
use crate::settings::ProxySettings;
use bytes::Buf;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Dynamic SNI certificate resolver (rustls ResolvesServerCert).
struct DynCertResolver {
    cm: Arc<CertificateManager>,
    cache: Arc<LeafCache>,
    root: Arc<RootCertificate>,
}

impl fmt::Debug for DynCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynCertResolver").finish()
    }
}

/// Install the process-wide crypto provider exactly once.
///
/// `CertifiedKey::from_der` needs a provider; without one it silently fails and
/// every TLS handshake is aborted, which looks like a network error.
pub fn ensure_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
    });
}

impl rustls::server::ResolvesServerCert for DynCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        ensure_crypto_provider();
        // The original passes `ctx.ClientHelloInfo.ServerName` straight to
        // `GetOrCreateServerCert`, which accepts a null name and issues the
        // `CN=` fallback leaf (machine name + 127.0.0.1 + ::1). A client that
        // dials `https://127.0.0.1` sends no SNI, so returning None here would
        // abort its handshake where the original's succeeds.
        let sni = client_hello.server_name().unwrap_or_default();
        let Some((cert_der, key_der)) = self.cache.get_or_create(sni, &self.cm, &self.root) else {
            log::warn!(target: "wtlite_core::proxy", "[mitm-resolver] leaf cert generation failed for {sni}");
            return None;
        };
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
        );
        let Some(provider) = rustls::crypto::CryptoProvider::get_default() else {
            log::warn!(target: "wtlite_core::proxy", "[mitm-resolver] no CryptoProvider installed");
            return None;
        };
        rustls::sign::CertifiedKey::from_der(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            key,
            &provider,
        )
        .ok()
        .map(Arc::new)
    }
}

/// Shared runtime state for the MITM server.
#[derive(Clone)]
pub struct MitmRuntime {
    pub cm: Arc<CertificateManager>,
    pub cache: Arc<LeafCache>,
    pub root: Arc<RootCertificate>,
    pub config: Arc<RwLock<ProxySettings>>,
    pub stats: Arc<Mutex<crate::proxy::FlowStats>>,
    pub log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    /// Intercept set (listen domains). Upstream hosts NOT in this set may be
    /// resolved via the system resolver when DoH fails (they are not answered
    /// with 127.0.0.1, so no self-connect loop).
    pub domains: Arc<RwLock<Vec<String>>>,
    /// The manifest as the original's domain-config tree. The single source of
    /// every per-request upstream choice: the configured addresses, the connect
    /// alias, the substitute SNI name, the User-Agent, the Redirect destination and
    /// the certificate relaxation all come from the one entry that wins.
    pub manifest: Arc<RwLock<Vec<crate::manifest::Node>>>,
}

/// Build the rustls server config.
fn build_server_config(rt: &MitmRuntime) -> Result<Arc<rustls::ServerConfig>, String> {
    ensure_crypto_provider();
    let resolver = DynCertResolver {
        cm: rt.cm.clone(),
        cache: rt.cache.clone(),
        root: rt.root.clone(),
    };
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    // The original Kestrel listener negotiates HTTP/2 (and HTTP/1.1 as a
    // fallback); advertising h2 here lets the browser multiplex all requests of
    // a host over the single CONNECT tunnel.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Start the MITM listener loop.
pub async fn run_mitm(bind_ip: std::net::IpAddr, rt: MitmRuntime) -> Result<(), String> {
    let addr: SocketAddr = (bind_ip, 443).into();
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind 443 failed (need admin): {e}"))?;
    run_mitm_on(listener, rt).await
}

/// Run the accept loop on an already-bound listener.
pub async fn run_mitm_on(listener: tokio::net::TcpListener, rt: MitmRuntime) -> Result<(), String> {
    let config = build_server_config(&rt)?;
    let acceptor = TlsAcceptor::from(config);
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    rt.send_log(format!("MITM HTTPS reverse proxy listening on {addr}"));
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                // Client-facing socket: Kestrel's `SocketTransportOptions.NoDelay`
                // defaults to true. Upstream dials keep .NET's default (Nagle on),
                // because the custom `ConnectCallback` creates its sockets
                // without `NoDelay`.
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let rt = rt.clone();
                let _ = peer;
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(acceptor, tcp, 443, rt).await {
                        log::debug!("MITM conn error: {e}");
                    }
                });
            }
            Err(e) => {
                rt.send_log(format!("listener error: {e}"));
            }
        }
    }
}

impl MitmRuntime {
    pub fn send_log(&self, msg: String) {
        log::info!(target: "wtlite_core::proxy", "{msg}");
        let _ = self.log_tx.send(msg);
    }
}

/// Terminate TLS on a client stream that was already accepted (an HTTP CONNECT
/// tunnel) and reverse-proxy the decrypted requests.
///
/// Used for hosts that must be dialled through a substitute hostname: the
/// browser only accepts a certificate for the host it asked for, so the TLS
/// session has to end here before we can redial upstream with a different SNI.
pub async fn handle_tunnel(tcp: TcpStream, port: u16, rt: MitmRuntime) -> Result<(), String> {
    let config = build_server_config(&rt)?;
    let acceptor = TlsAcceptor::from(config);
    match handle_conn(acceptor, tcp, port, rt).await {
        Ok(()) => Ok(()),
        Err(e) => {
            log::warn!(target: "wtlite_core::proxy", "[mitm] tunnel handling failed: {e}");
            Err(e)
        }
    }
}

/// Handle one accepted TCP connection: TLS handshake, then HTTP/1.1 loop.
async fn handle_conn(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    port: u16,
    rt: MitmRuntime,
) -> Result<(), String> {
    // `HttpsConnectionAdapterOptions.HandshakeTimeout` defaults to 10 seconds:
    // Kestrel aborts a connection whose TLS handshake does not finish in time,
    // where a bare `accept` would hold the task until the peer gives up. The
    // same 10 s budget the upstream dials use applies here.
    let mut tls = tokio::time::timeout(http1::CONNECT_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        return handle_h2_conn(tls, port, rt).await;
    }
    // Process-wide upstream pool, like the original's pooled HttpClient.
    let pool = upstream_pool();

    loop {
        // One stream for both directions: `read_request_head` may have to answer
        // `Expect: 100-continue` while reading the head, and the body stays on
        // this stream until it is forwarded.
        // Kestrel answers `Expect: 100-continue` when the application starts
        // reading the body, not while parsing the head; `exchange` writes the
        // interim reply right before it pumps.
        let (req, framing, http10, header_wire) =
            match http1::read_request_head_without_100_measured(&mut tls).await {
                Some(parts) => parts,
                None => break,
            };
        let client_close = crate::http1::request_forces_close(&req, http10);
        // The original builds its destination prefix from `context.Request.Host`
        // (`GetDestinationPrefix` L232-L243), so a port on the Host header is the
        // upstream dial port; without one the https default (443) applies. The
        // CONNECT tunnel's own port is not used for the forwarded request.
        let (host, request_port) = match req.host_port() {
            Some(pair) => pair,
            None => {
                write_400(&mut tls).await;
                break;
            }
        };
        // The manifest subject carries a port only when the Host header spelled
        // one (`GetDisplayUrl` uses `Request.Host.Value` verbatim, default port
        // included); the dial port above is the defaulted one.
        let subject_port = req.host_port_hint();
        // Dial a substitute hostname when one is configured for this host
        // (the original `ForwardDestination` + `TlsSni` pair).
        let connect_host = {
            let cfg = rt.config.read().unwrap();
            let table = rt.manifest.read().unwrap();
            crate::fwd::select_manifest(
                &cfg,
                &table,
                &crate::fwd::url_subject(&host, subject_port, &http1::redirect_raw_path(&req.path)),
                Some("https"),
            )
            .and_then(|found| found.alias)
            .unwrap_or_else(|| host.clone())
        };
        rt.send_log(format!("[MITM] {} {host} -> {connect_host}", req.method));
        let keep_alive = forward_one(
            &mut tls,
            &req,
            &host,
            &connect_host,
            request_port,
            &rt,
            &pool,
            BodySource::Streamed(framing),
            http10,
            client_close,
            false,
            false,
            Some(header_wire),
        )
        .await;
        // The response must be delimited (or upgraded away) and the client must
        // want another request; HTTP/1.0 defaults to close unless it asked for
        // keep-alive, HTTP/1.1 the other way round.
        if !keep_alive || client_close {
            break;
        }
    }
    Ok(())
}

/// Wait for the first body read, or never when the interim reply is not
/// needed (`ProduceContinueAsync` fires lazily on the first read). A sender
/// dropped without signalling means the forwarding task ended without reading
/// the body - an unreachable origin - and that must not emit the interim reply.
async fn recv_first_read(rx: &mut Option<tokio::sync::oneshot::Receiver<()>>) {
    match rx.take() {
        Some(receiver) => {
            if receiver.await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Counts one in-flight h2 stream for the connection's keep-alive timer.
struct ActiveStreamGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Serve a client connection that negotiated HTTP/2 (ALPN h2).
async fn handle_h2_conn(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    port: u16,
    rt: MitmRuntime,
) -> Result<(), String> {
    // `Http2Limits` defaults, unchanged by the original (ASP.NET Core 10;
    // values identical in 8): 100 streams per connection, 32 KiB for the
    // request header list (its `MaxRequestHeaderFieldSize`/
    // `MaxRequestHeadersTotalSize`), a 768 KiB stream window inside a 1 MiB
    // connection window, and the protocol's own 4096-byte HPACK table and
    // 16384-byte frame size. The `h2` crate defaults instead: no advertised
    // stream limit, unbounded header list, and 64 KiB-1 windows - so a browser
    // would be allowed more than Kestrel grants and would download through
    // smaller windows.
    let mut builder = h2::server::Builder::new();
    // `HEADER_TABLE_SIZE` (4096) and `MAX_FRAME_SIZE` (16384) are the HTTP/2
    // defaults and Kestrel leaves them out of its SETTINGS frame; the h2 crate
    // would send them when set explicitly, so they are left at their defaults
    // here too (the values are identical either way).
    builder
        .max_concurrent_streams(100)
        .max_header_list_size(32 * 1024)
        .initial_window_size(768 * 1024)
        .initial_connection_window_size(1024 * 1024)
        // Kestrel always advertises RFC 8441 (`GetNonProtocolDefaults` adds
        // `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`), and `handle_h2_websocket`
        // serves the extended CONNECT it enables.
        .enable_connect_protocol();
    let mut conn = builder
        .handshake(tls)
        .await
        .map_err(|e| format!("h2 server handshake failed: {e}"))?;
    rt.send_log(format!("[MITM] HTTP/2 connection on port {port}"));
    // Kestrel turns a header block it cannot parse into a *connection* error
    // (GOAWAY with PROTOCOL_ERROR), not a stream reset. A request handler
    // reports such a failure here; this loop owns the connection and can send
    // the GOAWAY.
    let (fail_tx, mut fail_rx) = tokio::sync::mpsc::channel::<()>(1);
    // `KeepAliveTimeout` (130 s): an h2 connection with no active stream is
    // closed after the window. Kestrel resets the timer while any stream is in
    // flight, so the timeout wraps `accept` only at zero active streams.
    const H2_KEEP_ALIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(130);
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut header_block_failed = false;
    loop {
        tokio::select! {
            _ = fail_rx.recv() => {
                header_block_failed = true;
                break;
            }
            accepted = async {
                if active.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                    match tokio::time::timeout(H2_KEEP_ALIVE_TIMEOUT, conn.accept()).await {
                        Ok(next) => (next, false),
                        Err(_) => (None, true),
                    }
                } else {
                    (conn.accept().await, false)
                }
            } => {
                let (accepted, idle_timeout) = accepted;
                if idle_timeout {
                    break;
                }
                let Some(result) = accepted else { break };
                let (request, respond) = result.map_err(|e| e.to_string())?;
                let rt = rt.clone();
                let fail_tx = fail_tx.clone();
                active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let active = active.clone();
                tokio::spawn(async move {
                    let _guard = ActiveStreamGuard(active);
                    if let Err(e) = handle_h2_request(request, respond, rt, fail_tx).await {
                        log::warn!(target: "wtlite_core::proxy", "[h2] request failed: {e}");
                    }
                });
            }
        }
    }
    if header_block_failed {
        conn.abrupt_shutdown(h2::Reason::PROTOCOL_ERROR);
        // The connection must keep being polled for the GOAWAY to flush and
        // the connection to close; outstanding streams do not hold it open.
        while conn.accept().await.is_some() {}
    }
    Ok(())
}

/// AsyncWrite sink for an h2 stream: discards the HTTP/1.1 response head (the h2
/// head is built from the parsed `ResponseHead`) and streams the decoded body
/// with h2 flow-control backpressure.
struct H2StreamWriter {
    head_skipped: bool,
    send: h2::SendStream<bytes::Bytes>,
}

impl H2StreamWriter {
    fn finish(&mut self) {
        let _ = self.send.send_data(bytes::Bytes::new(), true);
    }

    fn reset(&mut self) {
        self.send.send_reset(h2::Reason::INTERNAL_ERROR);
    }
}

impl AsyncWrite for H2StreamWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if !this.head_skipped {
            this.head_skipped = true;
            return Poll::Ready(Ok(buf.len()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // h2 capacity starts at zero: reserve before polling, otherwise
        // poll_capacity waits forever even though the window is open.
        this.send.reserve_capacity(buf.len());
        loop {
            let capacity = this.send.capacity();
            if capacity > 0 {
                let n = capacity.min(buf.len());
                if let Err(e) = this
                    .send
                    .send_data(bytes::Bytes::copy_from_slice(&buf[..n]), false)
                {
                    log::warn!(target: "wtlite_core::proxy", "[h2-writer] send_data failed: {e:?}");
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                return Poll::Ready(Ok(n));
            }
            match this.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(_))) => continue,
                Poll::Ready(Some(Err(e))) => {
                    log::warn!(target: "wtlite_core::proxy", "[h2-writer] capacity error: {e:?}");
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                Poll::Ready(None) => {
                    log::warn!(target: "wtlite_core::proxy", "[h2-writer] stream closed while waiting for capacity");
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "h2 stream closed",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.finish();
        Poll::Ready(Ok(()))
    }
}

/// Forward one HTTP/2 request through the same hardened upstream path used by
/// HTTP/1.1. The upstream leg writes an HTTP/1.1 response into a duplex pipe;
/// this function de-chunks it and returns the body to the h2 stream.
async fn handle_h2_request(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    rt: MitmRuntime,
    fail_tx: tokio::sync::mpsc::Sender<()>,
) -> Result<(), String> {
    let (parts, body_stream) = request.into_parts();
    let method = parts.method.as_str().to_string();
    let is_connect = method == "CONNECT";
    // RFC 8441's extended CONNECT reaches the application as Kestrel's
    // `IHttpExtendedConnectFeature`; the h2 library delivers `:protocol` as
    // this extension and has already reset a stream that puts it on a
    // non-CONNECT request (`ProtocolRequiresConnect`). A protocol-carrying
    // CONNECT must also carry a non-empty `:scheme` and a `/`-rooted `:path`
    // (Kestrel's `ConnectRequestsWithProtocolRequireSchemeAndPath` and the
    // shared path validation); anything else resets the stream.
    let connect_protocol = parts
        .extensions
        .get::<h2::ext::Protocol>()
        .map(|protocol| protocol.as_str().to_string())
        // Kestrel treats an empty `:protocol` as absent
        // (`StringValues.IsNullOrEmpty`), so it follows the plain CONNECT
        // rules (no `:scheme`/`:path`).
        .filter(|protocol| !protocol.is_empty());
    if is_connect && connect_protocol.is_some() {
        let scheme_present = parts.uri.scheme().is_some();
        let path_ok = parts
            .uri
            .path_and_query()
            .is_some_and(|target| target.as_str().starts_with('/'));
        if !scheme_present || !path_ok {
            let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
            return Ok(());
        }
    }
    // Kestrel's mandatory pseudo-header check: a non-CONNECT request without
    // `:path` is a stream error (PROTOCOL_ERROR), never a root request.
    if !is_connect && parts.uri.path_and_query().is_none() {
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // A `#` in `:path` is kept by Kestrel's path/raw target, but `http::Uri`
    // rejects fragments outright, so such a stream never reaches this handler
    // (registered as a known stack difference).
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| {
            if is_connect {
                // Kestrel's `RawTarget` for a plain CONNECT is the authority,
                // and `Path` stays empty.
                String::new()
            } else {
                "/".to_string()
            }
        });
    let authority = parts.uri.authority().map(|a| a.as_str().to_string());
    let mut headers: Vec<(String, String)> = Vec::new();
    for (name, value) in parts.headers.iter() {
        // The original Kestrel's `RequestHeaderEncodingSelector` is UTF-8, with
        // the replacement fallback: bytes that are not valid UTF-8 reach the
        // application as U+FFFD; neither the stream nor the connection is
        // aborted (probe-confirmed).
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        headers.push((name.as_str().to_string(), value));
    }
    // `ValidateHeaderContent` (the h2 header enumerator): a connection-specific
    // field - `connection`, or `te` with any value other than the exact bytes
    // `trailers` - is a *connection* error, as is an uppercase name byte; the
    // accept loop turns the report into GOAWAY(PROTOCOL_ERROR).
    for (name, value) in &headers {
        if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            let _ = fail_tx.try_send(());
            return Ok(());
        }
        if name == "connection" {
            let _ = fail_tx.try_send(());
            return Ok(());
        }
        if name == "te" && value.as_bytes() != b"trailers" {
            let _ = fail_tx.try_send(());
            return Ok(());
        }
    }
    // Every decoded header goes through Kestrel's `HttpRequestHeaders.Append`,
    // so a malformed or duplicated `Content-Length` aborts the header block
    // before any routing happens: the exception surfaces as a connection error
    // with PROTOCOL_ERROR. The grammar is `AppendContentLength`
    // (`Utf8Parser`, no OWS trimming on the h2 path); the connection loop
    // turns the reported failure into GOAWAY(PROTOCOL_ERROR).
    let content_length = match h2_content_length(&headers) {
        Ok(value) => value,
        Err(()) => {
            // Kestrel's header-block parse failure is a *connection* error;
            // the accept loop sends GOAWAY(PROTOCOL_ERROR) for it.
            let _ = fail_tx.try_send(());
            return Ok(());
        }
    };
    // Kestrel counts every decoded field, pseudo-headers included
    // (`Http2Connection.OnHeaderCore` -> `Http2Stream.OnHeader` ->
    // `IncrementRequestHeadersCount`). The decoder's ceiling is
    // `MaxRequestHeaderCount * 2` (200): crossing it is a connection error
    // (`Http2ConnectionErrorException`, GOAWAY PROTOCOL_ERROR). At or below
    // it, more than `MaxRequestHeaderCount` (100) is rejected per stream by
    // `Http2Stream.TryParseRequest`, which `ProduceEnd` answers with a 431
    // head - zero length, a date, no body.
    let parsed_fields = 1
        + usize::from(parts.uri.scheme_str().is_some())
        + usize::from(authority.is_some())
        + usize::from(parts.uri.path_and_query().is_some())
        + usize::from(connect_protocol.is_some())
        + headers.len();
    if parsed_fields > 200 {
        let _ = fail_tx.try_send(());
        return Ok(());
    }
    // Kestrel `TryValidatePseudoHeaders`: a CONNECT without `:protocol` must
    // carry neither `:scheme` nor `:path`, and the authority-only form reaches
    // the application, where YARP refuses the method with a 502
    // (`Unsupported request method 'CONNECT'.`). An extended CONNECT keeps the
    // normal scheme/path rules.
    if is_connect && connect_protocol.is_none() {
        if parts.uri.scheme_str().is_some() || parts.uri.path_and_query().is_some() {
            let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
            return Ok(());
        }
    } else if parts.uri.scheme_str() != Some("https") {
        // Kestrel keys `:scheme` to the connection's TLS state: this listener
        // is TLS-only, so anything but `https` resets the stream (probe:
        // `https` and `ftp` over h2c are RST).
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // Kestrel's h2 `:path` rules (probe-confirmed): origin-form only, `*` just
    // for OPTIONS - anything else resets the stream. A plain CONNECT has no
    // path; an extended CONNECT's path follows the normal rules.
    if (!is_connect || connect_protocol.is_some()) && http1::h2_path_rejected(&method, &path) {
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // Kestrel's h2 path decoder rejects an escape that decodes to NUL with
    // RST_STREAM(PROTOCOL_ERROR); the connection stays.
    if http1::path_has_decoded_nul(&path) {
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // Kestrel's `TryValidateAuthorityAndHost`: `:authority` wins and replaces
    // the Host header (the comment in Kestrel: "we don't want mismatched
    // :authority and Host headers, replace Host if :authority is defined"), and
    // the surviving host must be a single valid value.
    let host_text = match &authority {
        Some(authority) => {
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("Host"));
            headers.push(("Host".to_string(), authority.clone()));
            authority.clone()
        }
        None => {
            if headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("Host"))
                .count()
                > 1
            {
                let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
                return Ok(());
            }
            headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
                .map(|(_, value)| value.clone())
                .unwrap_or_default()
        }
    };
    if !http1::is_valid_host_header(&host_text) {
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // Kestrel's request-line budget for h2: a plain CONNECT and `OPTIONS *`
    // return before this check, every other method is measured with the
    // connection scheme.
    if !is_connect
        && !(method.eq_ignore_ascii_case("OPTIONS") && path == "*")
        && http1::h2_request_line_too_long(&method, &host_text, &path)
    {
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // `Http2Stream.TryParseRequest` reaches its count check only after the
    // pseudo/host/request-line validation above; a failed validation has
    // already reset the stream (`ResetAndAbort`), so the 431 is produced only
    // for a valid stream that carries more than `MaxRequestHeaderCount` (100)
    // fields.
    if parsed_fields > 100 {
        return send_h2_error(respond, 431).await;
    }
    // The body is no longer assembled here: its DATA frames are pumped to the
    // upstream by `pump_stream_body`. A declared length is forwarded as is,
    // otherwise the body is re-chunked, which is what YARP sends when it
    // forwards an HTTP/2 request to an HTTP/1.1 origin.
    //
    // END_STREAM with bytes still owed under the declared length is Kestrel's
    // `Http2Stream.LessDataThanLength`: a stream error, not an empty body.
    if body_stream.is_end_stream() && content_length.is_some_and(|n| n > 0) {
        let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
        return Ok(());
    }
    // Kestrel's `CanHaveBody` is false once END_STREAM is set, but a copied
    // `Content-Length: 0` still reaches the destination: YARP's transformer
    // falls back to an `EmptyHttpContent` (CL 0) for the zero-length header.
    let body_mode = if body_stream.is_end_stream() {
        match content_length {
            Some(0) => Some(http1::PumpMode::Length(0)),
            _ => None,
        }
    } else {
        Some(match content_length {
            Some(n) => http1::PumpMode::Length(n),
            None => http1::PumpMode::Chunked,
        })
    };
    let req = http1::HttpRequest {
        method: method.clone(),
        path,
        headers,
        body: Vec::new(),
    };
    // `GetDestinationPrefix` reads `context.Request.Host`: a port there is the
    // upstream dial port, otherwise the https default (443) applies. The CONNECT
    // tunnel's own port is not used for the forwarded request.
    let (host, request_port) = match req.host_port() {
        Some(pair) => pair,
        // Kestrel's `TryValidateAuthorityAndHost` is a **stream** error
        // (`ResetAndAbort` with PROTOCOL_ERROR), not a 400 response: a missing
        // or invalid host resets the stream and the connection continues.
        None => {
            let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
            return Ok(());
        }
    };
    // Only an explicitly written port belongs in the display-URL subject.
    let subject_port = req.host_port_hint();
    let connect_host = {
        let cfg = rt.config.read().unwrap();
        let table = rt.manifest.read().unwrap();
        crate::fwd::select_manifest(
            &cfg,
            &table,
            &crate::fwd::url_subject(&host, subject_port, &http1::redirect_raw_path(&req.path)),
            Some("https"),
        )
        .and_then(|found| found.alias)
        .unwrap_or_else(|| host.clone())
    };
    // RFC 8441: a `:protocol` of `websocket` is YARP's `isH2WsRequest`. YARP
    // tries an outgoing h2 CONNECT first and falls back to the h1 upgrade;
    // this forwarding leg speaks HTTP/1.1 only, so the upgrade (and its Accept
    // validation) is the path taken. Other protocols fall through as a plain
    // CONNECT, which the forwarder refuses with its 502.
    if connect_protocol
        .as_deref()
        .is_some_and(|protocol| protocol.eq_ignore_ascii_case("websocket"))
    {
        return handle_h2_websocket(
            respond,
            body_stream,
            &req,
            &host,
            request_port,
            &connect_host,
            &rt,
        )
        .await;
    }
    rt.send_log(format!("[MITM:h2] {} {host} -> {connect_host}", req.method));
    // Kestrel answers `Expect: 100-continue` for every non-HTTP/1.0 version,
    // h2 included (`ProduceContinueAsync` + `Http2OutputProducer`): the client
    // may wait for the informational HEADERS before sending DATA. Send it here,
    // before the body is read; the original sends it lazily on the first body
    // read, which this task cannot reach once the response path owns the
    // stream. (The h1 legs keep the lazy timing.)
    // A declared zero length is not a shortcut here: Kestrel's
    // `CanHaveBody` is `!body.IsEmpty`, i.e. "the client has not ended the
    // stream yet", not a length test, so a `Content-Length: 0` request that
    // still waits for its END_STREAM has a body to read (and YARP reads it).
    // The END_STREAM form (a Length(0) mode kept only to forward CL: 0) has
    // nothing to read and gets no interim reply.
    // The interim reply itself is lazy, like `ProduceContinueAsync`: it goes
    // out when the forwarding task first reads the client body, so an origin
    // that cannot be reached leaves the client waiting for the final answer
    // and never sees a 100.
    // Kestrel answers `Expect: 100-continue` when the application starts reading
    // the body, whatever the declared length: a zero-length body still starts
    // that read (YARP's empty content), while an unreachable origin never does.
    let send_100 = body_mode.is_some() && http1::expects_continue(&req);
    let (first_read_tx, first_read_rx) = tokio::sync::oneshot::channel::<()>();
    // The interim reply only waits for a body read when one is expected; the
    // select arm is gated by `send_100`, and the helper parks forever without a
    // receiver.
    let mut first_read_rx = send_100.then_some(first_read_rx);
    // YARP forwards `TE: trailers` from an HTTP/2+ request to the h1 origin.
    let te_trailers = req.headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("TE")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("trailers"))
    });

    let (mut response_reader, response_writer) = tokio::io::duplex(64 * 1024);
    // A Content-Length violation inside the h2 DATA stream is a stream error in
    // Kestrel (`Http2StreamErrorException` + PROTOCOL_ERROR): the request is
    // reset instead of answered.
    let (violation_tx, mut violation_rx) = tokio::sync::mpsc::channel::<()>(1);
    let task_req = req.clone();
    let task_rt = rt.clone();
    let task_host = host.clone();
    let task_connect = connect_host.clone();
    let task_fail = fail_tx.clone();
    let mut task = Some(tokio::spawn(async move {
        let mut response_writer = response_writer;
        let pool = upstream_pool();
        let mut h2_body = H2BodyReader {
            recv: body_stream,
            pending: None,
            remaining: match body_mode {
                Some(http1::PumpMode::Length(n)) => Some(n),
                _ => None,
            },
            violation: Some(violation_tx),
            first_read: if send_100 { Some(first_read_tx) } else { None },
        };
        let body = match body_mode {
            Some(mode) => BodySource::H2 {
                mode,
                reader: &mut h2_body,
            },
            None => BodySource::Buffered,
        };
        let result = forward_one(
            &mut response_writer,
            &task_req,
            &task_host,
            &task_connect,
            request_port,
            &task_rt,
            &pool,
            body,
            false,
            false,
            te_trailers,
            true,
            None,
        )
        .await;
        // Kestrel's header enumerator validates trailing fields like any other
        // header: `connection`, or `te` other than the exact bytes `trailers`,
        // is a *connection* error even after the response started. The check
        // runs only when the stream already ended, so it cannot hang a request
        // whose body was abandoned mid-flight.
        if h2_body.recv.is_end_stream() {
            if let Ok(Some(trailers)) = h2_body.recv.trailers().await {
                let violation = trailers.iter().any(|(name, value)| {
                    let name = name.as_str();
                    name == "connection" || (name == "te" && value.as_bytes() != b"trailers")
                });
                if violation {
                    let _ = task_fail.try_send(());
                }
            }
        }
        result
    }));

    // The interim reply and the final head race: the 100 goes out the moment
    // the forwarding task first reads the body, and a head that arrives first
    // simply ends the wait. The head future is pinned across iterations - a
    // cancelled `read_response_head` would drop the bytes it had already
    // consumed from the duplex.
    // The pinned future borrows the duplex until it is dropped, so the whole
    // wait lives in its own block: the body relay below needs `response_reader`.
    let mut head = {
        let mut head_fut = std::pin::pin!(http1::read_response_head(
            &mut response_reader,
            H2_HEAD_WAIT
        ));
        loop {
            tokio::select! {
                // Only a real report is a violation: the channel closes when the
                // forwarding task ends (`None`), and that must not reset the stream.
                Some(()) = violation_rx.recv() => {
                    if let Some(handle) = task.take() {
                        handle.abort();
                    }
                    let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
                    return Ok(());
                }
                _ = recv_first_read(&mut first_read_rx), if send_100 => {
                    let informational = http::Response::builder()
                        .status(100)
                        .body(())
                        .map_err(|e| e.to_string())?;
                    if let Err(e) = respond.send_informational(informational) {
                        rt.send_log(format!("[MITM:h2] 100-continue failed for {host}: {e}"));
                        return Ok(());
                    }
                }
                head = &mut head_fut => match head {
                    Some(head) => {
                        // A violation queued while the error head was being written
                        // wins the race: Kestrel resets the stream instead of
                        // answering it.
                        if violation_rx.try_recv().is_ok() {
                            if let Some(handle) = task.take() {
                                handle.abort();
                            }
                            let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
                            return Ok(());
                        }
                        break head;
                    }
                    None => {
                        if let Some(handle) = task.take() {
                            handle.abort();
                        }
                        if violation_rx.try_recv().is_ok() {
                            let _ = respond.send_reset(h2::Reason::PROTOCOL_ERROR);
                            return Ok(());
                        }
                        return send_h2_error(respond, 502).await;
                    }
                },
            }
        }
    };
    // YARP treats any 101 from the destination as an upgrade. An h2 client has
    // no `IHttpUpgradeFeature`: `FixupUpgradeResponseHeaders` then compares the
    // (absent) `Sec-WebSocket-Accept` with the value derived from the request's
    // key, fails, clears the response and leaves a 502 with the forwarder text.
    if head.status == 101 {
        if let Some(handle) = task.take() {
            handle.abort();
        }
        let response = http::Response::builder()
            .status(502)
            .header("date", http1::http_date_now())
            .body(())
            .map_err(|e| e.to_string())?;
        if let Ok(mut send) = respond.send_response(response, false) {
            let _ = send.send_data(
                bytes::Bytes::from_static(
                    b"ResponseHeaders:The Sec-WebSocket-Accept header does not match the expected value.",
                ),
                true,
            );
        }
        return Ok(());
    }
    // The destination header copy is protocol-independent: invalid framing
    // values fail before any response bytes reach the client, so the h2 stream
    // answers with YARP's `ResponseHeaders` 502. A nonzero non-body
    // Content-Length is a completion-time validation instead: Kestrel resets
    // the headers (the PNA preset included) and answers its own empty 500 for
    // HEAD and non-HEAD alike.
    let head_request = req.method.eq_ignore_ascii_case("HEAD");
    if let Some(message) = http1::response_head_rejection(&head) {
        if let Some(handle) = task.take() {
            handle.abort();
        }
        rt.send_log(format!(
            "[MITM:h2] response head rejected for {host}: {message}"
        ));
        let _ = send_h2_forwarder_error(
            &mut respond,
            502,
            http1::ForwarderError::ResponseHeaders,
            &message,
            head_request,
            // `context.Response.Clear()` precedes this answer: the middleware
            // preset is gone.
            false,
        )
        .await;
        return Ok(());
    }
    let nonzero_on_205 = http1::nonzero_content_length_on_205(&head);
    let nonzero_on_no_body = http1::nonzero_content_length_on_1xx_or_204(&head);
    if nonzero_on_205 || nonzero_on_no_body {
        if let Some(handle) = task.take() {
            handle.abort();
        }
        let message = if nonzero_on_205 {
            http1::NONZERO_CONTENT_LENGTH_ON_205_MESSAGE.to_string()
        } else {
            http1::header_not_allowed_on_response_message("Content-Length", head.status)
        };
        rt.send_log(format!(
            "[MITM:h2] response head rejected for {host}: {message}"
        ));
        let _ = send_h2_error(respond, 500).await;
        return Ok(());
    }
    // The middleware preset (`Headers[...] = "true"`) is protocol-independent:
    // the h2 response carries it too, preset first and the origin's own
    // values concatenated after.
    crate::fwd::apply_private_network_header(&mut head, crate::fwd::allow_private_network(&req));
    let interesting: Vec<String> = head
        .headers
        .iter()
        .filter(|(k, _)| {
            matches!(
                k.to_ascii_lowercase().as_str(),
                "content-length"
                    | "content-encoding"
                    | "content-type"
                    | "transfer-encoding"
                    | "connection"
            )
        })
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    rt.send_log(format!(
        "[MITM:h2] response {host} status={} headers={interesting:?}",
        head.status
    ));
    let send = match send_h2_response_head(&mut respond, &head, &req.method).await {
        Ok(send) => send,
        Err(e) => {
            rt.send_log(format!("[MITM:h2] response head failed for {host}: {e}"));
            if let Some(handle) = task.take() {
                handle.abort();
            }
            return Err(e);
        }
    };
    if let Some(send) = send {
        let mut writer = H2StreamWriter {
            head_skipped: false,
            send,
        };
        match http1::stream_response_body_decoded_with_trailers_for_h2(
            &mut response_reader,
            &mut writer,
            &head,
            &req.method,
        )
        .await
        {
            // The h2 leg relays a decoded body, so the download count is the bytes
            // written to the client stream.
            Ok((_, moved, trailers)) => {
                // The guard must not live across the `handle.await` below: a
                // `std::sync::MutexGuard` is not `Send`, and holding it would
                // make this whole spawned future non-`Send`. Scope it explicitly.
                {
                    let now = std::time::Instant::now();
                    let mut s = rt.stats.lock().unwrap();
                    s.on_flow(crate::proxy::FlowType::Write, moved, now);
                    s.note_domain(&host, moved);
                }
                // The forwarding task is done once the body it wrote has been
                // relayed; reaping it first means a length violation queued at
                // the very end is still observed below.
                if let Some(handle) = task.take() {
                    let _ = handle.await;
                }
                // A request body that broke its declared length after the
                // response had already started is a stream error in Kestrel
                // (`Http2StreamErrorException`): the stream is reset with
                // PROTOCOL_ERROR instead of ending cleanly.
                if violation_rx.try_recv().is_ok() {
                    rt.send_log(format!(
                        "[MITM:h2] request body broke its length after the response started for {host}"
                    ));
                    writer.send.send_reset(h2::Reason::PROTOCOL_ERROR);
                } else if trailers.is_empty() {
                    writer.finish();
                } else {
                    // `HttpTransformer.TransformResponseTrailersAsync` copies the
                    // response trailers through `CopyResponseHeaders`, so the same
                    // `_headersToExclude` set applies: a hop-by-hop trailer never
                    // reaches the client (h2 rejects such field names too).
                    let mut map = http::HeaderMap::new();
                    for (name, value) in &trailers {
                        if !h2_trailer_allowed(name) {
                            continue;
                        }
                        if let (Ok(name), Ok(value)) = (
                            http::header::HeaderName::from_bytes(name.as_bytes()),
                            http::header::HeaderValue::from_str(value),
                        ) {
                            map.append(name, value);
                        }
                    }
                    if let Err(e) = writer.send.send_trailers(map) {
                        rt.send_log(format!("[MITM:h2] trailers failed for {host}: {e}"));
                        writer.reset();
                    }
                }
            }
            Err(_) => {
                rt.send_log(format!("[MITM:h2] body stream failed for {host}"));
                writer.reset();
            }
        }
    }
    if let Some(handle) = task {
        let _ = handle.await;
    }
    Ok(())
}

/// One HTTP/2 WebSocket (RFC 8441), the shape YARP's `isH2WsRequest` produces
/// for an HTTP/1.1 destination: the extended CONNECT becomes an HTTP/1.1 `GET`
/// with a freshly generated `Sec-WebSocket-Key` (YARP tries an h2 CONNECT
/// first and falls back to this upgrade, which is the only leg this client
/// speaks), the origin's `Sec-WebSocket-Accept` must match that key, and the
/// client's CONNECT is answered 200 (Kestrel sets no `content-length` on a
/// CONNECT 2xx) before the two streams are piped until either side ends.
async fn handle_h2_websocket(
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    body_stream: h2::RecvStream,
    req: &http1::HttpRequest,
    host: &str,
    request_port: u16,
    connect_host: &str,
    rt: &MitmRuntime,
) -> Result<(), String> {
    let key = fresh_sec_websocket_key();
    let mut outbound = req.clone();
    outbound.method = "GET".to_string();
    outbound.headers.retain(|(name, _)| {
        !name.eq_ignore_ascii_case("Connection")
            && !name.eq_ignore_ascii_case("Upgrade")
            && !name.eq_ignore_ascii_case("Sec-WebSocket-Key")
    });
    // `FixupUpgradeRequestHeaders` adds exactly these three for the H2->H1
    // WebSocket request; `Sec-WebSocket-Version` is not synthesized.
    outbound
        .headers
        .push(("Connection".to_string(), "Upgrade".to_string()));
    outbound
        .headers
        .push(("Upgrade".to_string(), "websocket".to_string()));
    outbound
        .headers
        .push(("Sec-WebSocket-Key".to_string(), key.clone()));
    let (mut response_reader, response_writer) = tokio::io::duplex(64 * 1024);
    let task_rt = rt.clone();
    let task_req = outbound;
    let task_host = host.to_string();
    let task_connect = connect_host.to_string();
    let task = tokio::spawn(async move {
        let mut response_writer = response_writer;
        let pool = upstream_pool();
        forward_one(
            &mut response_writer,
            &task_req,
            &task_host,
            &task_connect,
            request_port,
            &task_rt,
            &pool,
            BodySource::Buffered,
            false,
            false,
            false,
            false,
            None,
        )
        .await
    });
    let head = match http1::read_response_head(&mut response_reader, H2_HEAD_WAIT).await {
        Some(head) => head,
        None => {
            task.abort();
            return send_h2_error(respond, 502).await;
        }
    };
    if head.status == 101 {
        // `FixupUpgradeResponseHeaders` compares the origin's value with the
        // one derived from the key the proxy sent upstream.
        let accept = head
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("Sec-WebSocket-Accept"))
            .map(|(_, value)| value.trim())
            .collect::<Vec<_>>()
            .join(", ");
        if accept != sec_websocket_accept(&key) {
            task.abort();
            let response = http::Response::builder()
                .status(502)
                .header("date", http1::http_date_now())
                .body(())
                .map_err(|e| e.to_string())?;
            if let Ok(mut send) = respond.send_response(response, false) {
                let _ = send.send_data(
                    bytes::Bytes::from_static(
                        b"ResponseHeaders:The Sec-WebSocket-Accept header does not match the expected value.",
                    ),
                    true,
                );
            }
            return Ok(());
        }
        // `FixupUpgradeResponseHeaders` keeps the origin's 101 headers on the
        // CONNECT's 200 (the status copy ran first), removing only the
        // `Sec-WebSocket-Accept` it validated; Kestrel then drops the length
        // on a CONNECT 2xx and supplies `Date` when the origin did not.
        let mut builder = http::Response::builder().status(200);
        let mut has_date = false;
        for (name, value) in &head.headers {
            let lower = name.to_ascii_lowercase();
            if http1::is_excluded_header(&lower)
                || lower == "sec-websocket-accept"
                || lower == "content-length"
            {
                continue;
            }
            if lower == "date" {
                has_date = true;
            }
            if let Ok(value) = http::header::HeaderValue::from_bytes(value.as_bytes()) {
                builder = builder.header(name.as_str(), value);
            }
        }
        if !has_date {
            builder = builder.header("date", http1::http_date_now());
        }
        let response = builder.body(()).map_err(|e| e.to_string())?;
        let mut send = match respond.send_response(response, false) {
            Ok(send) => send,
            Err(e) => {
                task.abort();
                return Err(e.to_string());
            }
        };
        rt.send_log(format!("[MITM:h2] CONNECT {host} upgraded to websocket"));
        // Each direction runs on its own task/loop: a blocking write to the
        // duplex while the other direction is not polled would stall bulk
        // traffic once the 64 KiB pipe fills.
        let (mut origin_rx, origin_tx) = tokio::io::split(response_reader);
        let client_pump = tokio::spawn(async move {
            let mut body_stream = body_stream;
            let mut origin_tx = origin_tx;
            loop {
                match body_stream.data().await {
                    Some(Ok(chunk)) => {
                        let _ = body_stream.flow_control().release_capacity(chunk.len());
                        if origin_tx.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
            // Always half-close the upstream leg: a reset leaves the origin
            // waiting for frames that will never come, and a dropped split half
            // does not signal EOF on its own.
            let _ = origin_tx.shutdown().await;
        });
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match origin_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send_h2_bytes(&mut send, bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = send.send_data(bytes::Bytes::new(), true);
        drop(origin_rx);
        client_pump.abort();
        let _ = client_pump.await;
        let _ = task.await;
        return Ok(());
    }
    // The origin declined the upgrade: relay the ordinary response, exactly
    // like a non-upgrade h2 request. The client-facing request method stays
    // CONNECT, so Kestrel's destination rules see it: the header copy failures
    // answer 502 with the forwarder text, a CONNECT 2xx suppresses any
    // `Content-Length`, and a nonzero one answers Kestrel's completion-time
    // empty 500.
    if let Some(message) = http1::response_head_rejection(&head) {
        task.abort();
        rt.send_log(format!(
            "[MITM:h2] CONNECT {host} response head rejected: {message}"
        ));
        let _ = send_h2_forwarder_error(
            &mut respond,
            502,
            http1::ForwarderError::ResponseHeaders,
            &message,
            false,
            false,
        )
        .await;
        return Ok(());
    }
    if http1::nonzero_content_length_on_connect_2xx(&head) {
        task.abort();
        let message = http1::header_not_allowed_on_response_message("Content-Length", head.status);
        rt.send_log(format!(
            "[MITM:h2] CONNECT {host} response head rejected: {message}"
        ));
        let _ = send_h2_error(respond, 500).await;
        return Ok(());
    }
    if http1::nonzero_content_length_on_205(&head) {
        task.abort();
        rt.send_log(format!(
            "[MITM:h2] CONNECT {host} response head rejected: {0}",
            http1::NONZERO_CONTENT_LENGTH_ON_205_MESSAGE
        ));
        let _ = send_h2_error(respond, 500).await;
        return Ok(());
    }
    if http1::nonzero_content_length_on_1xx_or_204(&head) {
        task.abort();
        let message = http1::header_not_allowed_on_response_message("Content-Length", head.status);
        rt.send_log(format!(
            "[MITM:h2] CONNECT {host} response head rejected: {message}"
        ));
        let _ = send_h2_error(respond, 500).await;
        return Ok(());
    }
    match send_h2_response_head(&mut respond, &head, "CONNECT").await {
        Ok(Some(send)) => {
            let mut writer = H2StreamWriter {
                head_skipped: false,
                send,
            };
            match http1::stream_response_body_decoded_with_trailers_for_h2(
                &mut response_reader,
                &mut writer,
                &head,
                "GET",
            )
            .await
            {
                Ok((_, moved, trailers)) => {
                    let now = std::time::Instant::now();
                    let mut stats = rt.stats.lock().unwrap();
                    stats.on_flow(crate::proxy::FlowType::Write, moved, now);
                    stats.note_domain(host, moved);
                    drop(stats);
                    if trailers.is_empty() {
                        writer.finish();
                    } else {
                        let mut map = http::HeaderMap::new();
                        for (name, value) in &trailers {
                            if !h2_trailer_allowed(name) {
                                continue;
                            }
                            if let (Ok(name), Ok(value)) = (
                                http::header::HeaderName::from_bytes(name.as_bytes()),
                                http::header::HeaderValue::from_str(value),
                            ) {
                                map.append(name, value);
                            }
                        }
                        if let Err(e) = writer.send.send_trailers(map) {
                            rt.send_log(format!("[MITM:h2] trailers failed for {host}: {e}"));
                            writer.reset();
                        }
                    }
                }
                Err(_) => {
                    rt.send_log(format!("[MITM:h2] body stream failed for {host}"));
                    writer.reset();
                }
            }
            let _ = task.await;
            Ok(())
        }
        Ok(None) => {
            task.abort();
            Ok(())
        }
        Err(e) => {
            task.abort();
            Err(e)
        }
    }
}

/// Write `data` into an h2 stream, respecting its flow-control window (the
/// same reserve/capacity loop `H2StreamWriter::poll_write` runs).
async fn send_h2_bytes(
    send: &mut h2::SendStream<bytes::Bytes>,
    data: bytes::Bytes,
) -> Result<(), String> {
    let mut offset = 0;
    while offset < data.len() {
        send.reserve_capacity(data.len() - offset);
        let capacity = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(capacity)) => capacity,
            Some(Err(e)) => return Err(e.to_string()),
            // The send side is gone (client reset the stream): report it so the
            // caller stops draining the origin into a dead stream.
            None => return Err("h2 stream closed".to_string()),
        };
        if capacity == 0 {
            tokio::task::yield_now().await;
            continue;
        }
        let take = capacity.min(data.len() - offset);
        if let Err(e) = send.send_data(data.slice(offset..offset + take), false) {
            return Err(e.to_string());
        }
        offset += take;
    }
    Ok(())
}

/// YARP's `HandleErrorAsync` answer on an h2 stream: a `{error}:{message}`
/// body written through Kestrel's h2 output (no `Content-Length`, no transfer
/// coding), and a bodyless response when the request was a HEAD.
async fn send_h2_forwarder_error(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    status: u16,
    error: http1::ForwarderError,
    message: &str,
    head_request: bool,
    pna: bool,
) -> Result<(), String> {
    let mut builder = http::Response::builder()
        .status(status)
        .header("date", http1::http_date_now());
    if pna {
        builder = builder.header("access-control-allow-private-network", "true");
    }
    let response = builder.body(()).map_err(|e| e.to_string())?;
    if head_request {
        respond
            .send_response(response, true)
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let mut send = respond
        .send_response(response, false)
        .map_err(|e| e.to_string())?;
    send.send_data(
        bytes::Bytes::from(format!("{error}:{message}").into_bytes()),
        true,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

async fn send_h2_error(
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    status: u16,
) -> Result<(), String> {
    let response = http::Response::builder()
        .status(status)
        .header("date", http1::http_date_now())
        .header("content-length", "0")
        .body(())
        .map_err(|e| e.to_string())?;
    respond
        .send_response(response, true)
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Send the h2 response head. Returns `Some(send_stream)` when a body follows,
/// `None` for HEAD/1xx/204/205/304 (end-of-stream already set).
async fn send_h2_response_head(
    respond: &mut h2::server::SendResponse<bytes::Bytes>,
    head: &http1::ResponseHead,
    method: &str,
) -> Result<Option<h2::SendStream<bytes::Bytes>>, String> {
    let status_bodyless = (100..200).contains(&head.status)
        || head.status == 204
        || head.status == 205
        || head.status == 304;
    let bodyless = method.eq_ignore_ascii_case("HEAD") || status_bodyless;
    let mut builder = http::Response::builder().status(head.status);
    let mut content_length: Option<String> = None;
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            content_length = Some(value.clone());
            continue;
        }
        if http1::is_excluded_header(&lower) {
            continue;
        }
        // Kestrel writes response header values with UTF-8; the `http` crate's
        // `&str` conversion only accepts visible ASCII, so the value's UTF-8
        // bytes are handed through `from_bytes` instead.
        let value =
            http::header::HeaderValue::from_bytes(value.as_bytes()).map_err(|e| e.to_string())?;
        builder = builder.header(name.as_str(), value);
    }
    let head_request = method.eq_ignore_ascii_case("HEAD");
    // `CanIncludeResponseContentLengthHeader` is false for a CONNECT answer in
    // the 2xx range: the declined-upgrade relay of the h2 WebSocket flow is the
    // only caller that can carry such a status here.
    let connect_2xx = method.eq_ignore_ascii_case("CONNECT") && (200..300).contains(&head.status);
    let mut has_content_length = false;
    if let Some(cl) = content_length {
        // `HttpTransformer`: copy the origin's `Content-Length`, dropping only a
        // zero length on 1xx/204/205. A 304 keeps its resource length, and a
        // HEAD response keeps the length it advertises.
        // A 205's body is discarded, so a nonzero length cannot ride it: the
        // auto-set below re-adds the zero Kestrel requires (HEAD keeps its
        // declared length, as no body follows anyway).
        if !(http1::drops_zero_content_length(head.status) && http1::content_length_is_zero(&cl))
            && !(head.status == 205 && !head_request)
            && !connect_2xx
        {
            builder = builder.header("content-length", cl);
            has_content_length = true;
        }
    }
    // Kestrel's `ProduceStart` auto-sets a zero length for a 205 response that
    // completed without a body and without a length (the transform above just
    // dropped the origin's zero), except for HEAD (`CanAutoSet...` requires a
    // non-HEAD method) and for CONNECT 2xx (`CanInclude...` is false). The rule
    // lives in the shared `HttpProtocol`, so it applies to HTTP/2 exactly as it
    // does to HTTP/1.1.
    if head.status == 205 && !has_content_length && !head_request && !connect_2xx {
        builder = builder.header("content-length", "0");
    }
    if !head
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("Date"))
    {
        builder = builder.header("date", http1::http_date_now());
    }
    let response = builder.body(()).map_err(|e| e.to_string())?;
    let send = respond
        .send_response(response, bodyless)
        .map_err(|e| e.to_string())?;
    Ok(if bodyless { None } else { Some(send) })
}

/// The `Content-Length` an HTTP/2 request declared, validated the way Kestrel's
/// header block decoder does: each field value is handed to
/// `AppendContentLength` verbatim (the h2 path does not trim OWS), the grammar
/// is [`http1::inbound_content_length`], and a second field is
/// `MultipleContentLengths`. `Err` is a header-block failure.
fn h2_content_length(headers: &[(String, String)]) -> Result<Option<u64>, ()> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, v)| v.as_str())
        .collect();
    match values.as_slice() {
        [] => Ok(None),
        [value] => http1::inbound_content_length(value).map(Some).ok_or(()),
        _ => Err(()),
    }
}

/// YARP copies trailing headers with the same `_headersToExclude` set as the
/// response headers (`CopyResponseHeaders` backs
/// `TransformResponseTrailersAsync`), so a hop-by-hop trailer is dropped before
/// it reaches the h2 trailing HEADERS frame.
fn h2_trailer_allowed(name: &str) -> bool {
    // YARP copies trailers with `_headersToExclude`; .NET's trailer parser
    // additionally ignores every known header flagged `NonTrailing`
    // (`HttpHeaderType.NonTrailing` in KnownHeaders.cs): framing, routing and
    // authentication fields never appear in a trailing HEADERS frame.
    const NON_TRAILING: &[&str] = &[
        "Age",
        "Cache-Control",
        "Content-Encoding",
        "Content-Length",
        "Content-Range",
        "Content-Type",
        "Date",
        "Expires",
        "Location",
        "Retry-After",
        "Set-Cookie",
        "Trailer",
        "Vary",
        "WWW-Authenticate",
    ];
    !http1::is_excluded_header(name)
        && !NON_TRAILING
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
}

/// How long the HTTP/2 leg waits for the response head the forwarding task
/// puts into its internal pipe. The upstream phase is no longer wrapped in an
/// overall budget - the original has none - so it is bounded per endpoint: 10 s
/// for the handshake plus `RESPONSE_HEAD_TIMEOUT` for the head. This client-side
/// guard covers one full attempt and one endpoint switch with slack, and only
/// exists so a task that never answers cannot hold the h2 connection forever.
const H2_HEAD_WAIT: std::time::Duration = std::time::Duration::from_secs(130);
/// Why the upstream phase gave up. The specific cause is logged where it is
/// detected; the caller answers 502, except for the activity timeout (504).
enum UpstreamFailure {
    Connect,
    NoResponse,
    TooLarge,
    TimedOut,
    /// The activity window elapsed while reading the client body; YARP blames
    /// the input (`RequestBodyClient`, 408).
    BodyClientTimedOut,
    /// The activity window elapsed while writing the body to the origin
    /// (`RequestBodyDestination`, 504).
    BodyUpstreamTimedOut,
    /// Reading the client body failed (400, `RequestBodyClient`).
    BodyClientFailed,
    /// Writing the request body to the origin failed (502,
    /// `RequestBodyDestination`).
    BodyUpstreamFailed,
}

/// Why the exchange on an established connection failed. Both variants end the
/// request: the endpoint loop lives before this point, inside the handshake
/// (`run_attempts`), and the original has no endpoint left to try once a stream
/// has been handed to the handler.
#[derive(Debug, Clone, Copy)]
enum AttemptFailure {
    Write,
    NoResponse,
    TooLarge,
    /// The 100 s `ActivityTimeout` elapsed while the response head was owed.
    TimedOut,
    /// The activity window elapsed while reading the client body
    /// (`RequestBodyClient`, 408); the rest is still on the client stream.
    BodyClientTimedOut,
    /// The activity window elapsed while writing the body to the origin
    /// (`RequestBodyDestination`, 504).
    BodyUpstreamTimedOut,
    /// Reading the client's request body failed (YARP `RequestBodyClient`).
    BodyClientFailed,
    /// Writing the request body to the origin failed (YARP
    /// `RequestBodyDestination`).
    BodyUpstreamFailed,
}

/// Whether the request is safe to put on a *reused* pooled connection.
///
/// `SocketsHttpHandler` hands an idempotent request to a second connection when
/// the pooled one turns out to be dead, but never replays one that already had a
/// body: after the first write it cannot know whether the origin acted. So a
/// request here may only be re-dialled on a fresh-looking pooled connection, and
/// a freshly dialled one is never re-dialled at all (see `run_attempts`).
///
/// Idempotent methods are always safe. `POST`/`PATCH` are not in general, but
/// Git's smart-HTTP endpoints are: a retried `git-upload-pack` is read-only and
/// a retried `git-receive-pack` is rejected or completes, never silently
/// duplicated. Retrying web form submissions is left out.
fn retryable_response(method: &str, path: &str) -> bool {
    let method = method.to_ascii_uppercase();
    if method != "POST" && method != "PATCH" {
        return true;
    }
    path.starts_with("/git-upload-pack")
        || path.starts_with("/git-receive-pack")
        || path.contains("/info/refs")
}

/// One upstream connection plus the identity it was established with, kept
/// between requests of one client connection (the HTTP/1.1 analogue of the
/// original `SocketsHttpHandler`'s connection pool).
struct PooledUpstream {
    host: String,
    port: u16,
    sni: String,
    /// Established without SNI (`TlsSniPattern.None`).
    no_sni: bool,
    /// The request that dialled it tolerated a certificate name mismatch
    /// (`TlsIgnoreNameMismatch`). The original caches one handler per
    /// (domain, `DomainConfig`), so a relaxed entry never shares its upstream
    /// connections with a strict one; the pool must keep them apart too.
    cert_relaxed: bool,
    /// When the previous response completed. An upstream idle longer than
    /// `POOL_IDLE_TIMEOUT` is not reused: a dead socket must not turn into a
    /// failed POST (which cannot be replayed safely). The original's
    /// `SocketsHttpHandler` keeps an idle connection for
    /// `PooledConnectionIdleTimeout`, left at its 1-minute default by
    /// `CreateSocketsHttpHandler`; its handler lifetime (10 s on first use, 100 s
    /// afterwards) retires the whole pool on top of that.
    returned_at: std::time::Instant,
    /// When the connection was established. The original's handler lifetime
    /// retires a pool (and every connection in it) after 10 s on first use and
    /// 100 s afterwards; this max-age reproduces the steady-state 100 s rule.
    created_at: std::time::Instant,
    /// `Keep-Alive: timeout=N` (N >= 2) caps the idle reuse at N-1 seconds
    /// (`HttpConnection._keepAliveTimeoutSeconds`), on top of the pool's own
    /// minute.
    idle_limit: Option<std::time::Duration>,
    stream: tokio_rustls::client::TlsStream<TcpStream>,
}

/// `SocketsHttpHandler.PooledConnectionIdleTimeout` default (1 minute).
const POOL_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// `LifetimeHttpHandler`'s steady-state lifetime: every handler after the
/// first lives 100 seconds. The handler is replaced when its timer fires, so a
/// request arriving after that deadline gets a fresh handler whose pool is
/// empty - connections of the expired generation are not reused even though
/// `SocketsHttpHandler` sets no `PooledConnectionLifetime` of its own.
const POOL_NEXT_AGE: std::time::Duration = std::time::Duration::from_secs(100);

/// `SocketsHttpHandler`'s first handler per origin only lives 10 seconds,
/// measured from its creation when the first request is sent - before the
/// connection is dialled. The pool therefore starts the generation when a
/// request first consults it, not when a connection is established or
/// returned.
const POOL_FIRST_AGE: std::time::Duration = std::time::Duration::from_secs(10);

/// Process-wide pool of idle upstream connections.
///
/// The original `SocketsHttpHandler` pools per origin across every client
/// connection; the previous per-client `Option` could not be shared by
/// concurrent HTTP/2 streams. A short critical section (no await) guards the
/// vector.
#[derive(Clone)]
struct UpstreamPool {
    inner: Arc<Mutex<PoolState>>,
}

/// One handler generation per origin: the original swaps in a fresh
/// `LifetimeHttpHandler` when the current one expires (10 s the first time,
/// 100 s afterwards), and the next request uses the new, empty pool.
#[derive(Clone, Copy)]
struct Generation {
    started: std::time::Instant,
    deadline: std::time::Instant,
}

struct PoolState {
    connections: Vec<PooledUpstream>,
    /// Current handler generation per origin.
    generation: std::collections::HashMap<String, Generation>,
}

/// Idle and generation rules: an idle connection older than
/// `PooledConnectionIdleTimeout` is dropped, and a connection is only reusable
/// while its handler generation is the current one and has not expired.
fn still_reusable(
    p: &PooledUpstream,
    generation: &std::collections::HashMap<String, Generation>,
    now: std::time::Instant,
) -> bool {
    if p.returned_at.elapsed() >= POOL_IDLE_TIMEOUT {
        return false;
    }
    if let Some(limit) = p.idle_limit {
        if p.returned_at.elapsed() >= limit {
            return false;
        }
    }
    match generation.get(&p.host) {
        Some(gen) => now < gen.deadline && p.created_at >= gen.started,
        None => false,
    }
}

/// Whether an idle connection's dial identity can serve a request: same TLS
/// name mode and candidate, and the same certificate tolerance. The original
/// keys its handler cache by (domain, `DomainConfig`), so a
/// `TlsIgnoreNameMismatch` entry never pools together with a strict entry.
fn pool_identity_matches(
    previous_no_sni: bool,
    previous_sni: &str,
    previous_cert_relaxed: bool,
    no_sni_allowed: bool,
    sni_list: &[String],
    cert_relaxed: bool,
) -> bool {
    if previous_cert_relaxed != cert_relaxed {
        return false;
    }
    if previous_no_sni {
        return no_sni_allowed;
    }
    sni_list.iter().any(|sni| sni_matches(sni, previous_sni))
}

/// A stored SNI matches a dial candidate: exact (ASCII case-insensitive), or -
/// for an `@ipaddress` template - any per-endpoint expansion of that template.
fn sni_matches(pattern: &str, stored: &str) -> bool {
    const TOKEN: &str = "@ipaddress";
    let lower = pattern.to_ascii_lowercase();
    let Some(index) = lower.find(TOKEN) else {
        return pattern.eq_ignore_ascii_case(stored);
    };
    let prefix = &pattern.as_bytes()[..index];
    let suffix = &pattern.as_bytes()[index + TOKEN.len()..];
    let stored = stored.as_bytes();
    stored.len() > prefix.len() + suffix.len()
        && stored[..prefix.len()].eq_ignore_ascii_case(prefix)
        && stored[stored.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// `LifetimeHttpHandlerCleaner` disposes an expired handler at its deadline and
/// closes its idle connections even when no request follows; schedule the same
/// cleanup per generation. The connection list is only touched while this is
/// still the host's current generation - a request that arrived after the
/// deadline has already rolled it over and retired the old connections.
fn schedule_generation_cleanup(
    inner: &Arc<Mutex<PoolState>>,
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
            state.connections.retain(|p| p.host != host);
        }
    });
}

impl UpstreamPool {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolState {
                connections: Vec::new(),
                generation: std::collections::HashMap::new(),
            })),
        }
    }

    fn take(
        &self,
        host: &str,
        port: u16,
        allowed: impl Fn(&PooledUpstream) -> bool,
    ) -> Option<PooledUpstream> {
        let now = std::time::Instant::now();
        let mut state = self.inner.lock().unwrap();
        // The factory creates the origin's first handler when its first
        // request is sent, whether or not that request ever returns a
        // connection to the pool; the 10 s first generation therefore starts
        // here, not on the first successful `put`.
        if !state.generation.contains_key(host) {
            let deadline = now + POOL_FIRST_AGE;
            state.generation.insert(
                host.to_string(),
                Generation {
                    started: now,
                    deadline,
                },
            );
            schedule_generation_cleanup(&self.inner, host, deadline);
        } else if let Some(gen) = state.generation.get_mut(host) {
            // Past the generation's deadline the next request creates a fresh
            // handler: the new generation starts now and the old connections
            // are unreachable.
            if now >= gen.deadline {
                let deadline = now + POOL_NEXT_AGE;
                *gen = Generation {
                    started: now,
                    deadline,
                };
                state.connections.retain(|p| p.host != host);
                schedule_generation_cleanup(&self.inner, host, deadline);
            }
        }
        let PoolState {
            connections,
            generation,
        } = &mut *state;
        connections.retain(|p| still_reusable(p, generation, now));
        let index = connections
            .iter()
            .position(|p| p.host == host && p.port == port && allowed(p))?;
        Some(connections.remove(index))
    }

    fn put(&self, connection: PooledUpstream, first_use_at: std::time::Instant) {
        let now = std::time::Instant::now();
        let mut state = self.inner.lock().unwrap();
        let host = connection.host.clone();
        if !state.generation.contains_key(&host) {
            let deadline = first_use_at + POOL_FIRST_AGE;
            state.generation.insert(
                host.clone(),
                Generation {
                    started: first_use_at,
                    deadline,
                },
            );
            schedule_generation_cleanup(&self.inner, &host, deadline);
        } else if state
            .generation
            .get(&host)
            .is_some_and(|gen| now >= gen.deadline)
        {
            // The handler that sent this request expired while it was in
            // flight; its connections are retired with it, so this one is not
            // pooled for the successor. The next request advances the origin
            // to the 100 s generation in `take`.
            state.connections.retain(|p| p.host != host);
            return;
        }
        let PoolState {
            connections,
            generation,
        } = &mut *state;
        connections.retain(|p| still_reusable(p, generation, now));
        let Some(gen) = generation.get(&host).copied() else {
            return;
        };
        // A connection created under an already expired generation (a slow
        // dial across the deadline) belongs to the retired handler.
        if now >= gen.deadline || connection.created_at < gen.started {
            return;
        }
        const POOL_MAX: usize = 64;
        if connections.len() < POOL_MAX {
            connections.push(connection);
        }
    }
}

/// Drop every pooled upstream connection. The original's `HttpClient`
/// handlers live with the service host, so every acceleration start begins
/// with empty pools; the process-wide pool here would otherwise carry
/// connections across a stop/start boundary.
pub(crate) fn clear_upstream_pool() {
    let pool = upstream_pool();
    let mut state = pool.inner.lock().unwrap();
    state.connections.clear();
    state.generation.clear();
}

fn upstream_pool() -> UpstreamPool {
    // Tests run dozens of mitm scenarios in parallel in one process, all of them
    // against the same `upstream.test:443` pool key: a shared pool lets one test
    // reuse a connection another test's upstream has already closed, which is a
    // 502 that moves from test to test between runs. Each test thread - one
    // `#[tokio::test]` runtime - gets its own pool, so pooling inside a test is
    // unchanged while the tests no longer see each other's connections.
    #[cfg(test)]
    {
        thread_local! {
            static POOL: UpstreamPool = UpstreamPool::new();
        }
        POOL.with(UpstreamPool::clone)
    }
    #[cfg(not(test))]
    {
        static POOL: OnceLock<UpstreamPool> = OnceLock::new();
        POOL.get_or_init(UpstreamPool::new).clone()
    }
}

/// A completed upstream leg: the stream, its response head, the endpoint
/// that answered, the SNI the handshake used, whether SNI was omitted, when
/// the connection was established (the pool's max-age is measured from here),
/// and whether the request body was actually sent (an early final response to
/// `Expect: 100-continue` leaves it unsent and both connections are closed).
type UpstreamAnswer = (
    tokio_rustls::client::TlsStream<TcpStream>,
    http1::ResponseHead,
    SocketAddr,
    String,
    bool,
    std::time::Instant,
    bool,
);

/// An `AsyncRead` over an HTTP/2 request body: each DATA frame's flow-control
/// capacity is released as its bytes are handed out, so the client keeps sending.
struct H2BodyReader {
    recv: h2::RecvStream,
    pending: Option<bytes::Bytes>,
    /// Bytes still owed under a declared `Content-Length`; `None` for a
    /// chunked (length-less) h2 body. Kestrel resets the stream with
    /// `PROTOCOL_ERROR` when END_STREAM arrives early
    /// (`Http2Stream.LessDataThanLength`).
    remaining: Option<u64>,
    /// Fired once when the client violates the declared length; the request
    /// path answers with RST_STREAM instead of forwarding an error response.
    violation: Option<tokio::sync::mpsc::Sender<()>>,
    /// Signalled on the first read: Kestrel's interim `100 Continue` goes out
    /// when the application starts reading the body.
    first_read: Option<tokio::sync::oneshot::Sender<()>>,
}

impl H2BodyReader {
    fn report_violation(&mut self, message: &'static str) -> std::io::Result<()> {
        if let Some(tx) = self.violation.take() {
            let _ = tx.try_send(());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            message,
        ))
    }

    /// Fire the lazy `100 Continue` without reading: the copy of an empty body
    /// performs no read, yet the application still started the content.
    fn signal_first_read(&mut self) {
        if let Some(tx) = self.first_read.take() {
            let _ = tx.send(());
        }
    }
}

impl AsyncRead for H2BodyReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // One `DerefMut` for the whole poll: every field access below goes
        // through this single borrow instead of a fresh one per field.
        let this = self.get_mut();
        if let Some(tx) = this.first_read.take() {
            let _ = tx.send(());
        }
        loop {
            if this.pending.is_some() {
                // Kestrel checks each DATA buffer against `InputRemaining`
                // before the app sees it (`MoreDataThanLength`): a buffer
                // larger than the declared remainder resets the stream.
                let overrun = match (this.remaining, this.pending.as_ref()) {
                    (Some(left), Some(pending)) => pending.len() as u64 > left,
                    _ => false,
                };
                if overrun {
                    return Poll::Ready(
                        this.report_violation("DATA past the declared Content-Length"),
                    );
                }
                let take = this
                    .pending
                    .as_ref()
                    .map(|pending| pending.len().min(buf.remaining()))
                    .unwrap_or(0);
                if let Some(left) = this.remaining.as_mut() {
                    // Only the bytes handed to the caller this poll count; the
                    // rest stay pending and are subtracted when delivered.
                    *left -= take as u64;
                }
                let pending = this.pending.as_mut().unwrap();
                buf.put_slice(&pending[..take]);
                pending.advance(take);
                if pending.is_empty() {
                    this.pending = None;
                }
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    let _ = this.recv.flow_control().release_capacity(len);
                    if len == 0 {
                        continue;
                    }
                    this.pending = Some(chunk);
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
                Poll::Ready(None) => {
                    if this.remaining.is_some_and(|left| left > 0) {
                        return Poll::Ready(
                            this.report_violation("END_STREAM before the declared Content-Length"),
                        );
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Where a request's body comes from while it is handed to the upstream.
///
/// `Buffered` means there is no client-side body to read (the field is empty).
/// `Streamed` is the HTTP/1.1 legs: the bytes are still on the client connection
/// and are pumped straight to the upstream - the original pipes them through
/// (YARP), so a large `git push` never sits in memory here either. `H2` is the
/// HTTP/2 leg, whose body arrives as unframed DATA frames.
enum BodySource<'a> {
    Buffered,
    Streamed(http1::BodyFraming),
    H2 {
        mode: http1::PumpMode,
        reader: &'a mut H2BodyReader,
    },
}

impl BodySource<'_> {
    /// The framing the request head must advertise, or `None` for a buffered body.
    fn framing(&self) -> Option<http1::BodyFraming> {
        match self {
            BodySource::Buffered => None,
            BodySource::Streamed(framing) => Some(*framing),
            BodySource::H2 { mode, .. } => Some(mode.framing()),
        }
    }

    /// Whether the request can be handed to a second connection after a failed
    /// attempt. A buffered body can be written again; a streamed one cannot once
    /// anything was taken from the client, because those bytes are gone.
    fn replayable(&self) -> bool {
        match self {
            BodySource::Buffered => true,
            BodySource::Streamed(framing) => matches!(
                framing,
                http1::BodyFraming::None | http1::BodyFraming::Length(0)
            ),
            BodySource::H2 { mode, .. } => matches!(mode, http1::PumpMode::Length(0)),
        }
    }

    /// A fresh borrow for one attempt, without consuming the source.
    fn reborrow(&mut self) -> BodySource<'_> {
        match self {
            BodySource::Buffered => BodySource::Buffered,
            BodySource::Streamed(framing) => BodySource::Streamed(*framing),
            BodySource::H2 { mode, reader } => BodySource::H2 {
                mode: *mode,
                reader,
            },
        }
    }
}

/// Send the request on an established TLS stream and read the response head.
///
/// The head budget is the one the original's `SocketsHttpHandler` applies
/// (`ResponseHeadersTimeout`, left at its 100 s default): this function is the
/// handler's side of the connection, and it has no next endpoint to move on to.
#[allow(clippy::too_many_arguments)]
async fn exchange<W: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    req: &http1::HttpRequest,
    host: &str,
    port: u16,
    client: &mut W,
    body: BodySource<'_>,
    http10: bool,
    te_trailers: bool,
    client_continue: bool,
    trailers: http1::TrailerAllowance,
    started: std::time::Instant,
) -> Result<(http1::ResponseHead, bool), AttemptFailure> {
    // YARP forwards the URI rebuilt from Kestrel's decoded path, not the raw
    // target the client sent. An absolute-form target goes through `Uri`
    // (`Uri.LocalPath`, escapes decoded), exactly like the plain leg.
    let mut outbound = {
        let mut outbound = req.clone();
        outbound.path = if http1::is_absolute_target(&req.path) {
            http1::outbound_path_absolute(&http1::absolute_target_path(&req.path))
        } else {
            http1::outbound_origin_path(&req.path)
        };
        outbound
    };
    // HTTP/1.0 cannot carry chunked coding: SocketsHttpHandler buffers the
    // content and sends it with a Content-Length instead.
    let mut framing = body.framing();
    let mut prebuffered: Option<Vec<u8>> = None;
    if http10 && matches!(&body, BodySource::Streamed(http1::BodyFraming::Chunked)) {
        let bytes = match http1::read_chunked_body_checked(
            client,
            trailers,
            http1::BODY_IDLE_TIMEOUT,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(http1::PumpFailure::ClientTimedOut) => {
                return Err(AttemptFailure::BodyClientTimedOut)
            }
            // No upstream writer exists yet; every other failure is a client
            // body problem.
            Err(_) => return Err(AttemptFailure::BodyClientFailed),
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
    // `HttpTransformer.TransformRequestAsync` removes the content
    // `Content-Length` when the request also carries `Transfer-Encoding`, and
    // removes it again from the HEADERS it copies; only an HTTP/2 client can
    // legally reach that state (`TE: trailers` plus a length). The origin must
    // therefore see the chunked coding, not a fixed length.
    if te_trailers && matches!(framing, Some(http1::BodyFraming::Length(_))) {
        framing = Some(http1::BodyFraming::Chunked);
    }
    // Whether a body is copied: `StreamCopier` resets YARP's activity timer on
    // every body read/write, so a copied body gives the head a fresh window,
    // while a bodyless request has spent its connect time against the same 100 s.
    let body_had_bytes = prebuffered.is_some() || http1::framing_has_body(framing);
    let head_wire = match framing {
        None => http1::write_request_version(&outbound, host, port, false, http10, te_trailers),
        Some(framing) => http1::write_request_head_version(
            &outbound,
            host,
            port,
            false,
            Some(framing),
            http10,
            te_trailers,
        ),
    };
    let write = async {
        stream.write_all(&head_wire).await.ok()?;
        stream.flush().await.ok()?;
        Some(())
    };
    if tokio::time::timeout(http1::CONNECT_TIMEOUT, write)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return Err(AttemptFailure::Write);
    }
    // `Expect: 100-continue` is forwarded like YARP does, and the upstream leg
    // waits as long as `SocketsHttpHandler.Expect100ContinueTimeout` (1 s) for
    // the origin's interim reply before it starts the body. A final response
    // that arrives first follows `HttpConnection.ProcessResponse`: the body
    // is still sent unless the status is >= 300 for a body whose size is
    // unknown or above 1024 bytes (a 401 NTLM/Negotiate challenge excepted),
    // in which case it stays unsent and the caller closes both connections.
    // A head that was split by the window's timeout is resumed from these
    // carried bytes instead of being restarted mid-line.
    let mut head_carry: Vec<u8> = Vec::new();
    // The request's single 64 KiB header budget: heads the gate reads - the
    // 100 Continue and any skipped informational response - are spent before
    // the final head and its trailers.
    let mut gate_charged = 0usize;
    // Set when the gate saw a final response that the payload still goes out
    // with (status < 300, a known length within 1024 bytes, or a session
    // challenge); the body is pumped and this head answers.
    let mut early_head: Option<http1::ResponseHead> = None;
    let known_length = match framing {
        Some(http1::BodyFraming::Length(n)) => Some(n),
        _ => None,
    };
    if http1::expects_continue(req) && http1::framing_has_body(framing) {
        let deadline = tokio::time::Instant::now() + http1::EXPECT_100_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(
                left,
                http1::read_single_response_head_into(
                    stream,
                    http1::RESPONSE_HEAD_TIMEOUT,
                    &mut head_carry,
                    http1::MAX_RESPONSE_HEADERS_LENGTH.saturating_sub(gate_charged),
                ),
            )
            .await
            {
                // The wait elapsed: send the body like SocketsHttpHandler does.
                Err(_) => break,
                Ok(Err(http1::HeadError::TooLarge)) => return Err(AttemptFailure::TooLarge),
                Ok(Err(http1::HeadError::TimedOut)) => return Err(AttemptFailure::TimedOut),
                Ok(Err(http1::HeadError::Malformed)) => return Err(AttemptFailure::NoResponse),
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
                    if http1::early_final_send_body(&head, known_length) {
                        early_head = Some(head);
                        break;
                    }
                    return Ok((head, false));
                }
            }
        }
    }
    // Kestrel sends the client's interim reply when the application starts
    // reading the request body: YARP reads it only after the origin answered
    // 100 or the 1 s window expired. A final response that cancelled the
    // payload returned above and never reaches this point.
    if client_continue {
        let interim = async {
            client
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .ok()?;
            client.flush().await.ok()?;
            Some(())
        };
        if tokio::time::timeout(http1::CONNECT_TIMEOUT, interim)
            .await
            .ok()
            .flatten()
            .is_none()
        {
            return Err(AttemptFailure::Write);
        }
    }
    // No overall deadline on the body - an upload may legitimately take minutes -
    // but each read/write may stall for `BODY_IDLE_TIMEOUT`, YARP's 100 s
    // `ActivityTimeout` (which is reported as `RequestTimedOut`, not a send
    // failure).
    // Whether `StreamCopier` had a body to copy: the flush below belongs to
    // that copy, while a bodyless request's flush is a send-phase step.
    let body_copied =
        prebuffered.is_some() || matches!(&body, BodySource::Streamed(_) | BodySource::H2 { .. });
    let pumped: Result<(), AttemptFailure> = match prebuffered {
        // The pre-buffered content is written by the body copy, so a failure
        // is `RequestBodyDestination` (YARP's `StreamCopier`), not a send error.
        Some(bytes) => stream
            .write_all(&bytes)
            .await
            .map_err(|_| AttemptFailure::BodyUpstreamFailed),
        None => match body {
            BodySource::Buffered => Ok(()),
            BodySource::Streamed(framing) => match http1::pump_request_body_checked(
                client,
                stream,
                framing,
                trailers,
                http1::BODY_IDLE_TIMEOUT,
            )
            .await
            {
                Ok(()) => Ok(()),
                Err(http1::PumpFailure::ClientTimedOut) => Err(AttemptFailure::BodyClientTimedOut),
                Err(http1::PumpFailure::UpstreamTimedOut) => {
                    Err(AttemptFailure::BodyUpstreamTimedOut)
                }
                Err(http1::PumpFailure::ClientFailed) => Err(AttemptFailure::BodyClientFailed),
                Err(http1::PumpFailure::UpstreamFailed) => Err(AttemptFailure::BodyUpstreamFailed),
            },
            BodySource::H2 { mode, reader } => {
                if matches!(mode, http1::PumpMode::Length(0)) {
                    // The empty body is copied with no read; the application
                    // still started the content, so the lazy 100 fires.
                    reader.signal_first_read();
                }
                let pumped = match mode {
                    http1::PumpMode::Length(n) if te_trailers => {
                        http1::pump_length_as_chunked(reader, stream, n, http1::BODY_IDLE_TIMEOUT)
                            .await
                    }
                    _ => {
                        http1::pump_stream_body_checked(
                            reader,
                            stream,
                            mode,
                            http1::BODY_IDLE_TIMEOUT,
                        )
                        .await
                    }
                };
                match pumped {
                    Ok(()) => Ok(()),
                    Err(http1::PumpFailure::ClientTimedOut) => {
                        Err(AttemptFailure::BodyClientTimedOut)
                    }
                    Err(http1::PumpFailure::UpstreamTimedOut) => {
                        Err(AttemptFailure::BodyUpstreamTimedOut)
                    }
                    Err(http1::PumpFailure::ClientFailed) => Err(AttemptFailure::BodyClientFailed),
                    Err(http1::PumpFailure::UpstreamFailed) => {
                        Err(AttemptFailure::BodyUpstreamFailed)
                    }
                }
            }
        },
    };
    pumped?;
    if stream.flush().await.is_err() {
        return Err(if body_copied {
            AttemptFailure::BodyUpstreamFailed
        } else {
            AttemptFailure::Write
        });
    }
    let head_budget = http1::head_budget(started.elapsed(), body_had_bytes);
    if let Some(head) = early_head {
        return Ok((head, true));
    }
    match http1::read_response_head_checked_into_after(
        stream,
        head_budget,
        &mut head_carry,
        gate_charged,
    )
    .await
    {
        Ok(head) => Ok((head, true)),
        Err(http1::HeadError::TooLarge) => Err(AttemptFailure::TooLarge),
        Err(http1::HeadError::TimedOut) => Err(AttemptFailure::TimedOut),
        Err(http1::HeadError::Malformed) => Err(AttemptFailure::NoResponse),
    }
}

/// How one upstream TLS handshake names itself.
///
/// The original resolves a single `TlsSniPattern` for the whole request
/// (`ConnectAsync` L309-L315), so a manifest entry without `FakeServerName` always
/// dials without SNI. Lite retries *with* SNI afterwards because its no-SNI handshake
/// still checks the certificate against the requested host, which .NET cannot do
/// without a target name; a host whose default virtual host answers with another
/// name (api.github.com) therefore needs the second pass.
#[derive(Clone)]
enum TlsMode {
    NoSni,
    Sni(String),
}

/// One dial candidate: a handshake mode against one endpoint.
#[derive(Clone)]
struct DialTarget {
    mode: TlsMode,
    addr: SocketAddr,
}

impl DialTarget {
    /// How the log line names the handshake.
    fn label(&self) -> String {
        match &self.mode {
            TlsMode::NoSni => "no-sni".to_string(),
            TlsMode::Sni(sni) => format!("sni={sni}"),
        }
    }
}

/// The candidate sequence for a set of endpoints: every endpoint without SNI first
/// - the original's own choice when no `FakeServerName` is configured - then every
/// endpoint with each SNI candidate.
///
/// `@ipaddress` is substituted per endpoint here, exactly like the original's
/// `TlsSniValue.WithIPAddress(ipEndPoint.Address)`: rustls maps an IP-literal
/// `ServerName` to "no SNI extension, validate the IP SANs", which is what
/// .NET's `SslStream` does for an IP `TargetHost` too.
fn dial_targets(addrs: &[SocketAddr], sni_list: &[String], no_sni: bool) -> Vec<DialTarget> {
    let mut out = Vec::new();
    if no_sni {
        out.extend(addrs.iter().map(|addr| DialTarget {
            mode: TlsMode::NoSni,
            addr: *addr,
        }));
    }
    for sni in sni_list {
        for addr in addrs {
            let sni = if sni.to_ascii_lowercase().contains("@ipaddress") {
                crate::fwd::replace_ignore_case(sni, "@ipaddress", &addr.ip().to_string())
            } else {
                sni.clone()
            };
            out.push(DialTarget {
                mode: TlsMode::Sni(sni),
                addr: *addr,
            });
        }
    }
    out
}

/// Complete one candidate's handshake: TCP connect plus TLS under the single
/// `connectTimeout` (10 s) `ConnectCallback` gives every endpoint, verified end to end
/// so an edge that only answers TCP cannot be adopted. `None` means "try the next
/// endpoint", which is exactly what the original's `catch` does.
async fn dial_endpoint(
    cfg: &ProxySettings,
    connector: &tokio_rustls::TlsConnector,
    no_sni_tls: Option<&tokio_rustls::TlsConnector>,
    target: &DialTarget,
    host: &str,
    port: u16,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    ensure_crypto_provider();
    match (&target.mode, no_sni_tls) {
        (TlsMode::NoSni, Some(conn)) => tokio::time::timeout(
            http1::CONNECT_TIMEOUT,
            crate::fwd::dial_upstream_tls_no_sni(cfg, &[target.addr], host, host, port, conn),
        )
        .await
        .ok()
        .flatten(),
        (TlsMode::Sni(sni), _) => tokio::time::timeout(
            http1::CONNECT_TIMEOUT,
            crate::fwd::dial_upstream_tls(cfg, &[target.addr], sni, host, port, connector),
        )
        .await
        .ok()
        .flatten(),
        // No-SNI asked for, but its verifier could not be built.
        (TlsMode::NoSni, None) => None,
    }
}

/// Hand the request to the first endpoint whose handshake completes, then read the
/// response head on that connection.
///
/// Only a *connect* failure moves to the next endpoint (`ConnectCallback`
/// L268-L286). Once a stream exists the request belongs to that connection: a write
/// or head-read failure ends it. Dialling the same request to a second edge is what
/// duplicated authenticated requests, and it replaced the origin's own answer with a
/// re-tried request somewhere else.
#[allow(clippy::too_many_arguments)]
async fn run_attempts<W: AsyncRead + AsyncWrite + Unpin>(
    cfg: &ProxySettings,
    connector: &tokio_rustls::TlsConnector,
    no_sni_tls: Option<&tokio_rustls::TlsConnector>,
    targets: &[DialTarget],
    req: &http1::HttpRequest,
    host: &str,
    port: u16,
    agent_on: bool,
    rt: &MitmRuntime,
    client: &mut W,
    body: &mut BodySource<'_>,
    http10: bool,
    te_trailers: bool,
    client_continue: bool,
    trailers: http1::TrailerAllowance,
    started: std::time::Instant,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    for target in targets {
        let via = if agent_on {
            "agent".to_string()
        } else {
            target.addr.to_string()
        };
        rt.send_log(format!(
            "[MITM] try {host}:{port} via {via} {}",
            target.label()
        ));
        let Some(mut stream) = dial_endpoint(cfg, connector, no_sni_tls, target, host, port).await
        else {
            continue;
        };
        let established_at = std::time::Instant::now();
        let (sni, no_sni) = match &target.mode {
            TlsMode::NoSni => (String::new(), true),
            TlsMode::Sni(sni) => (sni.clone(), false),
        };
        match exchange(
            &mut stream,
            req,
            host,
            port,
            client,
            body.reborrow(),
            http10,
            te_trailers,
            client_continue,
            trailers,
            started,
        )
        .await
        {
            Ok((head, body_sent)) => {
                return Ok((
                    stream,
                    head,
                    target.addr,
                    sni,
                    no_sni,
                    established_at,
                    body_sent,
                ))
            }
            Err(failure) => {
                rt.send_log(format!(
                    "[MITM] {host} via {via} {} failed after the handshake: {failure:?}",
                    target.label()
                ));
                return Err(match failure {
                    AttemptFailure::TooLarge => UpstreamFailure::TooLarge,
                    AttemptFailure::TimedOut => UpstreamFailure::TimedOut,
                    AttemptFailure::BodyClientTimedOut => UpstreamFailure::BodyClientTimedOut,
                    AttemptFailure::BodyUpstreamTimedOut => UpstreamFailure::BodyUpstreamTimedOut,
                    AttemptFailure::BodyClientFailed => UpstreamFailure::BodyClientFailed,
                    AttemptFailure::BodyUpstreamFailed => UpstreamFailure::BodyUpstreamFailed,
                    _ => UpstreamFailure::NoResponse,
                });
            }
        }
    }
    Err(UpstreamFailure::Connect)
}
/// The original's guard covers every request whose manifest lookup failed and
/// whose host is domain-like (`IsDomain`), unless `OnlyEnableProxyScript`
/// suppresses the whole manifest lookup. A host that is not domain-like (IP
/// literal, dotless name) skips the guard in the original and then ends in its
/// `next(context)` 404; this proxy forwards such a host instead, so a
/// system-proxy user reaches a router or an intranet name normally (recorded
/// deviation).
fn pollution_guard_needed(
    accelerated: bool,
    entry_selected: bool,
    only_enable_proxy_script: bool,
    host: &str,
) -> bool {
    !accelerated && !entry_selected && !only_enable_proxy_script && crate::fwd::is_domain_form(host)
}

/// The resolution stages after the first attempt, in the original's enumeration
/// order: `DnsDohAnalysisDomainIpAsync` yields its cached answers and runs the
/// live query only once they are exhausted, and `GetIPEndPointsAsync` lists the
/// alias (`ForwardDestination`) before the requested host. A live stage is only
/// owed when the matching first attempt was answered entirely from the cache - a
/// first attempt that already queried the network is that live query itself, so
/// repeating it would be a second pass the original never makes.
fn resolution_stages<'a>(
    connect_host: &'a str,
    host: &'a str,
    alias_live_owed: bool,
    host_live_owed: bool,
) -> Vec<(&'a str, bool)> {
    if connect_host != host {
        let mut stages = Vec::new();
        if alias_live_owed {
            stages.push((connect_host, true));
        }
        stages.push((host, false));
        if host_live_owed {
            stages.push((host, true));
        }
        stages
    } else if host_live_owed {
        vec![(host, true)]
    } else {
        Vec::new()
    }
}

/// Forward one request to the upstream and stream the response back.
///
/// The endpoint fallback is connect-level, exactly like the original
/// `ConnectCallback`: an endpoint whose TCP+TLS handshake fails is replaced by the
/// next one, and everything after a completed handshake belongs to that single
/// connection. A response head that never arrives therefore ends the request with
/// a 502 instead of re-sending it to another edge, and a handshake that succeeds
/// against a certificate Lite rejects is the only reason a second endpoint is
/// dialled for one request.
#[allow(clippy::too_many_arguments)]
async fn forward_one<W: AsyncRead + AsyncWrite + Unpin>(
    write_half: &mut W,
    req: &http1::HttpRequest,
    host: &str,
    connect_host: &str,
    port: u16,
    rt: &MitmRuntime,
    pool: &UpstreamPool,
    mut body: BodySource<'_>,
    http10: bool,
    client_close: bool,
    te_trailers: bool,
    downstream_h2: bool,
    header_wire: Option<usize>,
) -> bool {
    // `RequestLoggingMiddleware` starts its stopwatch on the parsed request,
    // so the time it reports covers the manifest lookup, the dialling and the
    // body copy - everything below.
    let started = std::time::Instant::now();
    let replayable = body.replayable();
    // Whether the client waits on `Expect: 100-continue`: only an HTTP/1.1
    // streamed body needs the interim reply, and only once the forwarded
    // exchange is ready to read it.
    let client_continue = !http10
        && http1::expects_continue(req)
        && match &body {
            BodySource::Streamed(framing) => http1::framing_has_body(Some(*framing)),
            _ => false,
        };
    let cfg = rt.config.read().unwrap().clone();
    // The manifest's own patterns are matched against the request URL -
    // `TryGetDomainConfig` receives `host[:port]/path?query`
    // (`HttpReverseProxyMiddleware` L77) - so a path-scoped entry only applies to
    // the requests under it.
    // The subject's authority is `Request.Host.Value`: a written default port
    // stays in it, so the explicit hint (not the defaulted dial port) is used.
    let subject = crate::fwd::url_subject(
        host,
        req.host_port_hint(),
        &http1::redirect_raw_path(&req.path),
    );
    // The one entry the original would forward with: its `UserAgent`
    // (`HttpReverseProxyMiddleware` L134-L137), `TlsIgnoreNameMismatch`,
    // `TlsSniPattern`, `Destination` and `IPAddress` are all read from here, under
    // the single `OnlyEnableProxyScript` gate that hides the whole manifest - and
    // the request is only cloned for entries that actually carry a `FakeUserAgent`.
    let entry =
        crate::fwd::select_manifest(&cfg, &rt.manifest.read().unwrap(), &subject, Some("https"));
    let req_with_agent: Option<http1::HttpRequest> = entry
        .as_ref()
        .and_then(|found| found.user_agent.as_deref())
        .map(|template| {
            let mut owned = req.clone();
            crate::fwd::apply_fake_user_agent(&mut owned, template);
            owned
        });
    // Kestrel's header count sees the wire fields; the clone above only exists
    // for the outgoing `FakeUserAgent` rewrite, so the trailer budget keeps the
    // wire count. The h1 leg measures the header section's raw bytes; the h2
    // leg never had an h1 head to measure and falls back to the estimate.
    let trailers = match header_wire {
        Some(wire) => crate::http1::trailer_allowance_wire(&req.headers, wire),
        None => crate::http1::trailer_allowance(&req.headers),
    };
    let req = req_with_agent.as_ref().unwrap_or(req);
    let accelerated = crate::fwd::is_accelerated(host, &rt.domains.read().unwrap());
    let retry_response = accelerated && retryable_response(&req.method, &req.path);
    // The original answers a domain-like host the manifest does not know with
    // 500 when its DNS analysis yields nothing or a loopback address
    // (`HttpReverseProxyMiddleware` L100-L111, `defaultDomainConfig`), on this
    // HTTPS leg just like the plain one (`fwd::handle_http_body`). Without it a
    // poisoned name would make this process dial loopback - itself.
    let entry_selected =
        crate::fwd::select_manifest(&cfg, &rt.manifest.read().unwrap(), &subject, Some("https"))
            .is_some();
    if pollution_guard_needed(
        accelerated,
        entry_selected,
        cfg.only_enable_proxy_script,
        host,
    ) {
        // `DnsAnalysisServiceSwitchImpl`: with `UseDoh` the DoH endpoint answers
        // and the server list is ignored; otherwise the plain query runs
        // against `DNS_Dnspods`. The name is `context.Request.Host.Value!` - the
        // raw Host header, port included when the client sent one - so a name
        // like `host:8443` has no DNS answer and lands in the 500, exactly like
        // the plain leg.
        // `Request.Host.Value` is empty when the client sent no Host header:
        // the guard still queries that empty name.
        let guard_name = req.header("Host").unwrap_or("");
        let guard = crate::dns::resolve_a_checked(
            guard_name,
            crate::dns::DNSPOD_SERVERS,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        if crate::fwd::is_dns_poisoned(&guard.ips) {
            rt.send_log(format!(
                "[MITM] {host}:{port} resolved to {:?}, answering 500 (DNS pollution guard)",
                guard.ips
            ));
            let refusal =
                format!("域名 {host} 可能已经被 DNS 污染，如果域名为本机域名，请解析为非回环 IP。");
            // `HttpResponseWritingExtensions.WriteAsync(string, Encoding)` sets
            // neither Content-Type nor Content-Length, so Kestrel frames the body
            // itself: chunked on HTTP/1.1, close-delimited on HTTP/1.0, and a HEAD
            // response carries no body. Unknown headers (the PNA one) follow the
            // known block in insertion order.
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
            let pna = if crate::fwd::allow_private_network(req) {
                "Access-Control-Allow-Private-Network: true\r\n"
            } else {
                ""
            };
            let head = format!(
                "HTTP/1.1 500 Internal Server Error\r\n{connection}Date: {}\r\n{framing_header}{pna}\r\n",
                http1::http_date_now()
            );
            let _ = write_half.write_all(head.as_bytes()).await;
            if !bodyless {
                if http10 {
                    let _ = write_half.write_all(refusal.as_bytes()).await;
                } else {
                    let _ = write_half
                        .write_all(format!("{:x}\r\n", refusal.len()).as_bytes())
                        .await;
                    let _ = write_half.write_all(refusal.as_bytes()).await;
                    let _ = write_half.write_all(b"\r\n0\r\n\r\n").await;
                }
            }
            // `RequestLoggingMiddleware` wraps the reverse middleware, so its
            // finally block narrates the guard's own 500 like any other answer
            // the middleware produced.
            rt.send_log(crate::fwd::request_log_line(
                &req.method,
                "https",
                client_host(req, host),
                &req.path,
                500,
                started.elapsed(),
            ));
            // The refusal did not read the request body; drain a streamed body
            // so the connection can serve the next request (a close-delimited 500
            // on HTTP/1.0 cannot keep it alive).
            if !close_after && !client_close {
                if let BodySource::Streamed(framing) = &body {
                    if http1::drain_request_body(write_half, Some(*framing), trailers)
                        .await
                        .is_err()
                    {
                        return false;
                    }
                }
            }
            return !close_after;
        }
    }
    // `RequestUtilities.GetHttpMethod` refuses CONNECT ("Proxying CONNECT is
    // not supported"), so `HandleRequestFailureAsync` reports `RequestCreation`
    // and `HttpReverseProxyMiddleware.HandleErrorAsync` writes the text as the
    // body. The plain h1 CONNECT is the tunnel on the proxy port; the decrypted
    // leg is where one can still reach the forwarder, exactly as in the
    // original's Kestrel pipeline.
    if req.method.eq_ignore_ascii_case("CONNECT") {
        let message = format!("Unsupported request method '{}'.", req.method);
        let keep = !http10 && !client_close;
        let _ = write_half
            .write_all(&http1::forwarder_error_with_status(
                502,
                "Bad Gateway",
                http1::ForwarderError::RequestCreation,
                &message,
                crate::fwd::allow_private_network(req),
                http10,
                client_close,
                false,
            ))
            .await;
        // The forwarder never read the body; Kestrel drains it after the
        // response so the connection can serve the next request.
        if keep {
            if let BodySource::Streamed(framing) = &body {
                if http1::drain_request_body(write_half, Some(*framing), trailers)
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        rt.send_log(format!(
            "{}\n{message}",
            crate::fwd::request_log_line(
                &req.method,
                "https",
                client_host(req, host),
                &req.path,
                502,
                started.elapsed(),
            ),
        ));
        return keep;
    }
    // The header copy onto the outgoing `HttpRequestMessage` runs after
    // `GetHttpMethod` and before any dial: a non-token name is
    // `RequestCreation` with `FormatException`'s text as the body.
    if !http1::header_names_are_tokens(&req.headers) {
        let keep = !http10 && !client_close;
        let _ = write_half
            .write_all(&http1::forwarder_error_with_status(
                502,
                "Bad Gateway",
                http1::ForwarderError::RequestCreation,
                http1::INVALID_HEADER_NAME_MESSAGE,
                crate::fwd::allow_private_network(req),
                http10,
                client_close,
                false,
            ))
            .await;
        // The forwarder never read the body; Kestrel drains it after the
        // response so the connection can serve the next request.
        if keep {
            if let BodySource::Streamed(framing) = &body {
                if http1::drain_request_body(write_half, Some(*framing), trailers)
                    .await
                    .is_err()
                {
                    return false;
                }
            }
        }
        rt.send_log(format!(
            "{}
{}",
            crate::fwd::request_log_line(
                &req.method,
                "https",
                client_host(req, host),
                &req.path,
                502,
                started.elapsed(),
            ),
            http1::INVALID_HEADER_NAME_MESSAGE,
        ));
        return keep;
    }
    let agent_on = crate::fwd::agent_config(&cfg).is_some();
    // The original `ConnectCallback` hand-builds the TLS stream and never sets
    // `SslClientAuthenticationOptions.ApplicationProtocols`
    // (ReverseProxyHttpClientHandler.cs L311-L315), so no ALPN is sent and the
    // upstream is always HTTP/1.1 - even with `EnableMultipleHttp2Connections`
    // and a `2.0` request version, which `RequestVersionOrLower` downgrades.
    // Advertising h2 here was tried and broke GitHub: a no-SNI h2 connection is
    // routed to the api.github.com backend, so `/` answered a JSON 404.
    // With the second-level agent on, the original turns certificate validation
    // off entirely (`=> true`, L111); a manifest entry asking for
    // `TlsIgnoreNameMismatch` tolerates only the name mismatch (L320-L334).
    let cert_relaxed = entry.as_ref().is_some_and(|found| found.ignore_cert);
    // Computed before the budget so a pooled connection can be matched and used
    // without re-running DNS or the endpoint sequence.
    let fake_template = entry
        .as_ref()
        .and_then(|found| found.fake_server_name.clone());
    // `ProxyType::Redirect` (original `IDomainConfig.Destination`, consumed by
    // `GetDestinationPrefix` L232-L243): the middleware rewrites the whole request
    // URI, so the Host header, the dial target and the certificate name check all
    // follow the destination while the path stays as it was. Every manifest lookup
    // above is keyed on the *requested* host because the original selects its
    // domain config before the rewrite.
    //
    // A plaintext destination - any port but 443, per the original's
    // `Scheme = Port == 443 ? https : http` - is not rewritten here: the original
    // would forward it in the clear, and every upstream connection on this path is
    // TLS. Those patterns are announced at startup.
    let redirect_dest: Option<(String, u16)> = entry
        .as_ref()
        .and_then(|found| found.destination.clone())
        .filter(|(_, _, https)| *https)
        .map(|(dest, port, _)| (dest, port));
    let (host, connect_host, port) = match &redirect_dest {
        Some((dest, dest_port)) => (dest.as_str(), dest.as_str(), *dest_port),
        None => (host, connect_host, port),
    };
    // `WithDomain(uri.Host)` runs on the rewritten request URI, so the template
    // sees the destination rather than the name the client asked for.
    let fake_name = fake_template
        .as_deref()
        .map(|template| crate::fwd::expand_sni_template(template, host));
    let sni_primary = fake_name.clone().unwrap_or_else(|| host.to_string());
    let sni_list: Vec<String> = sni_candidates(&sni_primary, connect_host)
        .into_iter()
        .map(str::to_string)
        .collect();
    // The certificate is checked against the SNI the handshake carries (the
    // substitute name or the requested host); on a name mismatch .NET re-checks
    // the SAN list against `context.DnsEndPoint.Host`, so a substitute-SNI entry
    // needs a connector that knows the request host.
    let connector =
        if !agent_on && !cert_relaxed && fake_name.as_deref().is_some_and(|name| name != host) {
            tls_connector_for_host(host)
        } else {
            upstream_connector(agent_on, cert_relaxed)
        };
    // The original `AccelerateProjectDTO` sets `TlsSni = false` unless a
    // `FakeServerName` is configured, so an ordinary accelerated entry sends
    // **no SNI**. GitHub serves its normal certificate without SNI, and this
    // avoids SNI-based filtering. Anything without a selected entry - an
    // unmatched host, or every host when `OnlyEnableProxyScript` skips the
    // manifest - runs under `defaultDomainConfig { TlsSni = true }` and sends
    // the host as SNI. The verifier still checks the certificate against the
    // requested host; a host whose default certificate does not cover it
    // (e.g. api.github.com) falls through to the SNI attempts below.
    let no_sni_allowed = entry_selected && fake_name.is_none();
    let no_sni_tls = if no_sni_allowed {
        if agent_on {
            // Certificate trusted through the agent exactly like the original,
            // SNI still suppressed.
            Some(insecure_tls_connector())
        } else {
            no_sni_connector(host, cert_relaxed)
        }
    } else {
        None
    };

    // Reuse an idle upstream connection for the same target, exactly like the
    // original's pooled HttpClient. The pool is process-wide so concurrent
    // client connections (and HTTP/2 streams) can share it. A pooled connection
    // that went stale is dropped and the normal dial sequence below takes over
    // (only for a retry-safe request; a POST that may already have been received
    // upstream is not replayed).
    let reusable = |previous: &PooledUpstream| {
        let reusable_identity = pool_identity_matches(
            previous.no_sni,
            &previous.sni,
            previous.cert_relaxed,
            no_sni_allowed,
            &sni_list,
            cert_relaxed,
        );
        let fresh_enough = previous.returned_at.elapsed() < POOL_IDLE_TIMEOUT
            && (retry_response
                || previous.returned_at.elapsed() < std::time::Duration::from_secs(2));
        reusable_identity && fresh_enough
    };
    // `SocketsHttpHandler` pools connections by the request URI's authority,
    // so the same host shares one pool whichever entry (and alias) dialled it;
    // the original factory keys its handler by `Request.Host.Host` likewise.
    if let Some(previous) = pool.take(host, port, reusable) {
        let mut stream = previous.stream;
        let peer = stream
            .get_ref()
            .0
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port));
        rt.send_log(format!(
            "[MITM] reuse {host}:{port} via {peer} sni={}",
            if previous.no_sni {
                "<none>"
            } else {
                &previous.sni
            }
        ));
        match exchange(
            &mut stream,
            req,
            host,
            port,
            write_half,
            body.reborrow(),
            http10,
            te_trailers,
            client_continue,
            trailers,
            started,
        )
        .await
        {
            Ok((head, body_sent)) => {
                return finish_response(
                    write_half,
                    req,
                    host,
                    connect_host,
                    port,
                    rt,
                    pool,
                    started,
                    Ok((
                        stream,
                        head,
                        peer,
                        previous.sni.clone(),
                        previous.no_sni,
                        previous.created_at,
                        body_sent,
                    )),
                    http10,
                    client_close,
                    body_sent,
                    cert_relaxed,
                    downstream_h2,
                )
                .await;
            }
            Err(failure) => {
                // The 100 s activity window on the response head is not a dead
                // reused connection: YARP reports RequestTimedOut (504) and
                // never re-sends.
                if matches!(failure, AttemptFailure::TimedOut) {
                    // The activity window only expires while the response head
                    // is read, i.e. after the request body was written out;
                    // nothing more of this request is on the client stream.
                    let keep = write_forwarder_error_status(
                        write_half,
                        504,
                        "Gateway Timeout",
                        http1::ForwarderError::RequestTimedOut,
                        http1::REQUEST_TIMED_OUT_MESSAGE,
                        crate::fwd::allow_private_network(req),
                        http10,
                        client_close,
                        true,
                        req.method.eq_ignore_ascii_case("HEAD"),
                    )
                    .await;
                    rt.send_log(format!(
                        "{}\n{}",
                        crate::fwd::request_log_line(
                            &req.method,
                            "https",
                            client_host(req, host),
                            &req.path,
                            504,
                            started.elapsed(),
                        ),
                        http1::REQUEST_TIMED_OUT_MESSAGE,
                    ));
                    return keep;
                }
                // A body copy that failed or timed out is YARP's
                // `RequestBodyClient` (400, 408 when the activity window
                // elapsed) or `RequestBodyDestination` (502, 504 when it
                // elapsed); the body state is unknown, so the client
                // connection closes.
                if matches!(
                    failure,
                    AttemptFailure::BodyClientTimedOut
                        | AttemptFailure::BodyUpstreamTimedOut
                        | AttemptFailure::BodyClientFailed
                        | AttemptFailure::BodyUpstreamFailed
                ) {
                    let (status, reason, error) = match failure {
                        AttemptFailure::BodyClientTimedOut => (
                            408,
                            "Request Timeout",
                            http1::ForwarderError::RequestBodyClient,
                        ),
                        AttemptFailure::BodyUpstreamTimedOut => (
                            504,
                            "Gateway Timeout",
                            http1::ForwarderError::RequestBodyDestination,
                        ),
                        AttemptFailure::BodyClientFailed => {
                            (400, "Bad Request", http1::ForwarderError::RequestBodyClient)
                        }
                        _ => (
                            502,
                            "Bad Gateway",
                            http1::ForwarderError::RequestBodyDestination,
                        ),
                    };
                    let keep = write_forwarder_error_status(
                        write_half,
                        status,
                        reason,
                        error,
                        http1::REQUEST_BODY_FAILED_MESSAGE,
                        // `HandleRequestBodyFailure` clears the response, which
                        // also drops the PNA header the local middleware set.
                        false,
                        http10,
                        true,
                        false,
                        req.method.eq_ignore_ascii_case("HEAD"),
                    )
                    .await;
                    rt.send_log(format!(
                        "{}\n{}",
                        crate::fwd::request_log_line(
                            &req.method,
                            "https",
                            client_host(req, host),
                            &req.path,
                            status,
                            started.elapsed(),
                        ),
                        http1::REQUEST_BODY_FAILED_MESSAGE,
                    ));
                    return keep;
                }
                rt.send_log(format!(
                    "[MITM] reused upstream for {host} failed: {failure:?}; dialling again"
                ));
                // A streamed body cannot be handed to a second connection: the
                // bytes are gone once anything was written.
                if !retry_response || !replayable {
                    // A dead reused connection before the response head is the
                    // same HttpClient failure as any other transport error. A
                    // streamed body that carries bytes may or may not have
                    // been pumped already, so the client leg closes instead of
                    // draining again - a second drain would eat the next
                    // request.
                    let keep = write_forwarder_error(
                        write_half,
                        http1::ForwarderError::Request,
                        "An error occurred while sending the request.",
                        crate::fwd::allow_private_network(req),
                        http10,
                        // A request that carried a body never keeps the
                        // connection here; the head says so too.
                        client_close
                            || matches!(&body, BodySource::Streamed(framing) if http1::framing_has_body(Some(*framing))),
                        !matches!(&body, BodySource::Streamed(framing) if http1::framing_has_body(Some(*framing))),
                        req.method.eq_ignore_ascii_case("HEAD"),
                    )
                    .await;
                    return keep;
                }
            }
        }
    }

    // Resolve and dial `connect_host`, but keep `host` for the Host header. A
    // blocked domain resolves to poisoned IPs, while its CDN alias resolves
    // correctly and accepts the handshake only when SNI matches the alias.
    //
    // There is no overall budget around this phase, because the original has none:
    // the wait is `CONNECT_TIMEOUT` per handshake plus `RESPONSE_HEAD_TIMEOUT` for
    // the head, and only as many handshakes as there are endpoints.
    // With the second-level agent the name is handed to the agent, which resolves
    // and dials itself - the original's `ConnectCallback` returns from
    // `ConnectThroughProxyAsync` before any lookup of its own. Resolving here
    // anyway only costs a wasted query (and its timeout on a name that does not
    // resolve locally).
    // SOCKS4 carries an address, not a name: `ConnectSocks4Proxy` resolves
    // `GetIPEndPointsAsync(context.DnsEndPoint).FirstAsync()` itself, so the
    // candidate list is built on the agent path for it as well (manifest IP,
    // then the alias answers, then the request host). HTTP and SOCKS5 are handed
    // the URI host and need no local lookup.
    let socks4_address_needed =
        agent_on && cfg.two_level_agent_type == crate::model::ExternalProxyType::Socks4;
    // Manifest-configured addresses of the requested host (original
    // `IPAddress`), offered ahead of the alias answers exactly like
    // `GetIPEndPointsAsync` - and still subject to the TLS verification below.
    let preferred: Vec<IpAddr> = entry
        .as_ref()
        .map(|found| found.ips.clone())
        .unwrap_or_default();
    let mut ips: Vec<IpAddr> = Vec::new();
    // Whether the first attempt was answered entirely from the DNS cache, i.e.
    // whether the original's lazy live query is still owed.
    let mut cache_served = false;
    // The first resolution aborted (the original's enumeration would throw):
    // no later alias/host stage may run.
    let mut resolution_aborted = false;
    let addrs: Vec<SocketAddr> = if agent_on && !socks4_address_needed {
        vec![SocketAddr::new(IpAddr::from([0, 0, 0, 0]), port)]
    } else if socks4_address_needed && !preferred.is_empty() {
        // `GetIPEndPointsAsync(...).FirstAsync()` stops at the manifest address;
        // no name lookup is made for it.
        http1::candidate_endpoints(&preferred, port, &[])
    } else {
        cache_served = dns::resolve_a_from_cache(
            connect_host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        let resolved = dns::resolve_a_checked(
            connect_host,
            &cfg.proxy_master_dns,
            cfg.use_doh,
            &cfg.custom_doh_address,
        )
        .await;
        resolution_aborted = resolved.aborted;
        ips = resolved.ips;
        // Last resort: DNS-over-TCP (TCP:53 is not matched by the UDP interceptor).
        // A thrown resolution is left alone - the original never queries further.
        if ips.is_empty() && !resolution_aborted {
            for srv in dns::tcp_dns_servers(&cfg.proxy_master_dns) {
                ips = dns::resolve_tcp(connect_host, srv).await;
                if !ips.is_empty() {
                    rt.send_log(format!("[MITM] TCP DNS {srv} -> {connect_host}: {ips:?}"));
                    break;
                }
            }
        }
        http1::candidate_endpoints(&preferred, port, &ips)
    };
    let mut tried_ips: Vec<IpAddr> = ips.clone();
    for addr in &addrs {
        if !tried_ips.contains(&addr.ip()) {
            tried_ips.push(addr.ip());
        }
    }
    // The agent dial ignores the endpoint address; SOCKS4 still needs the first
    // one as its target, and one attempt is what `ConnectThroughProxyAsync` makes.
    let attempt_addrs: &[SocketAddr] = if agent_on {
        &addrs[..addrs.len().min(1)]
    } else {
        &addrs
    };
    let mut outcome = run_attempts(
        &cfg,
        &connector,
        no_sni_tls.as_ref(),
        &dial_targets(attempt_addrs, &sni_list, no_sni_tls.is_some()),
        req,
        host,
        port,
        agent_on,
        rt,
        write_half,
        &mut body,
        http10,
        te_trailers,
        client_continue,
        trailers,
        started,
    )
    .await;
    if matches!(outcome, Err(UpstreamFailure::Connect)) && !agent_on {
        // `DnsDohAnalysisDomainIpAsync` yields its cached answers and only runs
        // the live query when the enumeration advances past them - after every
        // cached endpoint failed to connect. `GetIPEndPointsAsync` lists the
        // alias (`ForwardDestination`) answers before the requested host's, so
        // the cached/live pairs run in that order; a name without an alias
        // starts with its own live query after the cached first attempt. The
        // first attempt already queried the network when its answer was not
        // entirely cache-served, in which case no live stage is owed.
        let alias_live_owed = cache_served && connect_host != host;
        let host_live_owed = if connect_host != host {
            dns::resolve_a_from_cache(
                host,
                &cfg.proxy_master_dns,
                cfg.use_doh,
                &cfg.custom_doh_address,
            )
            .await
        } else {
            cache_served
        };
        // A thrown resolution ends the original's enumeration: the later
        // alias/host stages never run.
        let stages = if resolution_aborted {
            Vec::new()
        } else {
            resolution_stages(connect_host, host, alias_live_owed, host_live_owed)
        };
        for (name, live) in stages {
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
            let ips = resolved.ips;
            let mut fresh: Vec<SocketAddr> = Vec::new();
            for ip in ips {
                if !tried_ips.contains(&ip) {
                    tried_ips.push(ip);
                    fresh.push(SocketAddr::new(ip, port));
                }
            }
            rt.send_log(format!(
                "[MITM] {} {name} gave {} new endpoints",
                if live {
                    "live DNS for"
                } else {
                    "cached DNS for"
                },
                fresh.len()
            ));
            if fresh.is_empty() {
                if stage_aborted {
                    break;
                }
                continue;
            }
            outcome = run_attempts(
                &cfg,
                &connector,
                no_sni_tls.as_ref(),
                &dial_targets(&fresh, &sni_list, no_sni_tls.is_some()),
                req,
                host,
                port,
                agent_on,
                rt,
                write_half,
                &mut body,
                http10,
                te_trailers,
                client_continue,
                trailers,
                started,
            )
            .await;
            if !matches!(outcome, Err(UpstreamFailure::Connect)) {
                break;
            }
            if stage_aborted {
                // The original's enumeration threw: no later stage runs.
                break;
            }
        }
    }
    // A dial that never adopted a connection left a streamed body unread;
    // drain it so the 502 can keep the connection. A NoResponse body was
    // pumped already and must not be read again.
    let body_drained = match &outcome {
        Ok(_) => true,
        // These failures come either from before the body pump (origin head
        // write, the Expect window) or after it (final head read) and the two
        // cannot be told apart here; a streamed body that carries bytes may
        // still be on the client stream, so the connection closes instead of
        // risking a desynchronized next request.
        Err(UpstreamFailure::NoResponse)
        | Err(UpstreamFailure::TooLarge)
        | Err(UpstreamFailure::TimedOut) => {
            !matches!(&body, BodySource::Streamed(framing) if http1::framing_has_body(Some(*framing)))
        }
        // The copy stopped mid-body: the rest is still on the client stream.
        Err(UpstreamFailure::BodyClientTimedOut)
        | Err(UpstreamFailure::BodyUpstreamTimedOut)
        | Err(UpstreamFailure::BodyClientFailed)
        | Err(UpstreamFailure::BodyUpstreamFailed) => false,
        Err(UpstreamFailure::Connect) => match &body {
            BodySource::Streamed(framing) => {
                http1::drain_request_body(write_half, Some(*framing), trailers)
                    .await
                    .is_ok()
            }
            _ => true,
        },
    };
    finish_response(
        write_half,
        req,
        host,
        connect_host,
        port,
        rt,
        pool,
        started,
        outcome,
        http10,
        client_close,
        body_drained,
        cert_relaxed,
        downstream_h2,
    )
    .await
}

/// `request.Host` as the client sent it: the manifest may forward the request
/// somewhere else, but Kestrel's `Host` - and therefore the original's log -
/// keeps the name the browser asked for.
fn client_host<'a>(req: &'a http1::HttpRequest, host: &'a str) -> &'a str {
    req.header("Host").unwrap_or(host)
}

/// Stream the response to the client and decide whether the upstream connection
/// can be kept for the next request.
#[allow(clippy::too_many_arguments)]
async fn finish_response<W: AsyncRead + AsyncWrite + Unpin>(
    write_half: &mut W,
    req: &http1::HttpRequest,
    host: &str,
    _connect_host: &str,
    port: u16,
    rt: &MitmRuntime,
    pool: &UpstreamPool,
    started: std::time::Instant,
    outcome: Result<UpstreamAnswer, UpstreamFailure>,
    http10: bool,
    client_close: bool,
    body_drained: bool,
    cert_relaxed: bool,
    downstream_h2: bool,
) -> bool {
    let (mut stream, mut head, _, sni, no_sni, created_at, body_sent) = match outcome {
        Ok(answer) => answer,
        Err(failure) => {
            // The specific cause was logged where it was detected; what matters
            // for the client is an explicit 502 instead of a hung connection.
            // A dial exhaustion surfaces the ConnectCallback's aggregate with the
            // destination authority appended; an oversized response head is
            // HttpClient's own limit message; the 100 s activity window is
            // YARP's `RequestTimedOut` (504).
            // A request-body failure clears the response in YARP
            // (`HandleRequestBodyFailure`), dropping the PNA header the local
            // middleware had set; every other failure keeps it
            // (`ReportErrorAsync` does not clear).
            let pna = !matches!(
                &failure,
                UpstreamFailure::BodyClientTimedOut
                    | UpstreamFailure::BodyUpstreamTimedOut
                    | UpstreamFailure::BodyClientFailed
                    | UpstreamFailure::BodyUpstreamFailed
            ) && crate::fwd::allow_private_network(req);
            let (status, error, message) = match failure {
                UpstreamFailure::TooLarge => (
                    502,
                    http1::ForwarderError::Request,
                    format!(
                        "The HTTP response headers length exceeded the set limit of {} bytes.",
                        http1::MAX_RESPONSE_HEADERS_LENGTH
                    ),
                ),
                UpstreamFailure::TimedOut => (
                    504,
                    http1::ForwarderError::RequestTimedOut,
                    http1::REQUEST_TIMED_OUT_MESSAGE.to_string(),
                ),
                UpstreamFailure::BodyClientTimedOut => (
                    408,
                    http1::ForwarderError::RequestBodyClient,
                    http1::REQUEST_BODY_FAILED_MESSAGE.to_string(),
                ),
                UpstreamFailure::BodyUpstreamTimedOut => (
                    504,
                    http1::ForwarderError::RequestBodyDestination,
                    http1::REQUEST_BODY_FAILED_MESSAGE.to_string(),
                ),
                UpstreamFailure::BodyClientFailed => (
                    400,
                    http1::ForwarderError::RequestBodyClient,
                    http1::REQUEST_BODY_FAILED_MESSAGE.to_string(),
                ),
                UpstreamFailure::BodyUpstreamFailed => (
                    502,
                    http1::ForwarderError::RequestBodyDestination,
                    http1::REQUEST_BODY_FAILED_MESSAGE.to_string(),
                ),
                UpstreamFailure::NoResponse => (
                    502,
                    http1::ForwarderError::Request,
                    "An error occurred while sending the request.".to_string(),
                ),
                _ => (
                    502,
                    http1::ForwarderError::Request,
                    format!(
                        "Could not find any IP that can be successfully connected. ({host}:{port})"
                    ),
                ),
            };
            let keep = write_forwarder_error_status(
                write_half,
                status,
                match status {
                    504 => "Gateway Timeout",
                    408 => "Request Timeout",
                    400 => "Bad Request",
                    _ => "Bad Gateway",
                },
                error,
                &message,
                pna,
                http10,
                // A body that stopped mid-copy leaves the rest on the client
                // stream; Kestrel closes such a connection.
                client_close || !body_drained,
                body_drained,
                req.method.eq_ignore_ascii_case("HEAD"),
            )
            .await;
            // The same line the original writes, with the exception it carried
            // appended (`RequestLoggingMiddleware` L53/L57).
            rt.send_log(format!(
                "{}\n{message}",
                crate::fwd::request_log_line(
                    &req.method,
                    "https",
                    client_host(req, host),
                    &req.path,
                    status,
                    started.elapsed(),
                ),
            ));
            return keep;
        }
    };
    if let Some(message) = http1::response_head_rejection(&head) {
        // Kestrel's Content-Length setter rejects duplicate or non-numeric
        // values while YARP copies the headers: a 502 before anything starts.
        // An unsent request body also costs the connection: Kestrel closes a
        // client connection whose body was never read.
        let keep = write_forwarder_error(
            write_half,
            http1::ForwarderError::ResponseHeaders,
            &message,
            // The `ResponseHeaders` catch clears the response, so the PNA header
            // set before proxying does not survive.
            false,
            http10,
            // The request body was fully forwarded before the head was read;
            // only an unsent body (an early final response) still costs the
            // connection, and the head follows the same rule.
            client_close || !body_sent,
            body_sent,
            req.method.eq_ignore_ascii_case("HEAD"),
        )
        .await;
        rt.send_log(crate::fwd::request_log_line(
            &req.method,
            "https",
            client_host(req, host),
            &req.path,
            502,
            started.elapsed(),
        ));
        return keep;
    }
    // Kestrel rejects a 205 whose copied `Content-Length` is nonzero
    // (`RejectNonzeroContentLengthOn205Response`). The origin's 205 content is
    // empty, so the response only starts when the app completes
    // (`appCompleted: true`): Kestrel logs the error and replaces the headers
    // with its own `Content-Length: 0` + `Date` 500 - HEAD and non-HEAD alike.
    if http1::nonzero_content_length_on_205(&head) {
        // A failed before the body pump leaves the client stream unserial;
        // the connection only survives once the body was written.
        let keep = body_sent && !client_close && !http10;
        let connection = if keep {
            http1::connection_header(http10, client_close)
                .map(|value| format!("Connection: {value}\r\n"))
                .unwrap_or_default()
        } else {
            "Connection: close\r\n".to_string()
        };
        let _ = write_half
                .write_all(
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n{connection}Date: {}\r\n\r\n",
                        http1::http_date_now()
                    )
                    .as_bytes(),
                )
                .await;
        rt.send_log(crate::fwd::request_log_line(
            &req.method,
            "https",
            client_host(req, host),
            &req.path,
            500,
            started.elapsed(),
        ));
        return keep;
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
        let _ = write_half
                .write_all(
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n{connection}Date: {}\r\n\r\n",
                        http1::http_date_now()
                    )
                    .as_bytes(),
                )
                .await;
        rt.send_log(crate::fwd::request_log_line(
            &req.method,
            "https",
            client_host(req, host),
            &req.path,
            500,
            started.elapsed(),
        ));
        return keep;
    }
    // A Private-Network-Access preflight is answered on the way through, then
    // forwarded like any other request (`HttpLocalRequestMiddleware` L39-L43).
    crate::fwd::apply_private_network_header(&mut head, crate::fwd::allow_private_network(req));
    http1::append_server_product(&mut head);
    // The browser's request has arrived, and everything the upstream sends back
    // will be counted as it is relayed below. The original's `FlowAnalyzeStream`
    // wraps the client transport *before* TLS and numbers every raw byte
    // (handshake records included); this counter sums HTTP bytes instead, which
    // is the recorded granularity deviation - the chart shape matches, the
    // absolute numbers are a little smaller.
    {
        let now = std::time::Instant::now();
        let sent = http1::request_wire_len(req);
        let mut s = rt.stats.lock().unwrap();
        s.on_flow(crate::proxy::FlowType::Read, sent, now);
        s.note_domain(host, sent);
    }
    if head.status == 101 {
        // WebSocket (or another Upgrade protocol): relay the 101 head, then
        // switch to a raw bidirectional copy until either side closes.
        if write_upgrade_head(write_half, &head).await.is_err() {
            return false;
        }
        rt.send_log(format!(
            "[MITM] {} {host} upgraded to {}",
            req.method, head.reason
        ));
        // `(client -> upstream, upstream -> client)`, the same pair of directions
        // the original counts per read and per write.
        if let Some((up, down)) = http1::copy_upgraded(write_half, &mut stream).await {
            let now = std::time::Instant::now();
            let mut s = rt.stats.lock().unwrap();
            s.on_flow(crate::proxy::FlowType::Read, up, now);
            s.on_flow(crate::proxy::FlowType::Write, down, now);
            s.note_domain(host, up + down);
        }
        rt.send_log(crate::fwd::request_log_line(
            &req.method,
            "https",
            client_host(req, host),
            &req.path,
            head.status,
            started.elapsed(),
        ));
        return false;
    }
    // A response written into the duplex of an HTTP/2 downstream carries the
    // origin trailer section in its chunked framing so the h2 stage can relay
    // it as trailing HEADERS; a real HTTP/1.1 client never receives it
    // (`Http2Stream` is Kestrel's only writable response-trailer feature).
    let pumped = if downstream_h2 {
        http1::stream_response_body_for_h2_downstream(
            &mut stream,
            write_half,
            &head,
            &req.method,
            http10,
            client_close || !body_sent,
        )
        .await
    } else {
        http1::stream_response_body_for_client(
            &mut stream,
            write_half,
            &head,
            &req.method,
            http10,
            client_close || !body_sent,
        )
        .await
    };
    match pumped {
        Ok((keep, moved, origin_clean)) => {
            // An unsent request body also retires the upstream connection:
            // SocketsHttpHandler never reuses a connection whose request
            // content was not written.
            let keep = keep && body_sent;
            let now = std::time::Instant::now();
            let mut s = rt.stats.lock().unwrap();
            s.on_flow(crate::proxy::FlowType::Write, moved, now);
            s.note_domain(host, moved);
            drop(s);
            // A body failure before the first byte was answered with a fresh
            // 502 (the origin head was cleared), and that is the status the
            // middleware logs after `next()`; an abort kept the origin status
            // on the wire.
            rt.send_log(crate::fwd::request_log_line(
                &req.method,
                "https",
                client_host(req, host),
                &req.path,
                if origin_clean { head.status } else { 502 },
                started.elapsed(),
            ));
            // The upstream connection may return to the pool when its request
            // body finished, the response ended on a length of its own and the
            // origin did not ask to close - independently of whether the
            // *client* connection stays open (HttpClient's reuse test). A
            // mid-body origin failure leaves the stream off a message boundary,
            // so it can never be pooled.
            if body_sent
                && origin_clean
                && http1::response_is_framed(&head, &req.method)
                && !http1::origin_wants_close(&head)
            {
                pool.put(
                    PooledUpstream {
                        host: host.to_string(),
                        port,
                        sni,
                        no_sni,
                        cert_relaxed,
                        returned_at: std::time::Instant::now(),
                        created_at,
                        idle_limit: http1::keep_alive_idle_limit(&head),
                        stream,
                    },
                    started,
                );
            }
            keep
        }
        Err(_) => false,
    }
}

/// Forward a 101 response head, keeping the `Upgrade` header and re-adding the
/// origin's own `Connection` upgrade token (the YARP forwarder preserves the
/// protocol switch and the token's spelling).
pub(crate) async fn write_upgrade_head<W: AsyncWrite + Unpin>(
    writer: &mut W,
    head: &http1::ResponseHead,
) -> Result<(), ()> {
    // Kestrel writes the upgrade's `Connection: Upgrade` first, then Date, the
    // known-header block with `Upgrade` in its slot, and unknown headers last
    // (probe-confirmed 101 order).
    let mut out = Vec::new();
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {} {}\r\n",
            head.status,
            http1::reason_phrase(&head.reason, head.status)
        )
        .as_bytes(),
    );
    // `FixupUpgradeResponseHeaders` re-adds the origin's own Connection token
    // (case preserved) when it names the upgrade; `Upgrade` is the fallback for
    // an origin that did not name one.
    let connection_token = head
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("Connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(str::trim)
        .find(|token| token.eq_ignore_ascii_case("upgrade"))
        .unwrap_or("Upgrade");
    out.extend_from_slice(format!("Connection: {connection_token}\r\n").as_bytes());
    http1::append_header_values(&mut out, head, "content-type", "Content-Type");
    if !http1::append_header_values(&mut out, head, "date", "Date") {
        out.extend_from_slice(format!("Date: {}\r\n", http1::http_date_now()).as_bytes());
    }
    http1::append_header_values(&mut out, head, "server", "Server");
    for lower in http1::KNOWN_RESPONSE_ORDER {
        if lower == "upgrade" {
            http1::append_header_values(&mut out, head, lower, "Upgrade");
            continue;
        }
        if http1::is_excluded_header(lower) {
            continue;
        }
        let name = http1::canonical_header_name(lower).unwrap_or(lower);
        http1::append_header_values(&mut out, head, lower, name);
    }
    for (key, value) in &head.headers {
        let lower = key.to_lowercase();
        if http1::is_excluded_header(&lower)
            || lower == "content-length"
            || lower == "content-type"
            || lower == "date"
            || lower == "server"
            || http1::KNOWN_RESPONSE_ORDER.contains(&lower.as_str())
        {
            continue;
        }
        let name = http1::canonical_header_name(key).unwrap_or(key.as_str());
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    writer.write_all(&out).await.map_err(|_| ())?;
    writer.flush().await.map_err(|_| ())
}

/// RFC 6455 `Sec-WebSocket-Accept`: Base64(SHA-1(key + GUID)), the value
/// YARP's `ProtocolHelper.CreateSecWebSocketAccept` derives for an outgoing
/// WebSocket upgrade that the client did not provide a key for.
fn sec_websocket_accept(key: &str) -> String {
    use base64::Engine as _;
    const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    base64::engine::general_purpose::STANDARD.encode(sha1(&[key.as_bytes(), GUID]))
}

/// `ProtocolHelper.CreateSecWebSocketKey`: 16 random bytes, Base64.
fn fresh_sec_websocket_key() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&random_u64().to_be_bytes());
    bytes[8..].copy_from_slice(&random_u64().to_be_bytes());
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A fresh random value from the OS-randomized `RandomState`, advanced through
/// a xorshift (the same source `dns::random_u64` uses).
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

/// SHA-1 (FIPS 180-1): the hash RFC 6455's accept value is built from.
fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut message = Vec::new();
    for part in parts {
        message.extend_from_slice(part);
    }
    let bit_len = (message.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// The upstream trust anchors: the Windows `ROOT` store (machine + current
/// user), which is what .NET's `SslStream`/`X509Chain` consults. If the store
/// yields no usable anchor the webpki bundle keeps TLS working instead of
/// failing every handshake.
fn trust_roots() -> Arc<rustls::RootCertStore> {
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut store = crate::cert::system_root_store();
            if store.is_empty() {
                store = rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                );
            }
            Arc::new(store)
        })
        .clone()
}

/// The connector an upstream leg for `host` uses, shared by the decrypting path
/// and the plain forward leg: with the second-level agent on the original turns
/// certificate validation off entirely (`ReverseProxyHttpClientHandler.cs` L111,
/// `=> true`); a manifest entry asking for `TlsIgnoreNameMismatch` tolerates only
/// the name mismatch (L320-L334); everything else is verified against the roots.
pub(crate) fn upstream_connector(agent_on: bool, cert_relaxed: bool) -> tokio_rustls::TlsConnector {
    if agent_on {
        insecure_tls_connector()
    } else if cert_relaxed {
        relaxed_tls_connector()
    } else {
        tls_connector()
    }
}

/// TLS client connector for upstream dialling, with standard certificate
/// verification.
///
/// Built once: parsing the Windows `ROOT` store is CPU on the critical path of
/// the first handshake, and doing that per request was pure waste. The
/// connector is cheap to clone (an `Arc` inside).
///
/// "Standard" here means the Windows `ROOT` anchors checked by webpki's chain
/// and name rules **plus** the original's second look at a name mismatch - see
/// `SanFallbackVerifier`.
pub(crate) fn tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            ensure_crypto_provider();
            let inner = WebPkiServerVerifier::builder(trust_roots())
                .build()
                .expect("webpki verifier");
            let verifier = Arc::new(SanFallbackVerifier {
                inner,
                fallback_host: None,
            });
            let config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            // Deliberately no ALPN: the original `ConnectCallback` never sets
            // `ApplicationProtocols`, so upstream stays HTTP/1.1 (see the note
            // in `forward_one`).
            tokio_rustls::TlsConnector::from(Arc::new(config))
        })
        .clone()
}

/// Connector for a manifest entry whose substitute SNI differs from the request
/// host: .NET validates the certificate against `TargetHost` (the substitute
/// name) first and then, on a name mismatch, re-checks the certificate's SAN
/// list against `context.DnsEndPoint.Host`. rustls hands the verifier the
/// handshake name only, so the request host is carried here explicitly.
pub(crate) fn tls_connector_for_host(host: &str) -> tokio_rustls::TlsConnector {
    static INNER: OnceLock<Arc<WebPkiServerVerifier>> = OnceLock::new();
    let inner = INNER
        .get_or_init(|| {
            ensure_crypto_provider();
            WebPkiServerVerifier::builder(trust_roots())
                .build()
                .expect("webpki verifier")
        })
        .clone();
    let verifier = Arc::new(SanFallbackVerifier {
        inner,
        fallback_host: Some(host.to_string()),
    });
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// The original's answer to `RemoteCertificateNameMismatch` when the manifest
/// does not set `TlsIgnoreNameMismatch` (`ValidateServerCertificate`,
/// `ReverseProxyHttpClientHandler.cs` L320-L334): it reads the certificate's own
/// SAN dNSName list (`ReadDnsNames` L377-L417 - SAN only, no CN fallback) and
/// re-checks the requested domain with `IsMatch` (L425-L440): name equal, or a
/// leading `*` compared by `domain.EndsWith(dnsName[1..])`.
///
/// webpki lets `*` stand for a single leftmost label, so a certificate carrying
/// `*.github.com` is refused for `a.b.github.com` where the original accepts it -
/// and the rejected handshake would push the request onto the next candidate
/// address.
fn san_covers_domain(end_entity: &CertificateDer<'_>, domain: &str) -> bool {
    let lower = domain.to_ascii_lowercase();
    let loose = |name: &str| -> bool {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return false;
        }
        name == lower || (name.starts_with('*') && lower.ends_with(&name[1..]))
    };
    match x509_parser::parse_x509_certificate(end_entity.as_ref()) {
        Ok((_, cert)) => cert.extensions().iter().any(|ext| {
            if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
                ext.parsed_extension()
            {
                return san.general_names.iter().any(|gn| {
                    matches!(gn, x509_parser::extensions::GeneralName::DNSName(name) if loose(name))
                });
            }
            false
        }),
        Err(_) => false,
    }
}

/// Name-mismatch second look shared by every verifying connector: on a name
/// mismatch the original re-checks the certificate's SAN list against the host
/// the connection is for (`context.DnsEndPoint.Host`, `ValidateServerCertificate`
/// L320-L334) - not against the name the handshake presented when a substitute
/// SNI is configured.
fn accept_name_mismatch_after_san(
    result: Result<ServerCertVerified, rustls::Error>,
    end_entity: &CertificateDer<'_>,
    domain: &str,
) -> Result<ServerCertVerified, rustls::Error> {
    let mismatch = matches!(
        result,
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. }
        ))
    );
    if mismatch && san_covers_domain(end_entity, domain) {
        return Ok(ServerCertVerified::assertion());
    }
    result
}

/// The webpki verifier with the original's SAN fallback on top: only a *name*
/// mismatch is re-judged, an untrusted chain or an expired certificate still
/// rejects exactly as `errors == SslPolicyErrors.None` does there.
#[derive(Debug)]
struct SanFallbackVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// The host the original re-checks on a name mismatch
    /// (`context.DnsEndPoint.Host`). `None` keeps the handshake name, which is
    /// the check webpki already made (the static connector's behaviour).
    fallback_host: Option<String>,
}

impl ServerCertVerifier for SanFallbackVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Some(host) = &self.fallback_host {
            return accept_name_mismatch_after_san(result, end_entity, host);
        }
        match server_name {
            ServerName::DnsName(name) => {
                accept_name_mismatch_after_san(result, end_entity, name.as_ref())
            }
            _ => result,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Certificate verifier for a no-SNI handshake.
///
/// The TLS leg is given an IP `ServerName` so rustls omits the SNI extension,
/// but the certificate is still validated against `host` - the same name the
/// original `RemoteCertificateValidationCallback` checks when `TlsSni` is off.
#[derive(Debug)]
struct NoSniVerifier {
    host: String,
    tolerate_name_mismatch: bool,
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for NoSniVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| rustls::Error::General("invalid no-SNI verify host".into()))?;
        let result =
            self.inner
                .verify_server_cert(end_entity, intermediates, &name, ocsp_response, now);
        if self.tolerate_name_mismatch {
            return NameMismatchTolerantVerifier::accept_name_mismatch(result);
        }
        // Without `TlsIgnoreNameMismatch` the original still re-judges the
        // mismatch against the certificate's SAN list for the request host.
        accept_name_mismatch_after_san(result, end_entity, &self.host)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Connector that sends no SNI but verifies the upstream certificate against
/// `verify_host` (the requested domain).
///
/// `tolerate_name_mismatch` mirrors the original
/// `ValidateServerCertificate` (`ReverseProxyHttpClientHandler.cs` L320-L334):
/// with `TlsIgnoreNameMismatch` set by the manifest, a
/// `RemoteCertificateNameMismatch` is accepted outright - the chain itself is
/// still validated, every other `SslPolicyError` still rejects.
fn no_sni_connector(
    verify_host: &str,
    tolerate_name_mismatch: bool,
) -> Option<tokio_rustls::TlsConnector> {
    ensure_crypto_provider();
    let inner = WebPkiServerVerifier::builder(trust_roots()).build().ok()?;
    let verifier = Arc::new(NoSniVerifier {
        host: verify_host.to_string(),
        tolerate_name_mismatch,
        inner,
    });
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // No ALPN, matching `ConnectAsync`: the upstream leg is HTTP/1.1.
    Some(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// `ServerCertVerifier` used when the manifest sets
/// `ignore_ssl_cert_verification` (the original's `TlsIgnoreNameMismatch`) on an
/// SNI connection: delegates everything to the webpki verifier and swallows
/// only the name-mismatch error.
#[derive(Debug)]
struct NameMismatchTolerantVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl NameMismatchTolerantVerifier {
    fn accept_name_mismatch(
        result: Result<ServerCertVerified, rustls::Error>,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match result {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }
}

impl ServerCertVerifier for NameMismatchTolerantVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Self::accept_name_mismatch(self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// SNI connector for manifest hosts that tolerate a name mismatch
/// (`TlsIgnoreNameMismatch`); the chain is still validated against the Windows
/// `ROOT` anchors.
fn relaxed_tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            ensure_crypto_provider();
            let inner = WebPkiServerVerifier::builder(trust_roots())
                .build()
                .expect("webpki verifier");
            let verifier = Arc::new(NameMismatchTolerantVerifier { inner });
            let config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(config))
        })
        .clone()
}

/// Verifier that accepts anything. The original uses
/// `RemoteCertificateValidationCallback = (…), … => true` on the
/// second-level-agent path (`ReverseProxyHttpClientHandler.cs` L111), so
/// whatever the agent's tunnel presents is trusted once the agent is
/// configured.
#[derive(Debug)]
struct AlwaysAcceptVerifier;

impl ServerCertVerifier for AlwaysAcceptVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP521_SHA512,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            ED25519,
        ]
    }
}

/// Connector used when the second-level agent is on: the SNI is still sent,
/// but the certificate is trusted through the agent exactly like the original.
pub(crate) fn insecure_tls_connector() -> tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            ensure_crypto_provider();
            let config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AlwaysAcceptVerifier))
                .with_no_client_auth();
            tokio_rustls::TlsConnector::from(Arc::new(config))
        })
        .clone()
}

async fn write_400<W: tokio::io::AsyncWrite + Unpin>(w: &mut W) {
    let _ = w
        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
}

/// The decrypting path's answer to a forward that never produced a response: the
/// same `{error}:{message}` body the original's `HandleErrorAsync` writes onto
/// YARP's 502 (the message is this program's own, the shape is the original's).
#[allow(clippy::too_many_arguments)]
async fn write_forwarder_error<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    error: http1::ForwarderError,
    message: &str,
    pna: bool,
    http10: bool,
    client_close: bool,
    bodyless: bool,
    head_request: bool,
) -> bool {
    write_forwarder_error_status(
        w,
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

/// [`write_forwarder_error`] with the status YARP already put on the response
/// (502 for forwarder failures, 504 for `RequestTimedOut`).
#[allow(clippy::too_many_arguments)]
async fn write_forwarder_error_status<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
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
    let _ = w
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

/// The upstream SNI candidates for one request, in the order they are offered.
///
/// `primary` is the requested host, or the manifest's `fake_server_name` where one
/// is configured - what the original presents to the upstream. `fallback` is the
/// name B is about to dial (the `ForwardDestination` alias, or the requested host
/// itself); it is dropped when it repeats the primary, so a host with neither an
/// alias nor a substitute name keeps dialling with one single candidate exactly as
/// before.
fn sni_candidates<'a>(primary: &'a str, fallback: &'a str) -> Vec<&'a str> {
    let mut candidates = vec![primary];
    if fallback != primary {
        candidates.push(fallback);
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn sha1_matches_the_known_vectors() {
        use base64::Engine as _;
        let b64 = |data: &[u8]| base64::engine::general_purpose::STANDARD.encode(sha1(&[data]));
        assert_eq!(b64(b""), "2jmj7l5rSw0yVb/vlWAYkK/YBwk=");
        assert_eq!(b64(b"abc"), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
        assert_eq!(
            b64(b"The quick brown fox jumps over the lazy dog"),
            "L9ThxnotKPzthJ7hu3bnORuT6xI="
        );
    }

    /// RFC 6455's own handshake example: the key from §1.3 must yield the
    /// accept value it prints.
    #[test]
    fn the_sec_websocket_accept_matches_rfc6455() {
        assert_eq!(
            sec_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn a_fresh_websocket_key_is_sixteen_base64_bytes() {
        use base64::Engine as _;
        let key = fresh_sec_websocket_key();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&key)
            .unwrap();
        assert_eq!(decoded.len(), 16);
        assert_ne!(fresh_sec_websocket_key(), fresh_sec_websocket_key());
    }

    #[test]
    fn an_ipaddress_template_matches_its_expansion() {
        assert!(sni_matches("x.@ipaddress", "x.1.2.3"));
        assert!(sni_matches("X.@IPAddress", "x.1.2.3"));
        assert!(sni_matches("@ipaddress", "::1"));
        assert!(!sni_matches("x.@ipaddress", "y.1.2.3"));
        assert!(!sni_matches("x.@ipaddress", "x."));
        assert!(sni_matches("Example.COM", "example.com"));
        assert!(!sni_matches("example.com", "example.org"));
    }

    /// The dial order is the original's: the no-SNI handshake (what a manifest
    /// entry without `FakeServerName` always uses) is tried against every
    /// endpoint before any SNI candidate, and one SNI candidate is tried against
    /// every endpoint before the next candidate. Nothing is raced, so a request
    /// reaches at most one edge.
    #[test]
    fn dial_candidates_run_sequentially_and_no_sni_first() {
        let addrs = vec![
            SocketAddr::new(IpAddr::from([1, 1, 1, 1]), 443),
            SocketAddr::new(IpAddr::from([2, 2, 2, 2]), 443),
        ];
        let sni = vec!["github.com".to_string(), "www.github.com".to_string()];
        let labels: Vec<String> = dial_targets(&addrs, &sni, true)
            .iter()
            .map(DialTarget::label)
            .collect();
        assert_eq!(
            labels,
            vec![
                "no-sni",
                "no-sni",
                "sni=github.com",
                "sni=github.com",
                "sni=www.github.com",
                "sni=www.github.com",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<String>>()
        );
        // A host that needs SNI (no no-SNI verifier available) has no no-SNI leg.
        let without: Vec<String> = dial_targets(&addrs, &sni, false)
            .iter()
            .map(DialTarget::label)
            .collect();
        assert_eq!(without.len(), 4);
        assert!(without.iter().all(|label| label.starts_with("sni=")));
    }

    /// A pooled connection keeps the certificate tolerance it was dialled
    /// under: the original's handler cache is keyed by `DomainConfig`, so a
    /// `TlsIgnoreNameMismatch` entry and a strict entry never share a pool even
    /// when host, port and SNI agree.
    #[test]
    fn a_relaxed_upstream_connection_is_not_reused_by_a_strict_request() {
        let sni = vec!["github.com".to_string()];
        // Same SNI, different certificate tolerance: no reuse in either direction.
        assert!(!pool_identity_matches(
            false,
            "github.com",
            true,
            false,
            &sni,
            false
        ));
        assert!(!pool_identity_matches(
            false,
            "github.com",
            false,
            false,
            &sni,
            true
        ));
        assert!(pool_identity_matches(
            false,
            "github.com",
            true,
            false,
            &sni,
            true
        ));
        assert!(pool_identity_matches(
            false,
            "github.com",
            false,
            false,
            &sni,
            false
        ));
        // The no-SNI leg is gated by its own permission flag.
        assert!(pool_identity_matches(true, "", false, true, &sni, false));
        assert!(!pool_identity_matches(true, "", false, false, &sni, false));
        // A different SNI candidate is a different dial identity.
        assert!(!pool_identity_matches(
            false,
            "api.github.com",
            false,
            false,
            &sni,
            false
        ));
    }

    /// YARP filters trailing headers through its excluded-header set, so a
    /// hop-by-hop name is never written as an h2 trailing field.
    #[test]
    fn response_trailers_drop_hop_by_hop_names() {
        assert!(!h2_trailer_allowed("Connection"));
        assert!(!h2_trailer_allowed("transfer-encoding"));
        assert!(!h2_trailer_allowed("TE"));
        assert!(!h2_trailer_allowed("alt-svc"));
        // `HttpHeaderType.NonTrailing` known headers never reach the client.
        for name in [
            "content-length",
            "Content-Type",
            "date",
            "Set-Cookie",
            "cache-control",
            "vary",
            "trailer",
            "www-authenticate",
        ] {
            assert!(!h2_trailer_allowed(name), "{name}");
        }
        assert!(h2_trailer_allowed("grpc-status"));
        assert!(h2_trailer_allowed("X-Trailer"));
    }

    /// The h2 `Content-Length` check mirrors Kestrel's `AppendContentLength`
    /// over the raw field value: no OWS trimming, signs allowed but never a
    /// negative length, one field only.
    #[test]
    fn an_h2_content_length_follows_kestrels_append() {
        let head = |value: &str| vec![("Content-Length".to_string(), value.to_string())];
        assert_eq!(h2_content_length(&[]), Ok(None));
        assert_eq!(h2_content_length(&head("5")), Ok(Some(5)));
        assert_eq!(h2_content_length(&head("+5")), Ok(Some(5)));
        assert_eq!(h2_content_length(&head("-0")), Ok(Some(0)));
        for rejected in ["", "abc", "-5", " 5", "5 ", "5,5", "9223372036854775808"] {
            assert_eq!(h2_content_length(&head(rejected)), Err(()), "{rejected:?}");
        }
        assert_eq!(
            h2_content_length(&[
                ("Content-Length".to_string(), "5".to_string()),
                ("Content-Length".to_string(), "5".to_string()),
            ]),
            Err(())
        );
    }

    /// `@ipaddress` is expanded per endpoint (`WithIPAddress`), inside longer
    /// templates too and case-insensitively; other candidates keep their text.
    #[test]
    fn at_ipaddress_expands_per_endpoint() {
        let addrs = vec![
            SocketAddr::new(IpAddr::from([1, 2, 3, 4]), 443),
            SocketAddr::new(IpAddr::from([5, 6, 7, 8]), 443),
        ];
        let sni = vec!["@IPAddress".to_string(), "github.com".to_string()];
        let labels: Vec<String> = dial_targets(&addrs, &sni, false)
            .iter()
            .map(DialTarget::label)
            .collect();
        assert_eq!(
            labels,
            vec![
                "sni=1.2.3.4",
                "sni=5.6.7.8",
                "sni=github.com",
                "sni=github.com",
            ]
        );
        let mixed = vec!["pre-@ipaddress.post".to_string()];
        assert_eq!(
            dial_targets(&addrs[..1], &mixed, false)[0].label(),
            "sni=pre-1.2.3.4.post"
        );
    }

    /// `TlsIgnoreNameMismatch`, verbatim: a certificate the chain accepts but
    /// that names another host is tolerated; a chain failure is not.
    /// A certificate whose only SAN is `*.github.com` covers `a.b.github.com` for
    /// the original (`IsMatch` compares by `EndsWith(dnsName[1..])`,
    /// `ReverseProxyHttpClientHandler.cs` L425-L440) while webpki limits `*` to one
    /// leftmost label; and a name the SAN list really does not cover stays refused.
    #[test]
    fn a_wildcard_san_covers_deeper_labels_like_the_original() {
        ensure_crypto_provider();
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut rp = rcgen::CertificateParams::new(vec!["wtlite-san-root".to_string()]).unwrap();
        rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = rp.self_signed(&root_key).unwrap();
        let root_der = rustls::pki_types::CertificateDer::from(root.der().to_vec());
        let issuer = rcgen::Issuer::from_ca_cert_der(&root_der.clone(), root_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let lp = rcgen::CertificateParams::new(vec!["*.github.com".to_string()]).unwrap();
        let leaf = lp.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = rustls::pki_types::CertificateDer::from(leaf.der().to_vec());

        let mut store = rustls::RootCertStore::empty();
        store.add(root_der).unwrap();
        let store = Arc::new(store);
        let now = UnixTime::now();
        let name = |host: &str| rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let strict_inner = || {
            WebPkiServerVerifier::builder(store.clone())
                .build()
                .unwrap()
        };

        // webpki on its own refuses the deeper label; that rejection is what used
        // to push the request onto the next candidate address.
        let deeper = name("a.b.github.com");
        assert!(strict_inner()
            .verify_server_cert(&leaf_der, &[], &deeper, &[], now)
            .is_err());
        let with_fallback = SanFallbackVerifier {
            inner: strict_inner(),
            fallback_host: None,
        };
        assert!(with_fallback
            .verify_server_cert(&leaf_der, &[], &deeper, &[], now)
            .is_ok());

        // `*.github.com` requires the dot, so the bare domain is not covered -
        // exactly the original's `EndsWith`, which refuses it too.
        let bare = name("github.com");
        assert!(with_fallback
            .verify_server_cert(&leaf_der, &[], &bare, &[], now)
            .is_err());

        // Neither is a name outside the tree, and an untrusted chain is still
        // refused for a name the SAN does cover.
        let outside = name("gitlab.com");
        assert!(with_fallback
            .verify_server_cert(&leaf_der, &[], &outside, &[], now)
            .is_err());

        // A substitute-SNI entry re-checks the SAN list against the request host,
        // not the handshake name (`context.DnsEndPoint.Host`).
        let substitute = name("steamstore-a.akamaihd.net");
        let host_fallback = SanFallbackVerifier {
            inner: strict_inner(),
            fallback_host: Some("a.b.github.com".to_string()),
        };
        assert!(host_fallback
            .verify_server_cert(&leaf_der, &[], &substitute, &[], now)
            .is_ok());
        let host_outside = SanFallbackVerifier {
            inner: strict_inner(),
            fallback_host: Some("gitlab.com".to_string()),
        };
        assert!(host_outside
            .verify_server_cert(&leaf_der, &[], &substitute, &[], now)
            .is_err());
        let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut op = rcgen::CertificateParams::new(vec!["wtlite-san-other".to_string()]).unwrap();
        op.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let other_root = op.self_signed(&other_key).unwrap();
        let mut other_store = rustls::RootCertStore::empty();
        other_store
            .add(rustls::pki_types::CertificateDer::from(
                other_root.der().to_vec(),
            ))
            .unwrap();
        let untrusted = SanFallbackVerifier {
            inner: WebPkiServerVerifier::builder(Arc::new(other_store))
                .build()
                .unwrap(),
            fallback_host: None,
        };
        assert!(
            untrusted
                .verify_server_cert(&leaf_der, &[], &deeper, &[], now)
                .is_err(),
            "a broken chain was accepted by the SAN fallback"
        );
    }

    #[test]
    fn the_relaxed_verifier_tolerates_only_a_name_mismatch() {
        ensure_crypto_provider();
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut rp = rcgen::CertificateParams::new(vec!["wtlite-relax-root".to_string()]).unwrap();
        rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = rp.self_signed(&root_key).unwrap();
        let root_der = rustls::pki_types::CertificateDer::from(root.der().to_vec());
        let issuer = rcgen::Issuer::from_ca_cert_der(&root_der, root_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let lp = rcgen::CertificateParams::new(vec!["other.test".to_string()]).unwrap();
        let leaf = lp.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = rustls::pki_types::CertificateDer::from(leaf.der().to_vec());

        let mut store = rustls::RootCertStore::empty();
        store.add(root_der).unwrap();
        let inner = WebPkiServerVerifier::builder(Arc::new(store))
            .build()
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("github.com".to_string()).unwrap();
        let now = UnixTime::now();

        let strict = inner.verify_server_cert(&leaf_der, &[], &name, &[], now);
        assert!(
            matches!(
                strict,
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName
                        | rustls::CertificateError::NotValidForNameContext { .. }
                ))
            ),
            "expected a name mismatch, got {strict:?}"
        );
        let tolerant = NameMismatchTolerantVerifier {
            inner: inner.clone(),
        };
        assert!(tolerant
            .verify_server_cert(&leaf_der, &[], &name, &[], now)
            .is_ok());

        // An untrusted chain must still be refused through the tolerant
        // verifier: a store that holds a different root cannot validate this
        // leaf, and only the *name* mismatch is tolerated.
        let other_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut op = rcgen::CertificateParams::new(vec!["wtlite-other-root".to_string()]).unwrap();
        op.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let other_root = op.self_signed(&other_key).unwrap();
        let mut other_store = rustls::RootCertStore::empty();
        other_store
            .add(rustls::pki_types::CertificateDer::from(
                other_root.der().to_vec(),
            ))
            .unwrap();
        let empty_inner = WebPkiServerVerifier::builder(Arc::new(other_store))
            .build()
            .unwrap();
        let untrusted = NameMismatchTolerantVerifier { inner: empty_inner };
        assert!(
            untrusted
                .verify_server_cert(&leaf_der, &[], &name, &[], now)
                .is_err(),
            "a broken chain was accepted by the tolerant verifier"
        );
    }

    #[tokio::test]
    async fn an_upgrade_response_keeps_the_switching_headers() {
        let head = http1::ResponseHead {
            status: 101,
            reason: "Switching Protocols".to_string(),
            headers: vec![
                ("Sec-WebSocket-Accept".to_string(), "abc".to_string()),
                ("Set-Cookie".to_string(), "a=b".to_string()),
                ("Connection".to_string(), "keep-alive, upgrade".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("Cache-Control".to_string(), "no-cache".to_string()),
                ("x-unknown".to_string(), "u1".to_string()),
            ],
            http10: false,
            wire_len: 0,
        };
        let mut out = Vec::new();
        write_upgrade_head(&mut out, &head).await.unwrap();
        let text = String::from_utf8(out).unwrap();
        let names: Vec<&str> = text
            .lines()
            .take_while(|line| !line.is_empty())
            .map(|line| line.split(':').next().unwrap_or(""))
            .collect();
        assert_eq!(
            names,
            vec![
                "HTTP/1.1 101 Switching Protocols",
                "Connection",
                "Date",
                "Cache-Control",
                "Set-Cookie",
                "Upgrade",
                "Sec-WebSocket-Accept",
                "x-unknown",
            ],
            "{text}"
        );
        assert!(text.contains("Connection: upgrade\r\n"), "{text}");
        assert!(text.contains("Upgrade: websocket\r\n"), "{text}");
        assert_eq!(text.matches("Connection:").count(), 1, "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// A `MitmRuntime` for tests.
    ///
    /// The certificate fields are filled with a freshly generated rcgen root that is
    /// never written or installed anywhere: the upstream leg under test does not read
    /// them, but the struct requires them - and the client side does use them, because
    /// the leaf for the requested host is signed by this very root.
    fn runtime(
        cfg: ProxySettings,
        forward: &[(&str, &str)],
        fake_names: &[(&str, &str)],
    ) -> MitmRuntime {
        ensure_crypto_provider();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["wtlite-test-root".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        let root = Arc::new(RootCertificate {
            der: cert.der().to_vec(),
            key_pkcs8: key.serialize_der(),
            not_before: std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
            not_after: std::time::SystemTime::now() + std::time::Duration::from_secs(86_400),
        });
        let (log_tx, log_rx) = tokio::sync::mpsc::unbounded_channel();
        drop(log_rx);
        MitmRuntime {
            cm: Arc::new(CertificateManager::new()),
            cache: Arc::new(LeafCache::default()),
            root,
            config: Arc::new(RwLock::new(cfg)),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            domains: Arc::new(RwLock::new(Vec::new())),
            // One entry per pattern, carrying the connect alias and/or the substitute
            // name the test asked for, built through the production `build` path.
            manifest: Arc::new(RwLock::new(crate::manifest::test_tree(test_projects(
                forward, fake_names,
            )))),
        }
    }

    /// Projects for `runtime()`: a pattern that appears in both lists is one project
    /// carrying both fields, exactly like a manifest entry.
    fn test_projects(
        forward: &[(&str, &str)],
        fake_names: &[(&str, &str)],
    ) -> Vec<crate::model::AccelerateProject> {
        let mut out: Vec<crate::model::AccelerateProject> = Vec::new();
        for (pattern, value, alias) in forward
            .iter()
            .map(|(p, v)| (*p, *v, true))
            .chain(fake_names.iter().map(|(p, v)| (*p, *v, false)))
        {
            match out.iter_mut().find(|p| p.match_domain_names == pattern) {
                Some(existing) if alias => existing.forward_domain_names = Some(value.to_string()),
                Some(existing) => existing.fake_server_name = Some(value.to_string()),
                None => out.push(crate::model::AccelerateProject {
                    three_state_enable: Some(true),
                    match_domain_names: pattern.to_string(),
                    forward_domain_names: alias.then(|| value.to_string()),
                    fake_server_name: (!alias).then(|| value.to_string()),
                    ..Default::default()
                }),
            }
        }
        out
    }

    /// A loopback DoH endpoint answering every query with one A record for
    /// `127.0.0.1`, in the wire format the resolver speaks, so the upstream leg
    /// dials the test's own listener and never asks a real resolver.
    async fn doh_stub() -> String {
        crate::dns::doh_wire_stub(std::net::Ipv4Addr::LOCALHOST).await
    }

    /// Records the SNI of every ClientHello and serves no certificate, so each
    /// candidate fails the handshake immediately (the SNI is read before the failure).
    #[derive(Debug)]
    struct RecordingResolver {
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl rustls::server::ResolvesServerCert for RecordingResolver {
        fn resolve(
            &self,
            client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            if let Some(name) = client_hello.server_name() {
                self.seen.lock().unwrap().push(name.to_string());
            }
            None
        }
    }

    /// The stand-in upstream, on the port the upstream leg hardcodes
    /// (`forward_one` dials 443, `connect_verified` builds `…:443` endpoints).
    /// Binding it here is what makes the dial land on the test rather than on
    /// whatever else the machine may have on 443.
    async fn recording_upstream(seen: Arc<Mutex<Vec<String>>>) {
        // The rustls builders need the process-wide provider, exactly like the
        // production path (`build_server_config`).
        ensure_crypto_provider();
        let listener = TcpListener::bind("127.0.0.1:443")
            .await
            .expect("the upstream leg dials 443: the test must own it on loopback");
        let acceptor = TlsAcceptor::from(Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(RecordingResolver { seen })),
        ));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // The handshake always fails (no certificate is served); the SNI
                    // was recorded by the resolver above.
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });
    }

    /// Drive the MITM tunnel exactly as `handle_connect` does, with a client that
    /// trusts the runtime's own root, and return what the upstream leg answers.
    async fn fetch_through_mitm(rt: &MitmRuntime, host: &str) -> String {
        ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(rt.root.der.clone()))
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let task = {
            let rt = rt.clone();
            tokio::spawn(async move {
                let _ = handle_tunnel(server, 443, rt).await;
            })
        };
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let mut tls = connector.connect(name, client).await.unwrap();
        // The 502 now keeps an HTTP/1.1 connection open (bodies are drained like
        // Kestrel drains them); ask for a close so the helper's task ends.
        tls.write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        // Read the response head. rustls reports the server's plain close as
        // `UnexpectedEof` (no `close_notify`), so both ends of a read are treated as
        // "nothing more to read": what the test needs is the status line it already
        // got.
        let mut answer = Vec::new();
        let mut chunk = [0u8; 512];
        let read = async {
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        answer.extend_from_slice(&chunk[..n]);
                        if answer.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), read)
            .await
            .expect("the tunnel never answered");
        task.await.unwrap();
        String::from_utf8_lossy(&answer).to_string()
    }

    #[tokio::test]
    async fn the_upstream_sni_candidates_are_attempted_end_to_end() {
        // The MITM tunnel - the entry `fwd.rs` calls for a decrypted CONNECT - is
        // driven with a client that trusts the runtime's root, so the request really
        // is decrypted and forwarded, and every ClientHello the upstream leg offers
        // is recorded on the test's own listener.
        //
        // What the recording proves is the *sequence*: the requested host is offered
        // first, the `ForwardDestination` alias follows it (the self-correcting
        // fallback), and the alias' endpoints are exhausted before the host's own
        // endpoints are tried again - the order `GetIPEndPointsAsync` yields. Adoption
        // cannot be shown: a loopback certificate can never satisfy the webpki
        // verification B deliberately keeps on, so every candidate is rejected and the
        // client reads 502.
        //
        // The substitute name (`FakeServerName`) is the second phase: it replaces the
        // requested host as the *first* candidate while the requested host stays the
        // fallback, and with no forward alias `connect_host == host`, so the
        // alias-endpoint leg does not run and exactly two candidates are offered.
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        recording_upstream(seen.clone()).await;
        let doh = doh_stub().await;
        let cfg = || ProxySettings {
            use_doh: true,
            custom_doh_address: doh.clone(),
            ..Default::default()
        };

        let rt = runtime(
            cfg(),
            &[("store.steamcommunity.com", "steamcommunity-a.akamaihd.net")],
            &[],
        );
        let answer = fetch_through_mitm(&rt, "store.steamcommunity.com").await;
        assert!(
            answer.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected answer: {answer}"
        );
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                "store.steamcommunity.com".to_string(),
                "steamcommunity-a.akamaihd.net".to_string()
            ],
            "the requested host must lead and the alias follow; the host's own \
             endpoint here is the same 127.0.0.1 the stub returns for both names, \
             so the already-tried endpoint is not dialled a third time"
        );

        seen.lock().unwrap().clear();
        let rt = runtime(
            cfg(),
            &[],
            &[("store.steamcommunity.com", "cdn.example.net")],
        );
        let answer = fetch_through_mitm(&rt, "store.steamcommunity.com").await;
        assert!(
            answer.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected answer: {answer}"
        );
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                "cdn.example.net".to_string(),
                "store.steamcommunity.com".to_string()
            ],
            "a substitute name must lead the candidates and the requested host follow"
        );
    }

    #[test]
    fn the_sni_candidates_lead_with_the_requested_host_and_keep_the_alias_as_fallback() {
        // No substitute name: the requested host is presented first, the alias
        // follows.
        assert_eq!(
            sni_candidates("store.steamcommunity.com", "steamcommunity-a.akamaihd.net"),
            vec!["store.steamcommunity.com", "steamcommunity-a.akamaihd.net"]
        );
        // A substitute name replaces the requested host; the alias stays the
        // fallback.
        assert_eq!(
            sni_candidates("cdn.example.net", "steamcommunity-a.akamaihd.net"),
            vec!["cdn.example.net", "steamcommunity-a.akamaihd.net"]
        );
        // No alias: one candidate, so a host without an alias keeps the previous
        // single-candidate behavior.
        assert_eq!(
            sni_candidates("store.steampowered.com", "store.steampowered.com"),
            vec!["store.steampowered.com"]
        );
        // A substitute name equal to the alias is not dialled twice.
        assert_eq!(
            sni_candidates("cdn.example.net", "cdn.example.net"),
            vec!["cdn.example.net"]
        );
    }

    // ---- the decrypted leg's end-to-end harness -----------------------------
    use tokio::io::AsyncWriteExt;

    /// A TLS server configuration for the fixtures: a fresh self-signed
    /// certificate. The agent path makes the decrypted leg accept it, as the
    /// original's agent does.
    fn test_tls_server_config() -> Arc<rustls::ServerConfig> {
        ensure_crypto_provider();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["upstream.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap(),
        )
    }
    /// An upstream the decrypted leg can dial: TLS with its own certificate (the
    /// agent path makes the leg accept it, as the original's agent does). It reads
    /// one request head and `body_len` bytes, then answers 200 with `ok`.
    async fn test_tls_upstream(
        body_len: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<(String, Vec<u8>)>) {
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let mut body = vec![0u8; body_len];
            if body_len > 0 {
                tls.read_exact(&mut body).await.unwrap();
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            (String::from_utf8_lossy(&head).to_string(), body)
        });
        (addr, task)
    }

    /// An upstream that reads one request head and answers with exactly
    /// `response`, for statuses the body-carrying fixture cannot produce.
    async fn test_tls_upstream_raw(
        response: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<String>) {
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(response).await.unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        (addr, task)
    }

    /// A loopback second-level agent: answers the CONNECT and relays to `target`,
    /// or closes straight away when there is nothing to relay to.
    async fn test_agent(target: Option<SocketAddr>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut byte = [0u8; 1];
                    while sock.read(&mut byte).await.unwrap_or(0) == 1 {
                        buf.push(byte[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let Some(target) = target else {
                        return;
                    };
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
                });
            }
        });
        addr
    }

    /// A decrypted-leg runtime with the agent on, backed by the in-memory CA.
    fn test_mitm_runtime(
        agent: SocketAddr,
        proxy_type: crate::model::ExternalProxyType,
        root: &Arc<RootCertificate>,
    ) -> (MitmRuntime, tokio::sync::mpsc::UnboundedReceiver<String>) {
        clear_upstream_pool();
        let settings = ProxySettings {
            two_level_agent_enable: true,
            two_level_agent_type: proxy_type,
            two_level_agent_ip: agent.ip().to_string(),
            two_level_agent_port: agent.port(),
            ..Default::default()
        };
        let (log_tx, log_rx) = tokio::sync::mpsc::unbounded_channel();
        let rt = MitmRuntime {
            cm: Arc::new(crate::cert::CertificateManager::with_root(root.clone())),
            cache: Arc::new(crate::cert::LeafCache::default()),
            root: root.clone(),
            config: Arc::new(RwLock::new(settings)),
            stats: Arc::new(Mutex::new(crate::proxy::FlowStats::default())),
            log_tx,
            domains: Arc::new(RwLock::new(Vec::new())),
            manifest: Arc::new(RwLock::new(Vec::new())),
        };
        // `upstream.test` is dialled through the agent by the E2E tests; the
        // original's pollution guard refuses an unmanifested domain whose
        // resolution yields nothing, so the name is declared as an entry with no
        // target of its own (the guard is skipped for manifested hosts).
        let entry: crate::model::AccelerateProject = serde_json::from_str(
            r#"{"id":"test","name":"test","match_domain_names":"upstream.test",
                 "three_state_enable":true}"#,
        )
        .unwrap();
        *rt.manifest.write().unwrap() = crate::manifest::test_tree(vec![entry]);
        (rt, log_rx)
    }

    /// A client that trusts the test CA, so a leaf this program mints for the name
    /// it asks for is accepted - the browser's view of the original.
    fn test_client(root: &Arc<RootCertificate>) -> tokio_rustls::TlsConnector {
        ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    }

    /// A MITM listener on loopback that handles one connection through the real
    /// acceptor and request loop.
    async fn test_mitm_listener(rt: MitmRuntime, port: u16) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let _ = handle_tunnel(sock, port, rt).await;
        });
        addr
    }

    /// Read until the connection closes or `needle` ends the answer.
    ///
    /// The DNS pollution guard answers a bad name only after its resolution
    /// stages finish. Under CI load those queries (plus the `spawn_blocking`
    /// system resolver) can take well over ten seconds while hundreds of tests
    /// share the thread pool; a ten-second read deadline returned an empty
    /// answer and made this test flake. Give it room instead - a finished guard
    /// closes the connection, so this only costs time on a real failure.
    async fn read_until(
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
        needle: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut answer = Vec::new();
        let mut buf = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_secs(3), tls.read(&mut buf)).await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    answer.extend_from_slice(&buf[..n]);
                    if needle.is_some_and(|needle| answer.ends_with(needle)) {
                        break;
                    }
                }
            }
        }
        answer
    }

    async fn connect_test_client(
        connector: &tokio_rustls::TlsConnector,
        addr: SocketAddr,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap()
    }

    /// Real-network smoke test for the GitHub acceleration path: a TLS client
    /// that trusts the test CA asks the decrypting leg for `github.com`; the
    /// manifest pins GitHub's published address (the built-in entry's value) and
    /// the request goes out with no SNI, exactly like the built-in entry.
    /// Ignored: needs the public network.
    #[tokio::test]
    #[ignore = "network"]
    async fn a_real_github_page_is_accelerated_through_the_mitm() {
        let root = crate::cert::test_root();
        let (rt, _log_rx) = test_mitm_runtime(
            SocketAddr::from(([127, 0, 0, 1], 9)),
            crate::model::ExternalProxyType::Http,
            &root,
        );
        {
            let mut cfg = rt.config.write().unwrap();
            *cfg = ProxySettings {
                use_doh: false,
                proxy_before_dns_check: false,
                ..Default::default()
            };
        }
        let entry: crate::model::AccelerateProject = serde_json::from_str(
            r#"{"id":"gh","name":"GitHub","match_domain_names":"github.com",
                 "forward_domain_names":"20.207.73.82",
                 "ignore_ssl_cert_verification":true,"three_state_enable":true}"#,
        )
        .unwrap();
        *rt.manifest.write().unwrap() = crate::manifest::test_tree(vec![entry]);
        let addr = test_mitm_listener(rt, 443).await;
        let connector = test_client(&root);
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("github.com").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, None).await;
        let head = String::from_utf8_lossy(&answer);
        assert!(
            head.starts_with("HTTP/1.1 200")
                || head.starts_with("HTTP/1.1 301")
                || head.starts_with("HTTP/1.1 302"),
            "{}",
            &head[..head.len().min(300)]
        );
    }

    /// Real-network smoke test for the Steam community acceleration path: the
    /// built-in entry's alias (`steamcommunity.rmbgame.net`), substitute SNI
    /// (`steamstore-a.akamaihd.net`) and User-Agent template are used verbatim,
    /// with certificate validation kept on. Ignored: needs the public network.
    #[tokio::test]
    #[ignore = "network"]
    async fn a_real_steam_community_page_is_accelerated_through_the_mitm() {
        let root = crate::cert::test_root();
        let (rt, _log_rx) = test_mitm_runtime(
            SocketAddr::from(([127, 0, 0, 1], 9)),
            crate::model::ExternalProxyType::Http,
            &root,
        );
        {
            let mut cfg = rt.config.write().unwrap();
            *cfg = ProxySettings {
                use_doh: false,
                proxy_before_dns_check: false,
                ..Default::default()
            };
        }
        let entry: crate::model::AccelerateProject = serde_json::from_str(
            r#"{"id":"steam","name":"Steam 社区",
                 "match_domain_names":"steamcommunity.com;www.steamcommunity.com",
                 "forward_domain_names":"steamcommunity.rmbgame.net",
                 "fake_server_name":"steamstore-a.akamaihd.net",
                 "fake_user_agent":"Chrome/150.0.6478.183; ${origin}",
                 "three_state_enable":true}"#,
        )
        .unwrap();
        *rt.manifest.write().unwrap() = crate::manifest::test_tree(vec![entry]);
        let addr = test_mitm_listener(rt, 443).await;
        let connector = test_client(&root);
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("steamcommunity.com").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: steamcommunity.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, None).await;
        let head = String::from_utf8_lossy(&answer);
        assert!(
            head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.1 302"),
            "{}",
            &head[..head.len().min(300)]
        );
    }

    /// End to end through the decrypting leg: a TLS client that trusts the test
    /// CA, the MITM listener, the manifest lookup, the agent-tunnelled dial and an
    /// upstream that answers. The POST's body is pumped, not assembled.
    #[tokio::test]
    async fn a_decrypted_request_and_its_streamed_body_reach_the_upstream() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(5).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"POST /upload HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let (head, body) = seen.await.unwrap();
        assert!(head.starts_with("POST /upload HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Content-Length: 5\r\n"), "{head}");
        assert_eq!(&body, b"hello");
    }

    /// `GetHttpVersion`: an HTTP/1.0 client's decrypted request reaches the
    /// origin with an HTTP/1.0 request line.
    #[tokio::test]
    async fn an_http10_client_keeps_its_version_upstream() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(0).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(b"GET / HTTP/1.0\r\nHost: upstream.test\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let (head, _body) = seen.await.unwrap();
        assert!(head.starts_with("GET / HTTP/1.0\r\n"), "{head}");
    }

    /// A dial that never completes a handshake is answered with the original's
    /// 502 shape - `HandleErrorAsync`'s `Request:{exception.Message}` body - instead
    /// of a hung or silently closed connection.
    #[tokio::test]
    async fn a_failed_decrypted_dial_answers_the_originals_502() {
        let root = crate::cert::test_root();
        // An agent that accepts the CONNECT and then closes: the TLS handshake to
        // the upstream can never complete.
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, None).await;
        let expected = http1::forwarder_error(
            http1::ForwarderError::Request,
            "Could not find any IP that can be successfully connected. (upstream.test:443)",
            false,
            false,
            true,
            false,
        );
        // The two `Date` values are stamped independently (and may differ by a
        // second); everything else must match byte for byte.
        let without_date = |bytes: &[u8]| {
            String::from_utf8_lossy(bytes)
                .lines()
                .filter(|line| !line.starts_with("Date: "))
                .collect::<Vec<_>>()
                .join("\r\n")
        };
        assert_eq!(
            without_date(&answer),
            without_date(&expected),
            "{}",
            String::from_utf8_lossy(&answer)
        );
    }

    /// Both the original Kestrel and its YARP client use UTF-8 header
    /// encodings, so a non-ASCII request header value reaches the origin as
    /// UTF-8 bytes instead of failing with a 502 (probe-confirmed).
    #[tokio::test]
    async fn a_non_ascii_header_is_forwarded_as_utf8() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            head
        });
        let root = crate::cert::test_root();
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);
        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            "GET / HTTP/1.1\r\nHost: upstream.test\r\nX-Test: café\r\nConnection: close\r\n\r\n"
                .as_bytes(),
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, None).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{answer:?}"
        );
        let head = upstream.await.unwrap();
        assert!(
            head.windows(b"X-Test: caf\xc3\xa9\r\n".len())
                .any(|window| window == b"X-Test: caf\xc3\xa9\r\n"),
            "{head:?}"
        );
    }

    /// Kestrel's `ResponseHeaderEncodingSelector` is UTF-8 in the original
    /// service, so a non-ASCII origin header is relayed as its UTF-8 bytes
    /// (probe-confirmed) instead of becoming Kestrel's empty 500.
    #[tokio::test]
    async fn a_non_ascii_origin_header_is_relayed_as_utf8() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            tls.write_all(
                "HTTP/1.1 200 OK\r\nX-Out: café\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .as_bytes(),
            )
            .await
            .unwrap();
        });
        let root = crate::cert::test_root();
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);
        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, None).await;
        assert!(
            answer
                .windows(b"X-Out: caf\xc3\xa9\r\n".len())
                .any(|window| window == b"X-Out: caf\xc3\xa9\r\n"),
            "{answer:?}"
        );
        assert!(answer.ends_with(b"ok"), "{answer:?}");
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"), "{answer:?}");
        upstream.await.unwrap();
    }

    /// Async helper: connect an h2 client through the MITM listener.
    async fn test_h2_client(
        root: &crate::cert::RootCertificate,
        addr: std::net::SocketAddr,
    ) -> (
        h2::client::SendRequest<bytes::Bytes>,
        tokio::task::JoinHandle<Result<(), h2::Error>>,
    ) {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (send, conn) = h2::client::handshake(tls).await.unwrap();
        let driver = tokio::spawn(async move { conn.await });
        (send, driver)
    }

    /// Kestrel's `ResponseHeaderEncodingSelector` is UTF-8, so an h2 client
    /// receives a non-ASCII origin header as its UTF-8 bytes (probe-confirmed).
    #[tokio::test]
    async fn an_h2_client_receives_a_non_ascii_header_as_utf8() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            tls.write_all(
                "HTTP/1.1 200 OK\r\nX-Out: café\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    .as_bytes(),
            )
            .await
            .unwrap();
        });
        let root = crate::cert::test_root();
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.headers().get("x-out").unwrap().as_bytes(),
            b"caf\xc3\xa9"
        );
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(&data, b"ok");
        upstream.await.unwrap();
    }

    /// The original Kestrel decodes h2 header values as UTF-8 with the
    /// replacement fallback: a value that is not valid UTF-8 reaches the origin
    /// as U+FFFD and the stream continues (probe-confirmed).
    #[tokio::test]
    async fn an_h2_header_that_is_not_utf8_is_replaced() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) != 0 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            head
        });
        let root = crate::cert::test_root();
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .header("x-test", http::HeaderValue::from_bytes(b"caf\xe9").unwrap())
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let head = upstream.await.unwrap();
        assert!(
            head.windows(b"x-test: caf\xef\xbf\xbd\r\n".len())
                .any(|window| window == b"x-test: caf\xef\xbf\xbd\r\n"),
            "{head:?}"
        );
    }

    /// The MITM listener is TLS-only, so Kestrel accepts only `:scheme https`;
    /// anything else resets the stream.
    #[tokio::test]
    async fn an_h2_request_with_another_scheme_is_reset() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("http://upstream.test/hello")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        assert!(
            response.await.is_err(),
            "the stream must be reset with the protocol error"
        );
    }

    /// Kestrel's `TryValidateAuthorityAndHost` prefers `:authority` and
    /// replaces the Host header with it ("we don't want mismatched :authority
    /// and Host headers"), so the origin sees the authority as Host.
    #[tokio::test]
    async fn an_h2_authority_replaces_a_different_host_header() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(0).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .header("host", "other.test")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let (head, _body) = seen.await.unwrap();
        assert!(head.contains("Host: upstream.test\r\n"), "{head}");
        assert!(!head.to_lowercase().contains("host: other.test"), "{head}");
    }

    /// A body-bearing request that fails before the body is forwarded is
    /// drained, so the decrypted connection serves the next request.
    #[tokio::test]
    async fn a_body_bearing_mitm_502_drains_and_keeps_the_connection() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let connector = test_client(&root);
        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            "POST / HTTP/1.1\r\nHost: upstream.test\r\nX-Test: café\r\nContent-Length: 5\r\n\r\nhello"
                .as_bytes(),
        )
        .await
        .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, None).await;
        let text = String::from_utf8_lossy(&answer);
        assert_eq!(
            text.matches("HTTP/1.1 502 Bad Gateway").count(),
            2,
            "both requests must be answered: {text}"
        );
    }

    /// Kestrel's h2 path decoder rejects an escape that decodes to NUL with
    /// RST_STREAM(PROTOCOL_ERROR); the connection stays usable.
    #[tokio::test]
    async fn an_h2_path_with_a_nul_is_reset() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/a%00b")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        assert!(
            response.await.is_err(),
            "the stream must be reset with the protocol error"
        );
    }

    /// Kestrel's `TryValidatePseudoHeaders` accepts an authority-only CONNECT
    /// (no `:scheme`/`:path`); the request reaches YARP, whose
    /// `RequestUtilities.GetHttpMethod` refuses CONNECT, so the client gets the
    /// forwarder's 502 text instead of a stream reset.
    #[tokio::test]
    async fn a_plain_h2_connect_is_refused_with_yarp_502() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        // `uri::Parts` carries a private field, so a struct literal cannot be
        // used; the public builder path fills the authority only.
        let mut parts = http::uri::Parts::default();
        parts.authority = Some("upstream.test:443".parse().unwrap());
        let uri = http::Uri::from_parts(parts).unwrap();
        let request = http::Request::builder()
            .method("CONNECT")
            .uri(uri)
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 502);
    }

    /// An unsolicited 101 from the destination cannot be an h2 upgrade:
    /// YARP's `Sec-WebSocket-Accept` check fails and the client receives the
    /// `ResponseHeaders` 502 text.
    #[tokio::test]
    async fn an_h2_client_gets_yarp_502_for_an_unsolicited_upgrade() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 502);
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(
            data.as_slice(),
            b"ResponseHeaders:The Sec-WebSocket-Accept header does not match the expected value."
                as &[u8]
        );
    }

    /// The origin's trailer section reaches an h2 client as trailing HEADERS:
    /// `TransformResponseTrailersAsync` copies `proxyResponse.TrailingHeaders`
    /// into Kestrel's only writable response-trailer feature (`Http2Stream`).
    #[tokio::test]
    async fn an_h2_client_receives_the_origin_trailers() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\nX-Trailer: yes\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(data.as_slice(), b"Wiki");
        let trailers = body.trailers().await.unwrap().unwrap();
        assert_eq!(trailers.get("x-trailer").unwrap(), "yes");
    }

    /// RFC 8441 WebSocket: the extended CONNECT is proxied as an HTTP/1.1
    /// upgrade with a key the proxy generates, the CONNECT is answered 200
    /// without a content-length, and bytes flow both ways afterwards.
    #[tokio::test]
    async fn an_h2_websocket_is_proxied_as_an_h1_upgrade() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                if tls.read(&mut byte).await.unwrap_or(0) == 0 {
                    return;
                }
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).to_string();
            assert!(text.starts_with("GET /ws HTTP/1.1\r\n"), "{text}");
            let key = text
                .lines()
                .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap()
                .trim()
                .to_string();
            let accept = sec_websocket_accept(&key);
            tls.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut buf = [0u8; 16];
            let n = tls.read(&mut buf).await.unwrap();
            tls.write_all(&buf[..n]).await.unwrap();
            tls.flush().await.unwrap();
            // Stay open until the client half closes.
            let _ = tls.read(&mut buf).await;
        });
        let root = crate::cert::test_root();
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("CONNECT")
            .uri("https://upstream.test/ws")
            .extension(h2::ext::Protocol::from_static("websocket"))
            .body(())
            .unwrap();
        let (response, mut body) = send.send_request(request, false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().get("content-length").is_none());
        // The origin's other 101 headers ride the CONNECT's 200; only the
        // Accept value the proxy validated is removed.
        assert_eq!(
            response.headers().get("sec-websocket-protocol").unwrap(),
            "chat"
        );
        assert!(response.headers().get("sec-websocket-accept").is_none());
        let mut recv = response.into_body();
        body.send_data(bytes::Bytes::from_static(b"ping"), false)
            .unwrap();
        let chunk = recv.data().await.unwrap().unwrap();
        assert_eq!(chunk.as_ref(), b"ping");
        let _ = recv.flow_control().release_capacity(chunk.len());
        let _ = body.send_data(bytes::Bytes::new(), true);
        let _ = upstream.await;
    }

    /// The origin declined the WebSocket upgrade: YARP relays the ordinary
    /// response through the same header copy, so a 404 keeps its length and
    /// body on the CONNECT stream, while a 1xx/204 nonzero length answers
    /// Kestrel's completion-time empty 500.
    #[tokio::test]
    async fn an_h2_websocket_declined_upgrade_is_relayed_like_kestrel() {
        for (raw, expect_status, expect_length, expect_body) in [
            (
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                    as &'static [u8],
                404u16,
                Some("5"),
                b"hello" as &'static [u8],
            ),
            (
                b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n" as &[u8],
                500,
                Some("0"),
                b"" as &[u8],
            ),
            // The header copy itself fails first for a malformed value.
            (
                b"HTTP/1.1 404 Not Found\r\nContent-Length: abc\r\nConnection: close\r\n\r\n" as &[u8],
                502,
                None,
                b"ResponseHeaders:Invalid Content-Length: \"abc\". Value must be a positive integral number.",
            ),
        ] {
            let root = crate::cert::test_root();
            let (up_addr, _seen) = test_tls_upstream_raw(raw).await;
            let agent = test_agent(Some(up_addr)).await;
            let (rt, _log_rx) =
                test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
            let addr = test_mitm_listener(rt, up_addr.port()).await;
            let (mut send, _driver) = test_h2_client(&root, addr).await;
            let request = http::Request::builder()
                .method("CONNECT")
                .uri("https://upstream.test/ws")
                .extension(h2::ext::Protocol::from_static("websocket"))
                .body(())
                .unwrap();
            let (response, mut body_send) = send.send_request(request, false).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), expect_status);
            match expect_length {
                Some(length) => assert_eq!(
                    response.headers().get("content-length").unwrap(),
                    length
                ),
                None => assert!(response.headers().get("content-length").is_none()),
            }
            let mut recv = response.into_body();
            let mut received = Vec::new();
            while let Some(chunk) = recv.data().await {
                let chunk = chunk.unwrap();
                let _ = recv.flow_control().release_capacity(chunk.len());
                received.extend_from_slice(&chunk);
            }
            assert_eq!(received.as_slice(), expect_body);
            let _ = body_send.send_data(bytes::Bytes::new(), true);
        }
    }

    /// Kestrel treats an empty `:protocol` as absent (`StringValues.
    /// IsNullOrEmpty`), so a CONNECT that also carries `:scheme`/`:path` is a
    /// plain CONNECT with forbidden pseudo headers: stream error.
    #[tokio::test]
    async fn an_empty_h2_protocol_is_a_plain_connect() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("CONNECT")
            .uri("https://upstream.test/ws")
            .extension(h2::ext::Protocol::from_static(""))
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, false).unwrap();
        assert!(
            response.await.is_err(),
            "the stream must be reset with the protocol error"
        );
    }

    /// `Expect: 100-continue` is answered before the body is waited for, the
    /// expectation is forwarded (YARP copies it), and the body that follows
    /// still reaches the upstream after the origin's 1 s interim window.
    #[tokio::test]
    async fn expect_continue_is_answered_before_the_decrypted_body() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(5).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"POST /upload HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
        let interim = read_until(&mut tls, Some(b"\r\n\r\n")).await;
        assert_eq!(
            interim,
            b"HTTP/1.1 100 Continue\r\n\r\n",
            "{}",
            String::from_utf8_lossy(&interim)
        );
        tls.write_all(b"hello").await.unwrap();
        let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let (head, body) = seen.await.unwrap();
        // The expectation is forwarded - the origin decides whether the body
        // is wanted - and the client's interim reply is written when the leg
        // starts reading the body (after the origin's 100 or the 1 s window).
        assert!(
            head.to_lowercase().contains("expect: 100-continue"),
            "{head}"
        );
        assert_eq!(&body, b"hello");
    }
    /// A final response inside the expect window still receives the payload
    /// when `HttpConnection.ProcessResponse` would send it - here a 401 with a
    /// 5-byte request body, below the 1024-byte threshold - so the origin reads
    /// the content and the client sees the interim reply before the answer.
    #[tokio::test]
    async fn an_early_final_response_keeps_a_small_expect_body() {
        let root = crate::cert::test_root();
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            // Answer before reading the content, like an origin that checks
            // the request line and headers first.
            tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let mut body = [0u8; 5];
            let read =
                tokio::time::timeout(std::time::Duration::from_millis(500), tls.read(&mut body))
                    .await;
            (String::from_utf8_lossy(&head).to_string(), read)
        });
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"POST /upload HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello",
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, None).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("HTTP/1.1 100 Continue\r\n"), "{text}");
        assert!(text.contains("HTTP/1.1 401 Unauthorized\r\n"), "{text}");
        assert!(!text.contains("Connection: close"), "{text}");
        let (head, body_read) = seen.await.unwrap();
        assert!(
            head.to_lowercase().contains("expect: 100-continue"),
            "{head}"
        );
        assert!(
            matches!(body_read, Ok(Ok(5))),
            "the small body must be sent: {body_read:?}"
        );
    }

    /// An unknown-size body is cancelled when the early final response is an
    /// error: nothing is sent, the client sees the answer, and the connection
    /// closes because the request body was never consumed.
    #[tokio::test]
    async fn an_early_final_error_cancels_an_unknown_length_expect_body() {
        let root = crate::cert::test_root();
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let mut body = [0u8; 5];
            let read =
                tokio::time::timeout(std::time::Duration::from_millis(500), tls.read(&mut body))
                    .await;
            (String::from_utf8_lossy(&head).to_string(), read)
        });
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        let request = "POST /upload HTTP/1.1\r\nHost: upstream.test\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        tls.write_all(request.as_bytes()).await.unwrap();
        let answer = read_until(&mut tls, None).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("HTTP/1.1 403 Forbidden\r\n"), "{text}");
        assert!(!text.contains("100 Continue"), "{text}");
        assert!(text.contains("Connection: close"), "{text}");
        let (head, body_read) = seen.await.unwrap();
        assert!(
            head.to_lowercase().contains("expect: 100-continue"),
            "{head}"
        );
        let got_body = matches!(body_read, Ok(Ok(n)) if n > 0);
        assert!(!got_body, "the body must stay unsent");
    }
    /// A `101 Switching Protocols` is relayed with `Connection: Upgrade` (the
    /// handshake the original's YARP forwarder preserves), and from then on the two
    /// connections are one pipe: the client's bytes reach the upstream and its
    /// answer comes back untouched.
    #[tokio::test]
    async fn an_upgraded_decrypted_connection_becomes_a_pipe() {
        let root = crate::cert::test_root();
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
            let mut ping = [0u8; 4];
            tls.read_exact(&mut ping).await.unwrap();
            tls.write_all(&ping).await.unwrap();
            String::from_utf8_lossy(&head).to_string()
        });

        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"GET /socket HTTP/1.1\r\nHost: upstream.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();
        let head = read_until(&mut tls, Some(b"\r\n\r\n")).await;
        let head = String::from_utf8_lossy(&head).to_string();
        assert!(
            head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{head}"
        );
        let lower = head.to_lowercase();
        assert!(lower.contains("connection: upgrade\r\n"), "{head}");
        assert!(lower.contains("upgrade: websocket\r\n"), "{head}");

        tls.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        tls.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");

        let upstream_head = seen.await.unwrap();
        assert!(
            upstream_head.starts_with("GET /socket HTTP/1.1\r\n"),
            "{upstream_head}"
        );
        assert!(
            upstream_head
                .to_lowercase()
                .contains("upgrade: websocket\r\n"),
            "{upstream_head}"
        );
    }
    /// An upstream that reads a chunked request body verbatim - up to the
    /// terminating chunk - and reports what it saw.
    async fn test_tls_upstream_chunked() -> (SocketAddr, tokio::task::JoinHandle<(String, Vec<u8>)>)
    {
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let mut body = Vec::new();
            let mut buf = [0u8; 4096];
            while body.len() < 4096 {
                let n = tls.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
                if body.ends_with(b"0\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            (String::from_utf8_lossy(&head).to_string(), body)
        });
        (addr, task)
    }

    /// A chunked request is forwarded chunked: the framing is relayed as it
    /// arrives instead of being de-chunked and re-framed with a Content-Length,
    /// which is what the pump made possible and what YARP does.
    #[tokio::test]
    async fn a_chunked_request_is_forwarded_chunked() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream_chunked().await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"POST /upload HTTP/1.1\r\nHost: upstream.test\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nhello\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let (head, body) = seen.await.unwrap();
        let lower = head.to_lowercase();
        assert!(lower.contains("transfer-encoding: chunked\r\n"), "{head}");
        assert!(!lower.contains("content-length"), "{head}");
        assert_eq!(body, b"5\r\nhello\r\n0\r\n\r\n");
    }
    /// A loopback SOCKS5 agent: no authentication, the target passed as a name
    /// (ATYP 3), then a plain relay. It reports the name and port it was asked
    /// for.
    async fn test_socks5_agent(
        target: SocketAddr,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<(String, u16)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00], "no-auth offer");
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..3], &[0x05, 0x01, 0x00], "CONNECT request");
            assert_eq!(head[3], 0x03, "the target must be passed as a name");
            let mut len = [0u8; 1];
            sock.read_exact(&mut len).await.unwrap();
            let mut host = vec![0u8; len[0] as usize];
            sock.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = seen_tx.send((
                String::from_utf8_lossy(&host).to_string(),
                u16::from_be_bytes(port),
            ));
            let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
        });
        (addr, seen_rx)
    }

    /// A loopback SOCKS4a agent: the target is a name behind the `0.0.0.1`
    /// marker, no user id.
    async fn test_socks4a_agent(
        target: SocketAddr,
    ) -> (SocketAddr, tokio::sync::oneshot::Receiver<(String, u16)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 8];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..2], &[0x04, 0x01], "SOCKS4 CONNECT");
            // 0.0.0.1 is the SOCKS4a marker followed by a name; any other
            // address is the plain SOCKS4 form the original sends.
            let host_is_ip = head[4..] != [0, 0, 0, 1];
            let mut user = Vec::new();
            loop {
                let mut b = [0u8; 1];
                sock.read_exact(&mut b).await.unwrap();
                if b[0] == 0 {
                    break;
                }
                user.push(b[0]);
            }
            assert!(user.is_empty(), "no user id is configured");
            let host = if host_is_ip {
                format!("{}.{}.{}.{}", head[4], head[5], head[6], head[7])
            } else {
                let mut host = Vec::new();
                loop {
                    let mut b = [0u8; 1];
                    sock.read_exact(&mut b).await.unwrap();
                    if b[0] == 0 {
                        break;
                    }
                    host.push(b[0]);
                }
                String::from_utf8_lossy(&host).to_string()
            };
            sock.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let _ = seen_tx.send((host, u16::from_be_bytes([head[2], head[3]])));
            let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
        });
        (addr, seen_rx)
    }

    /// Both SOCKS variants carry a decrypted request end to end, and hand the
    /// target over as a name: B never resolves it for the agent.
    #[tokio::test]
    async fn a_socks_agent_carries_the_decrypted_leg() {
        for socks5 in [true, false] {
            let root = crate::cert::test_root();
            let (up_addr, seen_upstream) = test_tls_upstream(0).await;
            let (agent, seen_agent, proxy_type) = if socks5 {
                let (addr, seen) = test_socks5_agent(up_addr).await;
                (addr, seen, crate::model::ExternalProxyType::Socks5)
            } else {
                let (addr, seen) = test_socks4a_agent(up_addr).await;
                (addr, seen, crate::model::ExternalProxyType::Socks4)
            };
            let (rt, _log_rx) = test_mitm_runtime(agent, proxy_type, &root);
            // SOCKS4 needs an address: the original resolves the manifest
            // `IPAddress` first (`GetIPEndPointsAsync`), and this entry supplies
            // one so the test does not depend on real name resolution.
            let entry: crate::model::AccelerateProject = serde_json::from_str(
                r#"{"id":"p","name":"p","match_domain_names":"upstream.test",
                     "ip_address":["127.0.0.1"],"three_state_enable":true}"#,
            )
            .unwrap();
            *rt.manifest.write().unwrap() = crate::manifest::test_tree(vec![entry]);
            let addr = test_mitm_listener(rt, up_addr.port()).await;
            let connector = test_client(&root);

            let mut tls = connect_test_client(&connector, addr).await;
            tls.write_all(
                format!(
                    "GET /hello HTTP/1.1\r\nHost: upstream.test:{}\r\n\r\n",
                    up_addr.port()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
            assert!(
                String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
                "socks5={socks5}: {}",
                String::from_utf8_lossy(&answer)
            );
            let (host, port) = seen_agent.await.unwrap();
            // HTTP/SOCKS5 carry the URI host; SOCKS4 carries the first resolved
            // address, exactly like `ConnectThroughProxyAsync`.
            let expected_host = if socks5 { "upstream.test" } else { "127.0.0.1" };
            assert_eq!(host, expected_host, "socks5={socks5}");
            assert_eq!(port, up_addr.port(), "socks5={socks5}");
            let (head, _body) = seen_upstream.await.unwrap();
            assert!(
                head.starts_with("GET /hello HTTP/1.1\r\n"),
                "socks5={socks5}: {head}"
            );
        }
    }

    /// An absolute-form target inside the tunnel goes through `Uri` like the
    /// plain leg: the origin receives the rebuilt path (`%2F` decoded to a
    /// separator, the early `/` winning over `?`), never the absolute URI.
    #[tokio::test]
    async fn an_absolute_form_target_is_forwarded_as_its_uri_path() {
        let root = crate::cert::test_root();
        let (up_addr, seen) =
            test_tls_upstream_raw(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let connector = test_client(&root);
        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"GET https://upstream.test/hello%2Fx?q=1 HTTP/1.1\r\nHost: upstream.test\r\n\r\n",
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let head = seen.await.unwrap();
        assert!(head.starts_with("GET /hello/x?q=1 HTTP/1.1\r\n"), "{head}");
    }

    /// The guard covers an unmanifested, domain-form host and only then:
    /// accelerated hosts, a selected entry, `OnlyEnableProxyScript` and IP
    /// literals / dotless names are all excluded, exactly like
    /// `HttpReverseProxyMiddleware` L100-L111.
    #[test]
    fn the_pollution_guard_scope_matches_the_originals() {
        assert!(pollution_guard_needed(false, false, false, "example.com"));
        assert!(!pollution_guard_needed(true, false, false, "example.com"));
        assert!(!pollution_guard_needed(false, true, false, "example.com"));
        assert!(!pollution_guard_needed(false, false, true, "example.com"));
        assert!(!pollution_guard_needed(false, false, false, "127.0.0.1"));
        assert!(!pollution_guard_needed(false, false, false, "localhost"));
    }

    /// The cached/live resolution stages follow the original's enumeration:
    /// alias live before the requested host's cached answers, and the requested
    /// host's live query last. A live stage is skipped when its name's first
    /// attempt already queried the network (nothing was cached to exhaust).
    #[test]
    fn the_resolution_stages_follow_the_original_enumeration() {
        assert_eq!(
            resolution_stages("cdn.example.net", "www.example.com", true, true),
            vec![
                ("cdn.example.net", true),
                ("www.example.com", false),
                ("www.example.com", true),
            ]
        );
        // Neither first attempt was cache-served: only the host's cached
        // enumeration is still owed.
        assert_eq!(
            resolution_stages("cdn.example.net", "www.example.com", false, false),
            vec![("www.example.com", false)]
        );
        // A host without an alias owes its live stage only after a cache-served
        // first attempt.
        assert_eq!(
            resolution_stages("www.example.com", "www.example.com", false, false),
            Vec::<(&str, bool)>::new()
        );
        assert_eq!(
            resolution_stages("www.example.com", "www.example.com", false, true),
            vec![("www.example.com", true)]
        );
    }

    /// The refusal itself must be a well-formed HTTP/1.1 answer: CRLF line
    /// endings and a `Content-Length` that is a header of its own, not a
    /// continuation folded into the previous value.
    #[tokio::test]
    async fn the_pollution_guard_answer_is_a_well_formed_http_response() {
        let root = crate::cert::test_root();
        let (rt, _log_rx) = test_mitm_runtime(
            "127.0.0.1:9".parse().unwrap(),
            crate::model::ExternalProxyType::Http,
            &root,
        );
        // Drive the guard with a loopback DoH stub instead of the machine's
        // resolver: `localhost.` resolution differs between developer machines
        // and CI (it can answer a non-loopback address or hang), and then this
        // test either skips the guard or times out. The stub answers every name
        // with 127.0.0.1, the guard's exact shape, entirely offline.
        let doh = crate::dns::doh_wire_stub(std::net::Ipv4Addr::LOCALHOST).await;
        {
            let mut cfg = rt.config.write().unwrap();
            cfg.use_doh = true;
            cfg.custom_doh_address = doh;
        }
        let addr = test_mitm_listener(rt, 443).await;
        let connector = test_client(&root);
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        // `localhost.` carries a dot (so `IsDomain` is true); the DoH stub above
        // answers it with loopback. The agent is never dialled.
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost.").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost.\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, None).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(
            text.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "{text}"
        );
        // `HttpResponseWritingExtensions.WriteAsync` sets neither length nor
        // type: Kestrel frames the body with chunked coding, on a line of its
        // own.
        assert!(
            text.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "the framing must be a header of its own: {text}"
        );
        assert!(text.contains("\r\n\r\n"), "{text}");
        assert!(
            !text.contains("\n                 Content-Length"),
            "a folded header is invisible to clients: {text}"
        );
    }

    /// The real manifest's URL-shaped children (`https://host/path`) only win
    /// because the request URL carries the scheme. Drive that through the
    /// decrypting leg: the child's substitute SNI applies under its path and the
    /// upstream still sees the requested Host; the agent is asked for the URI
    /// host either way, as the original's `ConnectThroughProxyAsync` does.
    #[tokio::test]
    async fn a_url_shaped_child_answers_its_path_through_the_decrypted_leg() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let seen_upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let sni = tls.get_ref().1.server_name().map(str::to_string);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            (String::from_utf8_lossy(&head).to_string(), sni)
        });
        let (agent_addr, seen_agent) = test_socks5_agent(up_addr).await;
        let root = crate::cert::test_root();
        let (rt, _log_rx) =
            test_mitm_runtime(agent_addr, crate::model::ExternalProxyType::Socks5, &root);
        let parent: crate::model::AccelerateProject = serde_json::from_str(
            r#"{"id":"parent","name":"parent","match_domain_names":"shop.invalid",
                 "three_state_enable":true,"items":[
                   {"id":"child","name":"child",
                    "match_domain_names":"https://shop.invalid/app/*",
                    "forward_domain_names":"localhost",
                    "fake_server_name":"localhost",
                    "three_state_enable":true}]}"#,
        )
        .unwrap();
        *rt.manifest.write().unwrap() = crate::manifest::test_tree(vec![parent]);
        let addr = test_mitm_listener(rt, 443).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(b"GET /app/1 HTTP/1.1\r\nHost: shop.invalid\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, Some(b"\r\n\r\nok")).await;
        assert!(
            String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        let (dialled, port) = seen_agent.await.unwrap();
        assert_eq!(
            dialled, "shop.invalid",
            "the agent is asked for the URI host, as the original does"
        );
        assert_eq!(port, 443);
        let (head, sni) = seen_upstream.await.unwrap();
        assert_eq!(
            sni.as_deref(),
            Some("localhost"),
            "the child's substitute SNI applies under its path"
        );
        assert!(head.starts_with("GET /app/1 HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains("Host: shop.invalid\r\n"),
            "an alias dial keeps the requested Host: {head}"
        );
    }

    /// The multiplexed leg: an HTTP/2 client (ALPN "h2") through the MITM
    /// listener is parsed and forwarded upstream over this program's HTTP/1.1
    /// forwarding, and the response body comes back on the h2 stream.
    #[tokio::test]
    async fn an_h2_client_is_forwarded_to_the_upstream() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(0).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_ref()));

        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        // YARP copies the origin's Content-Length onto the downstream response.
        assert_eq!(
            response
                .headers()
                .get("content-length")
                .map(|v| v.to_str().unwrap()),
            Some("2")
        );
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(&data, b"ok");

        let (head, _body) = seen.await.unwrap();
        assert!(head.starts_with("GET /hello HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Host: upstream.test\r\n"), "{head}");
        assert!(head.contains("TE: trailers\r\n"), "{head}");
    }

    /// A zero `Content-Length` on an END_STREAM h2 request still reaches the
    /// origin: YARP's transformer turns the zero-length content header into an
    /// `EmptyHttpContent`, so the destination sees `Content-Length: 0` even
    /// though Kestrel's `CanHaveBody` is false.
    #[tokio::test]
    async fn an_h2_zero_length_end_stream_keeps_its_content_length() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(0).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/zero")
            .header("content-length", "0")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let (head, _body) = seen.await.unwrap();
        assert!(head.contains("Content-Length: 0\r\n"), "{head}");
    }

    /// Kestrel counts every decoded field, pseudo-headers included. Over
    /// `MaxRequestHeaderCount` (100) the stream itself is answered 431
    /// (`TryParseRequest`); the decoder's `MaxRequestHeaderCount * 2` ceiling
    /// (200) is a connection error (`TooManyHeaders` -> GOAWAY).
    #[tokio::test]
    async fn an_h2_stream_over_the_header_count_is_answered_431() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 443).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let mut builder = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/many");
        for i in 0..100 {
            builder = builder.header(format!("x-h{i}"), "1");
        }
        let (response, _) = send
            .send_request(builder.body(()).unwrap(), true)
            .expect("the stream is accepted");
        let response = response.await.expect("a 431 head, not a connection error");
        assert_eq!(
            response.status(),
            http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );
        assert_eq!(
            response
                .headers()
                .get("content-length")
                .map(|value| value.as_bytes()),
            Some(&b"0"[..])
        );
        let mut body = response.into_body();
        assert!(body.data().await.is_none(), "a rejection carries no body");
        // Over the decoder's 200-field ceiling the connection dies instead
        // (the GOAWAY can beat the request, in which case the send fails).
        let mut builder = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/many2");
        for i in 0..200 {
            builder = builder.header(format!("y-h{i}"), "1");
        }
        if let Ok((response, _)) = send.send_request(builder.body(()).unwrap(), true) {
            assert!(
                response.await.is_err(),
                "the connection must be closed at the 200-field ceiling"
            );
        }
    }

    /// `HttpTransformer.TransformResponseTrailersAsync` copies response trailers;
    /// an h2 client must receive them as a trailing HEADERS frame.
    #[tokio::test]
    async fn an_h2_client_receives_the_upstream_trailers() {
        let server_cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = tokio_rustls::TlsAcceptor::from(server_cfg)
                .accept(sock)
                .await
                .unwrap();
            let mut buf = [0u8; 1024];
            let _ = tls.read(&mut buf).await;
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-trailer\r\n\r\n2\r\nok\r\n0\r\nX-Trailer: yes\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let root = crate::cert::test_root();
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/hello")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(
            response.headers().get("trailer").map(|v| v.as_bytes()),
            Some(b"x-trailer".as_ref()),
            "the origin's Trailer header must be forwarded on h2: {:?}",
            response.headers()
        );
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(&data, b"ok");
        let trailers = body.trailers().await.unwrap().unwrap();
        assert_eq!(
            trailers.get("x-trailer").map(|v| v.as_bytes()),
            Some(b"yes".as_ref())
        );
        upstream.await.unwrap();
    }

    /// Kestrel answers `Expect: 100-continue` on h2 too; the proxy must not
    /// leave a client waiting for the informational HEADERS before its DATA.
    #[tokio::test]
    async fn an_h2_expect_client_gets_100_before_its_body() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(5).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri("https://upstream.test/upload")
            .header("expect", "100-continue")
            .header("content-length", "5")
            .body(())
            .unwrap();
        let (mut response_fut, mut body_send) = send.send_request(request, false).unwrap();
        let informational = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            std::future::poll_fn(|cx| response_fut.poll_informational(cx)),
        )
        .await
        .expect("no 100 Continue from the proxy");
        let informational = informational
            .expect("the stream ended before an informational response")
            .expect("informational response failed");
        assert_eq!(informational.status(), 100);
        body_send.reserve_capacity(5);
        body_send
            .send_data(bytes::Bytes::from_static(b"hello"), true)
            .unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(&data, b"ok");
        let (head, body) = seen.await.unwrap();
        assert!(
            head.to_ascii_lowercase().contains("expect: 100-continue"),
            "{head}"
        );
        assert_eq!(&body, b"hello");
    }

    /// An unreachable origin never sees the body read, so the interim 100 is
    /// never produced: the client goes straight to the final forwarder answer.
    #[tokio::test]
    async fn an_h2_expect_request_gets_no_100_when_the_origin_is_unreachable() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 9).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("POST")
            .uri("https://127.0.0.1:9/upload")
            .header("expect", "100-continue")
            .header("content-length", "5")
            .body(())
            .unwrap();
        let (mut response_fut, _body_send) = send.send_request(request, false).unwrap();
        let informational = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            std::future::poll_fn(|cx| response_fut.poll_informational(cx)),
        )
        .await
        .expect("the response never arrived");
        assert!(
            informational.is_none(),
            "an unreachable origin must not produce a 100"
        );
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 502);
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert!(!data.is_empty());
    }

    /// A `Content-Length: 0` does not make an h2 request bodyless: Kestrel's
    /// `CanHaveBody` is `!body.IsEmpty`, i.e. the END_STREAM has not arrived,
    /// so YARP still reads the body and the continue is produced.
    #[tokio::test]
    async fn an_h2_zero_length_expect_still_gets_100() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream(0).await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri("https://upstream.test/upload")
            .header("expect", "100-continue")
            .header("content-length", "0")
            .body(())
            .unwrap();
        let (mut response_fut, _body_send) = send.send_request(request, false).unwrap();
        let informational = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            std::future::poll_fn(|cx| response_fut.poll_informational(cx)),
        )
        .await
        .expect("no 100 Continue for a zero length body");
        let informational = informational
            .expect("the stream ended before an informational response")
            .expect("informational response failed");
        assert_eq!(informational.status(), 100);
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        let (head, body) = seen.await.unwrap();
        assert!(
            head.to_ascii_lowercase().contains("content-length: 0"),
            "{head}"
        );
        assert!(body.is_empty());
    }

    /// Kestrel's `ProduceStart` re-adds `Content-Length: 0` to a 205 response
    /// that carries none (the transform drops the origin's zero), and the rule
    /// lives in the shared `HttpProtocol`, so the h2 client sees it too.
    #[tokio::test]
    async fn an_h2_205_response_carries_a_zero_content_length() {
        let root = crate::cert::test_root();
        let (up_addr, seen) =
            test_tls_upstream_raw(b"HTTP/1.1 205 Reset Content\r\nConnection: close\r\n\r\n").await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/status")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 205);
        assert_eq!(
            response
                .headers()
                .get("content-length")
                .map(|value| value.as_bytes()),
            Some(b"0".as_ref())
        );
        let mut body = response.into_body();
        assert!(body.data().await.is_none());
        let head = seen.await.unwrap();
        assert!(head.to_ascii_lowercase().contains("get /status"), "{head}");
    }

    /// The auto-length is skipped for HEAD (Kestrel's `CanAutoSet...` requires
    /// a non-HEAD method), so a HEAD 205 keeps no length at all on h2 either.
    #[tokio::test]
    async fn an_h2_head_205_response_has_no_content_length() {
        let root = crate::cert::test_root();
        let (up_addr, seen) =
            test_tls_upstream_raw(b"HTTP/1.1 205 Reset Content\r\nConnection: close\r\n\r\n").await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("HEAD")
            .uri("https://upstream.test/status")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 205);
        assert!(response.headers().get("content-length").is_none());
        let mut body = response.into_body();
        assert!(body.data().await.is_none());
        let head = seen.await.unwrap();
        assert!(head.to_ascii_lowercase().contains("head /status"), "{head}");
    }

    /// YARP refuses CONNECT (`RequestUtilities.GetHttpMethod` throws), so the
    /// forwarder reports `RequestCreation` and the middleware writes the text.
    /// The decrypted leg is the only place a CONNECT can reach the forwarder
    /// (the plain h1 CONNECT is the tunnel); an IP literal skips the DNS
    /// pollution guard that runs before the forwarder in the original, so the
    /// refusal is what the client sees.
    #[tokio::test]
    async fn a_decrypted_connect_is_refused_like_yarp() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 9).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, Some(b"0\r\n\r\n")).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.contains("RequestCreation:Unsupported request method 'CONNECT'."),
            "{text}"
        );
        assert!(
            text.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{text}"
        );
        // `HttpMethods.IsConnect` is case-insensitive, so a custom-spelled
        // method throws too (the message keeps the client's spelling); an
        // origin-form target keeps the request line legal for Kestrel, and the
        // connection stays usable after the refused request.
        tls.write_all(b"connect /x HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, Some(b"0\r\n\r\n")).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.contains("RequestCreation:Unsupported request method 'connect'."),
            "{text}"
        );
    }

    /// A CONNECT that asked to close gets the 502 with `Connection: close` and
    /// the connection ends (the guard's close branch).
    #[tokio::test]
    async fn a_decrypted_connect_honours_the_client_close() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 9).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, None).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
        assert!(
            text.contains("RequestCreation:Unsupported request method 'CONNECT'."),
            "{text}"
        );
    }

    /// A chunked CONNECT body that YARP never reads is drained after the 502,
    /// so the connection can parse the next request (Kestrel drains unread
    /// request bodies too).
    #[tokio::test]
    async fn a_decrypted_connect_body_is_drained_before_the_next_request() {
        let root = crate::cert::test_root();
        let agent = test_agent(None).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, 9).await;
        let connector = test_client(&root);

        let mut tls = connect_test_client(&connector, addr).await;
        tls.write_all(
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        let answer = read_until(&mut tls, Some(b"0\r\n\r\n")).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        tls.write_all(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
            .await
            .unwrap();
        let answer = read_until(&mut tls, Some(b"0\r\n\r\n")).await;
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.contains("RequestCreation:Unsupported request method 'CONNECT'."),
            "{text}"
        );
    }

    /// A transfer-coded, close-delimited origin body reaches an h2 client
    /// through the internal h1 pipe re-framed as chunks, with no length header.
    #[tokio::test]
    async fn an_h2_client_gets_a_close_delimited_transfer_coded_body() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/data")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().get("content-length").is_none());
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert_eq!(&data, b"hello");
        let head = seen.await.unwrap();
        assert!(head.to_ascii_lowercase().contains("get /data"), "{head}");
    }

    /// A 304 is bodyless but keeps the origin's `Content-Length` (YARP leaves
    /// the resource length alone), so the h2 client sees the header and no data.
    #[tokio::test]
    async fn an_h2_304_keeps_the_content_length() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream_raw(
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/data")
            .header("if-none-match", "\"etag\"")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 304);
        assert_eq!(
            response
                .headers()
                .get("content-length")
                .map(|value| value.as_bytes()),
            Some(b"5".as_ref())
        );
        let mut body = response.into_body();
        assert!(body.data().await.is_none());
        let head = seen.await.unwrap();
        assert!(head.to_ascii_lowercase().contains("get /data"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("if-none-match: \"etag\""),
            "{head}"
        );
    }

    /// A HEAD response is bodyless by method, not by status: the origin's
    /// advertised length is kept and no DATA follows.
    #[tokio::test]
    async fn an_h2_head_keeps_the_advertised_length() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("HEAD")
            .uri("https://upstream.test/data")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("content-length")
                .map(|value| value.as_bytes()),
            Some(b"5".as_ref())
        );
        let mut body = response.into_body();
        assert!(body.data().await.is_none());
        let head = seen.await.unwrap();
        assert!(head.to_ascii_lowercase().contains("head /data"), "{head}");
    }

    /// A 204 is bodyless and its zero length is dropped by the transformer, so
    /// the h2 client sees neither a length nor data.
    #[tokio::test]
    async fn an_h2_204_drops_a_zero_content_length() {
        let root = crate::cert::test_root();
        let (up_addr, seen) = test_tls_upstream_raw(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/data")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 204);
        assert!(response.headers().get("content-length").is_none());
        let mut body = response.into_body();
        assert!(body.data().await.is_none());
        let head = seen.await.unwrap();
        assert!(head.to_ascii_lowercase().contains("get /data"), "{head}");
    }

    /// The destination header copy fails for a malformed `Content-Length`
    /// before any response byte reaches the h2 client: YARP's
    /// `ForwarderError.ResponseHeaders` 502 with the header-setter text.
    #[tokio::test]
    async fn an_h2_client_gets_the_responseheaders_502_for_an_invalid_length() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\nConnection: close\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/x")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 502);
        assert!(response.headers().get("content-length").is_none());
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            String::from_utf8_lossy(&received),
            "ResponseHeaders:Invalid Content-Length: \"abc\". Value must be a positive integral number."
        );
    }

    /// A truncated origin body reaches the decrypted h1 client only as far as
    /// the bytes that arrived: the response has started, so `ResetOrAbort`
    /// aborts it and no error text follows, exactly like the plain leg.
    #[tokio::test]
    async fn a_truncated_upstream_is_aborted_over_the_h1_tunnel() {
        use tokio::io::AsyncWriteExt as _;
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
            .unwrap();
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                tcp,
            )
            .await
            .unwrap();
        tls.write_all(b"GET /x HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        // The abort closes the TLS transport without a close_notify, so the
        // client keeps every byte read before the error.
        let mut answer = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => answer.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&answer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("5\r\nhello\r\n"), "{text}");
        assert!(!text.contains("ResponseBody"), "{text}");
    }

    /// Kestrel's h2 `ValidateHeaderContent`: a `connection` header or a `te`
    /// value other than the exact bytes `trailers` is a connection error
    /// (GOAWAY), not a stream reset; `te: trailers` stays allowed.
    ///
    /// The `h2` client crate refuses to emit such a request itself
    /// (`User(MalformedHeaders)`), so driving the server half needs a
    /// raw-frame client; the allowed value is covered below.
    #[tokio::test]
    #[ignore = "the h2 client rejects connection-specific request headers before sending"]
    async fn connection_specific_h2_request_headers_close_the_connection() {
        for (name, value) in [("connection", "keep-alive"), ("te", "gzip")] {
            let root = crate::cert::test_root();
            let agent = test_agent(None).await;
            let (rt, _log_rx) =
                test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
            let addr = test_mitm_listener(rt, 443).await;
            let (mut send, _driver) = test_h2_client(&root, addr).await;
            let request = http::Request::builder()
                .method("GET")
                .uri("https://upstream.test/x")
                .header(name, value)
                .body(())
                .unwrap();
            let (response, _) = send.send_request(request, true).unwrap();
            assert!(
                response.await.is_err(),
                "the connection must close for {name}: {value}"
            );
        }
    }

    /// `te: trailers` is the one allowed connection-specific value and keeps
    /// the request going.
    #[tokio::test]
    async fn te_trailers_is_allowed_on_h2() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/x")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, _) = send.send_request(request, true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received.as_slice(), b"ok");
    }

    /// A truncated origin body after the first DATA byte is a started response:
    /// `ResetOrAbort` resets the h2 stream, so the client keeps the bytes that
    /// arrived and gets no error text.
    #[tokio::test]
    async fn an_h2_truncated_body_resets_after_the_delivered_bytes() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/x")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = match response_fut.await {
            Ok(response) => response,
            Err(err) => {
                // The reset can reach the client driver before the response
                // future is polled, which the crate reports as a stream reset.
                // That is still the started-abort outcome: an unstarted failure
                // would have been answered with a 502 head instead.
                let text = format!("{err:?}");
                assert!(text.contains("Reset"), "{text}");
                return;
            }
        };
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut received = Vec::new();
        let mut reset = false;
        while let Some(chunk) = body.data().await {
            match chunk {
                Ok(chunk) => {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    received.extend_from_slice(&chunk);
                }
                Err(_) => {
                    reset = true;
                    break;
                }
            }
        }
        assert_eq!(received.as_slice(), b"hello");
        assert!(reset, "the started stream is reset, not ended cleanly");
    }

    /// A failure before the first body byte leaves the h2 response unstarted:
    /// YARP clears it and answers 502 with the `ResponseBodyDestination` text.
    /// For h2 that 502 travels through the same duplex as the h1 answer, so the
    /// handler parses and relays it like a normal origin response.
    #[tokio::test]
    async fn an_h2_body_failure_before_the_first_byte_answers_502() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) = test_tls_upstream_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
        )
        .await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/x")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 502);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(
            String::from_utf8_lossy(&received),
            "ResponseBodyDestination:The response ended prematurely, with at least 5 additional bytes expected."
        );
    }

    /// A close-delimited origin body reaches an h2 client as raw DATA: DATA
    /// frames are self-delimiting, so the h1 re-chunking that an HTTP/1.1
    /// client receives must not be applied here.
    #[tokio::test]
    async fn a_close_delimited_origin_reaches_h2_as_raw_data() {
        let root = crate::cert::test_root();
        let (up_addr, _seen) =
            test_tls_upstream_raw(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello").await;
        let agent = test_agent(Some(up_addr)).await;
        let (rt, _log_rx) = test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
        let addr = test_mitm_listener(rt, up_addr.port()).await;
        let (mut send, _driver) = test_h2_client(&root, addr).await;
        let request = http::Request::builder()
            .method("GET")
            .uri("https://upstream.test/x")
            .body(())
            .unwrap();
        let (response_fut, _body_send) = send.send_request(request, true).unwrap();
        let response = response_fut.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received.as_slice(), b"hello");
    }

    /// The destination header copy rejects Kestrel's non-body lengths before
    /// the h2 stream sees them: a nonzero `Content-Length` on 1xx/204 and on
    /// 205 is a completion-time validation, so Kestrel's own empty 500
    /// (`Content-Length: 0` + `Date`, no text) answers for HEAD and non-HEAD
    /// alike.
    #[tokio::test]
    async fn an_h2_non_body_content_length_is_rejected_like_kestrel() {
        for (status_line, method, expect_status, expect_body) in [
            (
                "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
                "GET",
                500u16,
                None::<&str>,
            ),
            (
                "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
                "HEAD",
                500,
                None,
            ),
            (
                "HTTP/1.1 205 Reset Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
                "GET",
                500,
                None,
            ),
            (
                "HTTP/1.1 205 Reset Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
                "HEAD",
                500,
                None,
            ),
        ] {
            let root = crate::cert::test_root();
            let (up_addr, _seen) = test_tls_upstream_raw(status_line.as_bytes()).await;
            let agent = test_agent(Some(up_addr)).await;
            let (rt, _log_rx) =
                test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
            let addr = test_mitm_listener(rt, up_addr.port()).await;

            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(root.der.clone()))
                .unwrap();
            let mut cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from("upstream.test").unwrap(),
                    tcp,
                )
                .await
                .unwrap();
            let (mut send, conn) = h2::client::handshake(tls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let request = http::Request::builder()
                .method(method)
                .uri("https://upstream.test/status")
                .body(())
                .unwrap();
            let (response_fut, _body_send) = send.send_request(request, true).unwrap();
            let response = response_fut.await.unwrap();
            assert_eq!(response.status(), expect_status, "{method} {status_line:?}");
            let mut body = response.into_body();
            let mut received = Vec::new();
            while let Some(chunk) = body.data().await {
                received.extend_from_slice(&chunk.unwrap());
            }
            match expect_body {
                Some(text) => assert_eq!(String::from_utf8_lossy(&received), text),
                None => assert!(received.is_empty(), "{method} {status_line:?}"),
            }
        }
    }

    /// `finish_response` blames a body stall on the side the copy waited for
    /// (408/504) and drops the pre-set PNA header, while request-level failures
    /// keep it.
    #[tokio::test]
    async fn finish_response_blames_a_body_stall_and_clears_pna() {
        for (failure, status, error_name, bodyless, pna_expected) in [
            (
                UpstreamFailure::BodyClientTimedOut,
                408u16,
                "RequestBodyClient",
                false,
                false,
            ),
            (
                UpstreamFailure::BodyUpstreamTimedOut,
                504,
                "RequestBodyDestination",
                false,
                false,
            ),
            (
                UpstreamFailure::TimedOut,
                504,
                "RequestTimedOut",
                true,
                true,
            ),
            (UpstreamFailure::Connect, 502, "Request", true, true),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let root = crate::cert::test_root();
            let agent = test_agent(None).await;
            let (rt, _log_rx) =
                test_mitm_runtime(agent, crate::model::ExternalProxyType::Http, &root);
            let pool = UpstreamPool {
                inner: Arc::new(Mutex::new(PoolState {
                    connections: Vec::new(),
                    generation: Default::default(),
                })),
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
            finish_response(
                &mut server,
                &req,
                "example.com",
                "example.com",
                443,
                &rt,
                &pool,
                std::time::Instant::now(),
                Err(failure),
                false,
                false,
                bodyless,
                false,
                false,
            )
            .await;
            drop(server);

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
            let text = String::from_utf8_lossy(&answer).to_string();
            assert!(text.starts_with(&format!("HTTP/1.1 {status} ")), "{text}");
            assert!(text.contains(&format!("{error_name}:")), "{text}");
            assert_eq!(
                text.to_ascii_lowercase()
                    .contains("access-control-allow-private-network"),
                pna_expected,
                "{text}"
            );
        }
    }
}

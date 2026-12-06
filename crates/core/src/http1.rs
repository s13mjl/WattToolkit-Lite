//! Minimal HTTP/1.1 request parsing and request/response forwarding.
//!
//! Used by the MITM reverse proxy (Hosts mode) to decrypt client requests,
//! forward them to the real upstream, and stream responses back.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    /// Origin-form path (may include query) as sent by the client.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn host(&self) -> Option<String> {
        self.header("Host").map(|h| {
            // `[::1]:443` is an IPv6 literal, not a host named `[`
            if let Some(rest) = h.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    return rest[..end].to_string();
                }
            }
            h.split(':').next().unwrap_or(h).to_string()
        })
    }

    pub fn host_port(&self) -> Option<(String, u16)> {
        self.header("Host").map(|h| {
            if let Some(rest) = h.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    let host = rest[..end].to_string();
                    let port = rest[end + 1..]
                        .strip_prefix(':')
                        .and_then(|p| p.trim().parse().ok())
                        .unwrap_or(443);
                    return (host, port);
                }
            }
            match h.rsplit_once(':') {
                Some((host, port)) => {
                    let p: u16 = port.trim().parse().unwrap_or(443);
                    (host.to_string(), p)
                }
                None => (h.to_string(), 443),
            }
        })
    }

    /// The port the Host header **spells out**, for the manifest's display-URL
    /// subject.
    ///
    /// `GetDisplayUrl` concatenates `Request.Host.Value` verbatim, and
    /// `HostString.FromUriComponent` keeps the written port - including one that
    /// equals the scheme's default (`Host: github.com:443` displays as
    /// `github.com:443`). A missing, empty or non-numeric port is dropped by the
    /// parser, so it contributes nothing.
    pub fn host_port_hint(&self) -> Option<u16> {
        let h = self.header("Host")?;
        if let Some(rest) = h.strip_prefix('[') {
            let end = rest.find(']')?;
            return rest[end + 1..]
                .strip_prefix(':')
                .filter(|p| !p.is_empty())
                .and_then(|p| p.trim().parse().ok());
        }
        let (_, port) = h.rsplit_once(':')?;
        if port.is_empty() {
            return None;
        }
        port.trim().parse().ok()
    }
}

/// Whether the connection must end after this request's response. The client
/// asked for it when it sent `Connection: close` (HTTP/1.1, which otherwise
/// defaults to keep-alive) or omitted `Connection: keep-alive` (HTTP/1.0, which
/// otherwise ends). Kestrel also ends the connection for a request that carries
/// both `Transfer-Encoding` and `Content-Length`: its TE+CL defence strips the
/// length into `X-Content-Length` and disables keep-alive before the app runs
/// (`MessageBody.For`, the `AllowKeepAliveAfterCLTE` switch is off upstream).
/// The non-standard `Proxy-Connection` used by old proxies is not consulted.
pub(crate) fn request_forces_close(req: &HttpRequest, http10: bool) -> bool {
    let has = |name: &str| {
        req.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    if has("Transfer-Encoding") && has("Content-Length") {
        return true;
    }
    let tokens = || {
        req.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Connection"))
            .flat_map(|(_, v)| v.split(','))
            .map(|token| token.trim().to_ascii_lowercase())
    };
    // `MessageBody.For`: keep-alive is `(http/1.1 or the token) and not the
    // close token`, so `close` wins even beside `keep-alive` on 1.0.
    tokens().any(|token| token == "close")
        || (http10 && !tokens().any(|token| token == "keep-alive"))
}

/// RFC 7230 `tchar`, the only bytes Kestrel accepts in a method or header name.
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// How the request body is framed: reported by `read_request_head`, consumed by
/// `pump_request_body`, advertised by `write_request_head`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body at all.
    None,
    /// Exactly this many bytes follow.
    Length(u64),
    /// `Transfer-Encoding: chunked` follows, forwarded as framed.
    Chunked,
}

/// Read the request head and report how its body is framed, **without reading the
/// body**. The original streams a request body straight to the upstream (YARP
/// copies it through); holding it in memory costs this program the whole body
/// size, which one `git push` over HTTPS can make very large.
///
/// The stream must be readable *and* writable because of `Expect:
/// 100-continue`: a client that sends it waits for an interim response before
/// transmitting the body (`git push` over HTTPS does this for large packs), so
/// reading the body first would deadlock.
///
/// The head is bounded exactly as Kestrel bounds it (`KestrelServerLimits`,
/// ASP.NET Core 8): request line 8 KiB, header section 32 KiB, 100 headers, and
/// 30 s for the whole head. A request that breaks one of those is answered with
/// the status Kestrel answers (`KestrelBadHttpRequestException`: 414, 431, 431,
/// 408) before the connection closes - an invented 64 KiB cap answered nothing,
/// which left the client with a connection error instead of the status.
pub async fn read_request_head<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<(HttpRequest, BodyFraming, bool)> {
    read_request_head_measured(stream)
        .await
        .map(|(req, framing, http10, _)| (req, framing, http10))
}

/// [`read_request_head`] with the header section's raw wire bytes, which the
/// request trailer budget continues from.
pub async fn read_request_head_measured<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<(HttpRequest, BodyFraming, bool, usize)> {
    read_request_head_inner(stream, true, HeadReject::Kestrel).await
}

/// Like [`read_request_head`], but never answers `Expect: 100-continue`. The
/// forwarding listeners use this and write the interim reply only when the body
/// copy starts (Kestrel's lazy answer); a handler that completes without
/// reading the body (the hosts-mode port-80 redirect listener) never sends it.
pub async fn read_request_head_without_100<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<(HttpRequest, BodyFraming, bool)> {
    read_request_head_without_100_measured(stream)
        .await
        .map(|(req, framing, http10, _)| (req, framing, http10))
}

/// [`read_request_head_without_100`] with the header section's raw wire bytes.
pub async fn read_request_head_without_100_measured<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<(HttpRequest, BodyFraming, bool, usize)> {
    read_request_head_inner(stream, false, HeadReject::Kestrel).await
}

/// How a head this reader cannot parse is answered.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeadReject {
    /// The request reached Kestrel's HTTP pipeline: the status-bearing answer
    /// Kestrel writes (414/431/408/505/400, `Date` and connection headers
    /// included).
    Kestrel,
    /// The proxy port's first request: `HttpProxyMiddleware` parses it with
    /// `HttpParser` and answers **any** parse exception with a bare
    /// `HTTP/1.1 400 Bad Request\r\n\r\n` before Kestrel ever sees the bytes,
    /// then lets the connection close. Semantic checks that Kestrel would make
    /// after the rewind (Host rules, framing, absolute-form authority) keep
    /// their Kestrel answer.
    ProxyBare,
}

/// The proxy port's first request (the original `HttpProxyMiddleware`).
pub async fn read_proxy_request_head<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<(HttpRequest, BodyFraming, bool)> {
    read_proxy_request_head_measured(stream)
        .await
        .map(|(req, framing, http10, _)| (req, framing, http10))
}

/// [`read_proxy_request_head`] with the header section's raw wire bytes.
pub async fn read_proxy_request_head_measured<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<(HttpRequest, BodyFraming, bool, usize)> {
    read_request_head_inner(stream, false, HeadReject::ProxyBare).await
}

/// Answer a request-line or header *syntax* failure (`HttpParser` rejecting the
/// bytes) in the style of the listener that owns the connection.
async fn reject_parse<S: AsyncWriteExt + Unpin>(stream: &mut S, reject: HeadReject, status: &str) {
    if reject == HeadReject::ProxyBare {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        let _ = stream.flush().await;
    } else {
        write_reject(stream, status).await;
    }
}

/// Whether the buffered head ends with two adjacent line terminators. The
/// original Kestrel keeps `DisableHttp1LineFeedTerminators` at its default
/// (off), so a bare `\n` terminates a line exactly like `\r\n`; the blank line
/// may therefore be `\n\n`, `\r\n\n`, `\n\r\n` or `\r\n\r\n`. The same lenient
/// line splitting applies to the response heads SocketsHttpHandler reads.
fn head_is_complete(buf: &[u8]) -> bool {
    let Some(last) = buf.len().checked_sub(1) else {
        return false;
    };
    if buf[last] != b'\n' {
        return false;
    }
    let mut end = last;
    if end > 0 && buf[end - 1] == b'\r' {
        end -= 1;
    }
    end > 0 && buf[end - 1] == b'\n'
}

async fn read_request_head_inner<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    send_100: bool,
    reject: HeadReject,
) -> Option<(HttpRequest, BodyFraming, bool, usize)> {
    // `MaxRequestLineSize`: the request line, CRLF included, must fit here.
    const MAX_REQUEST_LINE_SIZE: usize = 8 * 1024;
    // `MaxRequestHeadersTotalSize`: the header section after the request line.
    const MAX_REQUEST_HEADERS_TOTAL_SIZE: usize = 32 * 1024;
    // `RequestHeadersTimeout`, covering the request line and every header - it
    // starts at the request's first byte, not before.
    const REQUEST_HEADERS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
    // `KeepAliveTimeout`: how long an idle kept-alive connection waits for the next
    // request. Kestrel closes it silently; only a request that began and then
    // stalled earns the 408 above.
    const KEEP_ALIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(130);

    // Read until end of headers.
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut byte = [0u8; 1];
    let mut deadline = tokio::time::Instant::now() + KEEP_ALIVE_TIMEOUT;
    let mut head_started = false;
    let mut line_complete = false;
    let mut line_len = 0usize;
    let mut headers_seen = 0usize;
    // The proxy port's pre-parser has no size limits of its own; the verdict is
    // Kestrel's and only applies when it re-parses the request, so the flags
    // are collected here and answered once the method is known.
    let mut line_too_long = false;
    let mut headers_too_many = false;
    let mut headers_too_large = false;
    loop {
        if reject == HeadReject::ProxyBare {
            // `HttpProxyMiddleware` reads the head itself, before Kestrel's
            // request timers exist: a stalled or idle first request is never
            // answered with 408 - only incoming bytes or the client closing
            // end it.
            match stream.read(&mut byte).await {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        } else {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, stream.read(&mut byte)).await {
                Err(_) if head_started => {
                    write_reject(stream, "408 Request Timeout").await;
                    return None;
                }
                // The idle keep-alive window elapsed before a request began:
                // Kestrel closes such a connection without answering it.
                Err(_) => return None,
                Ok(Ok(0)) | Ok(Err(_)) => return None,
                Ok(Ok(_)) => {}
            }
        }
        {
            if !head_started {
                head_started = true;
                deadline = tokio::time::Instant::now() + REQUEST_HEADERS_TIMEOUT;
            }
            buf.push(byte[0]);
            if !line_complete {
                if buf.ends_with(b"\n") {
                    line_complete = true;
                    line_len = buf.len();
                    if line_len > MAX_REQUEST_LINE_SIZE {
                        if reject == HeadReject::ProxyBare {
                            line_too_long = true;
                        } else {
                            write_reject(stream, "414 URI Too Long").await;
                            return None;
                        }
                    }
                } else if buf.len() > MAX_REQUEST_LINE_SIZE {
                    if reject == HeadReject::ProxyBare {
                        line_too_long = true;
                    } else {
                        write_reject(stream, "414 URI Too Long").await;
                        return None;
                    }
                }
            } else if head_is_complete(&buf) {
                break;
            } else if buf.ends_with(b"\n") {
                headers_seen += 1;
                if headers_seen > MAX_REQUEST_HEADER_COUNT {
                    if reject == HeadReject::ProxyBare {
                        headers_too_many = true;
                    } else {
                        write_reject(stream, "431 Request Header Fields Too Large").await;
                        return None;
                    }
                }
            }
            // `Http1Connection.OnReset` grants `MaxRequestHeadersTotalSize +
            // 2` per request and `ParseHeaders` consumes the section through
            // its terminating empty line, so a header block H is accepted
            // while H + terminator <= limit + 2. This check runs one byte into
            // the terminator (the head completes on its final LF before the
            // next check), which is why the allowance is `+ 1` here: CRLF
            // gives H + 1 <= limit + 1, a bare LF stops the check at H.
            if line_complete && buf.len() - line_len > MAX_REQUEST_HEADERS_TOTAL_SIZE + 1 {
                if reject == HeadReject::ProxyBare {
                    headers_too_large = true;
                } else {
                    write_reject(stream, "431 Request Header Fields Too Large").await;
                    return None;
                }
            }
        }
    }
    // The request line is parsed from bytes: Kestrel rejects non-ASCII and NUL
    // in the target but accepts control bytes such as TAB, so a lossy string
    // view would both admit raw UTF-8 and mangle what gets forwarded.
    let line_end = buf
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(buf.len());
    let mut line = &buf[..line_end];
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped;
    }
    let Some(space) = line.iter().position(|&b| b == b' ') else {
        reject_parse(stream, reject, "400 Bad Request").await;
        return None;
    };
    let method_bytes = &line[..space];
    let rest = &line[space + 1..];
    let Some(&first) = rest.first() else {
        reject_parse(stream, reject, "400 Bad Request").await;
        return None;
    };
    // Kestrel rejects an empty target and one whose first byte is a space, '?'
    // or '%'; the method must be a non-empty token.
    if method_bytes.is_empty()
        || !method_bytes.iter().all(|&b| is_token_byte(b))
        || first == b' '
        || first == b'?'
        || first == b'%'
    {
        reject_parse(stream, reject, "400 Bad Request").await;
        return None;
    }
    let target_end = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
    let target = &rest[..target_end];
    // `GetAsciiStringNonNullCharacters`: NUL and any byte above 0x7F reject the
    // request; TAB, CR and DEL are ordinary target bytes. The parser throws
    // here, so the proxy port's first request gets its bare 400.
    if target.iter().any(|&b| b == 0 || b > 0x7f) {
        reject_parse(stream, reject, "400 Bad Request").await;
        return None;
    }
    // Kestrel's path decoder rejects an escape that decodes to NUL.
    if target.starts_with(b"/") && path_has_decoded_nul(&String::from_utf8_lossy(target)) {
        write_reject(stream, "400 Bad Request").await;
        return None;
    }
    let method = std::str::from_utf8(method_bytes).unwrap_or_default();
    // Kestrel re-parses every non-CONNECT proxy request with its own limits; a
    // CONNECT is consumed by the pre-parser and never reaches Kestrel, so the
    // limits do not apply to it.
    if reject == HeadReject::ProxyBare && method != "CONNECT" {
        if line_too_long {
            write_reject(stream, "414 URI Too Long").await;
            return None;
        }
        if headers_too_many || headers_too_large {
            write_reject(stream, "431 Request Header Fields Too Large").await;
            return None;
        }
    }
    // Kestrel's asterisk-form only exists for OPTIONS ("OptionsMethodRequired"
    // is a 405 with `Allow: OPTIONS`).
    if target == b"*" && method != "OPTIONS" {
        write_reject_allow(stream, "405 Method Not Allowed", "OPTIONS").await;
        return None;
    }
    // A target that is neither origin-form, asterisk-form nor an absolute URI
    // is authority-form. Kestrel validates its character set first (only
    // `:.-[]@A-Za-z0-9`; anything else is a parse-time 400) and only then
    // requires the method to be CONNECT (405 with `Allow: CONNECT`).
    if target != b"*" && !target.starts_with(b"/") && !starts_with_http_scheme(target) {
        // The proxy port's pre-parser consumes a CONNECT before Kestrel can
        // validate it (`HttpProxyMiddleware` only wraps the target in a
        // `HostString`), so even an invalid authority still earns the 200 and
        // fails at dial time. Every other shape reaches Kestrel, which applies
        // the authority character set first (400) and then the method (405),
        // both with the pipeline's headers.
        if !(reject == HeadReject::ProxyBare && method == "CONNECT") {
            let authority_ok = target.iter().all(|&b| {
                matches!(
                    b,
                    b':' | b'.' | b'-' | b'[' | b']' | b'@' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
                )
            });
            if !authority_ok {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
            if method != "CONNECT" {
                write_reject_allow(stream, "405 Method Not Allowed", "CONNECT").await;
                return None;
            }
        }
    }
    // Kestrel skips any run of spaces between the target and the version; at
    // least one is required, since the scan above stopped on it.
    let mut version_start = target_end;
    while version_start < rest.len() && rest[version_start] == b' ' {
        version_start += 1;
    }
    if version_start == target_end || version_start == rest.len() {
        reject_parse(stream, reject, "400 Bad Request").await;
        return None;
    }
    let version_bytes = &rest[version_start..];
    // `ParseRequestLine` requires the version region to be exactly eight bytes
    // followed by CR (or exactly eight before a bare LF); any other width is a
    // request-line rejection (400). `GetKnownVersion` then compares only the
    // HTTP/1.1 and HTTP/1.0 longs, so every other eight-byte token -
    // HTTP/2.0, "HTTP/1.X", non-ASCII bytes - reaches `RejectUnknownVersion`
    // (505). The proxy port's pre-parser answers the width case with a bare
    // 400 before Kestrel can.
    if version_bytes.len() != 8 {
        reject_parse(stream, reject, "400 Bad Request").await;
        return None;
    }
    let version = std::str::from_utf8(version_bytes).unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        reject_parse(stream, reject, "505 HTTP Version Not Supported").await;
        return None;
    }
    let http10 = version == "HTTP/1.0";
    let (method, path) = (
        method.to_string(),
        String::from_utf8_lossy(target).into_owned(),
    );
    // The accelerator's `HttpProxyMiddleware` parses a CONNECT's head itself
    // (`HttpParser.ParseRequestLine` + `ParseHeaders` with a no-op header
    // handler) and hands the tunnel over without Kestrel's request pipeline:
    // header *syntax* still has to parse, but the pipeline's Host rules
    // (required in HTTP/1.1, single value) never run for a CONNECT.
    let is_connect = method == "CONNECT";
    // The original Kestrel sets `RequestHeaderEncodingSelector = UTF8`, whose
    // replacement fallback turns a byte sequence that is not valid UTF-8 into
    // U+FFFD and keeps the request (probe-confirmed: a raw 0xE9 reaches the
    // application as U+FFFD instead of a 400).
    let header_text = String::from_utf8_lossy(&buf[line_end + 1..]);
    let mut hosts = 0usize;
    let mut headers = Vec::new();
    for line in header_text.lines() {
        if line.is_empty() {
            continue;
        }
        // `ParseHeaders` rejects any CR that is not followed by LF
        // (`InvalidRequestHeadersNoCRLF`/`RejectRequestHeader`); `lines()`
        // already dropped the terminator, so a CR left here is interior.
        if line.contains('\r') {
            reject_parse(stream, reject, "400 Bad Request").await;
            return None;
        }
        // Obs-fold (a header line starting with SP/HTAB) is rejected outright by
        // Kestrel; treating it as a new header would smuggle one past endpoints.
        if line.starts_with(' ') || line.starts_with('\t') {
            reject_parse(stream, reject, "400 Bad Request").await;
            return None;
        }
        let Some((name, value)) = line.split_once(':') else {
            reject_parse(stream, reject, "400 Bad Request").await;
            return None;
        };
        // Kestrel takes any ASCII header name without SP/TAB/NUL; the RFC-token
        // grammar only matters when YARP copies the headers (answered 502
        // there). The value keeps every byte but NUL - Kestrel decodes it with
        // `checkForNewlineChars: false` and YARP forwards it unvalidated.
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b == 0 || b > 0x7f || b == b' ' || b == b'\t')
        {
            reject_parse(stream, reject, "400 Bad Request").await;
            return None;
        }
        // A NUL inside a *value* comes from `GetRequestHeaderString`, an
        // `InvalidOperationException` Kestrel does not turn into a response:
        // the connection simply ends. The proxy port's pre-parser hands a
        // CONNECT over before Kestrel sees its headers (its handler ignores
        // them), so those bytes never reach the check there.
        if value.bytes().any(|b| b == 0) && !(reject == HeadReject::ProxyBare && is_connect) {
            return None;
        }
        if name.eq_ignore_ascii_case("Host") {
            hosts += 1;
        }
        // Kestrel's parser trims only SP/HTAB from a value; other Unicode
        // whitespace stays part of it (and would make a Content-Length invalid).
        headers.push((
            name.to_string(),
            value
                .trim_matches(|c: char| c == ' ' || c == '\t')
                .to_string(),
        ));
    }
    // Kestrel keeps a single `Host` value; duplicate Host headers are a 400.
    if !is_connect && hosts > 1 {
        write_reject(stream, "400 Bad Request").await;
        return None;
    }
    // HTTP/1.1 requires a Host header (its value may be empty: the original runs
    // Kestrel with `AllowEmptyHosts`); HTTP/1.0 keeps it optional.
    if !is_connect && hosts == 0 && !http10 {
        write_reject(stream, "400 Bad Request").await;
        return None;
    }
    // `ValidateNonOriginHostHeader` runs `IsHostHeaderValid` for every
    // non-origin form, the asterisk form included (decompiled Kestrel
    // `Http1Connection.EnsureHostHeaderExists`).
    if !is_connect && target == b"*" {
        if let Some((_, host_value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
        {
            if !is_valid_host_header(host_value) {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
        }
    }
    // Kestrel's `IsHostHeaderValid` applies to an origin-form request that
    // carries a Host header (`ValidateNonOriginHostHeader` handles the other
    // forms, and `AllowEmptyHosts` makes the empty value valid).
    if !is_connect && target.starts_with(b"/") {
        if let Some((_, host_value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
        {
            if !is_valid_host_header(host_value) {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
        }
    }
    // Kestrel's `ValidateNonOriginHostHeader`: an absolute-form target's
    // authority must equal the Host header exactly, and when `Uri.IsDefaultPort`
    // the default port spelled out (`"{authority}:{Port}"`) is accepted as
    // well. The original leaves `AllowHostHeaderOverride` off, so any other
    // mismatch is a 400; HTTP/1.0 without a Host has nothing to compare. An
    // absolute target `Uri.TryCreate` cannot parse is rejected on its own.
    // The proxy port's pre-parser consumed a CONNECT before Kestrel's Host
    // validation, so a proxy-port CONNECT with an absolute target is never
    // compared either (its dial fails inside TunnelMiddleware instead).
    if starts_with_http_scheme(target) && !(is_connect && reject == HeadReject::ProxyBare) {
        let target_text = String::from_utf8_lossy(target);
        let Some(authority) = absolute_target_authority(&target_text) else {
            write_reject(stream, "400 Bad Request").await;
            return None;
        };
        if let Some((_, host_value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
        {
            let default_port = if target
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
            {
                80
            } else {
                443
            };
            // The spelled-out default port is a second accepted form only while
            // `Uri.IsDefaultPort` holds; a target with a non-default port must
            // match its authority verbatim.
            let spelled_default = absolute_target_is_default_port(&target_text, default_port)
                && host_value == &format!("{authority}:{default_port}");
            if host_value != &authority && !spelled_default {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
            if !is_valid_host_header(host_value) {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
        }
    }
    // Kestrel's pipeline rules for a CONNECT that reaches it
    // (`EnsureHostHeaderExists` + `ValidateNonOriginHostHeader`): the Host is
    // required on non-1.0, must be single, must equal the authority-form
    // target verbatim (the absolute form is compared by the block above), and
    // must itself be well formed on every form.
    if is_connect && reject != HeadReject::ProxyBare {
        if hosts > 1 || (hosts == 0 && !http10) {
            write_reject(stream, "400 Bad Request").await;
            return None;
        }
        if let Some((_, host_value)) = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
        {
            let authority_form =
                target != b"*" && !target.starts_with(b"/") && !starts_with_http_scheme(target);
            let matches_target = if authority_form {
                let target_text = String::from_utf8_lossy(target);
                host_value.as_str() == target_text.as_ref()
            } else {
                true
            };
            if !matches_target || !is_valid_host_header(host_value) {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
        }
    }
    // The accelerator's `HttpProxyMiddleware` parses the proxy port's *first*
    // request itself and hands a CONNECT tunnel over without Kestrel's request
    // pipeline, so on that path (`ProxyBare`) an invalid
    // Content-Length/Transfer-Encoding on a CONNECT is never validated and the
    // bytes after the head belong to the tunnel. Every other CONNECT - a later
    // request on the same proxy connection, and every decrypted-leg request -
    // is parsed by Kestrel like any other request: its framing headers are
    // validated and a declared body is read (and drained after YARP's 502).
    let framing = if is_connect && reject == HeadReject::ProxyBare {
        BodyFraming::None
    } else {
        match body_framing(&headers) {
            Ok(framing) => framing,
            Err(()) => {
                write_reject(stream, "400 Bad Request").await;
                return None;
            }
        }
    };
    // `MessageBody.For`: an HTTP/1.0 POST or PUT without a length or transfer
    // coding is `LengthRequiredHttp10` (400) before the app can read anything.
    if http10
        && !is_connect
        && matches!(framing, BodyFraming::None)
        && matches!(method.as_str(), "POST" | "PUT")
    {
        write_reject(stream, "400 Bad Request").await;
        return None;
    }
    // Answer the interim expectation before touching the body. The header is
    // not forwarded upstream (see `write_request`): the body is already in
    // hand by then, so a second exchange would only confuse the response read.
    // Kestrel sends no 100 when there is no body to read (no framing or a zero
    // length), probe-confirmed for GET, POST/CL:0 and an unframed POST.
    // `ProduceContinueAsync` compares only the first `Expect` value, exactly
    // `100-continue` (OrdinalIgnoreCase); a list or other expectation gets no
    // interim reply.
    let expects_continue = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Expect"))
        .is_some_and(|(_, v)| v.eq_ignore_ascii_case("100-continue"));
    let has_body = matches!(framing, BodyFraming::Length(n) if n > 0)
        || matches!(framing, BodyFraming::Chunked);
    // HTTP/1.0 does not define `Expect`: Kestrel ignores it there and never
    // sends the interim 100 (probe-confirmed, with and without keep-alive). A
    // caller that answers without reading the body (`send_100 == false`) is
    // Kestrel's lazy trigger never firing either.
    if send_100 && expects_continue && has_body && !http10 {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .ok()?;
        stream.flush().await.ok()?;
    }
    // `TakeMessageHeaders` spent exactly these raw bytes on the header section:
    // everything after the request line through the terminating empty line. The
    // trailer byte budget continues from what is left.
    let header_wire = buf.len().saturating_sub(line_len);
    Some((
        HttpRequest {
            method,
            path,
            headers,
            body: Vec::new(),
        },
        framing,
        http10,
        header_wire,
    ))
}

/// Kestrel's parser-error answer (`BadHttpRequestException`): the status, a
/// `Date` header, an empty body and a close.
async fn write_reject<S: AsyncWriteExt + Unpin>(stream: &mut S, status: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\nDate: {}\r\n\r\n",
        http_date_now()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

/// Kestrel's 405 answer for a wrong asterisk/authority-form method carries the
/// allowed method in `Allow` after the automatic headers.
async fn write_reject_allow<S: AsyncWriteExt + Unpin>(stream: &mut S, status: &str, allow: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\nDate: {}\r\nAllow: {allow}\r\n\r\n",
        http_date_now()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

/// The grammar Kestrel's request parser accepts for `Content-Length`: its
/// `AppendContentLength` calls `Utf8Parser.TryParse` with the default format
/// (an optional `+`/`-` sign, one or more ASCII digits, the whole value
/// consumed, within `long`) and then rejects a negative result. `-0` parses to
/// zero and is accepted. The caller hands the value over with HTTP/1 OWS
/// already trimmed, exactly the span Kestrel's parser passes in.
pub(crate) fn inbound_content_length(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    let digits = match bytes.first() {
        Some(b'+') | Some(b'-') => &bytes[1..],
        _ => bytes,
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let parsed: i64 = value.parse().ok()?;
    if parsed < 0 {
        return None;
    }
    Some(parsed as u64)
}

/// The framing the client declared for its body.
///
/// `Err` is the shape Kestrel rejects with 400: a `Content-Length` that
/// `Utf8Parser`/`AppendContentLength` rejects (see [`inbound_content_length`]),
/// duplicate lengths (Kestrel throws `MultipleContentLengths` even when they
/// agree), or a `Transfer-Encoding` whose codings are anything but `chunked`
/// (a Kestrel probe rejects `gzip`, `identity` and `chunked, gzip`). `chunked`
/// together with a length is accepted - the transfer coding wins and the
/// length is dropped (YARP removes the stale `Content-Length` before
/// forwarding).
fn body_framing(headers: &[(String, String)]) -> Result<BodyFraming, ()> {
    // `GetFinalTransferCoding` (Kestrel 10) classifies only the **last** token:
    // earlier codings (`gzip, chunked`) leave a chunked body on the wire, a run
    // of commas or spaces is skipped, and any other final token is the 400
    // `FinalTransferCodingNotChunked` - including an empty list (`,` alone).
    let has_transfer_encoding = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"));
    let codings: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
        .flat_map(|(_, v)| v.split(','))
        .map(|v| v.trim_matches(|c: char| c == ' ' || c == '\t'))
        .filter(|v| !v.is_empty())
        .collect();
    let final_coding = codings.last().copied();
    let lengths: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, v)| v.trim_matches(|c: char| c == ' ' || c == '\t'))
        .collect();
    // Kestrel parses every `Content-Length` header as the header section is
    // read (`HttpRequestHeaders.AppendContentLength`), whatever else the request
    // carries: a duplicate or malformed value is a 400 before the transfer
    // coding is consulted.
    let length = match lengths.len() {
        0 => None,
        1 => Some(inbound_content_length(lengths[0]).ok_or(())?),
        _ => return Err(()),
    };
    if has_transfer_encoding {
        return if final_coding.is_some_and(|coding| coding.eq_ignore_ascii_case("chunked")) {
            Ok(BodyFraming::Chunked)
        } else {
            Err(())
        };
    }
    Ok(match length {
        None => BodyFraming::None,
        Some(n) => BodyFraming::Length(n),
    })
}

/// Read one HTTP/1.1 request including its whole body, for the callers that do not
/// stream it yet (the plain-forward leg) and for the tests.
pub async fn read_request<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
) -> Option<HttpRequest> {
    let (mut req, framing, _) = read_request_head(stream).await?;
    match framing {
        BodyFraming::None => {}
        BodyFraming::Length(n) => {
            if n > 0 {
                let n = usize::try_from(n).ok()?;
                // No artificial cap: the original runs Kestrel with
                // `MaxRequestBodySize = null`. `try_reserve` reports allocation
                // failure instead of aborting.
                req.body.try_reserve_exact(n).ok()?;
                req.body.resize(n, 0);
                stream.read_exact(&mut req.body).await.ok()?;
            }
        }
        BodyFraming::Chunked => loop {
            let size_line = read_line(stream, 4096).await.ok()?;
            let size = parse_chunk_size(&size_line).ok()?;
            if size == 0 {
                // The trailer section ends with an empty line; skipping only the
                // two bytes of an assumed empty trailer would leave a real
                // trailer in the stream and corrupt a keep-alive request.
                loop {
                    let line = read_line(stream, 8192).await.ok()?;
                    if line == b"\r\n" {
                        break;
                    }
                }
                break;
            }
            let chunk = read_n(stream, size).await?;
            req.body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf).await.ok()?;
            if crlf != *b"\r\n" {
                return None;
            }
        },
    }
    Some(req)
}

/// Kestrel's `MaxRequestHeaderCount`: every request header field counts
/// against it and the request trailer fields continue the same count
/// (`HttpProtocol.IncrementRequestHeadersCount`, called from `OnHeader` and
/// `OnTrailer`).
pub(crate) const MAX_REQUEST_HEADER_COUNT: usize = 100;

/// The trailer budget left by a request that already carried `headers`: what
/// remains of `MaxRequestHeaderCount`.
pub(crate) fn trailer_fields_left(headers: &[(String, String)]) -> usize {
    MAX_REQUEST_HEADER_COUNT.saturating_sub(headers.len())
}

/// What a request's trailer section may still spend, from both Kestrel
/// counters: the header fields it already carried and the bytes their parse
/// consumed.
#[derive(Clone, Copy)]
pub(crate) struct TrailerAllowance {
    pub(crate) fields: usize,
    pub(crate) bytes: usize,
}

impl TrailerAllowance {
    pub(crate) const fn with_fields(fields: usize) -> Self {
        Self {
            fields,
            bytes: 32 * 1024 + 2,
        }
    }
}

/// A body pump with no request context keeps the whole allowance.
pub(crate) const FULL_TRAILER_ALLOWANCE: TrailerAllowance =
    TrailerAllowance::with_fields(MAX_REQUEST_HEADER_COUNT);

/// [`TrailerAllowance`] from the header section's raw wire bytes (the parser
/// measures them as everything between the request line and the terminating
/// empty line). This is the production form: `TakeMessageHeaders` spent
/// exactly those bytes.
pub(crate) fn trailer_allowance_wire(
    headers: &[(String, String)],
    consumed: usize,
) -> TrailerAllowance {
    TrailerAllowance {
        fields: trailer_fields_left(headers),
        bytes: (32usize * 1024 + 2).saturating_sub(consumed),
    }
}

impl From<usize> for TrailerAllowance {
    fn from(fields: usize) -> Self {
        Self::with_fields(fields)
    }
}

/// The trailer allowance left by a request carrying `headers`, re-serialized
/// from the parsed fields. Production paths measure the raw header section and
/// use [`trailer_allowance_wire`]; this estimate remains for callers without
/// wire bytes (the h2 legs) and for the unit tests below.
///
/// `Http1Connection.OnReset` starts `_remainingRequestHeadersBytesAllowed` at
/// `MaxRequestHeadersTotalSize + 2` and `TakeMessageHeaders` spends it on the
/// initial header section - terminating line included - before the trailer
/// section continues the same counter. The initial spend is re-estimated from
/// the parsed fields as `name: value\r\n` per line plus the blank terminator,
/// so a client whose raw head spaced fields differently can shift the
/// remainder by a few bytes.
pub(crate) fn trailer_allowance(headers: &[(String, String)]) -> TrailerAllowance {
    let initial: usize = headers
        .iter()
        .map(|(name, value)| name.len() + value.len() + ": \r\n".len())
        .sum::<usize>()
        + 2;
    TrailerAllowance {
        fields: trailer_fields_left(headers),
        bytes: (32usize * 1024 + 2).saturating_sub(initial),
    }
}

/// Forward the request body the client is still sending, without buffering it.
/// `Length(n)` copies exactly `n` bytes; `Chunked` re-frames the body with
/// canonical size lines (chunk extensions and padding are dropped, like
/// Kestrel's de-chunking followed by YARP's re-chunking) but not the client's
/// trailer section:
/// YARP's proxy request never carries request trailers (its transformer copies
/// headers only and `StreamCopyHttpContent` has no trailer support), so the
/// origin sees a plain chunked body. `None` writes nothing.
#[allow(clippy::result_unit_err)]
pub async fn pump_request_body<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    framing: BodyFraming,
) -> Result<(), ()> {
    match framing {
        BodyFraming::None => Ok(()),
        BodyFraming::Length(n) => {
            stream_exact_n(reader, writer, usize::try_from(n).map_err(|_| ())?).await
        }
        // The unchecked helper has no request context; the production paths
        // use the checked pump with the request's remaining budget.
        BodyFraming::Chunked => relay_chunked_request(reader, writer, FULL_TRAILER_ALLOWANCE).await,
    }
}

/// Why the request-body pump stopped. A stall is blamed like YARP's
/// `StreamCopier`: a client read stall is `RequestBodyClient` (408) and an
/// origin write stall `RequestBodyDestination` (504); other read failures are
/// `RequestBodyClient` (400) and other write failures `RequestBodyDestination`
/// (502).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PumpFailure {
    /// The client body read stalled: `StreamCopier` blames the input, so the
    /// original reports `RequestBodyClient` with 408 (activity token canceled).
    ClientTimedOut,
    /// The write to the origin stalled: `OutputError` + canceled activity token
    /// is `RequestBodyDestination` with 504.
    UpstreamTimedOut,
    ClientFailed,
    UpstreamFailed,
}

async fn pump_read<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle: std::time::Duration,
) -> Result<usize, PumpFailure> {
    match tokio::time::timeout(idle, reader.read(buf)).await {
        Err(_) => Err(PumpFailure::ClientTimedOut),
        Ok(Err(_)) => Err(PumpFailure::ClientFailed),
        Ok(Ok(n)) => Ok(n),
    }
}

async fn pump_write<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    buf: &[u8],
    idle: std::time::Duration,
) -> Result<(), PumpFailure> {
    let mut rest = buf;
    while !rest.is_empty() {
        match tokio::time::timeout(idle, writer.write(rest)).await {
            Err(_) => return Err(PumpFailure::UpstreamTimedOut),
            Ok(Err(_)) => return Err(PumpFailure::UpstreamFailed),
            Ok(Ok(0)) => return Err(PumpFailure::UpstreamFailed),
            Ok(Ok(n)) => rest = &rest[n..],
        }
    }
    Ok(())
}

/// The strict counterpart of `read_chunk_line_classified` for request chunk
/// framing: the line must end in CRLF with no other CR in it (Kestrel's
/// `Http1ChunkedEncodingMessageBody` rejects bare-LF framing).
async fn pump_read_strict_chunk_line<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    idle: std::time::Duration,
    allow_extension: bool,
) -> Result<Vec<u8>, PumpFailure> {
    const MAX_CHUNK_LINE: usize = 16 * 1024;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut in_extension = false;
    let mut skipping_extension = false;
    let mut pending_cr = false;
    loop {
        if pump_read(reader, &mut byte, idle).await? == 0 {
            return Err(PumpFailure::ClientFailed);
        }
        let b = byte[0];
        if pending_cr {
            if b != b'\n' {
                return Err(PumpFailure::ClientFailed);
            }
            return Ok(line);
        }
        if b == b'\r' {
            pending_cr = true;
            continue;
        }
        if b == b'\n' {
            return Err(PumpFailure::ClientFailed);
        }
        if allow_extension && b == b';' {
            in_extension = true;
        }
        if skipping_extension {
            continue;
        }
        if line.len() == MAX_CHUNK_LINE {
            if in_extension {
                skipping_extension = true;
                continue;
            }
            return Err(PumpFailure::ClientFailed);
        }
        line.push(b);
    }
}

/// [`read_request_trailer_line`] with the activity timeout made observable.
async fn pump_read_request_trailer_line<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    idle: std::time::Duration,
    remaining: usize,
) -> Result<(Vec<u8>, usize), PumpFailure> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut cost = 0usize;
    loop {
        if pump_read(reader, &mut byte, idle).await? == 0 {
            return Err(PumpFailure::ClientFailed);
        }
        cost += 1;
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok((line, cost));
        }
        line.push(byte[0]);
        if cost >= remaining {
            return Err(PumpFailure::ClientFailed);
        }
    }
}

/// [`pump_request_body`] with YARP's `ActivityTimeout` made observable: every
/// read and write may stall for `idle` (the same 100 s `StreamCopier` gives a
/// copy that makes no progress) before the pump is canceled as `TimedOut`.
/// The wire is forwarded exactly like the plain pump - canonical chunk size
/// lines (extensions and padding dropped), trailer section consumed and
/// dropped.
pub(crate) async fn pump_request_body_checked<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    framing: BodyFraming,
    trailers: impl Into<TrailerAllowance>,
    idle: std::time::Duration,
) -> Result<(), PumpFailure> {
    let trailers = trailers.into();
    match framing {
        BodyFraming::None => Ok(()),
        BodyFraming::Length(n) => {
            let mut left = usize::try_from(n).map_err(|_| PumpFailure::ClientFailed)?;
            let mut buf = vec![0u8; 64 * 1024];
            while left > 0 {
                let to_read = left.min(buf.len());
                let n = pump_read(reader, &mut buf[..to_read], idle).await?;
                if n == 0 {
                    return Err(PumpFailure::ClientFailed);
                }
                pump_write(writer, &buf[..n], idle).await?;
                left -= n;
            }
            Ok(())
        }
        BodyFraming::Chunked => {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                // Kestrel parses request chunk framing itself: strict CRLF and
                // the ten-byte `ParseChunkedPrefix` grammar.
                let size_line = pump_read_strict_chunk_line(reader, idle, true).await?;
                let size = parse_request_chunk_prefix(&size_line)
                    .map_err(|_| PumpFailure::ClientFailed)?;
                // YARP re-chunks the decoded body: the forwarded size is
                // canonical hex, extensions and padding are dropped.
                pump_write(writer, format!("{size:x}").as_bytes(), idle).await?;
                pump_write(writer, b"\r\n", idle).await?;
                if size == 0 {
                    // Trailer section: consumed and dropped (YARP never
                    // forwards request trailers); only the empty line is sent.
                    // The section continues Kestrel's request-header budget -
                    // field count and bytes, charged as it is consumed.
                    let mut remaining = trailers.bytes;
                    let mut fields_left = trailers.fields;
                    loop {
                        let (line, cost) =
                            pump_read_request_trailer_line(reader, idle, remaining).await?;
                        if cost > remaining {
                            return Err(PumpFailure::ClientFailed);
                        }
                        remaining -= cost;
                        if line.is_empty() {
                            break;
                        }
                        if fields_left == 0 || !request_trailer_line_ok(&line) {
                            return Err(PumpFailure::ClientFailed);
                        }
                        fields_left -= 1;
                    }
                    pump_write(writer, b"\r\n", idle).await?;
                    return Ok(());
                }
                let mut left = size;
                while left > 0 {
                    let to_read = left.min(buf.len());
                    let n = pump_read(reader, &mut buf[..to_read], idle).await?;
                    if n == 0 {
                        return Err(PumpFailure::ClientFailed);
                    }
                    pump_write(writer, &buf[..n], idle).await?;
                    left -= n;
                }
                let terminator = pump_read_strict_chunk_line(reader, idle, false).await?;
                if !terminator.is_empty() {
                    return Err(PumpFailure::ClientFailed);
                }
                pump_write(writer, b"\r\n", idle).await?;
            }
        }
    }
}

/// Drain an unread request body after a locally generated response so the
/// connection can serve the next request (Kestrel does the same, probe-confirmed
/// with small, chunked and 2 MB bodies). Gives up after five seconds, after
/// which the caller closes the connection.
#[allow(clippy::result_unit_err)]
pub async fn drain_request_body<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    framing: Option<BodyFraming>,
    trailers: TrailerAllowance,
) -> Result<(), ()> {
    async fn drain<R: AsyncReadExt + Unpin>(
        reader: &mut R,
        framing: Option<BodyFraming>,
        trailers: TrailerAllowance,
    ) -> Result<(), ()> {
        match framing {
            None | Some(BodyFraming::None) => Ok(()),
            Some(BodyFraming::Length(n)) => {
                let mut sink = tokio::io::sink();
                stream_exact_n(reader, &mut sink, usize::try_from(n).map_err(|_| ())?).await
            }
            Some(BodyFraming::Chunked) => {
                let mut sink = tokio::io::sink();
                relay_chunked_request(reader, &mut sink, trailers).await
            }
        }
    }
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        drain(reader, framing, trailers),
    )
    .await
    .map_err(|_| ())?
}

/// Buffer a chunked request body completely with the per-read activity window
/// made observable for the HTTP/1.0 buffering path: a stalled or malformed
/// client body is `TimedOut`/`ClientFailed`, which the forwarding legs answer
/// as 504/400.
pub(crate) async fn read_chunked_body_checked<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    trailers: impl Into<TrailerAllowance>,
    idle: std::time::Duration,
) -> Result<Vec<u8>, PumpFailure> {
    let trailers = trailers.into();
    let mut body = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // Kestrel's own request chunk state machine: strict CRLF and the
        // ten-byte `ParseChunkedPrefix` grammar.
        let size_line = pump_read_strict_chunk_line(reader, idle, true).await?;
        let size = parse_request_chunk_prefix(&size_line).map_err(|_| PumpFailure::ClientFailed)?;
        if size == 0 {
            // Consume the trailer section (or its empty terminator) under
            // Kestrel's header limits; the section continues the request's own
            // header budget, field count and bytes alike.
            let mut remaining = trailers.bytes;
            let mut fields_left = trailers.fields;
            loop {
                let (line, cost) = pump_read_request_trailer_line(reader, idle, remaining).await?;
                if cost > remaining {
                    return Err(PumpFailure::ClientFailed);
                }
                remaining -= cost;
                if line.is_empty() {
                    return Ok(body);
                }
                if fields_left == 0 || !request_trailer_line_ok(&line) {
                    return Err(PumpFailure::ClientFailed);
                }
                fields_left -= 1;
            }
        }
        let mut left = size;
        while left > 0 {
            let to_read = left.min(buf.len());
            let n = pump_read(reader, &mut buf[..to_read], idle).await?;
            if n == 0 {
                return Err(PumpFailure::ClientFailed);
            }
            body.extend_from_slice(&buf[..n]);
            left -= n;
        }
        let terminator = pump_read_strict_chunk_line(reader, idle, false).await?;
        if !terminator.is_empty() {
            return Err(PumpFailure::ClientFailed);
        }
    }
}

/// How a body that arrives unframed (HTTP/2 DATA frames) is written to an
/// HTTP/1.1 upstream: with the declared length when the client sent one, otherwise
/// chunked - what YARP does when it forwards an HTTP/2 request to an HTTP/1.1
/// origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PumpMode {
    Length(u64),
    Chunked,
}

impl PumpMode {
    /// The framing this mode advertises on the request head.
    pub fn framing(self) -> BodyFraming {
        match self {
            PumpMode::Length(n) => BodyFraming::Length(n),
            PumpMode::Chunked => BodyFraming::Chunked,
        }
    }
}

/// Copy an unframed body - an HTTP/2 request's DATA frames - to an HTTP/1.1
/// upstream, either with a declared length or re-chunked as it arrives.
#[allow(clippy::result_unit_err)]
pub async fn pump_stream_body<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mode: PumpMode,
) -> Result<(), ()> {
    match mode {
        PumpMode::Length(n) => {
            stream_exact_n(reader, writer, usize::try_from(n).map_err(|_| ())?).await
        }
        PumpMode::Chunked => {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = read_body(reader, &mut buf).await?;
                if n == 0 {
                    write_body(writer, b"0\r\n\r\n").await?;
                    return Ok(());
                }
                let size_line = format!("{n:x}\r\n");
                write_body(writer, size_line.as_bytes()).await?;
                write_body(writer, &buf[..n]).await?;
                write_body(writer, b"\r\n").await?;
            }
        }
    }
}

/// [`pump_stream_body`] with the same per-read/write activity window as
/// [`pump_request_body_checked`]: a DATA stream that moves no bytes for `idle`
/// is canceled as `TimedOut` (YARP's `RequestTimedOut`), other failures stay
/// `Failed`.
pub(crate) async fn pump_stream_body_checked<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mode: PumpMode,
    idle: std::time::Duration,
) -> Result<(), PumpFailure> {
    match mode {
        PumpMode::Length(n) => {
            let mut left = usize::try_from(n).map_err(|_| PumpFailure::ClientFailed)?;
            let mut buf = vec![0u8; 64 * 1024];
            while left > 0 {
                let to_read = left.min(buf.len());
                let n = pump_read(reader, &mut buf[..to_read], idle).await?;
                if n == 0 {
                    return Err(PumpFailure::ClientFailed);
                }
                pump_write(writer, &buf[..n], idle).await?;
                left -= n;
            }
            Ok(())
        }
        PumpMode::Chunked => {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = pump_read(reader, &mut buf, idle).await?;
                if n == 0 {
                    pump_write(writer, b"0\r\n\r\n", idle).await?;
                    return Ok(());
                }
                pump_write(writer, format!("{n:x}\r\n").as_bytes(), idle).await?;
                pump_write(writer, &buf[..n], idle).await?;
                pump_write(writer, b"\r\n", idle).await?;
            }
        }
    }
}

/// Copy exactly `n` bytes to the upstream, writing them as chunked data with a
/// terminating empty chunk. `SocketsHttpHandler` chunk-encodes a request whose
/// declared length was removed because the client also sent `Transfer-Encoding`
/// (only an HTTP/2 `TE: trailers` can reach that state).
pub(crate) async fn pump_length_as_chunked<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    n: u64,
    idle: std::time::Duration,
) -> Result<(), PumpFailure> {
    let mut left = usize::try_from(n).map_err(|_| PumpFailure::ClientFailed)?;
    let mut buf = vec![0u8; 64 * 1024];
    while left > 0 {
        let to_read = left.min(buf.len());
        let read = pump_read(reader, &mut buf[..to_read], idle).await?;
        if read == 0 {
            return Err(PumpFailure::ClientFailed);
        }
        pump_write(writer, format!("{read:x}\r\n").as_bytes(), idle).await?;
        pump_write(writer, &buf[..read], idle).await?;
        pump_write(writer, b"\r\n", idle).await?;
        left -= read;
    }
    pump_write(writer, b"0\r\n\r\n", idle).await?;
    Ok(())
}

/// Read exactly `n` bytes into a new vector.
async fn read_n<R: AsyncReadExt + Unpin>(reader: &mut R, n: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(n).ok()?;
    buf.resize(n, 0);
    reader.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

/// Serialize a request to wire format (origin-form or absolute-form).
pub fn write_request(req: &HttpRequest, host: &str, port: u16, absolute: bool) -> Vec<u8> {
    write_request_version(req, host, port, absolute, false, false)
}

/// `RequestUtilities.GetHttpMethod`: the known methods are matched
/// case-insensitively and forwarded under .NET's upper-case spelling; anything
/// else is a custom method and keeps the client's spelling.
fn outbound_method(method: &str) -> &str {
    const KNOWN: [&str; 9] = [
        "GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH", "QUERY", "TRACE",
    ];
    KNOWN
        .iter()
        .find(|known| known.eq_ignore_ascii_case(method))
        .copied()
        .unwrap_or(method)
}

/// Like `write_request`, with the request line carrying the client's own HTTP
/// version (`GetHttpVersion` in the original): an HTTP/1.0 client reaches the
/// origin as an HTTP/1.0 request.
///
/// `te_trailers` mirrors YARP's h2 rule: `TE: trailers` from an HTTP/2+ client
/// is forwarded to the h1 origin; every other TE value stays excluded.
pub fn write_request_version(
    req: &HttpRequest,
    host: &str,
    port: u16,
    absolute: bool,
    http10: bool,
    te_trailers: bool,
) -> Vec<u8> {
    let mut out = write_request_head_version(req, host, port, absolute, None, http10, te_trailers);
    out.extend_from_slice(&req.body);
    out
}

/// Write the request line and headers only.
///
/// `framing = None` means the body lives in `req.body` (already de-chunked by
/// `read_request`) and the head advertises its length, exactly as before.
/// `Some(..)` means the body is still on the client stream and is about to be
/// forwarded with that framing, so the head must say so - and nothing else.
pub fn write_request_head(
    req: &HttpRequest,
    host: &str,
    port: u16,
    absolute: bool,
    framing: Option<BodyFraming>,
) -> Vec<u8> {
    write_request_head_version(req, host, port, absolute, framing, false, false)
}

/// Append one value to the merged list, matching names case-insensitively;
/// .NET's header store treats them as one header.
fn push_header_value<'a>(
    merged: &mut Vec<(String, String, Vec<&'a str>)>,
    lower: &str,
    name: String,
    value: &'a str,
) {
    if let Some(entry) = merged.iter_mut().find(|(key, _, _)| key == lower) {
        entry.2.push(value);
    } else {
        merged.push((lower.to_string(), name, vec![value]));
    }
}

/// Kestrel's `HttpRequestHeaders` enumerator order (pseudo headers omitted):
/// YARP copies request headers in this order and `SocketsHttpHandler` writes its
/// store in insertion order, so the origin sees this sequence, then unknown
/// headers in the client's order, then the fixup-appended upgrades.
const KNOWN_REQUEST_ORDER: &[&str] = &[
    "accept",
    "connection",
    "host",
    "user-agent",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "access-control-request-headers",
    "access-control-request-method",
    "alt-used",
    "authorization",
    "baggage",
    "cache-control",
    "content-type",
    "cookie",
    "correlation-context",
    "date",
    "expect",
    "from",
    "grpc-accept-encoding",
    "grpc-encoding",
    "grpc-timeout",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "keep-alive",
    "max-forwards",
    "origin",
    "pragma",
    "proxy-authorization",
    "range",
    "referer",
    "request-id",
    "te",
    "traceparent",
    "tracestate",
    "transfer-encoding",
    "translate",
    "upgrade",
    "upgrade-insecure-requests",
    "via",
    "warning",
    "content-length",
];

fn join_request_values(lower: &str, values: &[&str]) -> String {
    let separator = if lower == "cookie" {
        "; "
    } else if lower == "user-agent" {
        " "
    } else {
        ", "
    };
    values.join(separator)
}

fn append_request_header(
    out: &mut Vec<u8>,
    merged: &[(String, String, Vec<&str>)],
    lower: &str,
) -> bool {
    let Some((_, name, values)) = merged.iter().find(|(key, _, _)| key == lower) else {
        return false;
    };
    out.extend_from_slice(format!("{name}: {}\r\n", join_request_values(lower, values)).as_bytes());
    true
}

/// Version-aware form of `write_request_head`.
pub fn write_request_head_version(
    req: &HttpRequest,
    host: &str,
    port: u16,
    absolute: bool,
    framing: Option<BodyFraming>,
    http10: bool,
    te_trailers: bool,
) -> Vec<u8> {
    // `Uri.Host` - the source of the original's outgoing Host header and of the
    // rebuilt absolute URI - lowercases an ASCII host name, so the client's
    // casing never reaches the origin.
    let host_lower = host.to_ascii_lowercase();
    let host = host_lower.as_str();
    // `HttpForwarder` only turns an upgrade into an outgoing upgrade for the
    // two protocols it recognizes (`isH1WsRequest`, `isSpdyRequest`); every
    // other `Upgrade` value stays excluded, so its Connection/Upgrade headers
    // never reach the origin. `Headers[Upgrade].ToString()` joins repeated
    // values with "," and the comparisons run against that joined form.
    let upgrade_value = req
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("Upgrade"))
        .map(|(_, value)| value.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let is_known_upgrade = upgrade_value.eq_ignore_ascii_case("websocket")
        || upgrade_value
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SPDY/"));
    // `Request.Headers.GetCommaSeparatedValues("Connection")` covers every
    // Connection line; the winning token keeps the client's spelling when it is
    // re-added (YARP copies `connectionUpgradeValue` verbatim).
    let connection_upgrade_token = req
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("Connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(str::trim)
        .find(|token| token.eq_ignore_ascii_case("upgrade"));
    let upgrade = if is_known_upgrade {
        connection_upgrade_token.map(|_| upgrade_value.clone())
    } else {
        None
    };
    // `RequestUtilities.GetHttpMethod` maps the known methods case-insensitively
    // to .NET's static `HttpMethod` instances, whose `ToString()` is the upper
    // case spelling; a custom method keeps the client's spelling. The request
    // line therefore never carries `get` where the original writes `GET`.
    // `HttpForwarder` forces an outgoing upgrade request to GET
    // (`destinationRequest.Method = HttpMethod.Get` on the `outgoingUpgrade`
    // branch, which WebSocket and SPDY upgrades all take).
    let method = if upgrade.is_some() {
        "GET"
    } else {
        outbound_method(&req.method)
    };
    // `Uri.Host` keeps the brackets of an IPv6 literal, so both the Host
    // header and the absolute-form request line carry them (`[::1]`), while
    // the dial host does not.
    let host_value = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut out = Vec::new();
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    if absolute {
        let scheme = if port == 443 { "https" } else { "http" };
        out.extend_from_slice(format!("{scheme}://{host_value}{}", req.path).as_bytes());
    } else {
        // Kestrel keeps an asterisk-form target out of `Request.Path` (it stays
        // in `RawTarget`), and YARP rebuilds the request URI from the empty
        // path, so the origin receives `OPTIONS / HTTP/1.1`, not `OPTIONS *`.
        if req.path == "*" {
            out.push(b'/');
        } else {
            out.extend_from_slice(req.path.as_bytes());
        }
    }
    out.extend_from_slice(if http10 {
        b" HTTP/1.0\r\n" as &[u8]
    } else {
        b" HTTP/1.1\r\n"
    });
    // `ReverseProxyHttpClientHandler.SendAsync` sets
    // `request.Headers.Host = uri.Host` - the URI's host, which never carries a
    // port - so the upstream Host header is always the bare host name, whatever
    // port is dialled. (The absolute-form request line keeps the host too; only
    // the scheme there depends on the port.)
    // `read_request` de-chunks a chunked body before returning. Forwarding the
    // original `Transfer-Encoding: chunked` alongside that decoded body would
    // make the upstream parse the body as chunk framing (GitHub answers every
    // page chunked, so every POST would break). The decoded body is re-framed
    // with a Content-Length instead.
    let mut body_was_framed = false;
    // WebSocket/other protocol upgrades are the one case where the hop-by-hop
    // `Upgrade` header must reach the origin; without it the 101 handshake can
    // never happen. `Upgrade` alone is not enough - RFC 7230 requires the
    // `Connection` header to nominate it.
    // .NET's `HttpHeaders` merges repeated values on serialization: Cookie
    // with "; ", User-Agent with " ", every other header with ", ". Names are
    // matched case-insensitively and the first spelling (canonical for known
    // headers) is written once.
    let mut merged: Vec<(String, String, Vec<&str>)> = Vec::new();
    let mut raw_content_length: Option<&str> = None;
    for (k, v) in &req.headers {
        let kl = k.to_lowercase();
        let name = canonical_header_name(k).unwrap_or(k.as_str()).to_string();
        if kl == "upgrade" {
            if upgrade.is_some() {
                push_header_value(&mut merged, &kl, name, v);
            }
            continue;
        }
        // `TransformRequestAsync` re-adds the first `trailers` token of an
        // HTTP/2 request's TE header(s) - the client's spelling of that token,
        // and only once however many TE lines carried it.
        if kl == "te" {
            if te_trailers && !merged.iter().any(|(key, _, _)| key == "te") {
                if let Some(token) = v
                    .split(',')
                    .map(|token| token.trim_matches(|c: char| c == ' ' || c == '\t'))
                    .find(|token| token.eq_ignore_ascii_case("trailers"))
                {
                    push_header_value(&mut merged, "te", "TE".to_string(), token);
                }
            }
            continue;
        }
        // YARP's excluded set. `Transfer-Encoding` falls through to the framing
        // branch below (it decides `body_was_framed`). `Expect` is not
        // excluded: YARP copies it, and the origin may answer a
        // `100-continue` request before reading the body (`EXPECT_100_TIMEOUT`).
        // `Trailer` is not in the excluded set either: the transformer copies
        // the declaration like any other header, even though the copied body
        // never carries the trailer fields themselves.
        if is_excluded_header(&kl) && kl != "transfer-encoding" {
            continue;
        }
        if kl == "content-length" {
            raw_content_length = Some(v.as_str());
        }
        if kl == "transfer-encoding" || kl == "content-length" {
            body_was_framed = true;
            continue;
        }
        if kl == "host" {
            continue;
        }
        let value: &str = if kl == "cookie" { v.trim() } else { v };
        push_header_value(&mut merged, &kl, name, value);
    }
    // Kestrel's TE+CL defence (`MessageBody.For`): the app - and therefore
    // YARP - sees the length under the custom `X-Content-Length` header after
    // `Content-Length` is removed, and the header rides upstream like any
    // other. It was added after the request was parsed, so it is the last
    // custom header HttpClient writes. An HTTP/2 client's `TE: trailers` with
    // a length is YARP's own transformation instead: the transformer drops the
    // length and invents no header.
    if !te_trailers && matches!(framing, Some(BodyFraming::Chunked)) {
        if let Some(value) = raw_content_length {
            push_header_value(
                &mut merged,
                "x-content-length",
                "X-Content-Length".to_string(),
                value,
            );
        }
    }
    // .NET writes `Content-Length: 0` when a method that must carry a body has no
    // content (`HttpConnection`'s request writer, `HttpMethod.MustHaveRequestBody`),
    // and YARP always hands the forwarder a content object - a bodyless POST
    // reaches the origin with an explicit zero length, not with no framing at all.
    // The flag is false only for the known GET/HEAD/DELETE/CONNECT/OPTIONS
    // (`MustHaveRequestBody`); every other method - TRACE, QUERY, custom names
    // included - is true. `method` is already the normalized spelling YARP
    // forwards, so the comparison is exact.
    // The same happens for any method whose bodyless request carries one of the
    // content headers: YARP's `AddHeader` creates an empty content object for it.
    let must_have_body = !matches!(method, "GET" | "HEAD" | "DELETE" | "CONNECT" | "OPTIONS");
    let has_content_header = req
        .headers
        .iter()
        .any(|(name, _)| !name.eq_ignore_ascii_case("content-length") && is_content_header(name));
    let zero_length = must_have_body || has_content_header;
    // Kestrel's enumerator fixes the order of its known request headers; YARP
    // copies them in that order and `SocketsHttpHandler` writes the store in
    // insertion order. Unknown headers keep the client's order, the transform
    // appends `TE: trailers`, the upgrade fixup appends `Connection`/`Upgrade`,
    // and HttpClient appends its chunked framing before the content headers.
    for lower in KNOWN_REQUEST_ORDER {
        if is_excluded_header(lower) || is_content_header(lower) {
            continue;
        }
        if *lower == "host" {
            out.extend_from_slice(format!("Host: {host_value}\r\n").as_bytes());
            continue;
        }
        append_request_header(&mut out, &merged, lower);
    }
    for (lower, name, values) in &merged {
        if is_content_header(lower)
            || matches!(lower.as_str(), "te" | "upgrade")
            || KNOWN_REQUEST_ORDER.contains(&lower.as_str())
        {
            continue;
        }
        out.extend_from_slice(
            format!("{name}: {}\r\n", join_request_values(lower, values)).as_bytes(),
        );
    }
    // `TransformRequestAsync` re-adds `TE: trailers`; the upgrade fixup then
    // restores `Connection` and every `Upgrade` value from the client.
    append_request_header(&mut out, &merged, "te");
    if upgrade.is_some() {
        if let Some(token) = connection_upgrade_token {
            out.extend_from_slice(format!("Connection: {token}\r\n").as_bytes());
        }
        append_request_header(&mut out, &merged, "upgrade");
    }
    // `HttpClient`'s framing decision appends the chunked coding after the
    // fixups and before the content headers.
    if matches!(framing, Some(BodyFraming::Chunked)) {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    // Content group: Content-Type first, then a client-declared length, the
    // remaining content headers in the client's order, and an empty content
    // object's computed zero at the end.
    append_request_header(&mut out, &merged, "content-type");
    let explicit_length = match framing {
        Some(BodyFraming::Length(n)) => Some(n.to_string()),
        None if body_was_framed => Some(req.body.len().to_string()),
        _ => None,
    };
    if let Some(length) = &explicit_length {
        out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
    }
    for (lower, name, values) in &merged {
        if !is_content_header(lower) || lower == "content-type" {
            continue;
        }
        out.extend_from_slice(
            format!("{name}: {}\r\n", join_request_values(lower, values)).as_bytes(),
        );
    }
    if explicit_length.is_none() && !matches!(framing, Some(BodyFraming::Chunked)) && zero_length {
        out.extend_from_slice(b"Content-Length: 0\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Read a response head (status line + headers) from a stream.
#[derive(Debug)]
pub struct ResponseHead {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    /// The status line's version was HTTP/1.0 (or earlier). 1.0 has no
    /// persistent connection by default: the stream may only be reused when
    /// the response explicitly carried `Connection: keep-alive`.
    pub http10: bool,
    /// Wire bytes this head consumed, every skipped informational response
    /// included. `HttpConnection` charges one 64 KiB budget per request and
    /// spends it on the status line, the headers and later the trailers, so
    /// the body relay needs what this head already took.
    pub wire_len: usize,
}

pub async fn read_response_head<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
) -> Option<ResponseHead> {
    read_response_head_checked(reader, timeout).await.ok()
}

/// Like [`read_response_head`], but distinguishes the header-length limit so
/// the caller can answer with HttpClient's exact failure message, and the
/// timeout so it can answer YARP's `RequestTimedOut` 504.
pub async fn read_response_head_checked<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
) -> Result<ResponseHead, HeadError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    read_response_head_checked_into(reader, timeout, &mut buf).await
}

/// [`read_response_head_checked`] with a caller-owned carry buffer, shared
/// with the Expect gate so a head split across its timeout window is resumed
/// rather than restarted mid-line.
pub async fn read_response_head_checked_into<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
    buf: &mut Vec<u8>,
) -> Result<ResponseHead, HeadError> {
    read_response_head_checked_into_after(reader, timeout, buf, 0).await
}

/// [`read_response_head_checked_into`] with the bytes the Expect gate already
/// spent on this request: `HttpConnection` keeps one counter for the whole
/// request, so a 100 Continue (or any skipped informational head) read before
/// the body leaves less for the final head and its trailers.
pub async fn read_response_head_checked_into_after<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
    buf: &mut Vec<u8>,
    charged: usize,
) -> Result<ResponseHead, HeadError> {
    let deadline = tokio::time::Instant::now() + timeout;
    // Every head on the way to the final response - informational ones
    // included - spends the same per-request budget in `HttpConnection`; the
    // reset happens once, before the first status line is parsed.
    let mut charged = charged;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let mut too_large = false;
        let limit = MAX_RESPONSE_HEADERS_LENGTH.saturating_sub(charged);
        let head = match tokio::time::timeout(
            left,
            read_one_response_head_into(reader, &mut too_large, buf, limit),
        )
        .await
        {
            Ok(Some(head)) => head,
            Ok(None) => {
                return Err(if too_large {
                    HeadError::TooLarge
                } else {
                    HeadError::Malformed
                });
            }
            // `HttpForwarder.ActivityTimeout` (100 s): the original cancels the
            // send and answers 504, it does not treat the silence as a
            // malformed header.
            Err(_) => return Err(HeadError::TimedOut),
        };
        charged += head.wire_len;
        // Every informational response except 101 is interim (HttpClient skips
        // 100, 102, 103 and any other 1xx alike, probe-confirmed with 104/199);
        // treating one as final made the real response look like a new one.
        if (100..200).contains(&head.status) && head.status != 101 {
            continue;
        }
        return Ok(ResponseHead {
            wire_len: charged,
            ..head
        });
    }
}

/// `SocketsHttpHandler.Expect100ContinueTimeout` (1 s): a request that carries
/// `Expect: 100-continue` waits this long for the origin's interim reply before
/// it starts sending the content.
pub(crate) const EXPECT_100_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether the request declares `Expect: 100-continue`. Kestrel's
/// `ProduceContinueAsync` compares only the first `Expect` value, exactly
/// `100-continue`; the header is still forwarded to the origin, whose reply
/// decides whether the body is sent at all.
pub(crate) fn expects_continue(req: &HttpRequest) -> bool {
    req.headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Expect"))
        .is_some_and(|(_, value)| value.eq_ignore_ascii_case("100-continue"))
}

/// `HttpConnection.ProcessResponse`'s rule for a final response that arrives
/// inside the `Expect: 100-continue` window: the payload still goes out -
/// whatever the status below 300, a request whose known length fits the
/// 1024-byte threshold, or a 401 session challenge - and only a `>= 300`
/// answer to an unknown or larger body cancels it.
pub fn early_final_send_body(head: &ResponseHead, content_length: Option<u64>) -> bool {
    if head.status < 300 {
        return true;
    }
    if is_session_authentication_challenge(head) {
        return true;
    }
    matches!(content_length, Some(len) if len <= 1024)
}

/// `AuthenticationHelper.IsSessionAuthenticationChallenge`: a 401 whose
/// `WWW-Authenticate` offers the NTLM or Negotiate scheme.
fn is_session_authentication_challenge(head: &ResponseHead) -> bool {
    if head.status != 401 {
        return false;
    }
    head.headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("WWW-Authenticate"))
        .any(|(_, value)| {
            value.split(',').any(|challenge| {
                let scheme = challenge
                    .trim_start()
                    .split(|c: char| c == ' ' || c == '\t')
                    .next()
                    .unwrap_or("");
                scheme.eq_ignore_ascii_case("NTLM") || scheme.eq_ignore_ascii_case("Negotiate")
            })
        })
}

/// `FormatException` text .NET raises for a header name that is not an RFC
/// token, when YARP copies the request headers onto the outgoing message.
pub const INVALID_HEADER_NAME_MESSAGE: &str = "The header name format is invalid.";

/// Whether every request header name is an RFC token - the grammar .NET's
/// `HttpHeaders` enforces when YARP creates the outgoing request.
pub fn header_names_are_tokens(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .all(|(name, _)| !name.is_empty() && name.bytes().all(is_token_byte))
}

/// Whether a request body still has bytes to send. A declared zero length and
/// a missing framing carry none, so there is nothing to gate on the origin's
/// interim reply.
pub(crate) fn framing_has_body(framing: Option<BodyFraming>) -> bool {
    match framing {
        Some(BodyFraming::Chunked) => true,
        Some(BodyFraming::Length(n)) => n > 0,
        Some(BodyFraming::None) | None => false,
    }
}

/// Read exactly one response head, informational ones included. The expect
/// gate needs the origin's `100 Continue` when it arrives; the skipping reader
/// would wait for a final response that cannot come before the body.
pub async fn read_single_response_head<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
) -> Result<ResponseHead, HeadError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    read_single_response_head_into(reader, timeout, &mut buf, MAX_RESPONSE_HEADERS_LENGTH).await
}

/// [`read_single_response_head`] with a caller-owned carry buffer: bytes taken
/// from the origin before the timeout stay in `buf` for the next reader (the
/// Expect window then resumes from a partial head instead of losing it).
/// `limit` is what the request's header budget still allows: an Expect gate
/// that already skipped informational heads keeps shrinking it.
pub async fn read_single_response_head_into<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: std::time::Duration,
    buf: &mut Vec<u8>,
    limit: usize,
) -> Result<ResponseHead, HeadError> {
    let mut too_large = false;
    let head = tokio::time::timeout(
        timeout,
        read_one_response_head_into(reader, &mut too_large, buf, limit),
    )
    .await
    .ok()
    .flatten();
    let Some(head) = head else {
        return Err(if too_large {
            HeadError::TooLarge
        } else {
            HeadError::Malformed
        });
    };
    Ok(head)
}

/// `SocketsHttpHandler.MaxResponseHeadersLength` (64 KiB). Exceeding it is a
/// specific HttpClient failure whose message YARP hands to the middleware.
pub const MAX_RESPONSE_HEADERS_LENGTH: usize = 65536;

/// Why no response head could be read: malformed input (generic request 502,
/// like any other send failure), the header length limit, or the 100 s
/// `ActivityTimeout` (answered 504 as `RequestTimedOut`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    Malformed,
    TooLarge,
    TimedOut,
}

/// Read one response head into `buf`, which the caller owns: when the future
/// is cancelled mid-head (the Expect window's timeout) the bytes already taken
/// from the origin stay in `buf`, and the next reader resumes from them
/// instead of parsing a truncated head.
async fn read_one_response_head_into<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    too_large: &mut bool,
    buf: &mut Vec<u8>,
    limit: usize,
) -> Option<ResponseHead> {
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte).await {
            Ok(0) => return None,
            Ok(_) => {
                buf.push(byte[0]);
                if head_is_complete(buf) {
                    break;
                }
                if buf.len() > limit {
                    *too_large = true;
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let wire_len = buf.len();
    let text = String::from_utf8_lossy(buf.as_slice()).to_string();
    let mut lines = text.lines();
    let _ = lines.next()?;
    // The status line is parsed from the raw bytes: SocketsHttpHandler decodes
    // the reason phrase as Latin-1 (0xE9 becomes U+00E9; UTF-8 bytes become two
    // Latin-1 characters) and keeps it verbatim, spaces included
    // (probe-confirmed: "200 OK  " carries both trailing spaces).
    let status_line = {
        let line_end = buf
            .iter()
            .position(|&byte| byte == b'\n')
            .unwrap_or(buf.len());
        let line = &buf[..line_end];
        line.strip_suffix(b"\r").unwrap_or(line)
    };
    // `ParseStatusLineCore` expects a response version of the form `HTTP/1.X`
    // with X a single digit (1.2…1.9 included); any other version token is an
    // invalid response.
    let space = status_line.iter().position(|&b| b == b' ')?;
    let (version, rest) = (&status_line[..space], &status_line[space + 1..]);
    if version.len() != 8 || &version[..7] != b"HTTP/1." || !version[7].is_ascii_digit() {
        return None;
    }
    let http10 = version[7] == b'0';
    let (code, reason) = match rest.iter().position(|&b| b == b' ') {
        Some(index) => (&rest[..index], latin1(&rest[index + 1..])),
        None => (rest, String::new()),
    };
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let status: u16 = std::str::from_utf8(code).ok()?.parse().ok()?;
    // Three digits parse to any 000-999: SocketsHttpHandler treats everything
    // outside 100-199 as the final response, and Kestrel copies the value
    // as-is (`StatusCode` has no range check), writing `HTTP/1.1 0 ` for an
    // origin that sent `HTTP/1.1 000`.
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // `ParseHeadersCore` unfolds obsolete line folding by replacing the
        // CRLF with two spaces; the continuation keeps its own leading OWS.
        // A fold with no header to attach to is an invalid line.
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some((_, value)) = headers.last_mut() else {
                return None;
            };
            // SocketsHttpHandler stores the unfolded bytes as they are; only
            // Kestrel's known-header setters validate the value later.
            value.push_str("  ");
            value.push_str(line);
            continue;
        }
        let (name, value) = line.split_once(':')?;
        // `AddResponseHeader` trims trailing spaces from the name before the
        // colon (tabs are left in place and fail the token check below).
        // The value is stored unvalidated; only Kestrel's known-header setters
        // reject characters, when YARP copies the head.
        let name = name.trim_end_matches(' ');
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            return None;
        }
        // SocketsHttpHandler's parser trims only SP/HTAB, like Kestrel's.
        headers.push((
            name.to_string(),
            value
                .trim_matches(|c: char| c == ' ' || c == '\t')
                .to_string(),
        ));
    }
    // The fold's trailing OWS is trimmed after unfolding, not per line.
    for (_, value) in headers.iter_mut() {
        let trimmed = value.trim_end_matches([' ', '\t']);
        value.truncate(trimmed.len());
    }
    // `HeaderDescriptor.GetHeaderValue` replaces every NUL, CR or LF byte
    // (`s_dangerousCharacterBytes`) with a space after the OWS trim, so the
    // strings YARP later copies never carry them.
    for (_, value) in headers.iter_mut() {
        if value.contains(['\0', '\r', '\n']) {
            *value = value
                .replace('\0', " ")
                .replace('\r', " ")
                .replace('\n', " ");
        }
    }
    // A complete head was parsed; the carry starts empty for the next read.
    buf.clear();
    Some(ResponseHead {
        status,
        reason,
        headers,
        http10,
        wire_len,
    })
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// The standard reason phrases, exactly `ReasonPhrases.GetReasonPhrase` from
/// `Microsoft.AspNetCore.WebUtilities` (reflection dump of the 8.0.28 shared
/// framework).
pub fn standard_reason(status: u16) -> Option<&'static str> {
    Some(match status {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        306 => "Switch Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        419 => "Authentication Timeout",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        499 => "Client Closed Request",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => return None,
    })
}

/// Kestrel renders the status line from `HttpResponse.ReasonPhrase`. YARP
/// copies the destination's phrase whenever it differs from the standard text
/// (`CopyResponseStatusAndHeadersAsync`), and `SocketsHttpHandler` stores an
/// **empty** string for a status line without reason text - so an absent
/// origin phrase stays absent, leaving the trailing space before the CRLF.
/// The text is ASCII-encoded with `?` for every non-ASCII character ("café"
/// goes out as "caf?", probe-confirmed).
pub fn reason_phrase(reason: &str, _status: u16) -> String {
    // `Encoding.ASCII` replaces every UTF-16 code unit above 0x7F with '?', so
    // an astral character becomes two question marks; the substitution runs
    // over `encode_utf16`, not Unicode scalars.
    reason
        .encode_utf16()
        .map(|unit| {
            if unit <= 0x7f {
                unit as u8 as char
            } else {
                '?'
            }
        })
        .collect()
}

/// The current time as an RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37
/// GMT`), the format Kestrel writes in its `Date` header.
pub fn http_date_now() -> String {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    http_date(unix)
}

/// Format a Unix timestamp as IMF-fixdate (civil-date conversion from the
/// days-since-epoch algorithm, no external dependency).
pub fn http_date(unix: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (unix / 86_400) as i64;
    let rem = unix % 86_400;
    let (hour, minute, second) = (rem / 3_600, (rem / 60) % 60, rem % 60);
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    // 1970-01-01 was a Thursday (`days == 0`).
    let weekday = ((days % 7) + 4).rem_euclid(7) as usize;
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

/// Kestrel's connection header for a locally generated response: an explicit
/// close wins, an HTTP/1.0 client that asked for keep-alive gets the header,
/// and an HTTP/1.1 client gets none.
pub fn connection_header(http10: bool, client_close: bool) -> Option<&'static str> {
    if client_close {
        Some("close")
    } else if http10 {
        Some("keep-alive")
    } else {
        None
    }
}

/// YARP's `HttpTransformer.IsBodylessStatusCode`, i.e. the statuses whose
/// `Content-Length: 0` is removed from the forwarded response: 1xx, 204 and
/// 205. A 304 is deliberately absent - its length is resource metadata and is
/// forwarded even when zero.
pub(crate) fn drops_zero_content_length(status: u16) -> bool {
    (100..200).contains(&status) || status == 204 || status == 205
}

/// `HttpContentHeaders.ContentLength` stores a number, so the `ToString() == "0"`
/// test in `TransformResponseAsync` sees one canonical spelling: any all-digit
/// value - leading zeros included - that equals zero is a zero here too.
pub(crate) fn content_length_is_zero(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty() && value.bytes().all(|byte| byte == b'0')
}

/// Kestrel's `HttpUtilities.IsHostHeaderValid` (with `AllowEmptyHosts`): either
/// `[IPv6]` with at least three characters inside and an optional `:port`, or a
/// run of `!$&'()-._~`/alphanumerics with an optional all-digit port. Empty is
/// valid.
pub(crate) fn is_valid_host_header(host: &str) -> bool {
    const ALLOWED: &[u8] =
        b"!$&'()-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let bytes = host.as_bytes();
    let Some(&first) = bytes.first() else {
        return true;
    };
    if first == b'[' {
        for (i, &byte) in bytes.iter().enumerate().skip(1) {
            if byte == b']' {
                if i < 4 {
                    return false;
                }
                return i + 1 == bytes.len() || valid_port_tail(bytes, i + 1);
            }
            if !byte.is_ascii_hexdigit() && byte != b':' && byte != b'.' {
                return false;
            }
        }
        false
    } else if first == b':' {
        false
    } else {
        match bytes.iter().position(|byte| !ALLOWED.contains(byte)) {
            None => true,
            Some(offset) => valid_port_tail(bytes, offset),
        }
    }
}

/// `IsHostPortValid`: a colon followed by at least one digit, nothing else.
fn valid_port_tail(bytes: &[u8], offset: usize) -> bool {
    bytes.get(offset) == Some(&b':')
        && bytes.len() > offset + 1
        && bytes[offset + 1..].iter().all(|byte| byte.is_ascii_digit())
}

/// `DomainNameHelper.IsValid` for the ASCII hosts `Uri` sees here (the reader
/// rejects non-ASCII targets earlier, so the IRI branch cannot add anything):
/// dot-separated labels of one to 63 characters over `[A-Za-z0-9_-]`, each
/// starting with a letter or digit, with a single trailing dot allowed. A raw
/// `%`, `!` or other punctuation, an empty label or a leading `-` makes
/// `Uri.TryCreate` fail, which Kestrel answers with a 400.
fn uri_dns_host_valid(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    !host.is_empty()
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        })
}

/// `IPv6AddressHelper.ParseCanonicalName`: lower-case hex groups, the *first*
/// longest run of two or more zero groups compressed, an all-zero address as
/// `::`, and the dotted-decimal tail `ShouldHaveIpv4Embedded` asks for. The
/// Host comparison against `Uri.Authority` needs exactly this spelling, and
/// the same parse rejects literals the Host grammar alone would accept (a
/// group count over eight, a fifth hex digit, a second `::`).
fn dotnet_ipv6_form(address: std::net::Ipv6Addr) -> String {
    let groups = address.segments();
    let mut compressed = None;
    let mut run_len = 0;
    let mut best_len = 0;
    for (i, &group) in groups.iter().enumerate() {
        if group == 0 {
            run_len += 1;
            if run_len > best_len {
                best_len = run_len;
                compressed = Some(i + 1 - run_len);
            }
        } else {
            run_len = 0;
        }
    }
    let compressed = compressed.filter(|_| best_len > 1);
    let embedded = should_have_ipv4_embedded(&groups);
    let mut out = String::from("[");
    for (i, &group) in groups.iter().enumerate() {
        if embedded && i == 6 {
            out.push(':');
            let low = groups[7];
            out.push_str(&format!(
                "{}.{}.{}.{}",
                group >> 8,
                group & 0xff,
                low >> 8,
                low & 0xff
            ));
            break;
        }
        if let Some(start) = compressed {
            if i == start {
                out.push(':');
            }
            if i >= start && start + best_len == 8 {
                out.push(':');
                break;
            }
            if i < start || i >= start + best_len {
                if i != 0 {
                    out.push(':');
                }
                out.push_str(&format!("{group:x}"));
            }
            continue;
        }
        if i != 0 {
            out.push(':');
        }
        out.push_str(&format!("{group:x}"));
    }
    out.push(']');
    out
}

/// `IPv6AddressHelper.ShouldHaveIpv4Embedded`: the IPv4-compatible and
/// IPv4-mapped prefixes with a non-zero low half, plus the `…:0:5efe:` form.
fn should_have_ipv4_embedded(groups: &[u16; 8]) -> bool {
    let compatible_or_mapped = groups[0] == 0
        && groups[1] == 0
        && groups[2] == 0
        && groups[3] == 0
        && groups[6] != 0
        && ((groups[4] == 0 && (groups[5] == 0 || groups[5] == u16::MAX))
            || (groups[4] == u16::MAX && groups[5] == 0));
    compatible_or_mapped || (groups[4] == 0 && groups[5] == 24318)
}

/// `Uri.Authority` for an absolute-form target: userinfo dropped, host
/// lower-cased, and the port left out when it is the scheme's default. `None`
/// when the target cannot be parsed (`Uri.TryCreate` failure), which Kestrel
/// rejects with a 400.
pub(crate) fn absolute_target_authority(target: &str) -> Option<String> {
    let (rest, default_port) = if target
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        (&target[7..], 80u16)
    } else if target
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        (&target[8..], 443u16)
    } else {
        return None;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    // `Uri` splits the userinfo at the *first* `@` (`CheckAuthorityHelper`),
    // so a second one stays inside the host candidate and fails validation.
    let authority = match authority.find('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    if let Some(braced) = authority.strip_prefix('[') {
        return absolute_target_ipv6_authority(braced, default_port);
    }
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        if port.is_empty() {
            // "host:" is the same URI as "host": the empty port is the default
            // one. A host that itself carries a colon ("host:8080:") is not a
            // URI at all (`Uri` reports a bad port).
            if host.contains(':') {
                return None;
            }
            (host, None)
        } else {
            (host, Some(port))
        }
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return None;
    }
    // `Uri` rejects the authority before Kestrel ever looks at the Host header
    // (probe: "ho!st", ".com", "x..y" and a 64-character label all fail
    // `Uri.TryCreate`).
    if !uri_dns_host_valid(host) {
        return None;
    }
    let host = host.to_ascii_lowercase();
    match port {
        None => Some(host),
        Some(port) => {
            let port: u16 = port.parse().ok()?;
            if port == default_port {
                Some(host)
            } else {
                Some(format!("{host}:{port}"))
            }
        }
    }
}

/// The bracketed branch of [`absolute_target_authority`]: `Uri` renders the
/// canonical form (see [`dotnet_ipv6_form`]) and the Host has to spell the
/// same. A scope id keeps `Ipv6AddressHelper`'s free-form text; a Host with
/// `%` never passes Kestrel's grammar, so that spelling only reaches the
/// pipeline when HTTP/1.0 leaves the header out.
fn absolute_target_ipv6_authority(braced: &str, default_port: u16) -> Option<String> {
    let close = braced.find(']')?;
    let inside = &braced[..close];
    let after = &braced[close + 1..];
    let port = match after {
        "" => None,
        // `Uri` accepts an empty port here too ("[::1]:").
        after => match after.strip_prefix(':')? {
            "" => None,
            port => Some(port),
        },
    };
    let (address, scope) = match inside.split_once('%') {
        Some((address, scope)) => (address, Some(scope)),
        None => (inside, None),
    };
    let address: std::net::Ipv6Addr = address.parse().ok()?;
    let host = match scope {
        Some(scope) => format!("[{address}%{scope}]"),
        None => dotnet_ipv6_form(address),
    };
    match port {
        None => Some(host),
        Some(port) => {
            let port: u16 = port.parse().ok()?;
            if port == default_port {
                Some(host)
            } else {
                Some(format!("{host}:{port}"))
            }
        }
    }
}

/// `Uri.IsDefaultPort` for an absolute target: its authority omits the port
/// or spells out the scheme's default one.
fn absolute_target_is_default_port(target: &str, default_port: u16) -> bool {
    let Some(rest) = strip_absolute_scheme(target) else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    let port = if let Some(rest) = authority.strip_prefix('[') {
        match rest.find(']') {
            Some(close) => authority[close + 2..].strip_prefix(':'),
            None => None,
        }
    } else {
        authority.rsplit_once(':').map(|(_, port)| port)
    };
    match port {
        None => true,
        // A written-but-empty port keeps the default one (`Uri.IsDefaultPort`).
        Some(port) => port.is_empty() || port.parse::<u16>().ok() == Some(default_port),
    }
}

/// YARP's `RequestUtilities._contentHeaders`: adding one of these to a
/// bodyless proxy request makes YARP create an empty content object, so the
/// origin sees an explicit `Content-Length: 0` next to the header.
fn is_content_header(name: &str) -> bool {
    const CONTENT_HEADERS: [&str; 11] = [
        "allow",
        "content-disposition",
        "content-encoding",
        "content-language",
        "content-length",
        "content-location",
        "content-md5",
        "content-range",
        "content-type",
        "expires",
        "last-modified",
    ];
    CONTENT_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

/// .NET's `KnownHeaders` spellings: any casing of a known header is stored and
/// re-serialized under this name (HttpClient canonicalizes both what it parses
/// and what YARP hands it); unknown headers keep the casing they arrived with.
pub fn canonical_header_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    Some(match lower.as_str() {
        "accept" => "Accept",
        "accept-charset" => "Accept-Charset",
        "accept-encoding" => "Accept-Encoding",
        "accept-language" => "Accept-Language",
        "accept-patch" => "Accept-Patch",
        "accept-ranges" => "Accept-Ranges",
        "access-control-allow-credentials" => "Access-Control-Allow-Credentials",
        "access-control-allow-headers" => "Access-Control-Allow-Headers",
        "access-control-allow-methods" => "Access-Control-Allow-Methods",
        "access-control-allow-origin" => "Access-Control-Allow-Origin",
        "access-control-expose-headers" => "Access-Control-Expose-Headers",
        "access-control-max-age" => "Access-Control-Max-Age",
        "age" => "Age",
        "allow" => "Allow",
        "alt-svc" => "Alt-Svc",
        "alt-used" => "Alt-Used",
        "authorization" => "Authorization",
        "cache-control" => "Cache-Control",
        "connection" => "Connection",
        "content-disposition" => "Content-Disposition",
        "content-encoding" => "Content-Encoding",
        "content-language" => "Content-Language",
        "content-length" => "Content-Length",
        "content-location" => "Content-Location",
        "content-md5" => "Content-MD5",
        "content-range" => "Content-Range",
        "content-security-policy" => "Content-Security-Policy",
        "content-type" => "Content-Type",
        "cookie" => "Cookie",
        "cookie2" => "Cookie2",
        "date" => "Date",
        "etag" => "ETag",
        "expect" => "Expect",
        "expect-ct" => "Expect-CT",
        "expires" => "Expires",
        "from" => "From",
        "grpc-encoding" => "grpc-encoding",
        "grpc-message" => "grpc-message",
        "grpc-status" => "grpc-status",
        "host" => "Host",
        "if-match" => "If-Match",
        "if-modified-since" => "If-Modified-Since",
        "if-none-match" => "If-None-Match",
        "if-range" => "If-Range",
        "if-unmodified-since" => "If-Unmodified-Since",
        "keep-alive" => "Keep-Alive",
        "last-modified" => "Last-Modified",
        "link" => "Link",
        "location" => "Location",
        "max-forwards" => "Max-Forwards",
        "origin" => "Origin",
        "p3p" => "P3P",
        "pragma" => "Pragma",
        "proxy-authenticate" => "Proxy-Authenticate",
        "proxy-authorization" => "Proxy-Authorization",
        "proxy-connection" => "Proxy-Connection",
        "proxy-support" => "Proxy-Support",
        "range" => "Range",
        "referer" => "Referer",
        "referrer-policy" => "Referrer-Policy",
        "refresh" => "Refresh",
        "retry-after" => "Retry-After",
        "sec-websocket-accept" => "Sec-WebSocket-Accept",
        "sec-websocket-extensions" => "Sec-WebSocket-Extensions",
        "sec-websocket-key" => "Sec-WebSocket-Key",
        "sec-websocket-protocol" => "Sec-WebSocket-Protocol",
        "sec-websocket-version" => "Sec-WebSocket-Version",
        "server" => "Server",
        "server-timing" => "Server-Timing",
        "set-cookie" => "Set-Cookie",
        "set-cookie2" => "Set-Cookie2",
        "strict-transport-security" => "Strict-Transport-Security",
        "te" => "TE",
        "trailer" => "Trailer",
        "transfer-encoding" => "Transfer-Encoding",
        "tsv" => "TSV",
        "upgrade" => "Upgrade",
        "upgrade-insecure-requests" => "Upgrade-Insecure-Requests",
        "user-agent" => "User-Agent",
        "vary" => "Vary",
        "via" => "Via",
        "warning" => "Warning",
        "www-authenticate" => "WWW-Authenticate",
        "x-aspnet-version" => "X-AspNet-Version",
        "x-cache" => "X-Cache",
        "x-content-duration" => "X-Content-Duration",
        "x-content-type-options" => "X-Content-Type-Options",
        "x-frame-options" => "X-Frame-Options",
        "x-msedge-ref" => "X-MSEdge-Ref",
        "x-powered-by" => "X-Powered-By",
        "x-request-id" => "X-Request-ID",
        "x-ua-compatible" => "X-UA-Compatible",
        "x-xss-protection" => "X-XSS-Protection",
        _ => return None,
    })
}

/// YARP's `RequestUtilities._headersToExclude`: hop-by-hop and proxy-only
/// headers that are copied on neither the request nor the response leg.
pub(crate) fn is_excluded_header(name: &str) -> bool {
    const EXCLUDED: [&str; 17] = [
        "connection",
        "transfer-encoding",
        "keep-alive",
        "upgrade",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authentication-info",
        "proxy-authorization",
        "proxy-features",
        "proxy-instruction",
        "security-scheme",
        "alpn",
        "close",
        "http2-settings",
        "upgrade-insecure-requests",
        "te",
        "alt-svc",
    ];
    EXCLUDED
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

/// `ReverseProxyHttpClient.SendAsync` appends its product name to the `Server`
/// header of every proxied response (`Constants.HARDCODED_APP_NAME_NEW =
/// "WattToolkit"`); YARP then forwards the header as usual.
///
/// `response.Headers.Server.TryParseAdd(PRODUCT)` adds a product *value*, and
/// Kestrel writes every value of a header on its own line. An origin `Server`
/// header therefore stays untouched and the product becomes its own
/// `Server: WattToolkit` line - not a `, WattToolkit` suffix on the first line.
pub fn append_server_product(head: &mut ResponseHead) {
    const PRODUCT: &str = "WattToolkit";
    head.headers
        .push(("Server".to_string(), PRODUCT.to_string()));
}

/// Whether the response is chunk-framed. `HttpGeneralHeaders.GetTransferEncodingChunked`
/// is true when any parsed coding equals the parameterless `chunked` token -
/// `TransferCodingHeaderValue.Equals` compares the value case-insensitively, so
/// the position does not matter and `chunked, gzip` counts like `gzip, chunked`.
fn transfer_coding_has_chunked(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
        .flat_map(|(_, v)| v.split(','))
        .map(|token| token.trim_matches(|c: char| c == ' ' || c == '\t'))
        .any(|token| token.eq_ignore_ascii_case("chunked"))
}

/// The `Content-Length` value SocketsHttpHandler's receive path frames a
/// response with: `HttpContentHeaders.ContentLength` runs the first raw value
/// through `Int64NumberHeaderParser`. Only the first value ever parses - the
/// parser has `supportsMultipleValues: false`, so every later stored value is
/// an `InvalidValue` - and `GetSingleParsedValue` yields the parsed number only
/// when that first parse succeeded. The grammar is `GetNumberLength` (an ASCII
/// digit run of 1..=19 chars), `long.TryParse` with `NumberStyles.None`
/// (digits only, invariant, no sign or whitespace) and then a trailing run of
/// spaces/tabs only: a comma or any other trailing character (including
/// RFC 7230's `5, 5` list form) invalidates the value. An invalid or absent
/// length leaves the body close-delimited.
pub(crate) fn receive_content_length(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let len = i - start;
    if !(1..=19).contains(&len) {
        return None;
    }
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i != bytes.len() {
        return None;
    }
    value[start..start + len]
        .parse::<i64>()
        .ok()
        .map(|v| v as u64)
}

/// Whether the response body carries its own length - `Content-Length`,
/// chunked, or no body at all - so a relay can know where it ends without the
/// connection closing. Only such a response may keep the client connection, and
/// only such an upstream connection may be pooled.
pub fn response_is_framed(head: &ResponseHead, request_method: &str) -> bool {
    // `SocketsHttpHandler` keeps only HEAD, 204 and 304 out of the length
    // rules; a 205 still selects a transfer coding or a length (and a 205
    // without either runs to the connection close, so it is not reusable).
    let bodyless = request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&head.status)
        || head.status == 204
        || head.status == 304;
    let transfer_encoding = head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"));
    let chunked = transfer_coding_has_chunked(&head.headers);
    // `HttpTransformer.TransformResponseAsync` removes the copied
    // `Content-Length` whenever the origin sent any `Transfer-Encoding`, so a
    // non-chunked coding leaves the relay without a length to advertise: the
    // entity bytes are re-chunked for HTTP/1.1 or close-delimited for 1.0, and
    // this predicate stays false because the copied head carries no framing.
    let content_length = !transfer_encoding
        && head
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Length"));
    bodyless || chunked || content_length
}

/// Whether the origin asked to close the connection (`Connection: close`).
/// HttpClient never pools such a connection, even when the response is framed.
/// Whether the origin's connection must be retired instead of pooled.
///
/// `SocketsHttpHandler` keeps a response connection only when it saw no
/// `Connection: close` token and, for an HTTP/1.0 (or earlier) response, saw an
/// explicit `Connection: keep-alive`; 1.0 has no persistent connection by
/// default, so a 1.0 response that does not ask to stay open is dropped.
pub(crate) fn origin_wants_close(head: &ResponseHead) -> bool {
    let mut close = false;
    let mut keep_alive = false;
    for (k, v) in &head.headers {
        if !k.eq_ignore_ascii_case("Connection") {
            continue;
        }
        for token in v.split(',') {
            let token = token.trim();
            if token.eq_ignore_ascii_case("close") {
                close = true;
            } else if token.eq_ignore_ascii_case("keep-alive") {
                keep_alive = true;
            }
        }
    }
    // `HttpConnection.ProcessKeepAliveHeader`: `timeout=0/1` or `max=0`
    // retire the connection; a `timeout>=2` only caps its idle reuse.
    close || keep_alive_retires(head) || (head.http10 && !keep_alive)
}

/// `Keep-Alive: timeout=N` / `max=0` (`ProcessKeepAliveHeader`): a `timeout`
/// of 0 or 1 closes the connection, `max=0` the same. The list parsing is
/// `GetNameValueListLength`-style: a value the parser rejects is ignored
/// wholesale (no effect), items are comma-separated and OWS-trimmed, the name
/// is a token, and the value is a token or a quoted string.
fn keep_alive_retires(head: &ResponseHead) -> bool {
    for (k, v) in &head.headers {
        if !k.eq_ignore_ascii_case("Keep-Alive") {
            continue;
        }
        let Some(items) = parse_name_value_list(v) else {
            continue;
        };
        for (name, value) in items {
            if name.eq_ignore_ascii_case("timeout") {
                if let Some(raw) = value.as_deref() {
                    if let Some(seconds) = parse_int32_header(raw) {
                        if (0..=1).contains(&seconds) {
                            return true;
                        }
                    }
                }
            } else if name.eq_ignore_ascii_case("max") && value.as_deref() == Some("0") {
                return true;
            }
        }
    }
    false
}

/// `Keep-Alive: timeout=N` with `N >= 2` caps how long the origin connection
/// may idle (`_keepAliveTimeoutSeconds = N - 1`). A later valid `timeout`
/// overrides an earlier one; `0/1` is the retire case (`keep_alive_retires`),
/// not a limit.
pub(crate) fn keep_alive_idle_limit(head: &ResponseHead) -> Option<std::time::Duration> {
    let mut limit: Option<std::time::Duration> = None;
    for (k, v) in &head.headers {
        if !k.eq_ignore_ascii_case("Keep-Alive") {
            continue;
        }
        let Some(items) = parse_name_value_list(v) else {
            continue;
        };
        for (name, value) in items {
            if !name.eq_ignore_ascii_case("timeout") {
                continue;
            }
            if let Some(raw) = value.as_deref() {
                if let Some(seconds) = parse_int32_header(raw) {
                    if seconds >= 2 {
                        limit = Some(std::time::Duration::from_secs(seconds as u64 - 1));
                    }
                }
            }
        }
    }
    limit
}

/// `NameValueHeaderValue` list parsing (`GetNameValueListLength`): commas
/// separate items, empty items are skipped, each item is `token[=token|"quoted"]`
/// with OWS around the separator and the `=`. `None` when any item is invalid.
fn parse_name_value_list(value: &str) -> Option<Vec<(String, Option<String>)>> {
    let bytes = value.as_bytes();
    let mut items = Vec::new();
    let mut i = 0usize;
    loop {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            return Some(items);
        }
        let start = i;
        while i < bytes.len() && is_token_byte(bytes[i]) {
            i += 1;
        }
        if i == start {
            return None;
        }
        let name = String::from_utf8_lossy(&bytes[start..i]).into_owned();
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let mut parsed_value = None;
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                // `NameValueHeaderValue.Value` keeps the quotes, so a quoted
                // `"5"` fails both the integer parse and the `max=0` compare.
                parsed_value = Some(format!(
                    "\"{}\"",
                    String::from_utf8_lossy(&bytes[vstart..i])
                ));
                i += 1;
            } else {
                let vstart = i;
                while i < bytes.len() && is_token_byte(bytes[i]) {
                    i += 1;
                }
                if i == vstart {
                    return None;
                }
                parsed_value = Some(String::from_utf8_lossy(&bytes[vstart..i]).into_owned());
            }
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
        }
        items.push((name, parsed_value));
        if i >= bytes.len() {
            return Some(items);
        }
        if bytes[i] != b',' {
            return None;
        }
        i += 1;
    }
}

/// `HeaderUtilities.TryParseInt32`: `int.TryParse` with `NumberStyles.None` -
/// digits only, no sign and no whitespace.
fn parse_int32_header(value: &str) -> Option<i32> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<i32>().ok()
}

/// Stream the response (head already read) back to the client.
///
/// The body is relayed in Kestrel's own framing: a chunked body is re-chunked
/// with canonical size lines (chunk extensions and padding are dropped), and
/// the source trailer section only reaches an HTTP/2 downstream (the
/// `stream_response_body_for_h2_downstream` wrapper); an HTTP/1.1 client never
/// receives it. De-chunking while keeping `Transfer-Encoding: chunked` would
/// tell the client to parse raw entity bytes as chunk headers, so every
/// chunked response (GitHub's HTML/JSON among them) would be corrupted.
///
/// `request_method` only decides whether a body can exist at all: a `HEAD`
/// answer (and `1xx`/`204`/`304`) carries no body even though it may advertise a
/// `Content-Length`, and reading one would block until the upstream closes.
/// Relay the response body, returning whether the connection can be reused and
/// how many bytes were handed to the client.
pub async fn stream_response_body<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
) -> Result<(bool, u64), ()> {
    stream_response_body_inner(reader, writer, head, request_method, false, None, None)
        .await
        .map(|(keep, moved, _origin_clean)| (keep, moved))
}

/// Like `stream_response_body`, but for a request whose client-connection
/// semantics are known: Kestrel writes `Connection: close`/`keep-alive` from
/// the client's own connection state, and re-chunks a close-delimited body for
/// an HTTP/1.1 client so the connection can stay alive.
#[allow(clippy::too_many_arguments)]
pub async fn stream_response_body_for_client<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
    http10: bool,
    client_close: bool,
) -> Result<(bool, u64, bool), ()> {
    stream_response_body_inner(
        reader,
        writer,
        head,
        request_method,
        false,
        None,
        Some((http10, client_close)),
    )
    .await
}

/// Like `stream_response_body_for_client`, but the body is destined for the
/// in-process duplex of an HTTP/2 downstream. `Http2Stream` is Kestrel's only
/// implementation of a writable `IHttpResponseTrailersFeature`, so the source
/// trailer section rides this stream's chunked framing; the h2 stage re-parses
/// it and sends the fields as trailing HEADERS. An HTTP/1.1 client never sees
/// them - YARP's `TransformResponseTrailersAsync` gets a null feature there.
#[allow(clippy::too_many_arguments)]
pub async fn stream_response_body_for_h2_downstream<
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
>(
    reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
    http10: bool,
    client_close: bool,
) -> Result<(bool, u64, bool), ()> {
    let mut trailers: Vec<(String, String)> = Vec::new();
    stream_response_body_inner(
        reader,
        writer,
        head,
        request_method,
        false,
        Some(&mut trailers),
        Some((http10, client_close)),
    )
    .await
}

/// Like `stream_response_body`, but a chunked body is **decoded**: only the
/// chunk data is written, without chunk sizes, CRLFs or trailers.
///
/// HTTP/2 has no chunked transfer coding; a relayed h1 chunk frame would be
/// handed to the browser as entity bytes and corrupt gzip/brotli pages. This is
/// the variant the h2 stream writer uses.
#[allow(clippy::result_unit_err)]
pub async fn stream_response_body_decoded<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
) -> Result<(bool, u64), ()> {
    stream_response_body_inner(reader, writer, head, request_method, true, None, None)
        .await
        .map(|(keep, moved, _origin_clean)| (keep, moved))
}

/// Like `stream_response_body_decoded`, but also returns the chunked trailer
/// section, so an HTTP/2 downstream can send it as trailing headers.
#[allow(clippy::result_unit_err)]
pub async fn stream_response_body_decoded_with_trailers<
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
>(
    reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
) -> Result<(bool, u64, Vec<(String, String)>), ()> {
    let mut trailers = Vec::new();
    let (keep, moved, _origin_clean) = stream_response_body_inner(
        reader,
        writer,
        head,
        request_method,
        true,
        Some(&mut trailers),
        None,
    )
    .await?;
    Ok((keep, moved, trailers))
}

/// Like [`stream_response_body_decoded_with_trailers`], but for an h2 client
/// stream: the client-connection semantics are known, so a mid-body origin
/// failure appends `HandleErrorAsync`'s text as DATA frames and the stream ends
/// normally instead of being reset.
#[allow(clippy::result_unit_err)]
pub async fn stream_response_body_decoded_with_trailers_for_h2<
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
>(
    reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
) -> Result<(bool, u64, Vec<(String, String)>), ()> {
    let mut trailers = Vec::new();
    let (keep, moved, _origin_clean) = stream_response_body_inner(
        reader,
        writer,
        head,
        request_method,
        true,
        Some(&mut trailers),
        Some((false, false)),
    )
    .await?;
    Ok((keep, moved, trailers))
}

/// Kestrel's generated response-header bit order (`HttpResponseHeaders`),
/// starting after Connection/Content-Type/Date/Server. Content-Length and
/// Connection are written before it; unknown headers follow in insertion order.
pub(crate) const KNOWN_RESPONSE_ORDER: [&str; 34] = [
    "accept-ranges",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "age",
    "allow",
    "alt-svc",
    "cache-control",
    "content-encoding",
    "content-language",
    "content-location",
    "content-md5",
    "content-range",
    "etag",
    "expires",
    "grpc-encoding",
    "keep-alive",
    "last-modified",
    "location",
    "pragma",
    "proxy-authenticate",
    "proxy-connection",
    "retry-after",
    "set-cookie",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "vary",
    "via",
    "warning",
    "www-authenticate",
];

/// Append every value of one header, one line per value (Kestrel writes
/// repeated response headers as separate lines). Returns whether any existed.
pub(crate) fn append_header_values(
    out: &mut Vec<u8>,
    head: &ResponseHead,
    lower: &str,
    name: &str,
) -> bool {
    let mut found = false;
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case(lower) {
            out.extend_from_slice(format!("{name}: {v}\r\n").as_bytes());
            found = true;
        }
    }
    found
}

/// Returns `(keep_client, moved, origin_clean)`: `origin_clean` is false when
/// the origin body broke mid-stream. An HTTP/1.1 client is then aborted once
/// the response had started (no clean end), or answered with a fresh 502 while
/// it had not; either way the upstream connection must not be pooled.
async fn stream_response_body_inner<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    mut reader: &mut R,
    writer: &mut W,
    head: &ResponseHead,
    request_method: &str,
    decode_chunked: bool,
    mut trailers: Option<&mut Vec<(String, String)>>,
    client: Option<(bool, bool)>,
) -> Result<(bool, u64, bool), ()> {
    // Every byte this function hands to the client is traffic, exactly what the
    // original's `FlowAnalyzeStream` counts on the connection; the counter is the
    // wrapper, so nothing below has to remember to add up what it wrote.
    let mut writer = CountedWrite {
        inner: writer,
        moved: 0,
        pending_head: None,
        empty_head: None,
    };
    // `HttpConnection` spends one 64 KiB budget per request: the status line
    // and the header lines were charged when this head was read, so a chunked
    // body's trailer section continues from what is left.
    let trailer_budget = MAX_RESPONSE_HEADERS_LENGTH.saturating_sub(head.wire_len);
    // YARP's `IsBodylessStatusCode` (1xx, 204, 205, 304); `HEAD` adds no body
    // by method. A 205 is terminated by its headers, never by a close.
    let status_bodyless = (100..200).contains(&head.status)
        || head.status == 204
        || head.status == 205
        || head.status == 304;
    let bodyless = request_method.eq_ignore_ascii_case("HEAD") || status_bodyless;
    let transfer_encoding = head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"));
    // The origin read is framed the way `HttpConnection.ProcessResponse`
    // orders it: chunked first, then the `Content-Length` value - a transfer
    // coding only changes the *copied head* (YARP drops the length), not how
    // the entity bytes are delimited on this side.
    let content_length: Option<usize> = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| receive_content_length(v))
        .and_then(|len| usize::try_from(len).ok());
    let chunked = transfer_coding_has_chunked(&head.headers);
    // YARP strips the upstream `Connection` header before the response reaches
    // the client; Kestrel then writes the connection headers from the *client's*
    // state. A close-delimited body cannot mark its end without closing, so an
    // HTTP/1.1 client gets it re-chunked (Kestrel's own behavior) while an
    // HTTP/1.0 client keeps the close-delimited shape.
    let framed = response_is_framed(head, request_method);
    let (http10, client_close) = client.unwrap_or((false, false));
    // A 205 whose destination answered with a body: SocketsHttpHandler reads it
    // (the status is not bodyless there), while Kestrel's client-facing 205 is
    // bodyless. The head must not advertise any framing of its own — no
    // re-chunking — and the connection closes once the origin body is drained.
    // HEAD never reads a body upstream, so its advertised length is metadata
    // and the connection stays reusable.
    let discard_205 = head.status == 205
        && !request_method.eq_ignore_ascii_case("HEAD")
        && (chunked || content_length.is_some_and(|len| len > 0) || !framed);
    // HTTP/1.0 has no chunked transfer coding: Kestrel decodes such a body and
    // close-delimits it (TE stripped, connection closes).
    let chunked_for_10 = client.is_some() && http10 && chunked;
    // A close-delimited body is re-chunked for a real HTTP/1.1 client (Kestrel's
    // own framing); an h2 downstream (`trailers.is_some()`) receives the entity
    // bytes raw, because DATA frames are self-delimiting and must not carry
    // HTTP/1.1 chunk framing.
    let chunk_unframed =
        client.is_some() && !framed && !http10 && !discard_205 && trailers.is_none();
    // A zero length behind a non-chunked coding finishes as `Content-Length: 0`
    // (Kestrel never starts chunking an empty body), which also keeps an
    // HTTP/1.0 answer alive when the client asked to stay.
    let zero_length_coding =
        transfer_encoding && !chunked && content_length == Some(0) && !bodyless && !discard_205;
    let keep_alive = if discard_205 {
        false
    } else {
        match client {
            Some(_) if client_close => false,
            Some(_) => (framed && !chunked_for_10) || chunk_unframed || zero_length_coding,
            None => framed,
        }
    };

    let first_content_length = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, v)| v.as_str());
    let mut keep_content_length: Option<&str> = None;
    if !transfer_encoding && !discard_205 {
        if let Some(value) = first_content_length {
            if !(drops_zero_content_length(head.status) && content_length_is_zero(value)) {
                keep_content_length = Some(value);
            }
        }
    }
    // Kestrel requires `Content-Length: 0` on 205; the value was dropped above
    // (zero, transfer coding, a nonzero length the body was discarded for, or
    // absent), so it is re-added here. The auto-set is skipped for HEAD
    // (`CanAutoSet...` requires a non-HEAD method).
    if head.status == 205
        && keep_content_length.is_none()
        && !request_method.eq_ignore_ascii_case("HEAD")
    {
        keep_content_length = Some("0");
    }
    // A zero length behind a (non-chunked) transfer coding: Kestrel never
    // starts chunking an empty body - it appends `Content-Length: 0` when the
    // response completes without a byte.
    if keep_content_length.is_none() && zero_length_coding {
        keep_content_length = Some("0");
    }

    // Write the response head to the client in Kestrel's order: the framing
    // headers, Content-Type, Date and Server take fixed slots, the known
    // response headers follow in Kestrel's generated bit order, and unknown
    // headers keep their insertion order.
    //
    // A response that carries no length of its own and completes without a body
    // byte is finished with `Content-Length: 0` instead of a transfer coding
    // (`HttpProtocol.ProduceStart` ->
    // `CanAutoSetContentLengthZeroResponseHeader`). Its exceptions: HEAD, 1xx,
    // 204 and 304 are folded into `bodyless`, a 205 re-adds its zero length
    // above, and `CanIncludeResponseContentLengthHeader` is false for a CONNECT
    // answer in the 2xx range. Which shape is used is only known at completion,
    // so both are built here and `CountedWrite` picks one.
    let keep_alive_zero = match client {
        Some(_) if client_close => false,
        _ => true,
    };
    let auto_zero = !bodyless
        && !discard_205
        && !(request_method.eq_ignore_ascii_case("CONNECT") && (200..300).contains(&head.status))
        && keep_content_length.is_none();
    let build_head = |auto_zero: bool| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(
            format!(
                "HTTP/1.1 {} {}\r\n",
                head.status,
                reason_phrase(&head.reason, head.status)
            )
            .as_bytes(),
        );
        let length = if auto_zero {
            Some("0")
        } else {
            keep_content_length
        };
        if let Some(value) = length {
            out.extend_from_slice(format!("Content-Length: {value}\r\n").as_bytes());
        }
        let keep = if auto_zero {
            keep_alive_zero
        } else {
            keep_alive
        };
        let connection = if client.is_some() && http10 && keep {
            Some("keep-alive")
        } else if !keep {
            Some("close")
        } else {
            None
        };
        if let Some(value) = connection {
            out.extend_from_slice(format!("Connection: {value}\r\n").as_bytes());
        }
        append_header_values(&mut out, head, "content-type", "Content-Type");
        if !append_header_values(&mut out, head, "date", "Date") {
            out.extend_from_slice(format!("Date: {}\r\n", http_date_now()).as_bytes());
        }
        append_header_values(&mut out, head, "server", "Server");
        for lower in KNOWN_RESPONSE_ORDER {
            if lower == "transfer-encoding" {
                // Kestrel writes its own canonical coding; the origin's header
                // is excluded from the copy (YARP's `_headersToExclude`). The
                // empty completion head of a real client drops the coding (its
                // length is zero); the internal h2 duplex keeps it so its second
                // stage can still read the trailer section.
                let chunk_framed = chunk_unframed || (chunked && !bodyless && !chunked_for_10);
                if chunk_framed && !zero_length_coding && (!auto_zero || trailers.is_some()) {
                    out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                }
                continue;
            }
            if is_excluded_header(lower) {
                continue;
            }
            let name = canonical_header_name(lower).unwrap_or(lower);
            append_header_values(&mut out, head, lower, name);
        }
        for (name, value) in &head.headers {
            let lower = name.to_lowercase();
            if is_excluded_header(&lower)
                || lower == "content-length"
                || lower == "content-type"
                || lower == "date"
                || lower == "server"
                || KNOWN_RESPONSE_ORDER.contains(&lower.as_str())
            {
                continue;
            }
            let name = canonical_header_name(name).unwrap_or(name.as_str());
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    };
    // Kestrel emits the head on the first body write or at completion; hold it
    // so an origin failure before any body byte can still take the
    // `Response.Clear()` + 502 branch (`HandleResponseBodyErrorAsync`).
    let out = build_head(false);
    let empty_out = if auto_zero {
        Some(build_head(true))
    } else {
        None
    };
    writer.set_head(out, empty_out);

    // `SocketsHttpHandler` does not treat a 205 as bodyless: it reads the
    // declared length, the chunked content or everything up to the close.
    // Kestrel's 205 carries no body for the client, so an origin body is
    // consumed and discarded here and the connection is not reused (the head
    // above already dropped any chunked framing and says `Connection: close`).
    // A compliant 205 (`Content-Length: 0`, no coding) falls through unchanged.
    if discard_205 {
        let mut sink = tokio::io::sink();
        if chunked {
            let _ = relay_chunked_decoded(&mut reader, &mut sink, None, trailer_budget).await;
        } else if let Some(len) = content_length {
            let _ = stream_exact_n(&mut reader, &mut sink, len).await;
        } else {
            let mut buf = vec![0u8; 64 * 1024];
            while matches!(read_body(&mut reader, &mut buf).await, Ok(n) if n > 0) {}
        }
        writer.flush().await.map_err(|_| ())?;
        return Ok((false, writer.moved, true));
    }

    if bodyless {
        writer.flush().await.map_err(|_| ())?;
        return Ok((keep_alive, writer.moved, true));
    }

    if chunked {
        let relayed = if decode_chunked || chunked_for_10 {
            relay_chunked_decoded(
                &mut reader,
                &mut writer,
                trailers.as_deref_mut(),
                trailer_budget,
            )
            .await
        } else {
            // A sink means the caller can deliver a trailer section (the h2
            // downstream): write it after the empty chunk. Without one the
            // section is dropped, like Kestrel's HTTP/1.1 output, which has no
            // writable response-trailer feature.
            relay_chunked_rechunked(&mut reader, &mut writer, trailers.is_some(), trailer_budget)
                .await
        };
        if let Err(failure) = relayed {
            // `HandleResponseBodyErrorAsync`: an unstarted response is cleared
            // and answered with YARP's 502 + text; a started one is aborted by
            // `ResetOrAbort` (h1 `context.Abort()`, h2 RST_STREAM), so no text
            // is written. The h2 leg writes its 502 into the duplex the h2
            // handler parses, which is exactly the h1 shape.
            if client.is_some() {
                if writer.head_pending() {
                    let keep = answer_body_failure_before_start(
                        &mut writer,
                        &failure,
                        http10,
                        client_close,
                    )
                    .await?;
                    return Ok((keep, writer.moved, false));
                }
            }
            return abort_started_response(&mut writer).await;
        }
    } else if let Some(len) = content_length {
        if len > 0 {
            if transfer_encoding && client.is_some() && !http10 && trailers.is_none() {
                // The copied head lost its length to the coding; Kestrel sees
                // an unknown-length entity and re-chunks the framed bytes. A
                // shortfall is handled like any other body failure: a fresh 502
                // before the first byte, an abort after it.
                match relay_length_as_chunked(&mut reader, &mut writer, len).await {
                    Ok(()) => {}
                    Err(failure) => {
                        if client.is_some() && writer.head_pending() {
                            let keep = answer_body_failure_before_start(
                                &mut writer,
                                &failure,
                                http10,
                                client_close,
                            )
                            .await?;
                            return Ok((keep, writer.moved, false));
                        }
                        return abort_started_response(&mut writer).await;
                    }
                }
            } else {
                match stream_exact_classified(&mut reader, &mut writer, len).await {
                    Ok(()) => {}
                    Err(failure) => {
                        if client.is_some() && writer.head_pending() {
                            let keep = answer_body_failure_before_start(
                                &mut writer,
                                &failure,
                                http10,
                                client_close,
                            )
                            .await?;
                            return Ok((keep, writer.moved, false));
                        }
                        return abort_started_response(&mut writer).await;
                    }
                }
            }
        }
    } else if chunk_unframed {
        if let Err(failure) = relay_chunked_encode(&mut reader, &mut writer).await {
            if client.is_some() && writer.head_pending() {
                let keep =
                    answer_body_failure_before_start(&mut writer, &failure, http10, client_close)
                        .await?;
                return Ok((keep, writer.moved, false));
            }
            return abort_started_response(&mut writer).await;
        }
    } else {
        // No framing: the body runs until the upstream closes.
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match read_body_classified(&mut reader, &mut buf).await {
                Ok(n) => n,
                Err(failure) => {
                    // `HandleResponseBodyErrorAsync`: a copy failure before the
                    // first body byte clears the response and answers 502 with
                    // the copy's own text; one after it aborts the connection.
                    if client.is_some() && writer.head_pending() {
                        let keep = answer_body_failure_before_start(
                            &mut writer,
                            &failure,
                            http10,
                            client_close,
                        )
                        .await?;
                        return Ok((keep, writer.moved, false));
                    }
                    return abort_started_response(&mut writer).await;
                }
            };
            if n == 0 {
                break;
            }
            write_body(&mut writer, &buf[..n]).await?;
        }
        // An empty close-delimited body wrote nothing, so the head must still
        // be emitted at completion - as the auto `Content-Length: 0` shape,
        // which is also what turns the end-of-connection body into a framed
        // one.
        let zero_body = writer.complete();
        writer.flush().await.map_err(|_| ())?;
        return Ok((
            if zero_body { keep_alive_zero } else { false },
            writer.moved,
            true,
        ));
    }
    // Kestrel completes a body that never wrote a byte with `Content-Length: 0`
    // instead of the chunked coding its head was built for.
    let zero_body = writer.complete();
    writer.flush().await.map_err(|_| ())?;
    Ok((
        if zero_body {
            keep_alive_zero
        } else {
            keep_alive
        },
        writer.moved,
        true,
    ))
}

/// A write sink that counts the bytes it accepts - the counterpart of the
/// original's `FlowAnalyzeStream`, which reports every byte that crosses the
/// client connection. `stream_response_body_inner` wraps the caller's writer in
/// it so each relay branch adds up without repeating the arithmetic.
///
/// It also holds the response head until the first body byte (or the final
/// flush). Kestrel starts a response when the application writes body bytes or
/// completes it - not when YARP assigns the status and headers - and YARP's
/// `HandleResponseBodyErrorAsync` branches on `Response.HasStarted`: an
/// unstarted response is cleared and answered with a 502, a started one is
/// aborted (`ResetOrAbort`) and no text can reach the client.
struct CountedWrite<'a, W> {
    inner: &'a mut W,
    moved: u64,
    /// The response head, and how much of it has already been written.
    pending_head: Option<(Vec<u8>, usize)>,
    /// The completion shape of the same head when the body never writes a byte
    /// (Kestrel's auto `Content-Length: 0`).
    empty_head: Option<Vec<u8>>,
}

impl<W: Unpin> Unpin for CountedWrite<'_, W> {}

impl<'a, W: tokio::io::AsyncWrite + Unpin> CountedWrite<'a, W> {
    /// Hold `head` until the first body write or the final flush; `empty` is
    /// used instead when the body completes without a byte.
    fn set_head(&mut self, head: Vec<u8>, empty: Option<Vec<u8>>) {
        self.pending_head = Some((head, 0));
        self.empty_head = empty;
    }

    /// Whether Kestrel's response has not started yet.
    fn head_pending(&self) -> bool {
        self.pending_head.is_some()
    }

    /// `Response.Clear()`: drop the head the origin answered with.
    fn clear_head(&mut self) {
        self.pending_head = None;
        self.empty_head = None;
    }

    /// Complete the response: when no body byte was written, the held head is
    /// replaced by the empty-completion shape. Returns whether that shape is
    /// the one the completion flush will emit.
    fn complete(&mut self) -> bool {
        if !self.head_pending() {
            return false;
        }
        match self.empty_head.take() {
            Some(head) => {
                self.pending_head = Some((head, 0));
                true
            }
            None => false,
        }
    }

    /// Write the pending head into the underlying writer, driven from a poll.
    fn poll_head(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Split the fields explicitly so the head buffer, the counter and the
        // underlying writer are disjoint borrows.
        let CountedWrite {
            inner,
            moved,
            pending_head,
            ..
        } = self;
        let Some((bytes, written)) = pending_head.as_mut() else {
            return std::task::Poll::Ready(Ok(()));
        };
        while *written < bytes.len() {
            match std::pin::Pin::new(&mut **inner).poll_write(cx, &bytes[*written..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()))
                }
                std::task::Poll::Ready(Ok(n)) => {
                    *moved += n as u64;
                    *written += n;
                }
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        *pending_head = None;
        std::task::Poll::Ready(Ok(()))
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CountedWrite<'_, W> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = std::pin::Pin::into_inner(self);
        match this.poll_head(cx) {
            std::task::Poll::Ready(Ok(())) => {}
            std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        match std::pin::Pin::new(&mut *this.inner).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => {
                this.moved += n as u64;
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.poll_head(cx) {
            std::task::Poll::Ready(Ok(())) => {}
            std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.poll_head(cx) {
            std::task::Poll::Ready(Ok(())) => {}
            std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// One request trailer line must parse as a header line. `HttpParser` splits
/// at the first of `:`, SP or TAB and needs the colon there (an empty or
/// SP/TAB-bearing name fails); `ParseHeaders` rejects a CR that is not part of
/// the terminator; Kestrel's header storage rejects NUL and non-ASCII bytes in
/// the name and a NUL in the value.
fn request_trailer_line_ok(line: &[u8]) -> bool {
    if line.contains(&b'\r') {
        return false;
    }
    let Some(end) = line
        .iter()
        .position(|&b| b == b':' || b == b' ' || b == b'\t')
    else {
        return false;
    };
    if line[end] != b':' || end == 0 {
        return false;
    }
    let name = &line[..end];
    let value = &line[end + 1..];
    !name.iter().any(|&b| b == 0 || b > 0x7f) && !value.iter().any(|&b| b == 0)
}

/// The size of a parsed request as the browser sent it: request line, every
/// header line, the terminating empty line and the body. The original counts raw
/// socket bytes; this is the same message re-measured from what parsing kept, so
/// a header the parser folded or a transfer-encoding it decoded can differ.
pub fn request_wire_len(req: &HttpRequest) -> u64 {
    let mut len = req.method.len() as u64 + req.path.len() as u64 + " HTTP/1.1\r\n".len() as u64;
    for (k, v) in &req.headers {
        len += k.len() as u64 + v.len() as u64 + ": \r\n".len() as u64;
    }
    len + "\r\n".len() as u64 + req.body.len() as u64
}

/// Relay one chunked request body with the client's chunk boundaries, except
/// the trailer section, which is consumed and dropped: YARP never forwards
/// request trailers. Size lines are re-framed as canonical hex (YARP
/// re-chunks the decoded body, so extensions and padding never reach the
/// origin) and lines use CRLF (`Kestrel` accepts a bare LF).
async fn relay_chunked_request<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    trailers: TrailerAllowance,
) -> Result<(), ()> {
    loop {
        // Request chunk framing is parsed by Kestrel's own state machine, not
        // by SocketsHttpHandler's tolerant reader: size and terminator lines
        // need a real CRLF, and the size grammar is `ParseChunkedPrefix`.
        let size_line = read_strict_chunk_line(reader, true).await?;
        let size = parse_request_chunk_prefix(&size_line)?;
        // YARP re-chunks the decoded body: canonical hex, no extension/padding.
        write_body(writer, format!("{size:x}").as_bytes()).await?;
        write_body(writer, b"\r\n").await?;
        if size == 0 {
            // Trailer section under Kestrel's header limits, then the empty
            // line that ends the request body. `ParseHeaders` itself still
            // takes bare-LF lines and charges the budget by bytes consumed.
            let mut remaining = trailers.bytes;
            let mut fields_left = trailers.fields;
            loop {
                let (line, cost) = read_request_trailer_line(reader, remaining).await?;
                if cost > remaining {
                    return Err(());
                }
                remaining -= cost;
                if line.is_empty() {
                    break;
                }
                if fields_left == 0 || !request_trailer_line_ok(&line) {
                    return Err(());
                }
                fields_left -= 1;
            }
            write_body(writer, b"\r\n").await?;
            return Ok(());
        }
        stream_exact_n(reader, writer, size).await?;
        let terminator = read_strict_chunk_line(reader, false).await?;
        if !terminator.is_empty() {
            return Err(());
        }
        write_body(writer, b"\r\n").await?;
    }
}

/// Read one response trailer line, returning the line (CR stripped) and the
/// wire bytes it consumed: `HttpConnection.ParseHeaders` charges the response
/// budget by bytes consumed, CRLF or bare LF included. The read aborts once the
/// line cannot complete within `remaining` bytes, which is where
/// `FillForHeadersAsync` throws (`readLength >= _allowedReadLineBytes`).
async fn read_trailer_line<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    remaining: usize,
) -> Result<(Vec<u8>, usize), BodyRelayFailure> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut cost = 0usize;
    loop {
        if read_body_classified(reader, &mut byte).await? == 0 {
            return Err(BodyRelayFailure::PrematureEof);
        }
        cost += 1;
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok((line, cost));
        }
        line.push(byte[0]);
        if cost >= remaining {
            return Err(BodyRelayFailure::HeaderBudgetExceeded);
        }
    }
}

/// Read one response trailer section the way `ParseHeaders(isFromTrailer:
/// true)` does. The section spends what the head left of the request's 64 KiB
/// budget; obsolete line folding joins a continuation line to the previous
/// field value with two spaces in place of its CRLF; every field is validated
/// as a header line, present sink or not. The fields come back in .NET's
/// stored form: the name with trailing spaces dropped, the value
/// fold-expanded and OWS-trimmed.
async fn read_trailer_section<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    budget: usize,
) -> Result<Vec<(String, String)>, BodyRelayFailure> {
    let mut remaining = budget;
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut pending: Option<(String, String)> = None;
    loop {
        let (line, cost) = read_trailer_line(reader, remaining).await?;
        if cost > remaining {
            return Err(BodyRelayFailure::HeaderBudgetExceeded);
        }
        remaining -= cost;
        if line.is_empty() {
            if let Some(field) = pending.take() {
                fields.push(finish_trailer_field(field));
            }
            return Ok(fields);
        }
        if line[0] == b' ' || line[0] == b'\t' {
            // `ParseHeadersCore` replaces the CRLF with SPSP and keeps
            // scanning; the continuation keeps its own leading OWS. With no
            // field to continue the fold is invalid.
            let Some((_, value)) = pending.as_mut() else {
                return Err(BodyRelayFailure::FoldedHeaderInvalid);
            };
            value.push_str("  ");
            value.push_str(&String::from_utf8_lossy(&line));
            continue;
        }
        if let Some(field) = pending.take() {
            fields.push(finish_trailer_field(field));
        }
        // `AddResponseHeader`: a line without a colon is an invalid header
        // line; the name drops trailing spaces (tabs stay and fail the token
        // check), the value is stored unvalidated.
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(BodyRelayFailure::InvalidHeaderName(
                String::from_utf8_lossy(&line).to_string(),
            ));
        };
        let mut name = &line[..colon];
        while name.last() == Some(&b' ') {
            name = &name[..name.len() - 1];
        }
        if name.is_empty() || !name.iter().all(|&b| is_token_byte(b)) {
            return Err(BodyRelayFailure::InvalidHeaderName(
                String::from_utf8_lossy(name).to_string(),
            ));
        }
        pending = Some((
            String::from_utf8_lossy(name).into_owned(),
            String::from_utf8_lossy(&line[colon + 1..]).into_owned(),
        ));
    }
}

/// `AddResponseHeader` trims leading and trailing OWS from the value once the
/// field - folds included - is complete.
fn finish_trailer_field((name, value): (String, String)) -> (String, String) {
    let mut value = value.trim_matches([' ', '\t']).to_string();
    // Same `GetHeaderValue` sanitize the head fields go through.
    if value.contains(['\0', '\r', '\n']) {
        value = value
            .replace('\0', " ")
            .replace('\r', " ")
            .replace('\n', " ");
    }
    (name, value)
}

/// Relay one chunked body the way Kestrel does for an HTTP/1.1 client: YARP
/// hands Kestrel the decoded upstream content and Kestrel re-chunks it, so the
/// origin's chunk extensions never reach the client. One frame is emitted per
/// origin chunk, which keeps the streaming shape. The trailer section is
/// dropped unless the caller can deliver it (`emit_trailers`, the h2
/// downstream): Kestrel's HTTP/1.1 output has no response-trailer feature -
/// only `Http2Stream` implements `IHttpResponseTrailersFeature`.
async fn relay_chunked_rechunked<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut CountedWrite<'_, W>,
    emit_trailers: bool,
    trailer_budget: usize,
) -> Result<(), BodyRelayFailure> {
    let mut relayed = false;
    loop {
        let size_line = read_chunk_line_classified(reader).await?;
        let size = parse_chunk_size_classified(&size_line)?;
        if size == 0 {
            // The trailer section continues the response's header budget; it
            // is always parsed and validated, delivered only when the caller
            // has a writable trailer feature (the h2 downstream). Its failure
            // classes carry their own messages.
            let fields = read_trailer_section(reader, trailer_budget).await?;
            if !relayed && !emit_trailers {
                // The body never produced a byte: Kestrel completes it with
                // `Content-Length: 0`, so the completion head replaces this one
                // and no chunk terminator follows.
                return Ok(());
            }
            if !relayed {
                // The same empty completion for the internal h2 duplex: its
                // head gains `Content-Length: 0` but keeps the coding, and the
                // second stage still reads the trailer section from this
                // zero-chunk line.
                writer.complete();
            }
            if emit_trailers {
                write_body(writer, b"0\r\n")
                    .await
                    .map_err(|_| BodyRelayFailure::Canceled)?;
                for (name, value) in &fields {
                    write_body(writer, format!("{name}: {value}\r\n").as_bytes())
                        .await
                        .map_err(|_| BodyRelayFailure::Canceled)?;
                }
                write_body(writer, b"\r\n")
                    .await
                    .map_err(|_| BodyRelayFailure::Canceled)?;
            } else {
                write_body(writer, b"0\r\n\r\n")
                    .await
                    .map_err(|_| BodyRelayFailure::Canceled)?;
            }
            return Ok(());
        }
        relayed = true;
        // Read the chunk's first entity bytes before announcing its size line:
        // YARP starts the response on the first body write, so a failure with
        // no entity byte must still take the unstarted-502 branch instead of
        // leaving half a chunk on the wire.
        let mut first = vec![0u8; size.min(16 * 1024)];
        let n = read_body_classified(reader, &mut first).await?;
        if n == 0 {
            return Err(BodyRelayFailure::PrematureEof);
        }
        write_body(writer, format!("{size:x}\r\n").as_bytes())
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        write_body(writer, &first[..n])
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        // Chunk data that ends early is the generic premature end; a canceled
        // copy stays canceled (no text is appended to a dead connection).
        if n < size {
            stream_exact_classified(reader, writer, size - n)
                .await
                .map_err(|failure| match failure {
                    BodyRelayFailure::LengthShortfall(_) => BodyRelayFailure::PrematureEof,
                    other => other,
                })?;
        }
        // Kestrel writes the chunk's trailing CRLF together with its data; the
        // origin's own terminator is validated afterwards. A missing or invalid
        // terminator therefore still leaves a complete chunk on the client
        // before the abort.
        write_body(writer, b"\r\n")
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        let terminator = read_chunk_line_classified(reader).await?;
        if !terminator.is_empty() {
            return Err(BodyRelayFailure::ChunkTerminatorInvalid(
                String::from_utf8_lossy(&terminator).to_string(),
            ));
        }
    }
}

/// Re-frame a close-delimited body as HTTP/1.1 chunked, which is what Kestrel
/// does when the response has no length of its own.
async fn relay_chunked_encode<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), BodyRelayFailure> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut relayed = false;
    loop {
        let n = read_body_classified(reader, &mut buf).await?;
        if n == 0 {
            break;
        }
        relayed = true;
        let size_line = format!("{n:x}\r\n");
        write_body(writer, size_line.as_bytes())
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        write_body(writer, &buf[..n])
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        write_body(writer, b"\r\n")
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
    }
    if !relayed {
        // An empty body completes with `Content-Length: 0` and no coding at
        // all, so no chunk terminator may be written.
        return Ok(());
    }
    write_body(writer, b"0\r\n\r\n")
        .await
        .map_err(|_| BodyRelayFailure::Canceled)
}

/// Relay one chunked body as decoded entity bytes: chunk sizes, CRLFs and the
/// trailer section are consumed, not forwarded. Trailer fields are collected
/// into `trailers` when a sink is given.
async fn relay_chunked_decoded<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mut trailers: Option<&mut Vec<(String, String)>>,
    trailer_budget: usize,
) -> Result<(), BodyRelayFailure> {
    loop {
        let size_line = read_chunk_line_classified(reader).await?;
        let size = parse_chunk_size_classified(&size_line)?;
        if size == 0 {
            // Consume the trailer section under the response's remaining
            // header budget; it is validated even when nobody receives it.
            // Values decode through the UTF-8 selector (lossy), names are
            // validated like .NET's trailer parser.
            let fields = read_trailer_section(reader, trailer_budget).await?;
            if let Some(sink) = trailers.as_deref_mut() {
                sink.extend(fields);
            }
            return Ok(());
        }
        // Chunk data that ends early is the generic premature end; a canceled
        // copy stays canceled (no text is appended to a dead connection).
        stream_exact_classified(reader, writer, size)
            .await
            .map_err(|failure| match failure {
                BodyRelayFailure::LengthShortfall(_) => BodyRelayFailure::PrematureEof,
                other => other,
            })?;
        let terminator = read_chunk_line_classified(reader).await?;
        if !terminator.is_empty() {
            return Err(BodyRelayFailure::ChunkTerminatorInvalid(
                String::from_utf8_lossy(&terminator).to_string(),
            ));
        }
    }
}

/// A body that produces no bytes for this long is treated as dead.
///
/// `HttpReverseProxyMiddleware` builds its `ForwarderRequestConfig` without an
/// `ActivityTimeout`, so YARP keeps its 100-second default: a forward that moves
/// no bytes in either direction for that long is cancelled. This idle bound
/// reproduces it. A censored GitHub edge that sends the response head (and
/// sometimes a first 32 KiB) and then stops is therefore cut after 100 s instead
/// of hanging forever; closing the connection lets the client retry, and the
/// retry goes through the endpoint fallback again.
pub(crate) const BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(100);

async fn read_body<R: AsyncReadExt + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<usize, ()> {
    tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read(buf))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())
}

/// [`read_body`] classified the way YARP's response copy reports a read
/// failure: the activity window expiring cancels the copy
/// (`OperationCanceledException` -> `ResponseBodyCanceled`), while any other
/// transport failure is SocketsHttpHandler's `HttpIOException` with
/// `HttpRequestError.ResponseEnded` - "The response ended prematurely."
async fn read_body_classified<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<usize, BodyRelayFailure> {
    match tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        // A peer closing the transport without the TLS `close_notify` is an EOF,
        // not a mid-body failure: the framing decides what it means (a
        // `Content-Length` shortfall, a premature chunked end, or the normal end
        // of a close-delimited body). `SocketsHttpHandler` reads the same bytes.
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        Ok(Err(_)) => Err(BodyRelayFailure::PrematureEof),
        Err(_) => Err(BodyRelayFailure::Canceled),
    }
}

/// Copy one body slice, bounding each individual write by the activity timeout.
///
/// `StreamCopier` resets YARP's `ActivityTimeout` on every read and write, so
/// steady progress - however slow - never trips it while a peer that accepts no
/// bytes for 100 s aborts. This is the write-side counterpart of `read_body`.
async fn write_body<W: AsyncWriteExt + Unpin>(writer: &mut W, buf: &[u8]) -> Result<(), ()> {
    let mut rest = buf;
    while !rest.is_empty() {
        let n = tokio::time::timeout(BODY_IDLE_TIMEOUT, writer.write(rest))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        rest = &rest[n..];
    }
    Ok(())
}

/// Relay an upgraded (101) connection in both directions, resetting the same
/// 100-second activity budget on every byte.
///
/// The original's upgrade copier applies `ForwarderRequestConfig.ActivityTimeout`
/// to upgrades too (its `UpgradeActivityTimeout` failure), so a tunnel that
/// moves nothing for 100 s is closed; a plain `copy_bidirectional` would keep an
/// idle WebSocket open indefinitely. Half-close is preserved: one side's EOF
/// shuts the peer's write half down and the other direction keeps running.
pub(crate) async fn copy_upgraded<A, B>(a: &mut A, b: &mut B) -> Option<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let activity = std::sync::Arc::new(tokio::sync::Notify::new());
    // A direction that fails ends the whole tunnel at once, the way
    // `copy_bidirectional` tears both halves down; without it the other
    // direction would linger until the activity timeout.
    let failed = std::sync::Arc::new(tokio::sync::Notify::new());
    let pump = async {
        tokio::join!(
            copy_with_activity(&mut ar, &mut bw, &activity, &failed),
            copy_with_activity(&mut br, &mut aw, &activity, &failed),
        )
    };
    tokio::pin!(pump);
    let watchdog = async {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(BODY_IDLE_TIMEOUT) => return,
                _ = activity.notified() => {}
            }
        }
    };
    tokio::select! {
        (up, down) = &mut pump => match (up, down) {
            (Ok(up), Ok(down)) => Some((up, down)),
            _ => None,
        },
        _ = failed.notified() => None,
        _ = watchdog => None,
    }
}

async fn copy_with_activity<R, W>(
    reader: &mut R,
    writer: &mut W,
    activity: &tokio::sync::Notify,
    failed: &tokio::sync::Notify,
) -> Result<u64, ()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut moved = 0u64;
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return Ok(moved);
            }
            Ok(n) => n,
            Err(_) => {
                failed.notify_one();
                return Err(());
            }
        };
        if writer.write_all(&buf[..n]).await.is_err() {
            failed.notify_one();
            return Err(());
        }
        moved += n as u64;
        activity.notify_one();
    }
}

/// Read one CRLF-terminated line including the terminator.
async fn read_line<R: AsyncReadExt + Unpin>(reader: &mut R, max: usize) -> Result<Vec<u8>, ()> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if read_body(reader, &mut byte).await? == 0 {
            return Err(());
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n") {
            return Ok(buf);
        }
        if buf.len() > max {
            return Err(());
        }
    }
}

/// The failure classes a streamed origin body can end with, named after the
/// SocketsHttpHandler exception each one carries. `HandleResponseBodyErrorAsync`
/// turns them into `ResponseBodyDestination` (an origin read failure); an
/// unstarted HTTP/1.1 response is cleared and answered with
/// `502` + `{error}:{message}`, a started one is aborted by `ResetOrAbort`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BodyRelayFailure {
    /// The origin closed before the body ended (or the read exhausted the
    /// response's framing). `net_http_invalid_response_premature_eof`.
    PrematureEof,
    /// `net_http_chunk_too_large`.
    ChunkTooLarge,
    /// A chunk size line `Utf8Parser`/`ValidateChunkExtension` rejected.
    ChunkHeaderInvalid(String),
    /// A chunk's data did not end with CRLF.
    ChunkTerminatorInvalid(String),
    /// `Content-Length` bytes were still owed when the stream ended
    /// (`net_http_invalid_response_premature_eof` with the shortfall count).
    LengthShortfall(u64),
    /// The trailer section outgrew the response's header budget
    /// (`net_http_response_headers_exceeded_length`).
    HeaderBudgetExceeded,
    /// A trailer line the parser rejects (`net_http_invalid_response_header_name`
    /// with the offending text).
    InvalidHeaderName(String),
    /// A continuation line with no field to fold into
    /// (`net_http_invalid_response_folded_header`).
    FoldedHeaderInvalid,
    /// The copy was canceled (client write failure or the idle timeout); the
    /// connection is already gone and nothing is appended.
    Canceled,
}

impl BodyRelayFailure {
    pub(crate) fn message(&self) -> String {
        match self {
            BodyRelayFailure::PrematureEof => "The response ended prematurely.".to_string(),
            BodyRelayFailure::ChunkTooLarge => {
                "The HTTP/1.1 response chunk was too large.".to_string()
            }
            BodyRelayFailure::ChunkHeaderInvalid(text) => {
                format!("Received chunk header length could not be parsed: '{text}'.")
            }
            BodyRelayFailure::ChunkTerminatorInvalid(text) => {
                format!("Received an invalid chunk terminator: '{text}'.")
            }
            BodyRelayFailure::LengthShortfall(expected) => format!(
                "The response ended prematurely, with at least {expected} additional bytes expected."
            ),
            BodyRelayFailure::HeaderBudgetExceeded => format!(
                "The response headers length exceeded the set limit of {} bytes.",
                MAX_RESPONSE_HEADERS_LENGTH
            ),
            BodyRelayFailure::InvalidHeaderName(text) => {
                format!("The response contains an invalid header name: '{text}'.")
            }
            BodyRelayFailure::FoldedHeaderInvalid => "Received an invalid folded header.".to_string(),
            BodyRelayFailure::Canceled => String::new(),
        }
    }
}

/// `.NET` reads every response chunk line with `TryReadNextChunkedLine`: the
/// line ends at `\n` (an optional preceding `\r` is stripped) and is limited
/// to 16 KiB; the failure class feeds the `ResponseBody` text.
async fn read_chunk_line_classified<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, BodyRelayFailure> {
    // `TryReadNextChunkedLine`: the bytes through the terminating LF may not
    // exceed 16384, and a buffer that reaches the limit without an LF is
    // already too large (`net_http_chunk_too_large`).
    const MAX_CHUNK_LINE: usize = 16 * 1024;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut consumed = 0usize;
    loop {
        if read_body_classified(reader, &mut byte).await? == 0 {
            return Err(BodyRelayFailure::PrematureEof);
        }
        consumed += 1;
        if byte[0] == b'\n' {
            if consumed > MAX_CHUNK_LINE {
                return Err(BodyRelayFailure::ChunkTooLarge);
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        line.push(byte[0]);
        if consumed >= MAX_CHUNK_LINE {
            return Err(BodyRelayFailure::ChunkTooLarge);
        }
    }
}

fn parse_chunk_size_classified(line: &[u8]) -> Result<usize, BodyRelayFailure> {
    parse_chunk_size_strict(line).map_err(|_| {
        BodyRelayFailure::ChunkHeaderInvalid(String::from_utf8_lossy(line).to_string())
    })
}

/// Copy exactly `size` entity bytes; a shortfall reports how much was owed.
async fn stream_exact_classified<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    size: usize,
) -> Result<(), BodyRelayFailure> {
    let mut remaining = size;
    let mut buf = vec![0u8; 16 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let n = read_body_classified(reader, &mut buf[..want]).await?;
        if n == 0 {
            return Err(BodyRelayFailure::LengthShortfall(remaining as u64));
        }
        write_body(writer, &buf[..n])
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        remaining -= n;
    }
    Ok(())
}

/// One request chunk framing line (size + extension, or the data suffix), the
/// way `Http1ChunkedEncodingMessageBody` reads it: the line must end in CRLF
/// (only one CR, immediately before the LF). A size line's extension has no
/// length bound in Kestrel - once `;` has been seen the rest of the line is
/// dropped past the memory cap - while every other line keeps the same 16 KiB
/// bound the response reader uses.
async fn read_strict_chunk_line<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    allow_extension: bool,
) -> Result<Vec<u8>, ()> {
    const MAX_CHUNK_LINE: usize = 16 * 1024;
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut in_extension = false;
    let mut skipping_extension = false;
    let mut pending_cr = false;
    loop {
        if read_body(reader, &mut byte).await? == 0 {
            return Err(());
        }
        let b = byte[0];
        if pending_cr {
            // Only the CRLF that ends the line may carry a CR; any other byte
            // after it is the lone-CR corruption the parsers reject.
            if b != b'\n' {
                return Err(());
            }
            return Ok(line);
        }
        if b == b'\r' {
            pending_cr = true;
            continue;
        }
        if b == b'\n' {
            return Err(());
        }
        if allow_extension && b == b';' {
            in_extension = true;
        }
        if skipping_extension {
            continue;
        }
        if line.len() == MAX_CHUNK_LINE {
            // Kestrel reads a chunk extension without a length bound; keep the
            // memory bounded by dropping the rest of the line once the
            // extension has started, and reject anything else that grew this far.
            if in_extension {
                skipping_extension = true;
                continue;
            }
            return Err(());
        }
        line.push(b);
    }
}

/// One request trailer line the way `ParseHeaders` reads it: the line ends at
/// LF (an optional preceding CR is stripped) and the read returns the wire
/// bytes it consumed. `TakeMessageHeaders` trims to the remaining budget, so a
/// line that cannot complete within `remaining` bytes fails here.
async fn read_request_trailer_line<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    remaining: usize,
) -> Result<(Vec<u8>, usize), ()> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut cost = 0usize;
    loop {
        if read_body(reader, &mut byte).await? == 0 {
            return Err(());
        }
        cost += 1;
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok((line, cost));
        }
        line.push(byte[0]);
        if cost >= remaining {
            return Err(());
        }
    }
}

/// The chunk size line: `Utf8Parser` with the `X` format consumes the leading
/// hex digits, then `ValidateChunkExtension` allows only SP/HTAB up to the
/// optional `;` (anything goes after it).
fn parse_chunk_size_strict(line: &[u8]) -> Result<usize, ()> {
    let digits_end = line
        .iter()
        .position(|byte| !byte.is_ascii_hexdigit())
        .unwrap_or(line.len());
    if digits_end == 0 {
        return Err(());
    }
    for &byte in &line[digits_end..] {
        if byte == b';' {
            break;
        }
        if byte != b' ' && byte != b'\t' {
            return Err(());
        }
    }
    usize::from_str_radix(
        std::str::from_utf8(&line[..digits_end]).map_err(|_| ())?,
        16,
    )
    .map_err(|_| ())
}

/// The request chunk size line, parsed like `ParseChunkedPrefix`: one to eight
/// hex digits (the ten-byte prefix cap leaves room for a CRLF after eight), no
/// interleaved whitespace before an optional `;` extension, and an accumulated
/// value that still fits the signed 32-bit `int` Kestrel accumulates into.
fn parse_request_chunk_prefix(line: &[u8]) -> Result<usize, ()> {
    let digits_end = line
        .iter()
        .position(|byte| !byte.is_ascii_hexdigit())
        .unwrap_or(line.len());
    if digits_end == 0 || digits_end > 8 {
        return Err(());
    }
    if let Some(&byte) = line.get(digits_end) {
        if byte != b';' {
            return Err(());
        }
    }
    let value = u32::from_str_radix(
        std::str::from_utf8(&line[..digits_end]).map_err(|_| ())?,
        16,
    )
    .map_err(|_| ())?;
    if value > i32::MAX as u32 {
        return Err(());
    }
    Ok(value as usize)
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, ()> {
    let size_str = String::from_utf8_lossy(line)
        .trim()
        .split(';')
        .next()
        .unwrap_or("0")
        .trim()
        .to_string();
    u64::from_str_radix(&size_str, 16)
        .map(|v| v as usize)
        .map_err(|_| ())
}

async fn stream_exact_n<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mut n: usize,
) -> Result<(), ()> {
    let mut buf = vec![0u8; 64 * 1024];
    while n > 0 {
        let to_read = n.min(buf.len());
        let r = read_body(reader, &mut buf[..to_read]).await?;
        if r == 0 {
            return Err(());
        }
        write_body(writer, &buf[..r]).await?;
        n -= r;
    }
    Ok(())
}

/// Copy exactly `n` entity bytes as HTTP/1.1 chunks: the origin framed the
/// body with a length the copied head had to drop (a transfer coding masks
/// `Content-Length`), and Kestrel re-chunks the unknown-length content.
async fn relay_length_as_chunked<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mut n: usize,
) -> Result<(), BodyRelayFailure> {
    let mut buf = vec![0u8; 64 * 1024];
    while n > 0 {
        let to_read = n.min(buf.len());
        let r = read_body_classified(reader, &mut buf[..to_read]).await?;
        if r == 0 {
            return Err(BodyRelayFailure::LengthShortfall(n as u64));
        }
        write_body(writer, format!("{r:x}\r\n").as_bytes())
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        write_body(writer, &buf[..r])
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        write_body(writer, b"\r\n")
            .await
            .map_err(|_| BodyRelayFailure::Canceled)?;
        n -= r;
    }
    write_body(writer, b"0\r\n\r\n")
        .await
        .map_err(|_| BodyRelayFailure::Canceled)
}

/// `ResetOrAbort` on a response that is being aborted: Kestrel flushed every
/// body write as it was produced, so send the buffered tail and let the caller
/// drop the connection. No text and no terminating chunk follow the abort. A
/// held head means the response never started; aborting one never emits a
/// status line, so it is dropped rather than flushed.
async fn abort_started_response<W: AsyncWriteExt + Unpin>(
    writer: &mut CountedWrite<'_, W>,
) -> Result<(bool, u64, bool), ()> {
    writer.clear_head();
    let _ = writer.flush().await;
    Err(())
}

/// `HandleResponseBodyErrorAsync` for an HTTP/1.1 client whose response has not
/// started yet: YARP clears the status and headers (the origin head this leg
/// built never reaches the wire) and answers 502; the middleware's
/// `HandleErrorAsync` then writes `{error}:{message}`. Kestrel frames that body
/// exactly like [`forwarder_error`] does. Returns whether the connection can
/// serve another request.
async fn answer_body_failure_before_start<W: AsyncWriteExt + Unpin>(
    writer: &mut CountedWrite<'_, W>,
    failure: &BodyRelayFailure,
    http10: bool,
    client_close: bool,
) -> Result<bool, ()> {
    let (error, message) = match failure {
        BodyRelayFailure::Canceled => (
            ForwarderError::ResponseBodyCanceled,
            REQUEST_TIMED_OUT_MESSAGE.to_string(),
        ),
        other => (ForwarderError::ResponseBodyDestination, other.message()),
    };
    writer.clear_head();
    let head = forwarder_error(error, &message, false, http10, client_close, false);
    write_body(writer, &head).await?;
    writer.flush().await.map_err(|_| ())?;
    // Kestrel keeps the connection for a cleanly framed 502; an HTTP/1.0 body
    // is close-delimited, and a client that asked to close ends it.
    Ok(!http10 && !client_close)
}

/// Per-endpoint connect budget, matching the original `TunnelMiddleware`
/// (`connectTimeout = TimeSpan.FromSeconds(10d)`). Endpoints are tried one at a
/// time, so the total wait grows with the number of failing endpoints, exactly
/// like the original `ConnectCallback`.
pub(crate) const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The error name the original writes into a failed forward, from YARP's own
/// `ForwarderError` enum. A failure before any response started is
/// `ForwarderError.Request` (502); a failure while copying the response head is
/// `ForwarderError.ResponseHeaders` (502 as well); a send canceled by the 100 s
/// `ActivityTimeout` is `ForwarderError.RequestTimedOut` (504). The middleware
/// writes `{error}:{exception.Message}` onto the status YARP already set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwarderError {
    Request,
    /// The original's `CreateRequestMessageAsync` threw before anything was
    /// sent - for the forwarder path here, only `GetHttpMethod`'s CONNECT
    /// refusal is reachable.
    RequestCreation,
    ResponseHeaders,
    ResponseBody,
    /// `HandleResponseBodyErrorAsync`'s name for a response body that failed on
    /// the origin side (SocketsHttpHandler's `InputError`).
    ResponseBodyDestination,
    /// The same failure name for a copy canceled by the activity timeout.
    ResponseBodyCanceled,
    RequestTimedOut,
    RequestBodyClient,
    RequestBodyDestination,
}

impl std::fmt::Display for ForwarderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ForwarderError::Request => "Request",
            ForwarderError::RequestCreation => "RequestCreation",
            ForwarderError::ResponseHeaders => "ResponseHeaders",
            ForwarderError::ResponseBody => "ResponseBody",
            ForwarderError::ResponseBodyDestination => "ResponseBodyDestination",
            ForwarderError::ResponseBodyCanceled => "ResponseBodyCanceled",
            ForwarderError::RequestTimedOut => "RequestTimedOut",
            ForwarderError::RequestBodyClient => "RequestBodyClient",
            ForwarderError::RequestBodyDestination => "RequestBodyDestination",
        })
    }
}

/// `CancellationHelper`'s `new OperationCanceledException().Message`: the text a
/// canceled `SocketsHttpHandler.SendAsync` carries. YARP maps a send canceled by
/// its 100 s `ActivityTimeout` to `ForwarderError.RequestTimedOut` (504).
pub const REQUEST_TIMED_OUT_MESSAGE: &str = "The operation was canceled.";

/// The text YARP carries for a request-body copy that failed without being
/// canceled: `HandleRequestBodyFailure` reports a fresh
/// `AggregateException(requestBodyException, additionalException)`, whose
/// Message starts like this (the inner exception texts are OS/locale specific
/// and are not reproduced here).
pub const REQUEST_BODY_FAILED_MESSAGE: &str = "One or more errors occurred.";

/// Kestrel `CoreStrings.NonzeroContentLengthNotAllowedOn205`: the
/// `InvalidOperationException` YARP's response-body copy surfaces as
/// `ForwarderError.ResponseBody` when a 205 advertises a nonzero length.
pub const NONZERO_CONTENT_LENGTH_ON_205_MESSAGE: &str =
    "Responses with status code 205 cannot have a non-zero Content-Length value.";

/// Kestrel `CoreStrings.HeaderNotAllowedOnResponse`: the
/// `InvalidOperationException` `RejectInvalidHeaderForNonBodyResponse` throws
/// from `ProduceStart` when a 1xx or 204 response carries a `Content-Length`
/// Kestrel refuses to include. The template substitutes the header name and
/// status code directly (no quotes).
pub fn header_not_allowed_on_response_message(name: &str, status: u16) -> String {
    format!("Setting the header {name} is not allowed on responses with status code {status}.")
}

/// `RejectInvalidHeaderForNonBodyResponse` for `Content-Length`:
/// `CanIncludeResponseContentLengthHeader` is false for 1xx and 204 (a CONNECT
/// 2xx is out of scope - the tunnel never reaches this relay), so a nonzero
/// copied length fails in Kestrel's `ProduceStart`. A zero length is dropped
/// instead (`ContentLength = null`), never rejected. YARP removes the length
/// whenever a transfer coding is present, so only a coding-free response can
/// trip it. The `ForwarderError`/status layering matches the 205 rule: a
/// non-HEAD answer surfaces YARP's `ResponseBody` 502, a HEAD answer completes
/// without a body first and Kestrel swaps in its error 500.
pub fn nonzero_content_length_on_1xx_or_204(head: &ResponseHead) -> bool {
    if !((100..200).contains(&head.status) || head.status == 204) {
        return false;
    }
    if head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
    {
        return false;
    }
    head.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .is_some_and(|len| len > 0)
}

/// `CanIncludeResponseContentLengthHeader` also returns false for a CONNECT
/// answer in the 2xx range (an established tunnel must not advertise a
/// length). Only the h2 WebSocket declined-upgrade relay can surface such a
/// status: the upgrade answers (101 / h2 200) never reach it.
pub fn nonzero_content_length_on_connect_2xx(head: &ResponseHead) -> bool {
    if !(200..300).contains(&head.status) {
        return false;
    }
    if head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
    {
        return false;
    }
    head.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .is_some_and(|len| len > 0)
}

/// `RejectNonzeroContentLengthOn205Response`: a 205 whose copied
/// `Content-Length` is nonzero fails in Kestrel's `ProduceStart`, whatever the
/// method. YARP drops the length when a transfer coding is present, so only a
/// coding-free response can trip it. Non-HEAD answers surface YARP's
/// `ForwarderError.ResponseBody` 502; a HEAD answer completes without a body
/// first, so Kestrel swaps in `SetErrorResponseHeaders(500)` instead.
pub fn nonzero_content_length_on_205(head: &ResponseHead) -> bool {
    if head.status != 205 {
        return false;
    }
    if head
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
    {
        return false;
    }
    head.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
        .is_some_and(|len| len > 0)
}

/// The answer the original gives when forwarding fails: YARP has already put 502
/// on the response, and `HttpReverseProxyMiddleware.HandleErrorAsync` (L252-L255)
/// writes `$"{ForwarderError}:{exception message}"` as the body - no content
/// type. Kestrel then frames that body itself: chunked (and keep-alive) on
/// HTTP/1.1, close-delimited on HTTP/1.0. `message` is the
/// `Exception.Message` SocketsHttpHandler would have carried: a connect
/// exhaustion appends the destination authority, an SSL failure uses its own
/// text, and a connection that dies before the response head is the generic
/// send failure. A few Lite-only causes have no original counterpart and use
/// the nearest equivalent.
pub fn forwarder_error(
    error: ForwarderError,
    message: &str,
    pna: bool,
    http10: bool,
    client_close: bool,
    head_request: bool,
) -> Vec<u8> {
    forwarder_error_with_status(
        502,
        "Bad Gateway",
        error,
        message,
        pna,
        http10,
        client_close,
        head_request,
    )
}

/// [`forwarder_error`] with the status YARP already put on the response: every
/// forwarder failure is 502 except the activity timeout, which is 504.
#[allow(clippy::too_many_arguments)]
pub fn forwarder_error_with_status(
    status: u16,
    reason: &str,
    error: ForwarderError,
    message: &str,
    pna: bool,
    http10: bool,
    client_close: bool,
    head_request: bool,
) -> Vec<u8> {
    let pna = if pna {
        "Access-Control-Allow-Private-Network: true\r\n"
    } else {
        ""
    };
    let body = format!("{error}:{message}");
    let date = http_date_now();
    // A HEAD response has no body at all, so Kestrel writes neither chunked
    // coding nor the body; the connection follows the keep-alive rules.
    if head_request {
        return if !http10 && !client_close {
            format!("HTTP/1.1 {status} {reason}\r\nDate: {date}\r\n{pna}\r\n").into_bytes()
        } else {
            format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nDate: {date}\r\n{pna}\r\n")
                .into_bytes()
        };
    }
    // Kestrel frames the middleware's `WriteAsync` body with chunked coding on
    // HTTP/1.1 (keeping the connection), adds `Connection: close` when the
    // client asked for it, and falls back to a close-delimited body for
    // HTTP/1.0, which cannot chunk. Custom headers follow the framing headers.
    if http10 {
        let mut out =
            format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nDate: {date}\r\n{pna}\r\n");
        out.push_str(&body);
        out.into_bytes()
    } else if client_close {
        format!(
            "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nDate: {date}\r\nTransfer-Encoding: chunked\r\n{pna}\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        )
        .into_bytes()
    } else {
        format!(
            "HTTP/1.1 {status} {reason}\r\nDate: {date}\r\nTransfer-Encoding: chunked\r\n{pna}\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        )
        .into_bytes()
    }
}

/// YARP rebuilds the outbound request from Kestrel's decoded path
/// (`PathNormalizer.DecodePath`) and `EncodePath`; the query goes through
/// `QueryString.ToUriComponent` and then the `Uri` the destination string
/// builds (`uri_query_component`).
pub fn outbound_path(raw_target: &str) -> String {
    let (raw_path, query) = match raw_target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (raw_target, None),
    };
    let path = encode_path(&remove_dot_segments(&decode_path(raw_path)));
    match query {
        Some(query) => format!("{path}?{}", uri_query_component(query)),
        None => path,
    }
}

/// `QueryString.ToUriComponent` only escapes `#`; the `Uri` built from the
/// destination string canonicalizes the rest of the query (probe matrix): a
/// valid `%HH` escape survives verbatim, hex case included, a stray `%`
/// becomes `%25`, RFC 3986's query characters stay as they are, and every
/// other byte - `[`, `]`, backtick, controls, `"`, `<`, `>`, `{`, `}`, `|`,
/// `^`, `\` - is escaped as an upper-case UTF-8 octet.
fn uri_query_component(raw: &str) -> String {
    const LEGAL: &[u8] =
        b"!$&'()*+,-./0123456789:;=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'#' {
            out.push_str("%23");
            i += 1;
        } else if byte == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push_str(&raw[i..i + 3]);
            i += 3;
        } else if byte == b'%' {
            out.push_str("%25");
            i += 1;
        } else if LEGAL.contains(&byte) {
            out.push(byte as char);
            i += 1;
        } else {
            out.push_str(&format!("%{byte:02X}"));
            i += 1;
        }
    }
    out
}

/// The origin-form outbound path: an asterisk-form target (`OPTIONS *`) has an
/// empty `Request.Path`, so YARP's rebuilt URI normalizes to "/".
pub fn outbound_origin_path(path: &str) -> String {
    if path == "*" {
        "/".to_string()
    } else {
        outbound_path(path)
    }
}

/// The absolute-form target's outbound path: Kestrel takes `Uri.LocalPath`
/// (every escape decoded, `%2F` included, fragment dropped, NUL allowed) and
/// YARP re-encodes it. The query keeps the raw span from `?` to the end, the
/// fragment included.
pub fn outbound_path_absolute(raw: &str) -> String {
    let (path_part, query) = match raw.split_once('?') {
        Some((path, rest)) => (path.split('#').next().unwrap_or(""), Some(rest)),
        None => (raw.split('#').next().unwrap_or(""), None),
    };
    // `Uri` rewrites a raw backslash to a path separator before decoding and
    // dot-removal (probe: "http://host/a\..\b" is "/b"); an escaped `%5C`
    // stays a character. Origin-form targets keep the backslash, which YARP
    // then escapes.
    let path_part = path_part.replace('\\', "/");
    let mut path = encode_path(&remove_dot_segments(&decode_path_with(&path_part, false)));
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    match query {
        Some(query) => format!("{path}?{}", uri_query_component(query)),
        None => path,
    }
}

/// `HttpRequest.RawUrl` for the port-80 redirect listener: `PathBase + Path +
/// QueryString`. `Path` is Kestrel's decoded path with dot segments removed
/// (origin-form: `PathNormalizer`, `%2F` stays encoded; absolute-form:
/// `Uri.LocalPath`, `%2F` decoded, fragment dropped), and `QueryString` is the
/// raw span from the first `?` to the end of the target - `#` included and not
/// re-encoded, exactly what the middleware appends to the `Location`.
pub fn redirect_raw_path(target: &str) -> String {
    let (path, query) = raw_url_parts(target);
    match query {
        Some(query) => format!("{path}{query}"),
        None => path,
    }
}

/// Kestrel's `Request.Path` alone - the decoded path with no query, which is
/// what `RequestLoggingMiddleware` puts between the host and the status. The
/// query is cut from the **raw** target first, so an escaped `%3F` decodes
/// into a literal '?' that stays part of the path.
pub fn decoded_path_only(target: &str) -> String {
    raw_url_parts(target).0
}

fn raw_url_parts(target: &str) -> (String, Option<String>) {
    // Asterisk-form: Kestrel keeps `*` in `RawTarget` and leaves `Path` and
    // `QueryString` empty, so `RawUrl` is empty too.
    if target == "*" {
        return (String::new(), None);
    }
    let query_at = target.find('?');
    let path_part = &target[..query_at.unwrap_or(target.len())];
    let query = query_at.map(|index| target[index..].to_string());
    let path = match strip_absolute_scheme(path_part) {
        Some(rest) => {
            let end = rest.find(['/', '#']).unwrap_or(rest.len());
            let segment = rest[end..].split('#').next().unwrap_or("");
            let mut path = remove_dot_segments(&decode_path_with(segment, false));
            if path.is_empty() {
                path.push('/');
            }
            if !path.starts_with('/') {
                path.insert(0, '/');
            }
            path
        }
        // Origin-form: Kestrel's `PathNormalizer` percent-decodes the target
        // (keeping `%2F` encoded) and removes dot segments (probe: `/%2e%2e/x`
        // is `/x`), unlike the application-side canonicalization YARP repeats.
        None => remove_dot_segments(&decode_path(path_part)),
    };
    (path, query)
}

/// `GetKnownHttpScheme`: only the literal lowercase `http://` and `https://`
/// make a target absolute-form, exactly as Kestrel compares them.
pub fn is_absolute_target(target: &str) -> bool {
    starts_with_http_scheme(target.as_bytes())
}

/// The path-and-query span `Uri` keeps for an absolute-form target. The target
/// may arrive as the whole URI or with its scheme already stripped; either
/// form yields the same span. `Uri.LocalPath` is "/" when the URL has no path,
/// but its raw query span still follows it: `http://host?x=1` forwards as
/// `/?x=1`. The fragment is never forwarded, and the earliest of `/`/`?` wins -
/// a `/` inside the query (`http://h?x=/a`) does not start the path.
pub fn absolute_target_path(target: &str) -> String {
    let target = strip_absolute_scheme(target).unwrap_or(target);
    let without_fragment = target.split('#').next().unwrap_or("");
    match (without_fragment.find('/'), without_fragment.find('?')) {
        (Some(slash), query) if query.is_none_or(|query| slash < query) => {
            without_fragment[slash..].to_string()
        }
        (_, Some(query)) => format!("/{}", &without_fragment[query..]),
        (_, None) => "/".to_string(),
    }
}

/// `GetKnownHttpScheme`: only the literal lowercase `http://` and `https://`
/// make a target absolute-form. `Uri.TryCreate` in the proxy port's pre-parser
/// accepts other spellings of the scheme, but Kestrel re-parses the request and
/// compares these bytes exactly, so an `HTTP://` target lands in authority-form
/// and fails its character set (a Kestrel 400).
fn starts_with_http_scheme(target: &[u8]) -> bool {
    target.starts_with(b"http://") || target.starts_with(b"https://")
}

/// `GetKnownHttpScheme`: only `http://` and `https://` make a target
/// absolute-form.
fn strip_absolute_scheme(target: &str) -> Option<&str> {
    if target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        Some(&target[7..])
    } else if target
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        Some(&target[8..])
    } else {
        None
    }
}

/// Whether the path (not the query) contains an escape that decodes to NUL:
/// Kestrel's path decoder rejects that with a 400.
pub fn path_has_decoded_nul(raw_target: &str) -> bool {
    let path = raw_target.split('?').next().unwrap_or("");
    let bytes = path.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            if let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                if hi == 0 && lo == 0 {
                    return true;
                }
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `PathNormalizer.DecodePath`: valid escapes are decoded as UTF-8; `%2F`
/// (either case) and escapes that do not form valid UTF-8 stay as written.
fn decode_path(path: &str) -> String {
    decode_path_with(path, true)
}

/// Like [`decode_path`], but `Uri.LocalPath` (the absolute-form target) decodes
/// `%2F` into a separator and rejects nothing; only `PathNormalizer` keeps it.
fn decode_path_with(path: &str, keep_encoded_slash: bool) -> String {
    let bytes = path.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) else {
                out.push('%');
                i += 1;
                continue;
            };
            let encoded_slash = hi == 2 && (bytes[i + 2] | 0x20) == b'f';
            if keep_encoded_slash && encoded_slash {
                // `%2F` is kept encoded so it never becomes a path separator.
                out.push_str(&path[i..i + 3]);
                i += 3;
                continue;
            }
            // Collect the whole run of escapes and decode it as UTF-8; an
            // invalid sequence keeps its escape text (as Kestrel does).
            let start = i;
            let mut raw = Vec::new();
            while i + 2 < bytes.len() && bytes[i] == b'%' {
                let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2]))
                else {
                    break;
                };
                if keep_encoded_slash && hi == 2 && (bytes[i + 2] | 0x20) == b'f' {
                    break;
                }
                raw.push(hi * 16 + lo);
                i += 3;
            }
            match std::str::from_utf8(&raw) {
                Ok(text) => out.push_str(text),
                Err(_) => out.push_str(&path[start..i]),
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// RFC 3986 dot-segment removal (`PathNormalizer`): empty segments are kept,
/// `..` pops the previous segment, and a trailing dot segment keeps a slash.
fn remove_dot_segments(path: &str) -> String {
    let absolute = path.starts_with('/');
    let trailing_dot = path.ends_with("/.") || path.ends_with("/..") || path == "." || path == "..";
    let body = if absolute { &path[1..] } else { path };
    let mut out: Vec<&str> = Vec::new();
    for segment in body.split('/') {
        match segment {
            "." => {}
            ".." => {
                out.pop();
            }
            segment => out.push(segment),
        }
    }
    let mut result = out.join("/");
    if absolute {
        result.insert(0, '/');
    }
    if trailing_dot && !result.ends_with('/') {
        result.push('/');
    }
    result
}

/// `RequestUtilities.EncodePath`: characters outside YARP's valid set are
/// percent-encoded as UTF-8, uppercased.
fn encode_path(path: &str) -> String {
    const VALID: &str =
        "!$&'()*+,-./0123456789:;=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~";
    let mut out = String::new();
    let mut escaped = String::new();
    for ch in path.chars() {
        if ch.is_ascii() && VALID.contains(ch) {
            if !escaped.is_empty() {
                out.push_str(&escaped);
                escaped.clear();
            }
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).as_bytes() {
                escaped.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out.push_str(&escaped);
    out
}

/// Whether the connection can serve another request after a failed forward:
/// an HTTP/1.1 client stays unless it asked to close, and only when the
/// request body was fully consumed (a streamed body is not drained here).
pub fn forwarder_error_keeps_alive(http10: bool, client_close: bool, bodyless: bool) -> bool {
    !http10 && !client_close && bodyless
}

/// Kestrel's HTTP/2 `:path` rules for a non-CONNECT request: origin-form only,
/// except `*` for OPTIONS; absolute and authority forms reset the stream with
/// PROTOCOL_ERROR. CONNECT has its own rule (`TryValidatePseudoHeaders`: no
/// `:scheme`/`:path` at all, `:authority` only) and is checked by the caller.
pub fn h2_path_rejected(method: &str, path: &str) -> bool {
    let asterisk = path == "*";
    (asterisk && method != "OPTIONS") || (!asterisk && !path.starts_with('/'))
}

/// Kestrel's h2 request-line budget (`TryValidatePseudoHeaders`): the method,
/// the connection's scheme (`https`, 5), the `:authority`/Host text and the
/// raw `:path` together must not exceed `MaxRequestLineSize` (8 KiB); a longer
/// one resets the stream with PROTOCOL_ERROR (`RequestLineTooLong`).
pub fn h2_request_line_too_long(method: &str, host: &str, path: &str) -> bool {
    method.len() + 5 + host.len() + path.len() > 8 * 1024
}

/// Kestrel's `Content-Length` setter (`ParseContentLength`) takes the joined
/// `StringValues` and requires one non-negative integer, so duplicate or
/// non-numeric lengths make YARP's header copy throw `ResponseHeaders`.
pub fn invalid_content_length(head: &ResponseHead) -> Option<String> {
    let values: Vec<&str> = head
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        .map(|(_, v)| v.as_str())
        .collect();
    if values.is_empty() {
        return None;
    }
    // `StringValues.ToString()` joins the values with a comma and no space, and
    // `HeaderUtilities.TryParseNonNegativeInt64` only takes one `long`.
    let joined = values.join(",");
    let digits = !joined.is_empty() && joined.bytes().all(|b| b.is_ascii_digit());
    if values.len() == 1 && digits && joined.parse::<i64>().is_ok() {
        return None;
    }
    Some(format!(
        "Invalid Content-Length: \"{joined}\". Value must be a positive integral number."
    ))
}

/// The character Kestrel's header-value validation rejects: every C0 control
/// except HTAB, plus DEL (`_invalidFieldChars` in `HttpCharacters`).
fn invalid_header_value_char(value: &str) -> Option<char> {
    value
        .chars()
        .find(|c| matches!(*c as u32, 0x00..=0x08 | 0x0a..=0x1f | 0x7f))
}

/// The header names Kestrel keeps known descriptors for (`_internedHeaderNames`,
/// 91 entries; from aspnetcore v10.0.9 `HeaderNames`): YARP's copy runs these
/// through the validating setters.
const KNOWN_HEADER_NAMES: &[&str] = &[
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "access-control-allow-credentials",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-origin",
    "access-control-expose-headers",
    "access-control-max-age",
    "access-control-request-headers",
    "access-control-request-method",
    "age",
    "allow",
    "alt-svc",
    "authorization",
    "baggage",
    "cache-control",
    "connection",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-md5",
    "content-range",
    "content-security-policy",
    "content-security-policy-report-only",
    "content-type",
    "cookie",
    "correlation-context",
    "date",
    "dnt",
    "etag",
    "expect",
    "expires",
    "from",
    "grpc-accept-encoding",
    "grpc-encoding",
    "grpc-message",
    "grpc-status",
    "grpc-timeout",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "keep-alive",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "origin",
    "pragma",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "range",
    "referer",
    "request-id",
    "retry-after",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-key",
    "sec-websocket-protocol",
    "sec-websocket-version",
    "server",
    "set-cookie",
    "strict-transport-security",
    "te",
    "traceparent",
    "tracestate",
    "trailer",
    "transfer-encoding",
    "translate",
    "upgrade",
    "upgrade-insecure-requests",
    "user-agent",
    "vary",
    "via",
    "warning",
    "www-authenticate",
    "x-content-type-options",
    "x-frame-options",
    "x-powered-by",
    "x-requested-with",
    "x-ua-compatible",
    "x-xss-protection",
];

/// The rejection YARP's header copy raises, in header order: a known
/// header's value validation (`ValidateHeaderValueCharacters`;
/// `InvalidAsciiOrControlChar` reads "Invalid non-ASCII or control
/// character in header: {character}") or the Content-Length setter's
/// parse over the values seen so far, whichever the origin listed first.
/// Unknown names are written verbatim by Kestrel (`CopyExtraHeaders*`), so
/// only names in this program's canonical table are checked.
pub fn response_head_rejection(head: &ResponseHead) -> Option<String> {
    let mut content_lengths: Vec<&str> = Vec::new();
    for (name, value) in &head.headers {
        if name.eq_ignore_ascii_case("Content-Length") {
            content_lengths.push(value.as_str());
            let joined = content_lengths.join(",");
            let digits = !joined.is_empty() && joined.bytes().all(|b| b.is_ascii_digit());
            if !(content_lengths.len() == 1 && digits && joined.parse::<i64>().is_ok()) {
                return Some(format!(
                    "Invalid Content-Length: \"{joined}\". Value must be a positive integral number."
                ));
            }
            continue;
        }
        if !KNOWN_HEADER_NAMES
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
        {
            continue;
        }
        if let Some(ch) = invalid_header_value_char(value) {
            return Some(format!(
                "Invalid non-ASCII or control character in header: 0x{:04X}",
                ch as u32
            ));
        }
    }
    None
}

/// How long an upstream may take to produce the first response bytes after the
/// request was written. The original never sets `ResponseHeadersTimeout` on its
/// `SocketsHttpHandler` (`CreateSocketsHttpHandler` L54-L67), so the platform's
/// own default of 100 s bounds it; an earlier 15 s value here abandoned a
/// slow-but-healthy edge long before the original would have.
pub(crate) const RESPONSE_HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(100);

/// YARP's `ActivityTimeout` window for the response head. `StreamCopier` resets
/// the 100 s timer on every request-body read/write, so a copied body leaves a
/// full window; a bodyless request has spent its dial/head time against it.
pub(crate) fn head_budget(
    elapsed: std::time::Duration,
    body_had_bytes: bool,
) -> std::time::Duration {
    if body_had_bytes {
        RESPONSE_HEAD_TIMEOUT
    } else {
        RESPONSE_HEAD_TIMEOUT.saturating_sub(elapsed)
    }
}
/// Build the ordered upstream endpoint sequence.
///
/// Mirrors the original `GetIPEndPointsAsync`: the manifest-configured addresses
/// first (original `ReverseProxyConfig.IPAddress`), then the caller-resolved DNS
/// answers. `preferred` only changes the order - it grants no trust, so an
/// address that answers the TCP handshake but cannot serve the host is skipped
/// by the TLS verification in `connect_upstream_tls` like any other failing
/// endpoint. Duplicates are dropped, order is preserved.
pub fn candidate_endpoints(
    preferred: &[std::net::IpAddr],
    port: u16,
    ips: &[std::net::IpAddr],
) -> Vec<std::net::SocketAddr> {
    let mut out: Vec<std::net::SocketAddr> = Vec::new();
    for ip in preferred.iter().chain(ips.iter()) {
        let sa = std::net::SocketAddr::new(*ip, port);
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    out
}

/// Connect to the first endpoint of `addrs` that accepts a TCP connection.
///
/// Endpoints are tried in order, each under its own timeout, and a failing one
/// is abandoned in favour of the next - the original `ConnectCallback` semantics
/// (`await foreach` over the endpoint sequence plus one `connectTimeout` per
/// endpoint). `None` means every endpoint failed.
pub async fn connect_upstream(addrs: &[std::net::SocketAddr]) -> Option<TcpStream> {
    let total = addrs.len();
    for (i, addr) in addrs.iter().enumerate() {
        let started = std::time::Instant::now();
        log::info!(target: "wtlite_core::proxy", "[dial] {}/{total} {addr}", i + 1);
        if let Ok(Ok(stream)) =
            tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
        {
            log::info!(target: "wtlite_core::proxy", "[dial] {addr} ok in {:?}", started.elapsed());
            // No `set_nodelay`: the original's custom `ConnectCallback` creates
            // its sockets without `NoDelay`, so upstream connections keep
            // Nagle enabled. Only Kestrel's client-facing sockets default to
            // `NoDelay = true`.
            return Some(stream);
        }
        log::warn!(target: "wtlite_core::proxy", "[dial] {addr} failed after {:?}", started.elapsed());
    }
    None
}

/// Connect **and** complete the TLS handshake for the first endpoint that does
/// both, moving on whenever either step fails.
///
/// The original runs `ConnectAsync` (socket connect, `AuthenticateAsClientAsync`,
/// certificate validation) under a single per-endpoint `connectTimeout` and keeps
/// the first endpoint that succeeds end to end, so an endpoint that answers the
/// TCP handshake but cannot complete TLS is skipped instead of being adopted.
pub async fn connect_upstream_tls(
    addrs: &[std::net::SocketAddr],
    sni: &str,
    connector: &tokio_rustls::TlsConnector,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let dns_name = rustls::pki_types::ServerName::try_from(sni.to_string()).ok()?;
    let total = addrs.len();
    for (i, addr) in addrs.iter().enumerate() {
        let started = std::time::Instant::now();
        log::info!(target: "wtlite_core::proxy", "[dial] {}/{total} {addr} sni={sni}", i + 1);
        // `stage` records how the attempt ended when the timeout above fires or
        // the attempt returns None, so the failure line says whether the TCP
        // connect or the TLS handshake was the step that did not complete.
        let mut stage = "timeout";
        let attempt = async {
            let stream = match TcpStream::connect(addr).await {
                Ok(s) => s,
                Err(_) => {
                    stage = "tcp-failed";
                    return None;
                }
            };
            match connector.connect(dns_name.clone(), stream).await {
                Ok(t) => Some(t),
                Err(_) => {
                    stage = "tls-failed";
                    None
                }
            }
        };
        if let Ok(Some(stream)) = tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
            log::info!(target: "wtlite_core::proxy", "[dial] {addr} ok in {:?}", started.elapsed());
            return Some(stream);
        }
        log::warn!(target: "wtlite_core::proxy", "[dial] {addr} {stage} after {:?}", started.elapsed());
    }
    None
}

/// Connect **and** complete the TLS handshake without sending SNI, moving on
/// whenever either step fails.
///
/// Mirrors the original `TlsSniPattern.None` path: a manifest project without
/// `FakeServerName` has `TlsSni == false`, so `SslStream` is given an empty
/// target host and no `server_name` extension is sent. The connector passed in
/// must verify the certificate against the *requested* host instead of the
/// (absent) SNI; `crate::mitm::no_sni_connector` builds it that way.
pub async fn connect_upstream_tls_no_sni(
    addrs: &[std::net::SocketAddr],
    connector: &tokio_rustls::TlsConnector,
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let total = addrs.len();
    for (i, addr) in addrs.iter().enumerate() {
        let started = std::time::Instant::now();
        log::info!(target: "wtlite_core::proxy", "[dial] {}/{total} {addr} sni=<none>", i + 1);
        let mut stage = "timeout";
        let attempt = async {
            let stream = match TcpStream::connect(addr).await {
                Ok(s) => s,
                Err(_) => {
                    stage = "tcp-failed";
                    return None;
                }
            };
            // An IP `ServerName` makes rustls omit the SNI extension.
            let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
            match connector.connect(name, stream).await {
                Ok(t) => Some(t),
                Err(_) => {
                    stage = "tls-failed";
                    None
                }
            }
        };
        if let Ok(Some(stream)) = tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
            log::info!(target: "wtlite_core::proxy", "[dial] {addr} ok in {:?} (no sni)", started.elapsed());
            return Some(stream);
        }
        log::warn!(target: "wtlite_core::proxy", "[dial] {addr} {stage} after {:?} (no sni)", started.elapsed());
    }
    None
}

/// Nagle + delayed ACK cost real throughput on high-latency links (GitHub is
/// reached over a trans-Pacific path here): partial segments were held back
/// waiting for an ACK, which showed up as ~1.7s of extra transfer time per
/// page. The proxy relays whole buffers, so coalescing buys us nothing.
// Note for callers: do NOT resolve the host through the system resolver before
// dialling it. In DNS-interception mode a lookup for an accelerated host is
// answered 127.0.0.1 by our own hook, and 127.0.0.1 is the fastest to connect
// (loopback) - the proxy would dial its own 443 listener and fail the TLS
// handshake. Callers pass in the DNS answers they resolved themselves.

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};

    /// `HostString.FromUriComponent` keeps a written port in `Value` - the
    /// display URL's authority - even when it equals the scheme default, and
    /// drops an empty or non-numeric tail. `host_port_hint` answers exactly
    /// that presence, which is what the manifest subject needs.
    #[test]
    fn the_host_port_hint_reads_only_a_written_port() {
        let req = |host: &str| HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![("Host".into(), host.into())],
            body: Vec::new(),
        };
        assert_eq!(req("example.com").host_port_hint(), None);
        assert_eq!(req("example.com:443").host_port_hint(), Some(443));
        assert_eq!(req("example.com:80").host_port_hint(), Some(80));
        assert_eq!(req("example.com:8443").host_port_hint(), Some(8443));
        // An empty or non-numeric tail makes `FromUriComponent` fall back to the
        // bare host text, so no port reaches `Value`.
        assert_eq!(req("example.com:").host_port_hint(), None);
        assert_eq!(req("example.com:abc").host_port_hint(), None);
        assert_eq!(req("[::1]").host_port_hint(), None);
        assert_eq!(req("[::1]:8443").host_port_hint(), Some(8443));
        assert_eq!(req("[::1]:").host_port_hint(), None);
        let no_host = HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert_eq!(no_host.host_port_hint(), None);
    }

    /// A failed forward carries YARP's 502 and `HandleErrorAsync`'s
    /// `{ForwarderError}:{exception message}` body - no content type, no
    /// `Content-Length`, a Kestrel `Date`, terminated by the connection closing.
    #[test]
    fn a_failed_forward_carries_the_original_error_body() {
        let message =
            "Could not find any IP that can be successfully connected. (example.test:443)";
        let body = format!("Request:{message}");
        // HTTP/1.1 keep-alive: Kestrel chunks the middleware's WriteAsync body
        // and keeps the connection.
        let text = String::from_utf8(forwarder_error(
            ForwarderError::Request,
            message,
            false,
            false,
            false,
            false,
        ))
        .unwrap();
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.contains("\r\nTransfer-Encoding: chunked\r\n\r\n"),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with("Date: ") && line.ends_with(" GMT")),
            "{text}"
        );
        assert!(!text.contains("Connection"), "{text}");
        assert!(
            text.ends_with(&format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len())),
            "{text}"
        );

        // HTTP/1.1 with `Connection: close`: chunked, then close.
        let text = String::from_utf8(forwarder_error(
            ForwarderError::Request,
            message,
            false,
            false,
            true,
            false,
        ))
        .unwrap();
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{text}"
        );
        assert!(
            text.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{text}"
        );

        // HTTP/1.0 cannot chunk: close-delimited body after the same headers.
        let text = String::from_utf8(forwarder_error(
            ForwarderError::Request,
            message,
            false,
            true,
            false,
            false,
        ))
        .unwrap();
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{text}"
        );
        assert!(!text.contains("Transfer-Encoding"), "{text}");
        assert!(text.ends_with(&body), "{text}");

        // A HEAD response carries no body and no framing header at all.
        let text = String::from_utf8(forwarder_error(
            ForwarderError::Request,
            message,
            false,
            false,
            false,
            true,
        ))
        .unwrap();
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(!text.contains("Transfer-Encoding"), "{text}");
        assert!(!text.contains(&body), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
        let text = String::from_utf8(forwarder_error(
            ForwarderError::Request,
            message,
            false,
            false,
            true,
            true,
        ))
        .unwrap();
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"),
            "{text}"
        );
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// The activity timeout is YARP's `RequestTimedOut`: 504 with the canceled
    /// send's `CancellationHelper` message, framed exactly like every other
    /// forwarder failure.
    #[test]
    fn a_timed_out_forward_is_a_504_request_timed_out() {
        let text = String::from_utf8(forwarder_error_with_status(
            504,
            "Gateway Timeout",
            ForwarderError::RequestTimedOut,
            REQUEST_TIMED_OUT_MESSAGE,
            false,
            false,
            false,
            false,
        ))
        .unwrap();
        assert!(
            text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
            "{text}"
        );
        assert!(
            text.contains("\r\nTransfer-Encoding: chunked\r\n\r\n"),
            "{text}"
        );
        let body = format!("RequestTimedOut:{REQUEST_TIMED_OUT_MESSAGE}");
        assert!(
            text.ends_with(&format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len())),
            "{text}"
        );
    }

    /// The head window follows YARP's `ActivityTimeout`: full after a copied
    /// body (`StreamCopier` reset it), otherwise the remainder of the 100 s.
    #[test]
    fn the_head_budget_counts_elapsed_time_only_without_a_body() {
        use std::time::Duration;
        assert_eq!(
            head_budget(Duration::from_secs(10), true),
            RESPONSE_HEAD_TIMEOUT
        );
        assert_eq!(
            head_budget(Duration::from_secs(10), false),
            RESPONSE_HEAD_TIMEOUT - Duration::from_secs(10)
        );
        assert_eq!(head_budget(Duration::from_secs(200), false), Duration::ZERO);
    }

    /// `HttpLocalRequestMiddleware` sets the PNA header before YARP runs, so the
    /// 502 it writes for a failed forward carries it too.
    #[test]
    fn a_failed_forward_carries_the_private_network_header_when_asked() {
        let text = String::from_utf8(forwarder_error(
            ForwarderError::Request,
            "boom",
            true,
            false,
            false,
            false,
        ))
        .unwrap();
        // Kestrel writes its framing headers before the middleware's own.
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(
            text.contains(
                "\r\nTransfer-Encoding: chunked\r\nAccess-Control-Allow-Private-Network: true\r\n\r\n"
            ),
            "{text}"
        );
        assert!(text.ends_with("Request:boom\r\n0\r\n\r\n"), "{text}");
    }

    fn ip(o: [u8; 4]) -> IpAddr {
        IpAddr::from(o)
    }

    #[test]
    fn configured_addresses_lead_the_candidate_sequence() {
        let configured = [ip([140, 82, 112, 4]), ip([140, 82, 113, 4])];
        let answers = [ip([140, 82, 112, 4]), ip([20, 205, 243, 166])];
        assert_eq!(
            candidate_endpoints(&configured, 443, &answers),
            vec![
                SocketAddr::new(ip([140, 82, 112, 4]), 443),
                SocketAddr::new(ip([140, 82, 113, 4]), 443),
                SocketAddr::new(ip([20, 205, 243, 166]), 443),
            ]
        );
    }

    #[test]
    fn dns_answers_keep_their_order_without_configured_addresses() {
        let ips = [ip([1, 1, 1, 1]), ip([2, 2, 2, 2])];
        assert_eq!(
            candidate_endpoints(&[], 80, &ips),
            vec![
                SocketAddr::new(ip([1, 1, 1, 1]), 80),
                SocketAddr::new(ip([2, 2, 2, 2]), 80),
            ]
        );
    }

    #[tokio::test]
    async fn an_unreachable_configured_address_is_skipped_in_favour_of_the_answers() {
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(good) = listener.local_addr() else {
            return;
        };
        // 127.0.0.2 on the same port has no listener, so the configured address
        // has to be abandoned and the DNS answer adopted instead.
        let configured = [std::net::IpAddr::from([127, 0, 0, 2])];
        let answers = [good.ip()];
        let addrs = candidate_endpoints(&configured, good.port(), &answers);
        let stream = connect_upstream(&addrs).await;
        assert!(stream.is_some(), "reachable answer was not adopted");
        if let Some(s) = stream {
            assert_eq!(s.peer_addr().ok(), Some(good));
        }
    }

    #[tokio::test]
    async fn a_configured_address_that_cannot_complete_tls_is_not_adopted() {
        // A listener that accepts and closes without answering the handshake:
        // the TCP handshake succeeds, yet the endpoint must still be rejected
        // because the TLS handshake and its certificate check never complete.
        crate::mitm::ensure_crypto_provider();
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(plain) = listener.local_addr() else {
            return;
        };
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                drop(sock);
            }
        });
        let addrs = candidate_endpoints(&[plain.ip()], plain.port(), &[]);
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        assert!(
            connect_upstream_tls(&addrs, "github.com", &connector)
                .await
                .is_none(),
            "an endpoint without a completed TLS handshake was adopted"
        );
    }

    #[test]
    fn the_host_header_never_carries_a_port() {
        let req = HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![("Host".into(), "github.com".into())],
            body: Vec::new(),
        };
        // 443 is the default for the scheme the upstream leg dials, so the
        // port must not appear in Host.
        let wire = String::from_utf8(write_request(&req, "github.com", 443, false)).unwrap();
        assert!(wire.contains("Host: github.com\r\n"), "{wire}");
        assert!(!wire.contains(":443"), "{wire}");
        // Same for plain HTTP.
        let wire = String::from_utf8(write_request(&req, "example.com", 80, false)).unwrap();
        assert!(wire.contains("Host: example.com\r\n"), "{wire}");
        // A non-default port is dialled, but the Host header is `uri.Host`.
        let wire = String::from_utf8(write_request(&req, "example.com", 8443, false)).unwrap();
        assert!(wire.contains("Host: example.com\r\n"), "{wire}");
        assert!(!wire.contains(":8443\r\n"), "{wire}");
    }

    #[test]
    fn a_missing_host_header_is_added_without_the_default_port() {
        let req = HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "github.com", 443, false)).unwrap();
        assert!(wire.contains("Host: github.com\r\n"), "{wire}");
        assert!(!wire.contains(":443"), "{wire}");
    }

    fn response_head(status: u16, headers: &[(&str, &str)]) -> ResponseHead {
        ResponseHead {
            status,
            reason: "OK".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            http10: false,
            wire_len: 0,
        }
    }

    /// The entity bytes of a relayed answer: `stream_response_body*` writes the
    /// rebuilt response head first (the deferred head is flushed at completion),
    /// so body assertions skip through the blank line.
    fn relayed_body(wire: &[u8]) -> &[u8] {
        match wire.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(index) => &wire[index + 4..],
            None => wire,
        }
    }

    /// `ReverseProxyHttpClient.SendAsync` appends `WattToolkit` to the `Server`
    /// header of every proxied response, whether or not the origin sent one.
    #[test]
    fn the_forwarder_appends_its_server_product() {
        let mut head = response_head(200, &[]);
        append_server_product(&mut head);
        assert!(head
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("Server") && v == "WattToolkit"));
        let mut head = response_head(200, &[("Server", "nginx")]);
        append_server_product(&mut head);
        assert!(head
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("Server") && v == "nginx"));
        assert!(head
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("Server") && v == "WattToolkit"));
    }

    /// The Wire `Date` format is IMF-fixdate (Kestrel's `Date` header).
    #[test]
    fn dates_are_formatted_as_imf_fixdate() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(http_date(1_700_000_000), "Tue, 14 Nov 2023 22:13:20 GMT");
    }

    /// YARP's `RequestUtilities._headersToExclude` is the exact set neither leg
    /// may copy; `Content-Length` and `Server` are not part of it.
    #[test]
    fn the_excluded_header_set_matches_yarp() {
        for name in [
            "Connection",
            "Transfer-Encoding",
            "Keep-Alive",
            "Upgrade",
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authentication-Info",
            "Proxy-Authorization",
            "Proxy-Features",
            "Proxy-Instruction",
            "Security-Scheme",
            "ALPN",
            "Close",
            "HTTP2-Settings",
            "Upgrade-Insecure-Requests",
            "TE",
            "Alt-Svc",
        ] {
            assert!(is_excluded_header(name), "{name}");
        }
        assert!(!is_excluded_header("Content-Length"));
        assert!(!is_excluded_header("Server"));
    }

    /// `Alt-Svc` and proxy-only headers must not reach the client: YARP strips
    /// them from the response before Kestrel writes it.
    #[tokio::test]
    async fn proxy_only_and_alt_svc_headers_are_not_relayed() {
        let mut reader: &[u8] = b"hi";
        let mut writer = Vec::new();
        let head = response_head(
            200,
            &[
                ("Content-Length", "2"),
                ("Alt-Svc", "h3=\":443\""),
                ("Proxy-Authenticate", "Basic"),
                ("ALPN", "h2"),
            ],
        );
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("Content-Length: 2\r\n"), "{text}");
        for absent in ["Alt-Svc", "Proxy-Authenticate", "ALPN"] {
            assert!(
                !text.to_lowercase().contains(&absent.to_lowercase()),
                "{absent} leaked: {text}"
            );
        }
    }

    /// A chunked upstream body reaches an HTTP/1.1 client the way Kestrel
    /// relays it: YARP passes the decoded content and Kestrel re-chunks it.
    /// The body therefore keeps a valid chunked framing, while the origin's
    /// chunk extensions and trailer section are not forwarded - Kestrel's
    /// HTTP/1.1 output has no response-trailer feature.
    #[tokio::test]
    async fn a_chunked_response_is_rechunked_without_origin_metadata() {
        let body: &[u8] = b"4\r\nWiki\r\n5;name=value\r\npedia\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let mut reader = body;
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (keep, moved) = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep);
        assert_eq!(
            moved,
            writer.len() as u64,
            "the count is exactly what the client was handed"
        );
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Transfer-Encoding: chunked\r\n"), "{text}");
        assert!(
            text.ends_with("4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"),
            "{text}"
        );
        assert!(!text.contains("name=value"), "{text}");
        assert!(!text.contains("X-Trailer"), "{text}");
    }

    /// The h2 downstream keeps the origin trailer section: `Http2Stream` is
    /// Kestrel's only writable response-trailer feature, so the fields ride the
    /// chunked framing of the duplex and the h2 stage sends them as trailing
    /// HEADERS (`decoded_trailers_are_returned_to_the_h2_leg` reads them back).
    #[tokio::test]
    async fn an_h2_downstream_receives_the_origin_trailer_section() {
        let body: &[u8] = b"4\r\nWiki\r\n0\r\nX-Trailer: yes\r\nX-Two: 2\r\n\r\n";
        let mut reader = body;
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (keep, moved, _origin_clean) = stream_response_body_for_h2_downstream(
            &mut reader,
            &mut writer,
            &head,
            "GET",
            false,
            false,
        )
        .await
        .unwrap();
        assert!(keep);
        assert_eq!(moved, writer.len() as u64);
        let text = String::from_utf8_lossy(&writer);
        assert!(
            text.ends_with("4\r\nWiki\r\n0\r\nX-Trailer: yes\r\nX-Two: 2\r\n\r\n"),
            "{text}"
        );
    }

    /// The h2 path must receive entity bytes only: chunk framing (and trailers)
    /// are consumed, never written. Relaying them corrupts gzip/brotli pages.
    #[tokio::test]
    async fn a_decoded_chunked_response_drops_framing_and_trailers() {
        let body: &[u8] = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let mut reader = body;
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let keep = stream_response_body_decoded(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("Wikipedia"), "{text}");
        assert!(!text.contains("4\r\nWiki"), "{text}");
        assert!(!text.contains("X-Trailer"), "{text}");
    }

    /// `TransformResponseTrailersAsync` copies response trailers; the h2 leg
    /// consumes the decoded body but forwards the trailer section separately.
    #[tokio::test]
    async fn decoded_trailers_are_returned_to_the_h2_leg() {
        let body: &[u8] = b"4\r\nWiki\r\n0\r\nX-Trailer: yes\r\nX-Two: 2\r\n\r\n";
        let mut reader = body;
        let mut writer = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (keep, moved, trailers) =
            stream_response_body_decoded_with_trailers(&mut reader, &mut writer, &head, "GET")
                .await
                .unwrap();
        assert!(keep);
        assert_eq!(moved, writer.len() as u64);
        assert_eq!(
            trailers,
            vec![
                ("X-Trailer".to_string(), "yes".to_string()),
                ("X-Two".to_string(), "2".to_string())
            ]
        );
    }

    /// A started response cannot change its status or receive YARP's text:
    /// `HandleResponseBodyErrorAsync` calls `ResetOrAbort`, which aborts an
    /// HTTP/1.1 client (`context.Abort()`), so the body already relayed stays
    /// truncated and no terminator or error text follows.
    #[tokio::test]
    async fn a_truncated_chunked_body_aborts_a_started_response() {
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let mut reader: &[u8] = b"5\r\nhello\r\n";
        let mut writer = Vec::new();
        let result =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await;
        assert!(result.is_err(), "a started response is aborted");
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("5\r\nhello\r\n"), "{text}");
        assert!(!text.contains("ResponseBody"), "{text}");

        // The same rule applies to an HTTP/1.0 client: abort, no raw text.
        let mut reader: &[u8] = b"5\r\nhello\r\n";
        let mut writer = Vec::new();
        let result =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", true, false)
                .await;
        assert!(result.is_err());
        let text = String::from_utf8_lossy(&writer);
        assert!(text.ends_with("hello"), "{text}");
        assert!(!text.contains("ResponseBody"), "{text}");
    }

    /// A failure before any body byte leaves `Response.HasStarted` false, so
    /// YARP clears the response and answers 502; the middleware's
    /// `HandleErrorAsync` writes `{error}:{message}` and Kestrel frames it with
    /// chunked coding, keeping the connection.
    #[tokio::test]
    async fn a_body_failure_before_the_first_byte_answers_a_fresh_502() {
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        // An over-long chunk line fails before any chunk data was relayed.
        let long_line = vec![b'a'; 16 * 1024];
        let mut reader: &[u8] = &long_line;
        let mut writer = Vec::new();
        let (keep, _moved, origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        assert!(!origin_clean);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let suffix = "ResponseBodyDestination:The HTTP/1.1 response chunk was too large.";
        let expected = format!("{:x}\r\n{suffix}\r\n0\r\n\r\n", suffix.len());
        assert!(text.ends_with(&expected), "{text}");
        assert!(!text.contains("200 OK"), "{text}");
    }

    /// A length behind a dropped transfer coding re-chunks the entity for the
    /// client. Delivered bytes start the response, so a later shortfall aborts
    /// it; a shortfall before the first byte is answered with the fresh 502 and
    /// the owed-byte count in the text.
    #[tokio::test]
    async fn a_short_length_body_aborts_or_answers_502_by_start_state() {
        let head = response_head(
            200,
            &[("Transfer-Encoding", "gzip"), ("Content-Length", "5")],
        );
        let mut reader: &[u8] = b"hel";
        let mut writer = Vec::new();
        let result =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await;
        assert!(result.is_err(), "delivered bytes start the response");
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("3\r\nhel\r\n"), "{text}");
        assert!(!text.contains("ResponseBody"), "{text}");

        // No byte was relayed: `Response.HasStarted` stays false and YARP
        // answers its 502 with the shortfall text.
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let suffix =
            "ResponseBodyDestination:The response ended prematurely, with at least 5 additional bytes expected.";
        let expected = format!("{:x}\r\n{suffix}\r\n0\r\n\r\n", suffix.len());
        assert!(text.ends_with(&expected), "{text}");
    }

    /// A trailer section fails before any entity byte was relayed, so the
    /// response has not started: YARP clears it and the client gets a fresh 502
    /// carrying the parser's own text.
    #[tokio::test]
    async fn a_bad_trailer_section_answers_a_fresh_502() {
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        // The fixture head charged no wire bytes, so the whole 64 KiB budget
        // remains for the trailer section.
        let mut body = Vec::new();
        body.extend_from_slice(b"0\r\n");
        body.extend(std::iter::repeat(b'a').take(70000));
        let mut reader = body.as_slice();
        let mut writer = Vec::new();
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let suffix =
            "ResponseBodyDestination:The response headers length exceeded the set limit of 65536 bytes.";
        let expected = format!("{:x}\r\n{suffix}\r\n0\r\n\r\n", suffix.len());
        assert!(text.ends_with(&expected), "{text}");

        // An invalid trailer name (a space) is the parser's own text.
        let mut reader: &[u8] = b"0\r\nbad name: x\r\n\r\n";
        let mut writer = Vec::new();
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let suffix =
            "ResponseBodyDestination:The response contains an invalid header name: 'bad name'.";
        let expected = format!("{:x}\r\n{suffix}\r\n0\r\n\r\n", suffix.len());
        assert!(text.ends_with(&expected), "{text}");

        // A fold with nothing to continue it is the folded-header text.
        let mut reader: &[u8] = b"0\r\n x\r\n\r\n";
        let mut writer = Vec::new();
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let suffix = "ResponseBodyDestination:Received an invalid folded header.";
        let expected = format!("{:x}\r\n{suffix}\r\n0\r\n\r\n", suffix.len());
        assert!(text.ends_with(&expected), "{text}");
    }

    /// `HttpConnection` spends one 64 KiB budget per request: the head's own
    /// bytes - status line, header lines and the blank terminator - leave the
    /// trailer section only the remainder, the blank terminator of the
    /// trailer section included.
    #[tokio::test]
    async fn response_trailers_share_the_heads_header_budget() {
        let body: &[u8] = b"0\r\nA: 1\r\n\r\n";
        // "A: 1\r\n" costs 6 bytes, the terminating "\r\n" costs 2.
        for (left, ok) in [(8usize, true), (7, false), (5, false)] {
            let mut head = response_head(200, &[("Transfer-Encoding", "chunked")]);
            head.wire_len = MAX_RESPONSE_HEADERS_LENGTH - left;
            let mut reader = body;
            let mut writer: Vec<u8> = Vec::new();
            let result = stream_response_body(&mut reader, &mut writer, &head, "GET").await;
            assert_eq!(result.is_ok(), ok, "remaining {left}");
        }
    }

    /// `ParseHeaders` charges the bytes it consumed: a bare LF costs one byte,
    /// a CRLF two. The same trailer section fits or not depending on the
    /// terminator style.
    #[tokio::test]
    async fn bare_lf_trailer_lines_cost_one_byte_each() {
        // "A: 1" + LF = 5 bytes, the blank LF = 1: 6 in total.
        for (left, ok) in [(6usize, true), (5, false)] {
            let body: &[u8] = b"0\nA: 1\n\n";
            let mut head = response_head(200, &[("Transfer-Encoding", "chunked")]);
            head.wire_len = MAX_RESPONSE_HEADERS_LENGTH - left;
            let mut reader = body;
            let mut writer: Vec<u8> = Vec::new();
            let result = stream_response_body(&mut reader, &mut writer, &head, "GET").await;
            assert_eq!(result.is_ok(), ok, "remaining {left}");
        }
    }

    /// Chunk size lines are handled by `ChunkedEncodingReadStream`'s own state
    /// machine, not by `ParseHeaders`, so their extensions never spend the
    /// header budget.
    #[tokio::test]
    async fn chunk_size_lines_do_not_spend_the_header_budget() {
        let body: &[u8] = b"1;ext=0123456789abcdef\r\na\r\n0\r\n\r\n";
        let mut head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        head.wire_len = MAX_RESPONSE_HEADERS_LENGTH - 2;
        let mut reader = body;
        let mut writer: Vec<u8> = Vec::new();
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(writer.ends_with(b"1\r\na\r\n0\r\n\r\n"), "{writer:?}");
    }

    /// `ParseHeadersCore` replaces an obsolete fold's CRLF with two spaces and
    /// keeps scanning; the field reaches the h2 leg as one value.
    #[tokio::test]
    async fn folded_response_trailers_join_with_two_spaces() {
        let body: &[u8] = b"0\r\nA: b\r\n c\r\n\r\n";
        let mut reader = body;
        let mut writer = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (_, _, trailers) =
            stream_response_body_decoded_with_trailers(&mut reader, &mut writer, &head, "GET")
                .await
                .unwrap();
        assert_eq!(trailers, vec![("A".to_string(), "b   c".to_string())]);
    }

    /// A continuation line with no field to fold into has an invalid header
    /// name, and a trailer section is validated even when its fields go
    /// nowhere: the decoded relay used to skip the check without a sink.
    #[tokio::test]
    async fn malformed_response_trailers_fail_without_a_trailer_sink() {
        for body in [
            &b"0\r\n c: x\r\n\r\n"[..],
            &b"0\r\nbad name: x\r\n\r\n"[..],
            &b"0\r\nno-colon\r\n\r\n"[..],
        ] {
            let mut reader = body;
            let mut writer = Vec::new();
            let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
            assert!(
                stream_response_body_decoded(&mut reader, &mut writer, &head, "GET")
                    .await
                    .is_err(),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// Skipped informational responses spend the same per-request budget as
    /// the final head.
    #[tokio::test]
    async fn informational_responses_share_the_head_budget() {
        let raw: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX: y\r\n\r\n";
        let mut cursor = raw;
        let head = read_response_head(&mut cursor, std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(head.wire_len, raw.len());

        let mut raw = Vec::new();
        raw.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nX-Pad: ");
        raw.extend(std::iter::repeat(b'a').take(MAX_RESPONSE_HEADERS_LENGTH - 45));
        raw.extend_from_slice(b"\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
        let mut cursor = raw.as_slice();
        let error = read_response_head_checked(&mut cursor, std::time::Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(error, HeadError::TooLarge);
    }

    /// The Expect gate's heads spend the same request budget, so the final
    /// reader resumes from the remainder instead of a fresh 64 KiB.
    #[tokio::test]
    async fn the_expect_gate_head_shrinks_the_final_head_budget() {
        let raw: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
        let mut cursor = raw;
        let mut buf: Vec<u8> = Vec::new();
        let head = read_response_head_checked_into_after(
            &mut cursor,
            std::time::Duration::from_secs(1),
            &mut buf,
            27,
        )
        .await
        .unwrap();
        assert_eq!(head.wire_len, 27 + raw.len());

        let mut cursor = raw;
        let mut buf: Vec<u8> = Vec::new();
        let error = read_response_head_checked_into_after(
            &mut cursor,
            std::time::Duration::from_secs(1),
            &mut buf,
            MAX_RESPONSE_HEADERS_LENGTH - 10,
        )
        .await
        .unwrap_err();
        assert_eq!(error, HeadError::TooLarge);
    }

    /// `HttpConnection.ProcessResponse` keeps sending the payload for a final
    /// response below 300, a known length within the 1024-byte threshold, or a
    /// 401 NTLM/Negotiate challenge; only a >= 300 answer to an unknown or
    /// larger body cancels it.
    #[test]
    fn an_early_final_response_keeps_the_payload_by_the_httpclient_rule() {
        assert!(early_final_send_body(&response_head(200, &[]), None));
        assert!(early_final_send_body(&response_head(301, &[]), Some(1024)));
        assert!(!early_final_send_body(&response_head(301, &[]), Some(1025)));
        assert!(!early_final_send_body(&response_head(301, &[]), None));
        assert!(!early_final_send_body(&response_head(401, &[]), None));
        assert!(early_final_send_body(
            &response_head(401, &[("WWW-Authenticate", "NTLM")]),
            None
        ));
        assert!(early_final_send_body(
            &response_head(401, &[("WWW-Authenticate", "Basic realm=\"a\", Negotiate")]),
            None
        ));
        assert!(!early_final_send_body(
            &response_head(407, &[("Proxy-Authenticate", "Negotiate")]),
            None
        ));
    }

    /// A plain `Content-Length` body is copied byte for byte.
    #[tokio::test]
    async fn a_content_length_response_body_is_forwarded_verbatim() {
        let mut reader: &[u8] = b"hello world";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(200, &[("Content-Length", "11")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        assert!(writer.ends_with(b"hello world"));
    }

    /// A close-delimited body has no end marker of its own, so its client
    /// connection must close - keeping it (even without an upstream
    /// `Connection: close`) would leave the client waiting for the body to end.
    #[tokio::test]
    async fn an_unframed_body_closes_the_client_connection() {
        let mut reader: &[u8] = b"close-delimited";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(200, &[]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(!keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert!(text.ends_with("close-delimited"), "{text}");
    }

    /// `HEAD`, 204 and 304 may advertise a `Content-Length` but never carry a
    /// body; a 205 still follows .NET's own length rules, so an origin body is
    /// consumed and discarded and its connection is not reused.
    #[tokio::test]
    async fn bodyless_responses_are_not_read_past_the_head() {
        for (method, status) in [("HEAD", 200u16), ("GET", 204), ("GET", 304)] {
            let mut reader: &[u8] = b"";
            let mut writer: Vec<u8> = Vec::new();
            let head = response_head(status, &[("Content-Length", "1234")]);
            let keep = stream_response_body(&mut reader, &mut writer, &head, method)
                .await
                .unwrap();
            assert!(keep.0, "{method} {status}");
            assert!(writer.ends_with(b"\r\n\r\n"), "{method} {status}");
        }

        // A compliant 205 (zero length) stays open.
        let mut reader: &[u8] = b"";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(205, &[("Content-Length", "0")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        assert!(writer.ends_with(b"\r\n\r\n"));

        // A 205 with an origin body consumes and discards it, then closes.
        let mut reader: &[u8] = b"hello";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(205, &[("Content-Length", "5")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(!keep.0);
        assert_eq!(reader, b"", "the origin body is consumed");
        assert!(writer.ends_with(b"\r\n\r\n"));

        // A 205 with no framing at all must not advertise chunked to the
        // client: Kestrel's 205 is bodyless (`Content-Length: 0`) and closes.
        let mut reader: &[u8] = b"rest";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(205, &[]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(!keep.0);
        assert_eq!(reader, b"", "the close-delimited body is consumed");
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");

        // A non-chunked transfer coding is close-delimited for the origin too.
        let mut reader: &[u8] = b"rest";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(205, &[("Transfer-Encoding", "gzip")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(!keep.0);
        assert_eq!(reader, b"", "the close-delimited body is consumed");
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
    }

    /// Local responses follow the same connection-intent rule as Kestrel.
    #[test]
    fn the_local_connection_header_follows_the_client() {
        assert_eq!(connection_header(false, true), Some("close"));
        assert_eq!(connection_header(true, true), Some("close"));
        assert_eq!(connection_header(true, false), Some("keep-alive"));
        assert_eq!(connection_header(false, false), None);
    }

    /// HTTP/1.0 has no chunked coding: a chunked upstream body reaches the 1.0
    /// client decoded and close-delimited, with no `Transfer-Encoding` header
    /// (Kestrel's behavior).
    #[tokio::test]
    async fn a_chunked_body_is_decoded_for_an_http10_client() {
        let body: &[u8] = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let mut reader = body;
        let mut writer = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", true, false)
                .await
                .unwrap();
        assert!(!keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
        assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\nWikipedia"), "{text}");
    }

    /// Kestrel's connection-close rule depends on the request version:
    /// HTTP/1.1 keeps by default and closes on `Connection: close`, while
    /// HTTP/1.0 closes by default and keeps only on `Connection: keep-alive`.
    #[test]
    fn the_close_rule_depends_on_the_request_version() {
        let req = |connection: Option<&str>| {
            let mut headers = vec![("Host".to_string(), "example.com".to_string())];
            if let Some(value) = connection {
                headers.push(("Connection".to_string(), value.to_string()));
            }
            HttpRequest {
                method: "GET".to_string(),
                path: "/".to_string(),
                headers,
                body: Vec::new(),
            }
        };
        assert!(!request_forces_close(&req(None), false));
        assert!(request_forces_close(&req(Some("close")), false));
        assert!(!request_forces_close(&req(Some("keep-alive")), false));
        assert!(request_forces_close(&req(None), true));
        assert!(request_forces_close(&req(Some("close")), true));
        assert!(!request_forces_close(&req(Some("Keep-Alive")), true));
        assert!(!request_forces_close(&req(Some("keep-alive, foo")), true));
        // `close` wins even beside `keep-alive` (`MessageBody.For`):
        // keep-alive is (1.1 or the token) and not the close token.
        assert!(request_forces_close(&req(Some("keep-alive, close")), true));
        // Kestrel's TE+CL defence ends the connection whatever the client
        // asked for; transfer coding alone leaves keep-alive intact.
        let with_te = |add_length: bool| {
            let mut request = req(Some("keep-alive"));
            request
                .headers
                .push(("Transfer-Encoding".to_string(), "chunked".to_string()));
            if add_length {
                request
                    .headers
                    .push(("Content-Length".to_string(), "5".to_string()));
            }
            request
        };
        assert!(request_forces_close(&with_te(true), false));
        assert!(request_forces_close(&with_te(true), true));
        assert!(!request_forces_close(&with_te(false), false));
    }

    /// The absolute-form request line brackets an IPv6 literal exactly like the
    /// Host header; the dial host itself carries no brackets.
    #[test]
    fn an_absolute_request_line_brackets_an_ipv6_host() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/x".to_string(),
            headers: vec![("Host".to_string(), "[::1]".to_string())],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "::1", 8080, true)).unwrap();
        assert!(
            wire.starts_with("GET http://[::1]/x HTTP/1.1\r\n"),
            "{wire}"
        );
        assert!(wire.contains("\r\nHost: [::1]\r\n"), "{wire}");
    }

    /// `GetHttpVersion`: an HTTP/1.0 client's request reaches the origin as an
    /// HTTP/1.0 request line; the ordinary writer keeps 1.1.
    #[test]
    fn http10_requests_keep_their_version_upstream() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/x".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_version(
            &req,
            "example.com",
            80,
            false,
            true,
            false,
        ))
        .unwrap();
        assert!(wire.starts_with("GET /x HTTP/1.0\r\n"), "{wire}");
        let wire = String::from_utf8(write_request(&req, "example.com", 80, false)).unwrap();
        assert!(wire.starts_with("GET /x HTTP/1.1\r\n"), "{wire}");
    }

    /// Kestrel keeps an asterisk-form target out of `Request.Path` (only
    /// `RawTarget` carries it), so YARP rebuilds the URI from the empty path
    /// and the origin receives `/`.
    #[test]
    fn an_asterisk_target_reaches_the_origin_as_a_slash() {
        let req = HttpRequest {
            method: "OPTIONS".to_string(),
            path: "*".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(wire.starts_with("OPTIONS / HTTP/1.1\r\n"), "{wire}");
    }

    /// `RequestUtilities.GetHttpMethod` forwards known methods under .NET's
    /// upper-case spelling (matched case-insensitively) and custom methods
    /// verbatim; `MustHaveRequestBody` is false only for five known methods, so
    /// a bodyless TRACE/PROPFIND request carries `Content-Length: 0`.
    #[test]
    fn the_outbound_method_and_zero_length_follow_net() {
        let req = |method: &str| HttpRequest {
            method: method.to_string(),
            path: "/x".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
        };
        let wire = |method: &str| {
            String::from_utf8(write_request_head(
                &req(method),
                "example.com",
                443,
                false,
                None,
            ))
            .unwrap()
        };
        let post = wire("post");
        assert!(post.starts_with("POST /x HTTP/1.1\r\n"), "{post}");
        assert!(post.contains("\r\nContent-Length: 0\r\n"), "{post}");
        let trace = wire("TRACE");
        assert!(trace.starts_with("TRACE /x HTTP/1.1\r\n"), "{trace}");
        assert!(trace.contains("\r\nContent-Length: 0\r\n"), "{trace}");
        let custom = wire("PROPFIND");
        assert!(custom.starts_with("PROPFIND /x HTTP/1.1\r\n"), "{custom}");
        assert!(custom.contains("\r\nContent-Length: 0\r\n"), "{custom}");
        assert!(wire("get").starts_with("GET /x HTTP/1.1\r\n"));
        for method in ["GET", "HEAD", "DELETE", "OPTIONS"] {
            let head = wire(method);
            assert!(!head.contains("Content-Length"), "{method}: {head}");
        }
    }

    /// Kestrel's TE+CL defence hands the length to the app as the custom
    /// `X-Content-Length` header (`MessageBody.For`); YARP copies it upstream
    /// after the client's own custom headers, and the chunked framing stays.
    /// An HTTP/2 client's `TE: trailers` plus length is YARP's own
    /// transformation and gets no such header.
    #[test]
    fn a_te_cl_request_moves_its_length_to_x_content_length() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/upload".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("X-Trace".to_string(), "1".to_string()),
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
                ("Content-Length".to_string(), "5".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            Some(BodyFraming::Chunked),
            false,
            false,
        ))
        .unwrap();
        assert!(
            wire.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{wire}"
        );
        assert!(!wire.contains("\r\nContent-Length: 5"), "{wire}");
        assert!(
            wire.find("\r\nX-Content-Length: 5\r\n") > wire.find("\r\nX-Trace: 1\r\n"),
            "{wire}"
        );
        let h2 = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            Some(BodyFraming::Chunked),
            false,
            true,
        ))
        .unwrap();
        assert!(!h2.contains("X-Content-Length"), "{h2}");
    }

    /// YARP copies `Expect` to the origin (it is not in its excluded set): the
    /// origin decides whether it wants the body, and the upstream leg waits up
    /// to `EXPECT_100_TIMEOUT` for its interim reply before sending it.
    #[test]
    fn the_expect_header_is_forwarded_to_the_origin() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/upload".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Expect".to_string(), "100-continue".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            Some(BodyFraming::Length(5)),
            false,
            false,
        ))
        .unwrap();
        assert!(wire.contains("\r\nExpect: 100-continue\r\n"), "{wire}");
        assert!(expects_continue(&req));
        let bare = HttpRequest {
            method: "POST".to_string(),
            path: "/upload".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
        };
        assert!(!expects_continue(&bare));
        // Kestrel compares only the first Expect value, exactly.
        let listed = HttpRequest {
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Expect".to_string(), "100-continue, gzip".to_string()),
            ],
            ..bare.clone()
        };
        assert!(!expects_continue(&listed));
        let second_line = HttpRequest {
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Expect".to_string(), "gzip".to_string()),
                ("Expect".to_string(), "100-continue".to_string()),
            ],
            ..bare.clone()
        };
        assert!(!expects_continue(&second_line));
        let first_line = HttpRequest {
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Expect".to_string(), "100-continue".to_string()),
                ("Expect".to_string(), "gzip".to_string()),
            ],
            ..bare
        };
        assert!(expects_continue(&first_line));
    }

    /// Repeated `Expect` lines reach the origin as one line with the parser's
    /// default separator (`", "`), like SocketsHttpHandler writes them.
    #[test]
    fn multiple_expect_lines_merge_with_a_comma_space() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/upload".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Expect".to_string(), "100-continue".to_string()),
                ("Expect".to_string(), "something".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            Some(BodyFraming::Length(5)),
            false,
            false,
        ))
        .unwrap();
        assert!(
            wire.contains("\r\nExpect: 100-continue, something\r\n"),
            "{wire}"
        );
        assert_eq!(wire.matches("Expect:").count(), 1, "{wire}");
    }

    /// `Trailer` is not in YARP's request exclusion set: the declaration is
    /// copied to the origin like any other header. The fields themselves still
    /// never travel (`StreamCopyHttpContent` has no trailer support), which the
    /// chunked reader drops on its own.
    #[test]
    fn the_trailer_request_header_is_forwarded() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/upload".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Trailer".to_string(), "x-trailer".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            Some(BodyFraming::Chunked),
            false,
            false,
        ))
        .unwrap();
        assert!(wire.contains("\r\nTrailer: x-trailer\r\n"), "{wire}");
        assert!(
            wire.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{wire}"
        );
    }

    /// A declared zero length carries no body to wait for; chunked and a
    /// positive length do.
    #[test]
    fn only_a_real_body_waits_for_the_interim_reply() {
        assert!(framing_has_body(Some(BodyFraming::Chunked)));
        assert!(framing_has_body(Some(BodyFraming::Length(5))));
        assert!(!framing_has_body(Some(BodyFraming::Length(0))));
        assert!(!framing_has_body(Some(BodyFraming::None)));
        assert!(!framing_has_body(None));
    }

    /// The expect gate needs the origin's `100 Continue` as a head of its own;
    /// the regular reader would skip it and wait for the final response.
    #[tokio::test]
    async fn the_single_head_reader_returns_an_interim_response() {
        let mut reader: &[u8] =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let head = read_single_response_head(&mut reader, std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(head.status, 100);
        let next = read_single_response_head(&mut reader, std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(next.status, 200);
    }

    /// A 304 keeps the resource length the origin advertised (Kestrel probe:
    /// 304 with `Content-Length: 5` is sent as-is).
    #[tokio::test]
    async fn a_304_response_keeps_a_nonzero_content_length() {
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let head = response_head(304, &[("Content-Length", "5")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 5\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// 304 is not in `IsBodylessStatusCode`, so even a zero length is the
    /// resource's metadata and stays on the forwarded response.
    #[tokio::test]
    async fn a_304_response_keeps_a_zero_content_length() {
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let head = response_head(304, &[("Content-Length", "0")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// The zero length itself is still removed from a bodyless status.
    #[tokio::test]
    async fn a_bodyless_status_drops_a_zero_content_length() {
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let head = response_head(204, &[("Content-Length", "0")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(!text.to_lowercase().contains("content-length"), "{text}");
    }

    /// Kestrel treats 205 as bodyless but still writes `Content-Length: 0`
    /// (RFC 7231 requires zero length); the probe of a minimal Kestrel app
    /// confirms it.
    #[tokio::test]
    async fn a_205_response_is_bodyless_and_carries_zero_length() {
        let mut reader: &[u8] = b"ignored";
        let mut writer = Vec::new();
        let head = response_head(205, &[("Content-Length", "0")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 205 "), "{text}");
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(!text.contains("ignored"), "{text}");
    }

    /// Kestrel's auto-set of that zero is skipped for HEAD, so a HEAD 205
    /// answer carries no `Content-Length` at all.
    #[tokio::test]
    async fn a_205_head_response_does_not_gain_a_zero_length() {
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let head = response_head(205, &[("Content-Length", "0")]);
        stream_response_body(&mut reader, &mut writer, &head, "HEAD")
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 205 "), "{text}");
        assert!(!text.to_lowercase().contains("content-length"), "{text}");
    }

    /// The inner relay keeps a HEAD 205's metadata-only length and leaves the
    /// connection open. Production never reaches this: the forwarders reject a
    /// nonzero 205 length first (see
    /// `a_nonzero_205_length_is_rejected_like_kestrel`), so this is a unit of
    /// the relay itself.
    #[tokio::test]
    async fn a_head_205_keeps_its_length_without_reading_a_body() {
        let mut reader: &[u8] = b"ignored";
        let mut writer = Vec::new();
        let head = response_head(205, &[("Content-Length", "5")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "HEAD")
            .await
            .unwrap();
        assert!(keep.0);
        assert_eq!(reader, b"ignored", "a HEAD body is never read");
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 5\r\n"), "{text}");
        assert!(!text.contains("Connection: close"), "{text}");
    }

    /// Kestrel's `ProduceStart` rejects a 205 whose copied length is nonzero;
    /// YARP only lets a coding-free response reach that check.
    #[test]
    fn a_nonzero_205_length_is_rejected_like_kestrel() {
        let zero = response_head(205, &[("Content-Length", "0")]);
        assert!(!nonzero_content_length_on_205(&zero));
        let five = response_head(205, &[("Content-Length", "5")]);
        assert!(nonzero_content_length_on_205(&five));
        let coded = response_head(
            205,
            &[("Content-Length", "5"), ("Transfer-Encoding", "gzip")],
        );
        assert!(!nonzero_content_length_on_205(&coded));
        let other = response_head(200, &[("Content-Length", "5")]);
        assert!(!nonzero_content_length_on_205(&other));
    }

    /// A CONNECT answer in the 2xx range may not advertise a length at all;
    /// only the h2 WebSocket declined-upgrade relay can surface one.
    #[test]
    fn a_nonzero_connect_2xx_length_is_rejected_like_kestrel() {
        let five = response_head(204, &[("Content-Length", "5")]);
        assert!(nonzero_content_length_on_connect_2xx(&five));
        let zero = response_head(204, &[("Content-Length", "0")]);
        assert!(!nonzero_content_length_on_connect_2xx(&zero));
        let coded = response_head(
            204,
            &[("Content-Length", "5"), ("Transfer-Encoding", "gzip")],
        );
        assert!(!nonzero_content_length_on_connect_2xx(&coded));
        let declined = response_head(404, &[("Content-Length", "5")]);
        assert!(!nonzero_content_length_on_connect_2xx(&declined));
        let upgrade = response_head(101, &[("Content-Length", "5")]);
        assert!(!nonzero_content_length_on_connect_2xx(&upgrade));
    }

    /// Kestrel's other non-body rule: 1xx and 204 cannot include a nonzero
    /// `Content-Length` at all; a zero is dropped instead, and a 304 keeps its
    /// length (resource metadata), so it stays out of this set.
    #[test]
    fn a_nonzero_1xx_or_204_length_is_rejected_like_kestrel() {
        for status in [100, 103, 199, 204] {
            let zero = response_head(status, &[("Content-Length", "0")]);
            assert!(!nonzero_content_length_on_1xx_or_204(&zero), "{status}");
            let five = response_head(status, &[("Content-Length", "5")]);
            assert!(nonzero_content_length_on_1xx_or_204(&five), "{status}");
            let coded = response_head(
                status,
                &[("Content-Length", "5"), ("Transfer-Encoding", "gzip")],
            );
            assert!(!nonzero_content_length_on_1xx_or_204(&coded), "{status}");
        }
        let ok = response_head(304, &[("Content-Length", "5")]);
        assert!(!nonzero_content_length_on_1xx_or_204(&ok));
        assert_eq!(
            header_not_allowed_on_response_message("Content-Length", 204),
            "Setting the header Content-Length is not allowed on responses with status code 204."
        );
    }

    /// The pooling/framing predicate sees the transform's rule too: any
    /// transfer coding masks the copied length (a chunked body is framed by its
    /// chunks, a bodyless status needs no framing at all).
    #[test]
    fn a_transfer_coding_masks_the_content_length_for_framing() {
        let coded = response_head(
            200,
            &[("Transfer-Encoding", "gzip"), ("Content-Length", "100")],
        );
        assert!(!response_is_framed(&coded, "GET"));
        let chunked = response_head(200, &[("Transfer-Encoding", "chunked")]);
        assert!(response_is_framed(&chunked, "GET"));
        let length = response_head(200, &[("Content-Length", "100")]);
        assert!(response_is_framed(&length, "GET"));
        let bodyless = response_head(204, &[("Transfer-Encoding", "gzip")]);
        assert!(response_is_framed(&bodyless, "GET"));
        // `TransferEncodingChunked` is true for a `chunked` coding in any
        // position (`TransferCodingHeaderValue.Equals` compares the value).
        let gzip_last = response_head(200, &[("Transfer-Encoding", "chunked, gzip")]);
        assert!(response_is_framed(&gzip_last, "GET"));
        let chunked_last = response_head(200, &[("Transfer-Encoding", "gzip, chunked")]);
        assert!(response_is_framed(&chunked_last, "GET"));
    }

    #[test]
    fn a_parameterized_chunked_coding_is_not_chunked() {
        // `TransferCodingHeaderValue.Equals` compares the parameters too, so a
        // coding only counts as chunked when the token carries no `;params`.
        // `GetTransferEncodingChunked` also fast-paths a raw value that is
        // exactly `chunked`, which such a value is not.
        let parameterized = response_head(200, &[("Transfer-Encoding", "chunked;foo=bar")]);
        assert!(!transfer_coding_has_chunked(&parameterized.headers));
        assert!(!response_is_framed(&parameterized, "GET"));
        // A plain coding next to a parameterized one still counts.
        let mixed = response_head(200, &[("Transfer-Encoding", "chunked;foo=bar, chunked")]);
        assert!(transfer_coding_has_chunked(&mixed.headers));
        assert!(response_is_framed(&mixed, "GET"));
    }

    #[test]
    fn the_receive_content_length_grammar_is_the_int64_header_parser() {
        // `GetNumberLength` + `long.TryParse(NumberStyles.None)` + trailing OWS.
        assert_eq!(receive_content_length("5"), Some(5));
        assert_eq!(receive_content_length(" 5\t"), Some(5));
        assert_eq!(receive_content_length("000005"), Some(5));
        assert_eq!(
            receive_content_length("9223372036854775807"),
            Some(i64::MAX as u64)
        );
        // A sign is `NumberStyles.None`-invalid, unlike Rust's `i64` parser.
        assert_eq!(receive_content_length("+5"), None);
        assert_eq!(receive_content_length("-5"), None);
        // The 19-character prefix cap rejects any 20-digit run, even zeros.
        assert_eq!(receive_content_length("00000000000000000005"), None);
        assert_eq!(receive_content_length("99999999999999999999"), None);
        assert_eq!(receive_content_length("9223372036854775808"), None);
        // `supportsMultipleValues: false`: a comma or interior text is invalid.
        assert_eq!(receive_content_length("5, 5"), None);
        assert_eq!(receive_content_length("5 5"), None);
        assert_eq!(receive_content_length("5a"), None);
        assert_eq!(receive_content_length(""), None);
        assert_eq!(receive_content_length(" \t"), None);
        // Only the first stored value is ever parsed; the second one is
        // recorded as an `InvalidValue` and contributes nothing either way.
        let first_valid = response_head(200, &[("Content-Length", "5"), ("Content-Length", "6")]);
        assert_eq!(
            first_valid
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
                .and_then(|(_, v)| receive_content_length(v)),
            Some(5)
        );
        let first_invalid =
            response_head(200, &[("Content-Length", "abc"), ("Content-Length", "6")]);
        assert_eq!(
            first_invalid
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
                .and_then(|(_, v)| receive_content_length(v)),
            None
        );
    }

    /// An origin `Connection: close` keeps its connection out of the pool even
    /// when the response is framed; other tokens and an absent header do not.
    #[test]
    fn an_origin_close_token_keeps_the_connection_out_of_the_pool() {
        let close = response_head(200, &[("Connection", "close")]);
        assert!(origin_wants_close(&close));
        let mixed = response_head(200, &[("Connection", "keep-alive, close")]);
        assert!(origin_wants_close(&mixed));
        let keep = response_head(200, &[("Connection", "keep-alive")]);
        assert!(!origin_wants_close(&keep));
        let none = response_head(200, &[]);
        assert!(!origin_wants_close(&none));
    }

    /// An HTTP/1.0 response is only reusable when it explicitly asked for
    /// `keep-alive`; the version comes from the status line, not the headers.
    #[tokio::test]
    async fn an_http10_response_is_pooled_only_with_keep_alive() {
        let mut reader = &b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(head.http10);
        assert!(origin_wants_close(&head), "1.0 defaults to close");

        let mut reader =
            &b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nabc"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!origin_wants_close(&head), "1.0 keep-alive stays open");

        let mut reader = &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!head.http10);
        assert!(!origin_wants_close(&head), "1.1 defaults to keep-alive");
    }

    /// `ProcessKeepAliveHeader`: `timeout=0/1` and `max=0` retire the origin
    /// connection; other timeouts do not, and an unparsable list is ignored.
    #[test]
    fn a_keep_alive_timeout_can_retire_the_origin_connection() {
        let close = |headers: &[(&str, &str)]| origin_wants_close(&response_head(200, headers));
        assert!(close(&[("Keep-Alive", "timeout=0")]));
        assert!(close(&[("Keep-Alive", "timeout=1")]));
        assert!(close(&[("Keep-Alive", "max=0")]));
        assert!(close(&[("Keep-Alive", "timeout=1, max=5")]));
        assert!(!close(&[("Keep-Alive", "timeout=5")]));
        // `NumberStyles.None`: a sign or quotes fail the integer parse.
        assert!(!close(&[("Keep-Alive", "timeout=+1")]));
        assert!(!close(&[("Keep-Alive", "timeout=\"1\"")]));
        // `max` only compares literally against `0`.
        assert!(!close(&[("Keep-Alive", "max=\"0\"")]));
        assert!(!close(&[("Keep-Alive", "max=00")]));
        // An unparsable list has no effect at all.
        assert!(!close(&[("Keep-Alive", "bad item")]));
        assert!(!close(&[("Keep-Alive", "timeout=1;")]));
    }

    /// `timeout >= 2` caps the idle reuse at N-1 seconds (`_keepAliveTimeout
    /// Seconds`); later valid values win, invalid ones leave the earlier
    /// value, and the retire values/signs/quotes are not limits.
    #[test]
    fn a_keep_alive_timeout_caps_the_idle_reuse() {
        use std::time::Duration;
        let limit = |headers: &[(&str, &str)]| keep_alive_idle_limit(&response_head(200, headers));
        assert_eq!(
            limit(&[("Keep-Alive", "timeout=5")]),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            limit(&[("Keep-Alive", "timeout=2")]),
            Some(Duration::from_secs(1))
        );
        assert_eq!(limit(&[("Keep-Alive", "timeout=1")]), None);
        assert_eq!(limit(&[("Keep-Alive", "timeout=+5")]), None);
        assert_eq!(limit(&[("Keep-Alive", "timeout=\"5\"")]), None);
        assert_eq!(
            limit(&[("Keep-Alive", "timeout=5, timeout=3")]),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            limit(&[("Keep-Alive", "timeout=5, timeout=x")]),
            Some(Duration::from_secs(4))
        );
        // OWS around `=` and at the line end is allowed (`NameValueHeaderValue`).
        assert_eq!(
            limit(&[("Keep-Alive", "timeout = 5 ")]),
            Some(Duration::from_secs(4))
        );
        // A stray `=` after the value makes the whole list unparsable.
        assert_eq!(limit(&[("Keep-Alive", "timeout=5=6")]), None);
        assert_eq!(limit(&[]), None);
    }

    /// Any origin `Transfer-Encoding` makes YARP drop the copied
    /// `Content-Length`, so Kestrel re-chunks the entity for an HTTP/1.1
    /// client (and close-delimits it for 1.0). The origin read still follows
    /// the length: `HttpConnection` frames by chunked, then Content-Length.
    #[tokio::test]
    async fn a_non_chunked_transfer_coding_drops_the_length_and_close_delimits() {
        let head = response_head(
            200,
            &[("Transfer-Encoding", "gzip"), ("Content-Length", "5")],
        );
        let mut reader: &[u8] = b"hello";
        let mut writer = Vec::new();
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(!text.to_lowercase().contains("content-length"), "{text}");
        assert!(
            !text.to_lowercase().contains("transfer-encoding: gzip"),
            "{text}"
        );
        assert!(
            text.contains("\r\nTransfer-Encoding: chunked\r\n"),
            "{text}"
        );
        assert!(text.ends_with("5\r\nhello\r\n0\r\n\r\n"), "{text}");

        let mut reader: &[u8] = b"hello";
        let mut writer = Vec::new();
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", true, false)
                .await
                .unwrap();
        assert!(!keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
        assert!(!text.to_lowercase().contains("content-length"), "{text}");
        assert!(text.ends_with("\r\n\r\nhello"), "{text}");

        // The 205 auto-length applies even when the origin's length was dropped
        // because of the transfer coding.
        let head205 = response_head(
            205,
            &[("Transfer-Encoding", "gzip"), ("Content-Length", "5")],
        );
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        stream_response_body(&mut reader, &mut writer, &head205, "GET")
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");

        // A zero length behind a coding finishes as `Content-Length: 0`:
        // Kestrel never starts chunking an empty body.
        let zero = response_head(
            200,
            &[("Transfer-Encoding", "gzip"), ("Content-Length", "0")],
        );
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &zero, "GET", false, false)
                .await
                .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");

        // HTTP/1.0: the same `Content-Length: 0` answer keeps the connection
        // when the client asked to stay, exactly like Kestrel's own output.
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &zero, "GET", true, false)
                .await
                .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(text.contains("\r\nConnection: keep-alive\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");

        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &zero, "GET", true, true)
                .await
                .unwrap();
        assert!(!keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
    }

    /// A bodyless status never carries chunk framing, even if the origin sent a
    /// `Transfer-Encoding: chunked` header.
    #[tokio::test]
    async fn a_bodyless_response_does_not_relay_chunk_framing() {
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let head = response_head(204, &[("Transfer-Encoding", "chunked")]);
        let keep = stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// Kestrel re-chunks a close-delimited body for an HTTP/1.1 client, so the
    /// client connection can stay alive without an end-of-connection marker.
    #[tokio::test]
    async fn an_unframed_body_is_chunked_for_an_http11_client() {
        let mut reader: &[u8] = b"hello";
        let mut writer = Vec::new();
        let head = response_head(200, &[]);
        let keep =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep.0);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("Transfer-Encoding: chunked\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("connection:"), "{text}");
    }

    /// A chunked origin body that never carries an entity byte completes the
    /// way `HttpProtocol.ProduceStart` completes an app that wrote nothing:
    /// `Content-Length: 0` and no transfer coding, instead of a chunked body
    /// whose terminator is the only content.
    #[tokio::test]
    async fn an_empty_chunked_body_completes_with_content_length_zero() {
        let mut reader: &[u8] = b"0\r\nX-Trailer: yes\r\n\r\n";
        let mut writer = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
        assert!(!text.contains("X-Trailer"), "{text}");

        // The h2 downstream keeps the coding for the trailer section, but the
        // empty body still advertises the zero length the h2 HEADERS carry.
        let mut reader: &[u8] = b"0\r\nX-Trailer: yes\r\n\r\n";
        let mut duplex = Vec::new();
        stream_response_body_for_h2_downstream(
            &mut reader,
            &mut duplex,
            &head,
            "GET",
            false,
            false,
        )
        .await
        .unwrap();
        let mut cursor = duplex.as_slice();
        let sent = read_response_head(&mut cursor, std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert!(
            sent.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("Content-Length") && v == "0"),
            "{sent:?}"
        );
        // The second stage still reads the trailer section after the zero
        // length and hands it to the h2 leg, which sends it after an empty
        // body.
        let mut body = Vec::new();
        let (_, _, trailers) =
            stream_response_body_decoded_with_trailers_for_h2(&mut cursor, &mut body, &sent, "GET")
                .await
                .unwrap();
        assert_eq!(trailers, vec![("X-Trailer".to_string(), "yes".to_string())]);
    }

    /// An empty close-delimited body is the same completion: the zero length
    /// frames a body that had none, and it is what lets an HTTP/1.0 client
    /// that asked to stay keep the connection.
    #[tokio::test]
    async fn an_empty_unframed_body_completes_with_content_length_zero() {
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let head = response_head(200, &[]);
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", true, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(text.contains("\r\nConnection: keep-alive\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");

        // HTTP/1.1: the same zero length, with no connection header at all.
        let mut reader: &[u8] = b"";
        let mut writer = Vec::new();
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
        assert!(!text.to_lowercase().contains("connection:"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// The empty-completion rule is version-independent: an HTTP/1.0 client
    /// that asked to stay gets `Content-Length: 0` and a reusable connection
    /// from a chunked origin body that carried no chunk data.
    #[tokio::test]
    async fn an_empty_chunked_body_keeps_an_http10_connection() {
        let mut reader: &[u8] = b"0\r\n\r\n";
        let mut writer = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (keep, _moved, _origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", true, false)
                .await
                .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
        assert!(text.contains("\r\nConnection: keep-alive\r\n"), "{text}");
        assert!(!text.to_lowercase().contains("transfer-encoding"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "{text}");
    }

    /// The hybrid empty head of the h2 duplex carries both the zero length and
    /// the coding; a bodyless trailer section still reads back as no trailers.
    #[tokio::test]
    async fn an_empty_chunked_body_without_trailers_reaches_the_h2_leg_empty() {
        let mut reader: &[u8] = b"0\r\n\r\n";
        let mut duplex = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        stream_response_body_for_h2_downstream(
            &mut reader,
            &mut duplex,
            &head,
            "GET",
            false,
            false,
        )
        .await
        .unwrap();
        let mut cursor = duplex.as_slice();
        let sent = read_response_head(&mut cursor, std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert!(
            sent.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("Content-Length") && v == "0"),
            "{sent:?}"
        );
        assert!(
            sent.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding")),
            "{sent:?}"
        );
        let mut body = Vec::new();
        let (_, _, trailers) =
            stream_response_body_decoded_with_trailers_for_h2(&mut cursor, &mut body, &sent, "GET")
                .await
                .unwrap();
        assert!(trailers.is_empty());
    }

    /// A reader that delivers `data` and then fails like a reset connection.
    /// EOF would be a legal end for a close-delimited body, so the failure has
    /// to be a transport error.
    struct ResettingReader {
        data: &'static [u8],
    }

    impl tokio::io::AsyncRead for ResettingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if this.data.is_empty() {
                return std::task::Poll::Ready(Err(std::io::Error::other("connection reset")));
            }
            let n = this.data.len().min(buf.remaining());
            buf.put_slice(&this.data[..n]);
            this.data = &this.data[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A close-delimited origin that breaks before its first body byte fails
    /// the copy while `Response.HasStarted` is still false: YARP clears the
    /// head and answers 502 with the copy's own text instead of dropping the
    /// connection with no status line. The chunked reader classifies the reset
    /// the same way.
    #[tokio::test]
    async fn a_close_delimited_origin_reset_before_its_first_byte_answers_502() {
        let mut reader = ResettingReader { data: b"" };
        let mut writer = Vec::new();
        let head = response_head(200, &[]);
        let (keep, _moved, origin_clean) =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await
                .unwrap();
        assert!(keep);
        assert!(!origin_clean);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        let suffix = "ResponseBodyDestination:The response ended prematurely.";
        let expected = format!("{:x}\r\n{suffix}\r\n0\r\n\r\n", suffix.len());
        assert!(text.ends_with(&expected), "{text}");
        assert!(!text.contains("200 OK"), "{text}");

        // Once a chunk reached the client the response has started: abort, no
        // text and no terminator.
        let mut reader = ResettingReader { data: b"hi" };
        let mut writer = Vec::new();
        let result =
            stream_response_body_for_client(&mut reader, &mut writer, &head, "GET", false, false)
                .await;
        assert!(result.is_err());
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.ends_with("\r\nhi\r\n"), "{text}");
        assert!(!text.contains("ResponseBody"), "{text}");

        // A chunked origin whose first chunk line hits the reset is the same
        // unstarted failure.
        let chunked = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let mut reader = ResettingReader { data: b"" };
        let mut writer = Vec::new();
        let (keep, _moved, origin_clean) = stream_response_body_for_client(
            &mut reader,
            &mut writer,
            &chunked,
            "GET",
            false,
            false,
        )
        .await
        .unwrap();
        assert!(keep);
        assert!(!origin_clean);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.ends_with(&expected), "{text}");

        // A size line whose chunk data never arrives is still unstarted: the
        // response head may only follow the first entity byte, so no `5\r\n`
        // reaches the client.
        let mut reader = ResettingReader { data: b"5\r\n" };
        let mut writer = Vec::new();
        let (keep, _moved, origin_clean) = stream_response_body_for_client(
            &mut reader,
            &mut writer,
            &chunked,
            "GET",
            false,
            false,
        )
        .await
        .unwrap();
        assert!(keep);
        assert!(!origin_clean);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text}");
        assert!(text.ends_with(&expected), "{text}");
        assert!(!text.contains("200 OK"), "{text}");
    }

    /// YARP removes the client's `Content-Length` from the forwarded content
    /// when the request also carries `Transfer-Encoding`; only an h2
    /// `TE: trailers` request can reach that state, and it must go upstream
    /// chunked while the body still ends exactly at the declared length.
    #[tokio::test]
    async fn a_length_body_with_h2_trailers_is_chunked_upstream() {
        let mut reader: &[u8] = b"hello world";
        let mut writer = Vec::new();
        pump_length_as_chunked(
            &mut reader,
            &mut writer,
            11,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(writer, b"b\r\nhello world\r\n0\r\n\r\n");
        let mut empty: &[u8] = b"";
        let mut writer = Vec::new();
        pump_length_as_chunked(
            &mut empty,
            &mut writer,
            0,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(writer, b"0\r\n\r\n");
    }

    /// Kestrel echoes the client's connection intent: an HTTP/1.1 close request
    /// and a default HTTP/1.0 request both get `Connection: close`, while an
    /// HTTP/1.0 keep-alive request gets `Connection: keep-alive`.
    #[tokio::test]
    async fn the_client_connection_intent_is_echoed() {
        let cases = [
            (false, true, "Connection: close", false),
            (true, true, "Connection: close", false),
            (true, false, "Connection: keep-alive", true),
        ];
        for (http10, client_close, expected, keep) in cases {
            let mut reader: &[u8] = b"ok";
            let mut writer = Vec::new();
            let head = response_head(200, &[("Content-Length", "2")]);
            let result = stream_response_body_for_client(
                &mut reader,
                &mut writer,
                &head,
                "GET",
                http10,
                client_close,
            )
            .await
            .unwrap();
            assert_eq!(result.0, keep, "http10={http10} close={client_close}");
            let text = String::from_utf8_lossy(&writer);
            assert!(
                text.contains(&format!("\r\n{expected}\r\n")),
                "http10={http10} close={client_close}: {text}"
            );
        }
    }

    /// HTTP/2 may split cookies over several `cookie` headers; the h1 upstream
    /// must receive a single merged `Cookie` header, otherwise the server sees
    /// only one part of the jar and can treat the client as logged out.
    #[test]
    fn split_cookie_headers_are_merged_for_the_upstream() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "github.com".to_string()),
                ("cookie".to_string(), "logged_in=yes; _octo=abc".to_string()),
                ("Cookie".to_string(), "user_session=xyz".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "github.com", 443, false)).unwrap();
        assert_eq!(
            wire.matches("Cookie: ").count(),
            1,
            "cookies were not merged: {wire}"
        );
        assert!(
            wire.contains("Cookie: logged_in=yes; _octo=abc; user_session=xyz\r\n"),
            "{wire}"
        );
    }

    /// YARP forwards `TE: trailers` from an HTTP/2+ request to the h1 origin;
    /// an h1 client's TE stays excluded, and non-trailers values never pass.
    #[test]
    fn te_trailers_is_forwarded_only_for_an_h2_client() {
        let request = |te: &str| HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("TE".to_string(), te.to_string()),
            ],
            body: Vec::new(),
        };
        let req = request("trailers");
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            None,
            false,
            true,
        ))
        .unwrap();
        assert!(wire.contains("\r\nTE: trailers\r\n"), "{wire}");
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            None,
            false,
            false,
        ))
        .unwrap();
        assert!(!wire.to_lowercase().contains("\r\nte:"), "{wire}");
        let gzip = request("gzip");
        let wire = String::from_utf8(write_request_head_version(
            &gzip,
            "example.com",
            443,
            false,
            None,
            false,
            true,
        ))
        .unwrap();
        assert!(!wire.to_lowercase().contains("\r\nte:"), "{wire}");
        // The token keeps the client's spelling, and two TE lines that both
        // carry it still produce exactly one TE header.
        let spelled = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("TE".to_string(), "Trailers".to_string()),
                ("TE".to_string(), "gzip, TRAILERS".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &spelled,
            "example.com",
            443,
            false,
            None,
            false,
            true,
        ))
        .unwrap();
        assert!(wire.contains("\r\nTE: Trailers\r\n"), "{wire}");
        assert_eq!(wire.to_lowercase().matches("\r\nte:").count(), 1, "{wire}");
    }

    /// `read_request` hands back a decoded body. The forwarded request must then
    /// use a matching `Content-Length` and must not repeat
    /// `Transfer-Encoding: chunked`, or the upstream would parse the entity as
    /// chunk framing.
    #[test]
    fn a_dechunked_request_body_is_reframed_with_content_length() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/submit".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ],
            body: b"hello".to_vec(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(!wire.to_lowercase().contains("transfer-encoding"), "{wire}");
        assert!(wire.contains("Content-Length: 5\r\n"), "{wire}");
        assert!(wire.contains("Host: example.com\r\n"), "{wire}");
        assert!(wire.ends_with("hello"), "{wire}");
    }

    /// `git push` sends `Expect: 100-continue` with a large body. The proxy must
    /// answer the interim expectation before waiting for the body, otherwise
    /// both sides wait forever.
    #[tokio::test]
    async fn expect_continue_is_answered_before_the_body_is_read() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(
                b"POST /git-receive-pack HTTP/1.1\r\nHost: github.com\r\n\
                  Content-Length: 5\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        let mut interim = [0u8; 25];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut interim),
        )
        .await
        .expect("the proxy never answered Expect: 100-continue")
        .unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(b"hello").await.unwrap();
        let req = task.await.unwrap().unwrap();
        assert_eq!(req.body, b"hello");
        assert_eq!(req.header("Expect"), Some("100-continue"));
    }

    /// The forwarding head reader never writes the interim reply itself: the
    /// legs send it once the body copy starts (Kestrel's lazy answer).
    #[tokio::test]
    async fn the_forwarding_head_reader_does_not_answer_expect() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let parsed = read_request_head_without_100(&mut server).await;
            // Keep the server half open so the client sees silence, not EOF.
            (server, parsed)
        });
        client
            .write_all(
                b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        let (_server, parsed) = task.await.unwrap();
        let (req, framing, _) = parsed.unwrap();
        assert_eq!(req.header("Expect"), Some("100-continue"));
        assert_eq!(framing, BodyFraming::Length(5));
        let mut buf = [0u8; 1];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), client.read(&mut buf))
                .await
                .is_err(),
            "the head reader must not write the interim reply"
        );
    }

    /// Splitting the head from the body is what lets a request body be forwarded
    /// without holding it: the pump copies exactly the declared length, and the
    /// bytes behind it stay on the stream for the next request.
    #[tokio::test]
    async fn a_streamed_body_is_copied_exactly_and_leaves_the_rest() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        client
            .write_all(b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhelloNEXT")
            .await
            .unwrap();
        let (req, framing, _) = read_request_head(&mut server).await.unwrap();
        assert_eq!(framing, BodyFraming::Length(5));
        assert!(
            req.body.is_empty(),
            "reading the head must not consume the body"
        );
        let mut sink: Vec<u8> = Vec::new();
        pump_request_body(&mut server, &mut sink, framing)
            .await
            .unwrap();
        assert_eq!(sink, b"hello");
        let mut rest = [0u8; 4];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"NEXT");
    }

    /// A chunked request is relayed with its framing (size lines and
    /// extensions), but its trailer section is dropped: YARP copies the request
    /// body through `StreamCopyHttpContent`, which has no trailer support.
    #[tokio::test]
    async fn a_chunked_request_body_keeps_its_framing_but_not_its_trailers() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        client
            .write_all(
                b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n",
            )
            .await
            .unwrap();
        let (_, framing, _) = read_request_head(&mut server).await.unwrap();
        assert_eq!(framing, BodyFraming::Chunked);
        let mut sink: Vec<u8> = Vec::new();
        pump_request_body(&mut server, &mut sink, framing)
            .await
            .unwrap();
        assert_eq!(
            sink, b"5\r\nhello\r\n0\r\n\r\n",
            "chunk framing is kept; the client's trailers are not forwarded"
        );
    }

    /// Kestrel reads a chunk extension without a length bound. The reader keeps
    /// the prefix and drops the rest of the line, still enforcing CRLF framing.
    #[tokio::test]
    async fn a_long_chunk_extension_is_skipped() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"1;");
        raw.extend(std::iter::repeat(b'a').take(40 * 1024));
        raw.extend_from_slice(b"\r\nX\r\n0\r\n\r\n");
        let mut reader = raw.as_slice();
        let mut out = Vec::new();
        pump_request_body(&mut reader, &mut out, BodyFraming::Chunked)
            .await
            .unwrap();
        assert_eq!(&out, b"1\r\nX\r\n0\r\n\r\n");

        // A lone CR inside the skipped part is still framing corruption.
        let mut raw = Vec::new();
        raw.extend_from_slice(b"1;");
        raw.extend(std::iter::repeat(b'a').take(40 * 1024));
        raw.extend_from_slice(b"\r\nb\r\nX\r\n0\r\n\r\n");
        let mut reader = raw.as_slice();
        assert!(
            pump_request_body(&mut reader, &mut Vec::new(), BodyFraming::Chunked)
                .await
                .is_err()
        );
    }

    /// The terminator line is not an extension: it stays bounded.
    #[tokio::test]
    async fn an_oversized_chunk_terminator_is_rejected() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"1\r\nX\r\n");
        raw.extend(std::iter::repeat(b'a').take(40 * 1024));
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut reader = raw.as_slice();
        assert!(
            pump_request_body(&mut reader, &mut Vec::new(), BodyFraming::Chunked)
                .await
                .is_err()
        );
    }

    /// Kestrel's chunked-request state machine requires real CRLF framing and
    /// its own prefix grammar; the tolerant SocketsHttpHandler reader only
    /// belongs to the response side.
    #[tokio::test]
    async fn a_relaxed_chunked_request_body_is_rejected() {
        for raw in [
            &b"5\nhello\n0\n\n"[..],
            b"5 ;a=b\r\nhello\r\n0\r\n\r\n",
            b"5\t;a=b\r\nhello\r\n0\r\n\r\n",
            b"5\r\nhelloX0\r\n\r\n",
            b"5\r\nhello\r\n0\r\n\r",
        ] {
            let mut reader = raw;
            let mut out: Vec<u8> = Vec::new();
            assert!(
                pump_request_body(&mut reader, &mut out, BodyFraming::Chunked)
                    .await
                    .is_err(),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        // An extension needs no padding and is still dropped.
        let mut reader: &[u8] = b"5;x\r\nhello\r\n0\r\n\r\n";
        let mut out: Vec<u8> = Vec::new();
        pump_request_body(&mut reader, &mut out, BodyFraming::Chunked)
            .await
            .unwrap();
        assert_eq!(&out, b"5\r\nhello\r\n0\r\n\r\n");
    }

    /// Request chunk prefixes follow `ParseChunkedPrefix`: one to eight hex
    /// digits, no whitespace before an optional `;` extension, and a value
    /// that fits Kestrel's signed 32-bit accumulator.
    #[test]
    fn request_chunk_prefixes_follow_kestrel() {
        assert_eq!(parse_request_chunk_prefix(b"5"), Ok(5));
        assert_eq!(parse_request_chunk_prefix(b"f;ext=1"), Ok(15));
        assert_eq!(parse_request_chunk_prefix(b"00000001"), Ok(1));
        assert_eq!(parse_request_chunk_prefix(b"7fffffff"), Ok(0x7fff_ffff));
        assert_eq!(parse_request_chunk_prefix(b"5;x=,()"), Ok(5));
        for bad in [
            &b""[..],
            b";x",
            b"5 ;x",
            b"5\t;x",
            b"5x",
            b"80000000",
            b"123456789",
        ] {
            assert!(parse_request_chunk_prefix(bad).is_err(), "{:?}", bad);
        }
    }

    /// The checked pump reports YARP's activity timeout instead of a generic
    /// failure when the client stops sending a declared-length body.
    #[tokio::test]
    async fn a_stalled_length_upload_is_an_activity_timeout() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut server,
            &mut sink,
            BodyFraming::Length(5),
            100,
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientTimedOut);
        drop(client);
    }

    /// A stalled write to the origin is blamed on the destination, matching
    /// `StreamCopier`'s `OutputError` after the activity token cancels.
    #[tokio::test]
    async fn a_stalled_upload_write_is_an_upstream_timeout() {
        let (client, mut server) = tokio::io::duplex(1);
        let error = pump_write(&mut server, b"hello", std::time::Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(error, PumpFailure::UpstreamTimedOut);
        drop(client);
    }

    /// The same classification applies inside a chunked body, after the chunk
    /// size and a partial payload already moved.
    #[tokio::test]
    async fn a_stalled_chunked_upload_is_an_activity_timeout() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        client.write_all(b"5\r\nhe").await.unwrap();
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut server,
            &mut sink,
            BodyFraming::Chunked,
            100,
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientTimedOut);
        drop(client);
    }

    /// A complete body (either framing) still copies verbatim through the
    /// checked pump.
    #[tokio::test]
    async fn the_checked_pump_forwards_a_complete_body() {
        let mut raw: &[u8] = b"hello";
        let mut sink: Vec<u8> = Vec::new();
        pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Length(5),
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(sink, b"hello");

        let mut raw: &[u8] = b"5;x\r\nhello\r\n0\r\nX-T: 1\r\n\r\n";
        let mut sink: Vec<u8> = Vec::new();
        pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Chunked,
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(
            sink, b"5\r\nhello\r\n0\r\n\r\n",
            "size lines are canonical, trailers are dropped"
        );
    }

    /// The request trailer section is bounded by Kestrel's header limits, so a
    /// client cannot hold the connection open with endless trailer fields.
    #[tokio::test]
    async fn an_oversized_request_trailer_section_fails() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"0\r\n");
        for i in 0..101 {
            raw.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        let mut reader: &[u8] = raw.as_slice();
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut reader,
            &mut sink,
            BodyFraming::Chunked,
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);
    }

    /// The trailer section continues the request's own header count: with
    /// `MaxRequestHeaderCount` at 100, N request headers leave 100 - N fields
    /// for trailers (`HttpProtocol.OnTrailer` shares `OnHeader`'s counter).
    #[tokio::test]
    async fn the_trailer_section_shares_the_header_count_budget() {
        let mut raw: &[u8] = b"0\r\nA: 1\r\nB: 2\r\n\r\n";
        let mut sink: Vec<u8> = Vec::new();
        pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Chunked,
            2,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();

        let mut raw: &[u8] = b"0\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n";
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Chunked,
            2,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);
        // The same remainder reaches the HTTP/1.0 buffering reader.
        let mut raw: &[u8] = b"0\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n";
        let error = read_chunked_body_checked(&mut raw, 2, std::time::Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);
    }

    /// Request trailer lines parse like request header lines: no bare CR, the
    /// name ends at the first `:`, SP or TAB and must be there, and NUL or
    /// non-ASCII bytes fail.
    #[test]
    fn request_trailer_lines_parse_like_request_headers() {
        for good in [&b"X: 1"[..], b"X:1", b"X: a b", b"X\x01: v"] {
            assert!(request_trailer_line_ok(good), "{:?}", good);
        }
        for bad in [
            &b"Bad Name: x"[..],
            b" c: x",
            b"\tc: x",
            b"no-colon",
            b": v",
            b"X: a\rb",
            b"X: \x00",
            b"X\xff: v",
        ] {
            assert!(!request_trailer_line_ok(bad), "{:?}", bad);
        }
    }

    /// A trailer line that is not a header fails the body pump exactly like
    /// Kestrel's parser rejects the request.
    #[tokio::test]
    async fn a_malformed_request_trailer_line_fails_the_pump() {
        let mut raw: &[u8] = b"0\r\nBad Name: x\r\n\r\n";
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Chunked,
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);
    }

    /// A trailer line longer than the old 16 KiB cap is legal while the byte
    /// budget allows it; the section is charged by wire bytes, the terminator
    /// included.
    #[tokio::test]
    async fn a_long_request_trailer_line_spends_the_byte_budget() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"0\r\nA: ");
        raw.extend(std::iter::repeat(b'v').take(20 * 1024));
        raw.extend_from_slice(b"\r\n\r\n");
        // "A: " + 20 KiB + CRLF, then the blank terminator.
        let total = 3 + 20 * 1024 + 2 + 2;
        for (bytes, ok) in [(total, true), (total - 1, false)] {
            let mut reader = raw.as_slice();
            let mut sink: Vec<u8> = Vec::new();
            let result = pump_request_body_checked(
                &mut reader,
                &mut sink,
                BodyFraming::Chunked,
                TrailerAllowance { fields: 100, bytes },
                std::time::Duration::from_secs(1),
            )
            .await;
            assert_eq!(result.is_ok(), ok, "bytes {bytes}");
        }
    }

    /// The trailer budget is what `MaxRequestHeaderCount` leaves after the
    /// request's own fields.
    #[test]
    fn the_trailer_budget_is_the_header_count_remainder() {
        let headers = |n: usize| -> Vec<(String, String)> {
            (0..n)
                .map(|i| (format!("X-{i}"), "v".to_string()))
                .collect()
        };
        assert_eq!(trailer_fields_left(&headers(0)), 100);
        assert_eq!(trailer_fields_left(&headers(95)), 5);
        assert_eq!(trailer_fields_left(&headers(100)), 0);
        assert_eq!(trailer_fields_left(&headers(120)), 0);
    }

    /// The measured reader reports the header section's raw wire bytes - the
    /// request line excluded, the terminating empty line included - and the
    /// wire allowance spends exactly them.
    #[tokio::test]
    async fn the_measured_head_records_the_wire_header_bytes() {
        let raw: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\nA:  b\r\n\r\n";
        // The measured reader may answer `Expect: 100-continue`, so the stream
        // must be writable; a duplex carries the raw bytes and accepts any
        // interim reply.
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        client.write_all(raw).await.unwrap();
        let (req, _, _, wire) = read_request_head_measured(&mut server).await.unwrap();
        assert_eq!(wire, raw.len() - "GET / HTTP/1.1\r\n".len());
        assert_eq!(
            trailer_allowance_wire(&req.headers, wire).bytes,
            32 * 1024 + 2 - wire
        );
        // The estimate sees the same fields as `name: value` lines:
        // "Host: example.com\r\n" = 19, "A: b\r\n" = 6, the terminating line 2.
        assert_eq!(trailer_allowance(&req.headers).bytes, 32 * 1024 + 2 - 27);
    }

    /// The byte allowance continues Kestrel's per-request counter: the
    /// initial header section - estimated from the parsed fields plus its
    /// terminating line - is already spent when the trailer section starts.
    #[test]
    fn the_trailer_byte_allowance_shrinks_with_the_request_head() {
        let headers = |n: usize| -> Vec<(String, String)> {
            (0..n)
                .map(|i| (format!("X-{i}"), "v".to_string()))
                .collect()
        };
        assert_eq!(trailer_allowance(&[]).bytes, 32 * 1024 + 2 - 2);
        assert_eq!(
            trailer_allowance(&headers(1)).bytes,
            32 * 1024 + 2 - (3 + 1 + 4 + 2)
        );
    }

    /// The trailer section spends the request's remaining byte budget, its
    /// terminating blank line charged too: "A: 1\r\n" costs 6, the blank 2.
    #[tokio::test]
    async fn request_trailers_spend_the_requests_remaining_byte_budget() {
        for (bytes, ok) in [(8usize, true), (7, false)] {
            let mut raw: &[u8] = b"0\r\nA: 1\r\n\r\n";
            let mut sink: Vec<u8> = Vec::new();
            let result = pump_request_body_checked(
                &mut raw,
                &mut sink,
                BodyFraming::Chunked,
                TrailerAllowance { fields: 100, bytes },
                std::time::Duration::from_secs(1),
            )
            .await;
            assert_eq!(result.is_ok(), ok, "bytes {bytes}");
        }
    }

    /// A client body that ends early or carries malformed chunk framing is
    /// `RequestBodyClient`; a write the origin cannot take is
    /// `RequestBodyDestination`.
    #[tokio::test]
    async fn the_checked_pump_separates_client_and_upstream_failures() {
        let mut raw: &[u8] = b"he";
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Length(5),
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);

        let mut raw: &[u8] = b"zz\r\n";
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_request_body_checked(
            &mut raw,
            &mut sink,
            BodyFraming::Chunked,
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);

        let (mut writer, reader) = tokio::io::duplex(8);
        drop(reader);
        let mut raw: &[u8] = b"hello";
        let error = pump_request_body_checked(
            &mut raw,
            &mut writer,
            BodyFraming::Length(5),
            100,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::UpstreamFailed);
    }

    /// The HTTP/1.0 buffering reader decodes the content and classifies a
    /// stalled or malformed client body with the same failure kinds.
    #[tokio::test]
    async fn the_checked_chunked_buffer_classifies_failures() {
        let mut raw: &[u8] = b"5\r\nhello\r\n0\r\nT: 1\r\n\r\n";
        let body = read_chunked_body_checked(&mut raw, 100, std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(body, b"hello");

        let mut raw: &[u8] = b"zz\r\n";
        let error = read_chunked_body_checked(&mut raw, 100, std::time::Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(error, PumpFailure::ClientFailed);

        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"5\r\nhe").await.unwrap();
        let error =
            read_chunked_body_checked(&mut server, 100, std::time::Duration::from_millis(50))
                .await
                .unwrap_err();
        assert_eq!(error, PumpFailure::ClientTimedOut);
        drop(client);
    }

    /// An unframed body (HTTP/2 DATA frames) is either copied with its declared
    /// length or re-chunked as it arrives, ending with the terminating chunk - what
    /// YARP sends when it forwards an HTTP/2 request to an HTTP/1.1 origin.
    #[tokio::test]
    async fn an_unframed_body_is_rechunked_or_copied() {
        let mut raw: &[u8] = b"hello";
        let mut sink: Vec<u8> = Vec::new();
        pump_stream_body(&mut raw, &mut sink, PumpMode::Chunked)
            .await
            .unwrap();
        assert_eq!(sink, b"5\r\nhello\r\n0\r\n\r\n");

        let mut raw: &[u8] = b"hello";
        let mut sink: Vec<u8> = Vec::new();
        pump_stream_body(&mut raw, &mut sink, PumpMode::Length(5))
            .await
            .unwrap();
        assert_eq!(sink, b"hello");

        // A declared length is honoured exactly, even if the reader has more.
        let mut raw: &[u8] = b"hello";
        let mut sink: Vec<u8> = Vec::new();
        pump_stream_body(&mut raw, &mut sink, PumpMode::Length(2))
            .await
            .unwrap();
        assert_eq!(sink, b"he");
    }

    /// The checked unframed pump forwards complete bodies exactly like the plain
    /// one and reports a stalled DATA stream as an activity timeout.
    #[tokio::test]
    async fn the_checked_unframed_pump_reports_a_stalled_stream() {
        let mut raw: &[u8] = b"hello";
        let mut sink: Vec<u8> = Vec::new();
        pump_stream_body_checked(
            &mut raw,
            &mut sink,
            PumpMode::Chunked,
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(sink, b"5\r\nhello\r\n0\r\n\r\n");

        let mut raw: &[u8] = b"hello";
        let mut sink: Vec<u8> = Vec::new();
        pump_stream_body_checked(
            &mut raw,
            &mut sink,
            PumpMode::Length(5),
            std::time::Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(sink, b"hello");

        // The stream is still open but no DATA arrives: the 100 s window would
        // fire; a 50 ms one stands in for it here.
        let (client, mut server) = tokio::io::duplex(64);
        let mut sink: Vec<u8> = Vec::new();
        let error = pump_stream_body_checked(
            &mut server,
            &mut sink,
            PumpMode::Length(5),
            std::time::Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(error, PumpFailure::ClientTimedOut);
        drop(client);
    }

    /// The head-only writer advertises exactly the framing the pump is about to
    /// forward, and writes no body itself.
    #[test]
    fn a_streamed_head_advertises_its_framing() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/x".to_string(),
            headers: vec![("Host".to_string(), "h".to_string())],
            body: Vec::new(),
        };
        let head = String::from_utf8(write_request_head(
            &req,
            "h",
            443,
            false,
            Some(BodyFraming::Length(5)),
        ))
        .unwrap();
        assert!(head.contains("Content-Length: 5\r\n"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "{head}");
        let chunked = String::from_utf8(write_request_head(
            &req,
            "h",
            443,
            false,
            Some(BodyFraming::Chunked),
        ))
        .unwrap();
        assert!(
            chunked.contains("Transfer-Encoding: chunked\r\n"),
            "{chunked}"
        );
        assert!(!chunked.contains("Content-Length"), "{chunked}");
    }

    /// `Uri.Host` lowercases the host name, and YARP copies it into both the
    /// outgoing `Host` header and the rebuilt absolute URI (`Host =
    /// uri.Host`, `GetDestinationPrefix`), so the client's casing must not
    /// reach the origin.
    #[test]
    fn the_upstream_host_is_lowercased_like_uri_host() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/x".to_string(),
            headers: vec![("Host".to_string(), "GitHub.COM".to_string())],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_version(
            &req,
            "GitHub.COM",
            443,
            false,
            false,
            false,
        ))
        .unwrap();
        assert!(wire.contains("\r\nHost: github.com\r\n"), "{wire}");
        assert!(!wire.contains("GitHub.COM"), "{wire}");
        let absolute = String::from_utf8(write_request_version(
            &req,
            "GitHub.COM",
            443,
            true,
            false,
            false,
        ))
        .unwrap();
        assert!(
            absolute.starts_with("GET https://github.com/x HTTP/1.1\r\n"),
            "{absolute}"
        );
    }

    /// Interim responses are skipped until the final response head.
    #[tokio::test]
    async fn interim_responses_are_skipped() {
        // HttpClient skips every 1xx except 101 (104/199 probe-confirmed).
        let wire: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n\
                             HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
                             HTTP/1.1 104 Custom\r\n\r\n\
                             HTTP/1.1 199 Weird\r\nX-A: 1\r\n\r\n\
                             HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let mut reader = wire;
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(head.status, 200);

        // 101 is the one informational response that is final.
        let mut reader: &[u8] =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n";
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(head.status, 101);
    }

    /// HTTP/1.0 and a missing reason phrase are valid responses.
    #[tokio::test]
    async fn an_http10_response_without_a_reason_is_accepted() {
        let mut reader = &b"HTTP/1.0 204\r\nContent-Length: 0\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(head.status, 204);
        assert_eq!(head.reason, "");
    }

    /// SocketsHttpHandler's line splitting accepts a bare LF, like Kestrel's
    /// request parser; the blank line may also mix the two forms.
    #[tokio::test]
    async fn an_lf_only_response_head_is_accepted() {
        for wire in [
            &b"HTTP/1.1 200 OK\nContent-Length: 2\n\nab"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\nab"[..],
            &b"HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\nab"[..],
        ] {
            let mut reader = wire;
            let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(head.status, 200, "{wire:?}");
            assert_eq!(head.reason, "OK", "{wire:?}");
            assert!(
                head.headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("Content-Length") && v == "2"),
                "{wire:?}"
            );
        }
    }

    /// `ParseStatusLineCore` accepts a response version of the form
    /// `HTTP/1.X` for any single-digit X.
    #[tokio::test]
    async fn a_response_version_accepts_any_1x_minor() {
        let mut reader = &b"HTTP/1.5 200 OK\r\nContent-Length: 0\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(head.status, 200);
        assert!(!head.http10);

        let mut reader = &b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(head.http10);

        let mut reader = &b"HTTP/1.x 200 OK\r\n\r\n"[..];
        assert!(
            read_response_head(&mut reader, std::time::Duration::from_secs(5))
                .await
                .is_none()
        );
    }

    /// `ParseHeadersCore` unfolds obsolete folding by replacing the CRLF with
    /// two spaces (the continuation keeps its leading OWS), and
    /// `AddResponseHeader` trims trailing spaces from a header name.
    #[tokio::test]
    async fn an_obs_folded_response_header_is_unfolded() {
        let mut reader = &b"HTTP/1.1 200 OK\r\nX-A: one\r\n two\r\nX-B : v\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            head.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("X-A"))
                .map(|(_, v)| v.as_str()),
            Some("one   two")
        );
        assert_eq!(
            head.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("X-B"))
                .map(|(_, v)| v.as_str()),
            Some("v")
        );
        // A fold with no header to attach to is an invalid response.
        let mut reader = &b"HTTP/1.1 200 OK\r\n bad\r\n\r\n"[..];
        assert!(
            read_response_head(&mut reader, std::time::Duration::from_secs(5))
                .await
                .is_none()
        );
        // A continuation keeps its bytes like any other value (Kestrel stores
        // them unvalidated; the known-name judgement happens when the head is
        // copied downstream).
        let mut reader = &b"HTTP/1.1 200 OK\r\nX-A: one\r\n two\x7f\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            head.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("X-A"))
                .map(|(_, v)| v.as_str()),
            Some("one   two\x7f")
        );
    }

    /// `TryReadNextChunkedLine` counts the terminating LF against the 16384
    /// limit: 16384 bytes through the LF pass and one more fails, while a
    /// buffer that reaches the limit without an LF fails just the same.
    #[tokio::test]
    async fn the_response_chunk_line_limit_counts_the_terminator() {
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        // CRLF size line: "1;" + fills, content 16382 + CRLF = 16384 bytes.
        let mut body = Vec::new();
        body.extend_from_slice(b"1;");
        body.extend(std::iter::repeat(b'a').take(16380));
        body.extend_from_slice(b"\r\nX\r\n0\r\n\r\n");
        let mut reader = body.as_slice();
        let mut out = Vec::new();
        stream_response_body_decoded(&mut reader, &mut out, &head, "GET")
            .await
            .unwrap();
        assert_eq!(relayed_body(&out), b"X");

        let mut body = Vec::new();
        body.extend_from_slice(b"1;");
        body.extend(std::iter::repeat(b'a').take(16381));
        body.extend_from_slice(b"\r\nX\r\n0\r\n\r\n");
        let mut reader = body.as_slice();
        assert!(
            stream_response_body_decoded(&mut reader, &mut Vec::new(), &head, "GET")
                .await
                .is_err()
        );
    }

    /// The .NET chunk reader takes LF-only framing and rejects anything but an
    /// empty chunk terminator line.
    #[tokio::test]
    async fn an_lf_only_chunked_response_is_parsed() {
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let mut reader = &b"5\nhello\n0\n\n"[..];
        let mut out = Vec::new();
        stream_response_body_decoded(&mut reader, &mut out, &head, "GET")
            .await
            .unwrap();
        assert_eq!(relayed_body(&out), b"hello");

        let mut reader = &b"5\r\nhelloX0\r\n\r\n"[..];
        assert!(
            stream_response_body_decoded(&mut reader, &mut Vec::new(), &head, "GET")
                .await
                .is_err()
        );
    }

    /// SocketsHttpHandler decodes the origin reason phrase as Latin-1 and does
    /// not trim it (probe-confirmed with `caf\xE9` and trailing spaces).
    #[tokio::test]
    async fn the_origin_reason_is_decoded_as_latin1_without_trimming() {
        let mut reader = &b"HTTP/1.1 200 caf\xe9  \r\nContent-Length: 0\r\n\r\n"[..];
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(head.reason, "café  ");
    }

    /// A three-digit status below 100 is the final response for
    /// SocketsHttpHandler, and Kestrel writes the copied value without zero
    /// padding, so it reaches the client as `99`/`0`.
    #[tokio::test]
    async fn a_sub_hundred_status_is_forwarded() {
        let wire: &[u8] = b"HTTP/1.1 099 Weird\r\nContent-Length: 0\r\n\r\n";
        let mut reader = wire;
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(head.status, 99);
        let mut writer: Vec<u8> = Vec::new();
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(
            writer.starts_with(b"HTTP/1.1 99 Weird\r\n"),
            "{:?}",
            String::from_utf8_lossy(&writer)
        );

        let wire: &[u8] = b"HTTP/1.1 000\r\nContent-Length: 0\r\n\r\n";
        let mut reader = wire;
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        let mut writer: Vec<u8> = Vec::new();
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(
            writer.starts_with(b"HTTP/1.1 0 \r\n"),
            "{:?}",
            String::from_utf8_lossy(&writer)
        );
    }

    /// Kestrel substitutes `?` for every non-ASCII reason character and falls
    /// back to the standard phrase for an empty one (probe-confirmed: empty 200
    /// sends "OK", "café" sends "caf?", unknown 599 keeps the trailing space).
    #[test]
    fn reason_phrases_render_like_kestrel() {
        // An origin status line without reason text parses to `""`
        // (`ParseStatusLine`), YARP copies it, and Kestrel renders it empty.
        assert_eq!(reason_phrase("", 200), "");
        assert_eq!(reason_phrase("", 418), "");
        assert_eq!(reason_phrase("", 599), "");
        assert_eq!(reason_phrase("Very Custom", 200), "Very Custom");
        assert_eq!(reason_phrase("café", 200), "caf?");
        assert_eq!(reason_phrase("中", 200), "?");
        assert_eq!(reason_phrase("😀", 200), "??");
    }

    #[tokio::test]
    async fn an_empty_reason_reaches_the_client_empty() {
        let wire: &[u8] = b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n";
        let mut reader = wire;
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        let mut writer: Vec<u8> = Vec::new();
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&writer);
        // YARP copies an empty reason; Kestrel renders it as a status line
        // with the trailing space and no phrase (round 689).
        assert!(text.starts_with("HTTP/1.1 200 \r\n"), "{text}");
    }

    #[tokio::test]
    async fn a_non_ascii_reason_reaches_the_client_with_question_marks() {
        let mut reader: &[u8] = b"";
        let mut writer: Vec<u8> = Vec::new();
        let head = ResponseHead {
            status: 200,
            reason: "café".to_string(),
            headers: Vec::new(),
            http10: false,
            wire_len: 0,
        };
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(writer.starts_with(b"HTTP/1.1 200 caf?\r\n"), "{writer:?}");
    }

    /// A malformed upstream response head is a response failure, not something
    /// relayed to the client (`read_response_head` yields nothing).
    #[tokio::test]
    async fn a_malformed_response_head_is_rejected() {
        let cases: [&[u8]; 4] = [
            b"HTTP/9.9 200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNoColonHere\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",
        ];
        for wire in cases {
            let mut reader = wire;
            assert!(
                read_response_head(&mut reader, std::time::Duration::from_secs(5))
                    .await
                    .is_none(),
                "{wire:?}"
            );
        }
        // A duplicated Content-Length parses (HttpClient accepts it too); the
        // Kestrel header copy rejects it later.
        let mut reader: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n";
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert!(invalid_content_length(&head).is_some());
    }

    /// `read_request` against a malformed head: the answer is Kestrel's 400 and
    /// the parser gives up.
    /// A parser-error answer: the exact status, a Kestrel `Date`, an empty body
    /// and a close.
    fn assert_reject(answer: &[u8], status: &str) {
        let text = String::from_utf8_lossy(answer);
        assert!(
            text.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "{text}"
        );
        assert!(
            text.contains("\r\nContent-Length: 0\r\nConnection: close\r\n"),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|line| line.starts_with("Date: ") && line.ends_with(" GMT")),
            "{text}"
        );
    }

    async fn expect_400(head: &str) {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client.write_all(head.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_reject(&answer, "400 Bad Request");
        assert!(task.await.unwrap().is_none());
    }

    /// Malformed request lines, headers without a colon and invalid framing are
    /// answered with 400, like Kestrel's `BadHttpRequestException`.
    #[tokio::test]
    async fn malformed_requests_are_answered_400() {
        expect_400("GARBAGE\r\n\r\n").await;
        expect_400("GET / HTTP/1.1\r\nNoColonHere\r\n\r\n").await;
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n").await;
        // Kestrel rejects duplicate Content-Length values even when they agree.
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n")
            .await;
        // Only `chunked` is a supported transfer coding.
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n").await;
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n").await;
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n").await;
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0x4\r\n\r\n").await;
        // `AppendContentLength` takes one `Utf8Parser` long (a sign is allowed,
        // a negative result is not) and rejects a second length header.
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -4\r\n\r\n").await;
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5, 5\r\n\r\n").await;
        expect_400("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9223372036854775808\r\n\r\n")
            .await;
        // The request line must be `method SP target SP version`; Kestrel rejects
        // HTTP/0.9, a malformed version token, doubled spaces and a trailing space.
        expect_400("GET / \r\nHost: example.com\r\n\r\n").await;
        expect_400("GET / X\r\nHost: example.com\r\n\r\n").await;
        expect_400("GET  / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        // HTTP/1.1 requires a Host header (an empty value is allowed).
        expect_400("GET / HTTP/1.1\r\n\r\n").await;
        expect_400("GET http://example.com/ HTTP/1.1\r\n\r\n").await;
        // Names reject SP/TAB/NUL, obs-fold is rejected and only one Host
        // header is allowed.
        expect_400("GET / HTTP/1.1\r\nBad Name: x\r\n\r\n").await;
        expect_400("GET / HTTP/1.1\r\nX-Fold: 1\r\n continuation: x\r\n\r\n").await;
        expect_400("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").await;
        // A CR that is not part of the line terminator is a parse error.
        expect_400("GET / HTTP/1.1\r\nHost: x\r\nX: a\rb\r\n\r\n").await;
        expect_400("GET / HTTP/1.1\r\nHost: x\r\nX:\r b\r\n\r\n").await;
    }

    /// `HttpProxyMiddleware` parses a CONNECT's headers with a no-op handler and
    /// hands the tunnel over before Kestrel's pipeline, so the pipeline's Host
    /// rules (required in HTTP/1.1, one value) never apply to a CONNECT.
    #[tokio::test]
    async fn a_connect_head_skips_the_host_pipeline_rules() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let (req, framing, _) = task.await.unwrap().unwrap();
        assert_eq!(req.method, "CONNECT");
        assert_eq!(req.path, "example.com:443");
        assert_eq!(framing, BodyFraming::None);

        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.method, "CONNECT");
    }

    /// The original Kestrel keeps `DisableHttp1LineFeedTerminators` off, so a
    /// bare LF terminates a line exactly like CRLF - mixed forms included.
    #[tokio::test]
    async fn a_request_with_bare_lf_terminators_is_accepted() {
        for head in [
            "GET /x HTTP/1.1\nHost: h\n\n",
            "GET /x HTTP/1.1\r\nHost: h\r\n\n",
            "GET /x HTTP/1.1\nHost: h\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client.write_all(head.as_bytes()).await.unwrap();
            let (req, _, _) = task.await.unwrap().unwrap();
            assert_eq!(req.method, "GET", "{head:?}");
            assert_eq!(req.path, "/x", "{head:?}");
            assert_eq!(req.header("Host"), Some("h"), "{head:?}");
        }
    }

    /// The head terminator accepts every mixed LF/CRLF form and nothing less.
    #[test]
    fn the_head_terminator_accepts_every_mixed_form() {
        assert!(!head_is_complete(b""));
        assert!(!head_is_complete(b"GET / HTTP/1.1\n"));
        assert!(!head_is_complete(b"GET / HTTP/1.1\r\n"));
        assert!(!head_is_complete(b"\n\r"));
        assert!(!head_is_complete(b"x\n\rx"));
        assert!(head_is_complete(b"GET / HTTP/1.1\n\n"));
        assert!(head_is_complete(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(head_is_complete(b"GET / HTTP/1.1\r\n\n"));
        assert!(head_is_complete(b"GET / HTTP/1.1\n\r\n"));
    }

    /// The proxy port's first request: `HttpProxyMiddleware` answers a parse
    /// exception with a header-less 400, while a semantic failure Kestrel would
    /// make after the input rewind keeps Kestrel's answer.
    #[tokio::test]
    async fn a_proxy_head_parse_failure_is_a_bare_400() {
        for head in [
            "GARBAGE\r\n\r\n",
            "GET / HTTP/9.9\r\nHost: x\r\n\r\n",
            "GET / HTTP/1.1\r\nX-Fold: 1\r\n continuation: x\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: x\r\nBad Name: y\r\n\r\n",
            // A raw NUL (or a byte above 0x7F) in the target fails
            // `GetAsciiStringNonNullCharacters` inside `HttpParser`.
            "GET /a\0b HTTP/1.1\r\nHost: x\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
            client.write_all(head.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_eq!(
                String::from_utf8_lossy(&answer),
                "HTTP/1.1 400 Bad Request\r\n\r\n",
                "{head}"
            );
            assert!(task.await.unwrap().is_none());
        }
        // Missing Host reaches Kestrel's pipeline (the middleware only peeks),
        // so its answer carries Kestrel's headers.
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(text.contains("Content-Length: 0"), "{text}");
        assert!(task.await.unwrap().is_none());
    }

    /// The accepted request `Content-Length` grammar is exactly Kestrel's
    /// `AppendContentLength`: `Utf8Parser` with the default format (an optional
    /// sign, ASCII digits, whole value consumed, within `long`) and then a
    /// non-negative check.
    #[test]
    fn the_content_length_grammar_is_kestrels() {
        let framing =
            |value: &str| body_framing(&[("Content-Length".to_string(), value.to_string())]);
        assert_eq!(framing("5"), Ok(BodyFraming::Length(5)));
        assert_eq!(framing(" 5 "), Ok(BodyFraming::Length(5)));
        assert_eq!(framing("0"), Ok(BodyFraming::Length(0)));
        assert_eq!(framing("007"), Ok(BodyFraming::Length(7)));
        assert_eq!(framing("+5"), Ok(BodyFraming::Length(5)));
        assert_eq!(framing("+0"), Ok(BodyFraming::Length(0)));
        // `Utf8Parser` parses `-0` to zero and the `< 0` check lets it through.
        assert_eq!(framing("-0"), Ok(BodyFraming::Length(0)));
        assert_eq!(
            framing("9223372036854775807"),
            Ok(BodyFraming::Length(i64::MAX as u64))
        );
        for rejected in [
            "",
            "+",
            "-",
            "-5",
            "++5",
            "5 5",
            "5.0",
            "0x5",
            "5,5",
            "9223372036854775808",
            "18446744073709551615",
            "99999999999999999999",
        ] {
            assert!(framing(rejected).is_err(), "{rejected:?} was accepted");
        }
        // A second header is `MultipleContentLengths`, even with equal values.
        assert!(body_framing(&[
            ("Content-Length".to_string(), "5".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ])
        .is_err());
        // A transfer coding never bypasses the length check: Kestrel parses
        // every `Content-Length` as its header is read, so a malformed or
        // repeated value is a 400 even next to `Transfer-Encoding: chunked`.
        let chunked_with = |value: Option<&str>| {
            let mut headers = vec![("Transfer-Encoding".to_string(), "chunked".to_string())];
            if let Some(value) = value {
                headers.push(("Content-Length".to_string(), value.to_string()));
            }
            body_framing(&headers)
        };
        assert_eq!(chunked_with(None), Ok(BodyFraming::Chunked));
        assert_eq!(chunked_with(Some("5")), Ok(BodyFraming::Chunked));
        assert!(chunked_with(Some("x")).is_err());
        assert!(body_framing(&[
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
            ("Content-Length".to_string(), "5".to_string()),
        ])
        .is_err());
        // `GetFinalTransferCoding`: only the last token decides, runs of
        // separators are skipped, and any other final token is a 400.
        let te =
            |value: &str| body_framing(&[("Transfer-Encoding".to_string(), value.to_string())]);
        assert_eq!(te("gzip, chunked"), Ok(BodyFraming::Chunked));
        assert_eq!(te("chunked, chunked"), Ok(BodyFraming::Chunked));
        assert_eq!(te("chunked,"), Ok(BodyFraming::Chunked));
        assert_eq!(te(" , chunked"), Ok(BodyFraming::Chunked));
        assert!(te("chunked, gzip").is_err());
        assert!(te("gzip").is_err());
        assert!(te("chunked;x").is_err());
        assert!(te("").is_err());
        assert!(te(",").is_err());
    }

    /// Kestrel skips any run of spaces between the target and the version, so
    /// `GET /  HTTP/1.1` is a normal request; the target itself may carry TAB,
    /// CR or DEL (a probe confirmed it), but NUL, non-ASCII bytes and a target
    /// starting with '?' or '%' reject the line.
    #[tokio::test]
    async fn the_request_line_follows_kestrel_target_grammar() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all(b"GET /a\tb  HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.path, "/a\tb");

        expect_400("GET /\x00 HTTP/1.1\r\nHost: x\r\n\r\n").await;
        expect_400("GET /\u{4e2d} HTTP/1.1\r\nHost: x\r\n\r\n").await;
        expect_400("GET ?x HTTP/1.1\r\nHost: x\r\n\r\n").await;
        expect_400("GET %2f HTTP/1.1\r\nHost: x\r\n\r\n").await;
        // Authority-form targets are rejected by their character set before
        // the method rule (Kestrel `OnAuthorityFormTarget`).
        expect_400("GET fo_o HTTP/1.1\r\nHost: x\r\n\r\n").await;
        expect_400("CONNECT fo_o:443 HTTP/1.1\r\n\r\n").await;
        // Kestrel's path decoder rejects an escape that decodes to NUL.
        expect_400("GET /a%00b HTTP/1.1\r\nHost: x\r\n\r\n").await;
    }

    /// Kestrel answers `GET *` with 405 and `Allow: OPTIONS`, and a
    /// non-CONNECT authority-form target with 405 and `Allow: CONNECT`.
    #[tokio::test]
    async fn wrong_target_forms_get_kestrel_405s() {
        for (line, allow) in [
            ("GET * HTTP/1.1\r\nHost: x\r\n\r\n", "OPTIONS"),
            ("GET foo HTTP/1.1\r\nHost: x\r\n\r\n", "CONNECT"),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request(&mut server).await });
            client.write_all(line.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            let text = String::from_utf8_lossy(&answer);
            assert!(
                text.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "{text}"
            );
            assert!(text.contains(&format!("\r\nAllow: {allow}\r\n")), "{text}");
            assert!(task.await.unwrap().is_none());
        }

        // OPTIONS * is valid asterisk-form and reaches the proxy untouched.
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all(b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.path, "*");
    }

    /// Kestrel's `ValidateNonOriginHostHeader`: an absolute-form target's
    /// authority must equal the Host header; the default port may be spelled
    /// out as well (`authority:80`/`:443`, accepted when `Uri.IsDefaultPort`),
    /// and a non-default one must match exactly. HTTP/1.0 without a Host has
    /// nothing to compare.
    #[tokio::test]
    async fn an_absolute_target_must_match_the_host_header() {
        for head in [
            "GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://example.com/x HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
            "GET https://example.com/x HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            "GET http://example.com:80/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET https://example.com:443/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://example.com:8080/x HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
            "GET http://example.com/x HTTP/1.0\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client.write_all(head.as_bytes()).await.unwrap();
            assert!(task.await.unwrap().is_some(), "rejected: {head}");
        }
        expect_400("GET http://example.com/x HTTP/1.1\r\nHost: other.com\r\n\r\n").await;
        expect_400("GET http://example.com:8080/x HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        expect_400("GET http://example.com/x HTTP/1.1\r\nHost: EXAMPLE.com\r\n\r\n").await;
        expect_400("GET http://example.com:8080/x HTTP/1.1\r\nHost: example.com:8080:80\r\n\r\n")
            .await;
        expect_400("GET http:// HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
    }

    /// `Uri.TryCreate` validates the authority before Kestrel's own Host rules:
    /// characters Kestrel's host grammar allows (`!`, `$`, `(`, `~`) still fail
    /// as a DNS name, an empty or leading-`-` label fails, a second `@` stays in
    /// the host candidate, a host label stops at 63 characters, and a repeated
    /// trailing dot fails. The Host header matches the authority in every case,
    /// so only the URI itself can reject it.
    #[tokio::test]
    async fn an_absolute_target_host_fails_uri_validation_like_dotnet() {
        for head in [
            "GET http://ho!st/x HTTP/1.1\r\nHost: ho!st\r\n\r\n",
            "GET http://ho$st/x HTTP/1.1\r\nHost: ho$st\r\n\r\n",
            "GET http://ho(st/x HTTP/1.1\r\nHost: ho(st\r\n\r\n",
            "GET http://ho~st/x HTTP/1.1\r\nHost: ho~st\r\n\r\n",
            "GET http://.com/x HTTP/1.1\r\nHost: .com\r\n\r\n",
            "GET http://x..y/x HTTP/1.1\r\nHost: x..y\r\n\r\n",
            "GET http://host../x HTTP/1.1\r\nHost: host..\r\n\r\n",
            "GET http://-bad-.com/x HTTP/1.1\r\nHost: -bad-.com\r\n\r\n",
            "GET http://u@v@example.com/x HTTP/1.0\r\n\r\n",
            // IPv6 literals the Host grammar accepts (`]` at least four in,
            // only hex/':'/'.' inside) but `IPv6AddressHelper` rejects.
            "GET http://[1:2:3:4:5:6:7:8:9]/x HTTP/1.1\r\nHost: [1:2:3:4:5:6:7:8:9]\r\n\r\n",
            "GET http://[12345::]/x HTTP/1.1\r\nHost: [12345::]\r\n\r\n",
            "GET http://[1::2::3]/x HTTP/1.1\r\nHost: [1::2::3]\r\n\r\n",
            "GET http://[zzz]/x HTTP/1.0\r\n\r\n",
            // `Uri.Authority` renders the canonical form; a Host that repeats a
            // non-canonical spelling of the same address does not match.
            "GET http://[0:0::1]/x HTTP/1.1\r\nHost: [0:0::1]\r\n\r\n",
            "GET http://[1:0:0:2:0:0:3:4]/x HTTP/1.1\r\nHost: [1:0:0:2:0:0:3:4]\r\n\r\n",
        ] {
            expect_400(head).await;
        }
        let too_long = "a".repeat(64);
        expect_400(&format!(
            "GET http://{too_long}.com/x HTTP/1.1\r\nHost: {too_long}.com\r\n\r\n"
        ))
        .await;
        for head in [
            "GET http://exa_mple.com/x HTTP/1.1\r\nHost: exa_mple.com\r\n\r\n",
            "GET http://a-b.com/x HTTP/1.1\r\nHost: a-b.com\r\n\r\n",
            "GET http://host.:/x HTTP/1.1\r\nHost: host.\r\n\r\n",
            "GET http://[1:2:3:4:5:6:7:8]/x HTTP/1.1\r\nHost: [1:2:3:4:5:6:7:8]\r\n\r\n",
            "GET http://[::ffff:1.2.3.4]/x HTTP/1.1\r\nHost: [::ffff:1.2.3.4]\r\n\r\n",
            "GET http://[0:0::1]/x HTTP/1.1\r\nHost: [::1]\r\n\r\n",
            "GET http://[::1.2.3.4]/x HTTP/1.1\r\nHost: [::1.2.3.4]\r\n\r\n",
            // The original only validates the address before `%`; the scope id
            // reaches the pipeline when HTTP/1.0 leaves the Host header out.
            "GET http://[fe80::1%25eth0]/x HTTP/1.0\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client.write_all(head.as_bytes()).await.unwrap();
            assert!(task.await.unwrap().is_some(), "rejected: {head}");
        }
        let label = "a".repeat(63);
        let head = format!("GET http://{label}.com/x HTTP/1.1\r\nHost: {label}.com\r\n\r\n");
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client.write_all(head.as_bytes()).await.unwrap();
        assert!(task.await.unwrap().is_some(), "rejected: {head}");
    }

    /// `Uri.TryCreate` accepts a written-but-empty port: "http://host:/" and
    /// "https://host:#f" keep the scheme's default port, `IsDefaultPort` stays
    /// true (the spelled default remains a legal Host) and the authority is
    /// the bare host. "host:8080:" is still a parse failure (`BadPort`).
    #[tokio::test]
    async fn an_empty_port_in_an_absolute_target_is_the_default_port() {
        for head in [
            "GET http://example.com:/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://example.com:/x HTTP/1.1\r\nHost: example.com:80\r\n\r\n",
            "GET https://example.com:#f HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            "GET http://example.com:?q HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://user:pw@example.com:/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET http://[::1]:/ HTTP/1.1\r\nHost: [::1]\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client.write_all(head.as_bytes()).await.unwrap();
            assert!(task.await.unwrap().is_some(), "rejected: {head}");
        }
        expect_400("GET http://example.com:/x HTTP/1.1\r\nHost: other.com\r\n\r\n").await;
        expect_400("GET http://example.com:/x HTTP/1.1\r\nHost: example.com:443\r\n\r\n").await;
        expect_400("GET http://example.com:8080:/x HTTP/1.1\r\nHost: example.com:8080\r\n\r\n")
            .await;
    }

    /// Kestrel's `IsHostHeaderValid` (probe-confirmed): the host character set,
    /// an optional all-digit port, bracketed IPv6, and the empty value.
    #[tokio::test]
    async fn an_origin_form_host_must_be_well_formed() {
        for host in [
            "example.com",
            "example.com:80",
            "example.com:99999",
            "a_b",
            "EXAMPLE.com",
            "",
            "!",
            "a~b",
            "[::1]",
            "[::1]:8080",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client
                .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            assert!(task.await.unwrap().is_some(), "rejected: {host:?}");
        }
        for host in [
            "example.com:",
            "example.com:80x",
            "exa mple",
            "user@host",
            ":80",
            "example.com:80:90",
            "[::]",
            "[::1]x",
            "[::1",
            "[fe80::1%25eth0]",
            "a+b",
            "a%b",
            "a/b",
        ] {
            expect_400(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")).await;
        }
        // The asterisk form validates its Host like every non-origin form
        // (`ValidateNonOriginHostHeader`); the dedicated test pins it.
        expect_400("OPTIONS * HTTP/1.1\r\nHost: a b\r\n\r\n").await;
    }

    /// Kestrel's `RequestHeaderEncodingSelector` is UTF-8 in the original
    /// service: a byte sequence that is not valid UTF-8 is decoded with the
    /// replacement fallback (U+FFFD) and the request continues - probe-confirmed
    /// on h1 and h2 - while a valid multi-byte value is preserved.
    #[tokio::test]
    async fn header_values_are_decoded_as_utf8_with_replacement() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Test: caf\xe9\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.header("X-Test"), Some("caf\u{fffd}"));

        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all("GET / HTTP/1.1\r\nHost: x\r\nX-Test: café\r\n\r\n".as_bytes())
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.header("X-Test"), Some("café"));
    }

    /// The original Kestrel writes response headers with UTF-8, so a non-ASCII
    /// value reaches the client as its UTF-8 bytes (probe-confirmed on h1 and
    /// h2) instead of Kestrel's default empty 500.
    #[tokio::test]
    async fn a_non_ascii_response_header_is_written_as_utf8() {
        let mut reader: &[u8] = b"";
        let mut writer: Vec<u8> = Vec::new();
        let head = response_head(200, &[("X-Out", "café")]);
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        assert!(
            writer
                .windows(b"X-Out: caf\xc3\xa9\r\n".len())
                .any(|w| w == b"X-Out: caf\xc3\xa9\r\n"),
            "{writer:?}"
        );
    }

    /// Kestrel's `PathNormalizer.DecodePath` + YARP's `EncodePath` and
    /// `QueryString.ToUriComponent`, reproduced from a probe matrix.
    #[test]
    fn the_outbound_path_follows_yarp_and_kestrel() {
        for (raw, expected) in [
            ("/a/b", "/a/b"),
            ("/a%2Fb", "/a%252Fb"),
            ("/a%2fb", "/a%252fb"),
            ("/a%41b", "/aAb"),
            ("/a%25b", "/a%25b"),
            ("/a%20b", "/a%20b"),
            ("/a%zzb", "/a%25zzb"),
            ("/a;b", "/a;b"),
            ("/a#b", "/a%23b"),
            ("/a%7Fb", "/a%7Fb"),
            ("/a%09b", "/a%09b"),
            ("/a\tb", "/a%09b"),
            ("/a\rb", "/a%0Db"),
            ("/a\u{7f}b", "/a%7Fb"),
            ("/a/../b", "/b"),
            ("/a/./b", "/a/b"),
            ("//a", "//a"),
            ("/a/.", "/a/"),
            ("/a/..", "/"),
            ("/a?", "/a?"),
            ("/a?x=%2F&y=%20", "/a?x=%2F&y=%20"),
            ("/a?q=caf%C3%A9", "/a?q=caf%C3%A9"),
            ("/a?x=1#frag", "/a?x=1%23frag"),
            // The destination `Uri` canonicalizes the query: valid escapes stay
            // verbatim (hex case kept), a stray `%` becomes `%25`, and bytes
            // outside the query set are escaped upper-case.
            ("/a?x=[1]", "/a?x=%5B1%5D"),
            ("/a?x={a}", "/a?x=%7Ba%7D"),
            ("/a?x=a|b", "/a?x=a%7Cb"),
            ("/a?x=%zz", "/a?x=%25zz"),
            ("/a?x=%2f", "/a?x=%2f"),
            ("/a?x=a`b", "/a?x=a%60b"),
            ("/a?x=a\\b", "/a?x=a%5Cb"),
            ("/a?x=a\tb", "/a?x=a%09b"),
            ("/%2e%2e/", "/"),
            ("/a/%2E%2E/b", "/b"),
            ("/a%3Fb", "/a%3Fb"),
            ("/a%23b", "/a%23b"),
            ("/a%5Cb", "/a%5Cb"),
            ("/a%C3%A9b", "/a%C3%A9b"),
            ("/a%FFb", "/a%25FFb"),
            ("/a%80b", "/a%2580b"),
            ("/a%2fb%2Fc", "/a%252fb%252Fc"),
            ("/a//../b", "/a/b"),
            ("/a/b/../../c", "/c"),
            ("/./a", "/a"),
            ("/../a", "/a"),
            ("/a/.//b", "/a//b"),
        ] {
            assert_eq!(outbound_path(raw), expected, "raw: {raw:?}");
        }
    }

    /// The path-and-query span of an absolute target: the whole URI and its
    /// scheme-stripped remainder yield the same span, the fragment is dropped
    /// and a `/` inside the query does not start the path.
    #[test]
    fn the_absolute_target_path_is_the_uri_span() {
        for (target, expected) in [
            ("https://h/a?b=1", "/a?b=1"),
            ("HTTP://h/a", "/a"),
            ("h/a?b=1", "/a?b=1"),
            ("http://h", "/"),
            ("h?x=/a", "/?x=/a"),
            ("https://h/a#f", "/a"),
        ] {
            assert_eq!(absolute_target_path(target), expected, "{target}");
        }
    }

    /// The absolute-form target goes through `Uri.LocalPath`: `%2F` decodes to
    /// a separator, `%00` is accepted, the fragment is dropped, and the query
    /// span keeps the fragment text for `ToUriComponent`.
    #[test]
    fn the_absolute_outbound_path_follows_uri_and_yarp() {
        for (raw, expected) in [
            ("/a/b", "/a/b"),
            ("/a%2Fb", "/a/b"),
            ("/a%2fb", "/a/b"),
            ("/a%00b", "/a%00b"),
            ("/a%41b", "/aAb"),
            ("/a/../b", "/b"),
            ("/a#b", "/a"),
            ("/a?x=1#f", "/a?x=1%23f"),
            ("/a?x=%2F", "/a?x=%2F"),
            ("", "/"),
            ("?x=1", "/?x=1"),
            ("//a", "//a"),
            ("/a/%2E%2E/b", "/b"),
            ("/a%FFb", "/a%25FFb"),
            ("/a%20b", "/a%20b"),
            ("/%2e%2e/x", "/x"),
            ("/a/.", "/a/"),
            ("/a/..", "/"),
            // `Uri` treats a raw backslash as a separator; `%5C` stays a byte.
            ("/a\\b", "/a/b"),
            ("/a\\..\\b", "/b"),
            ("/a%5Cb", "/a%5Cb"),
            // The query is canonicalized by the destination `Uri` as well.
            ("/a?x=[1]", "/a?x=%5B1%5D"),
            ("/a?x=%zz", "/a?x=%25zz"),
            ("/a?x=a\\b", "/a?x=a%5Cb"),
        ] {
            assert_eq!(outbound_path_absolute(raw), expected, "raw: {raw:?}");
        }
    }

    /// `RawUrl` on the port-80 redirect: Kestrel's decoded path plus the raw
    /// query span; `%2F` stays encoded for origin-form, decodes for the
    /// absolute form, and a `#` only ends the path in the absolute form.
    #[test]
    fn the_redirect_raw_url_uses_the_decoded_path() {
        for (raw, expected) in [
            ("/a%41b?x=1", "/aAb?x=1"),
            ("/a%2Fb?x", "/a%2Fb?x"),
            ("/a/../b", "/b"),
            ("/a#f?x", "/a#f?x"),
            ("/", "/"),
            ("http://h/a%41?q#f", "/aA?q#f"),
            ("http://h/a#f?x", "/a?x"),
            ("http://h", "/"),
            ("http://h?x=1", "/?x=1"),
            ("https://h/a%2Fb", "/a/b"),
            ("*", ""),
        ] {
            assert_eq!(redirect_raw_path(raw), expected, "raw: {raw:?}");
        }
        // The log path is the same decoded path without the query; an escaped
        // `%3F` decodes into a literal '?' that stays part of the path.
        for (raw, expected) in [
            ("/a%41b?x=1", "/aAb"),
            ("/a%3Fb?x", "/a?b"),
            ("http://h/a%2Fb?q", "/a/b"),
            ("*", ""),
        ] {
            assert_eq!(decoded_path_only(raw), expected, "raw: {raw:?}");
        }
    }

    /// .NET joins repeated request header values: Cookie with "; ", User-Agent
    /// with " ", everything else with ", "; the name is written once and Host
    /// always leads (probe-confirmed).
    #[test]
    fn repeated_request_headers_are_joined_like_dotnet() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("x-multi".to_string(), "a".to_string()),
                ("X-MULTI".to_string(), "b".to_string()),
                ("user-agent".to_string(), "u1".to_string()),
                ("user-agent".to_string(), "u2".to_string()),
                ("cookie".to_string(), "a=b".to_string()),
                ("cookie".to_string(), "c=d".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(
            wire.starts_with("GET / HTTP/1.1\r\nHost: example.com\r\n"),
            "{wire}"
        );
        assert!(wire.contains("\r\nx-multi: a, b\r\n"), "{wire}");
        assert!(wire.contains("\r\nUser-Agent: u1 u2\r\n"), "{wire}");
        assert!(wire.contains("\r\nCookie: a=b; c=d\r\n"), "{wire}");
        assert_eq!(wire.matches("x-multi").count(), 1, "{wire}");
    }

    fn request_header_names(wire: &str) -> Vec<&str> {
        wire.lines()
            .skip(1)
            .take_while(|line| !line.is_empty())
            .map(|line| line.split(':').next().unwrap_or(""))
            .collect()
    }

    /// Kestrel's known-header order, then unknown headers, then the content
    /// group with Content-Type before the client-declared length.
    #[test]
    fn the_outbound_order_follows_kestrel_then_the_content_group() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/x".to_string(),
            headers: vec![
                ("X-Unknown".to_string(), "u".to_string()),
                ("Referer".to_string(), "https://r/".to_string()),
                ("Host".to_string(), "example.com".to_string()),
                ("Accept".to_string(), "*/*".to_string()),
                ("Content-Type".to_string(), "text/plain".to_string()),
                ("User-Agent".to_string(), "ua".to_string()),
                ("Content-Length".to_string(), "2".to_string()),
                ("Content-Language".to_string(), "en".to_string()),
            ],
            body: b"hi".to_vec(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert_eq!(
            request_header_names(&wire),
            vec![
                "Accept",
                "Host",
                "User-Agent",
                "Referer",
                "X-Unknown",
                "Content-Type",
                "Content-Length",
                "Content-Language",
            ],
            "{wire}"
        );
    }

    /// The upgrade fixup lands after the unknown headers and before the content
    /// group; the empty content object's zero length closes the content group.
    #[test]
    fn the_upgrade_fixup_sits_between_the_request_and_content_headers() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Connection".to_string(), "keep-alive, upgrade".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("X-Unknown".to_string(), "u".to_string()),
                ("Content-Type".to_string(), "text/plain".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            None,
            false,
            false,
        ))
        .unwrap();
        assert_eq!(
            request_header_names(&wire),
            vec![
                "Host",
                "X-Unknown",
                "Connection",
                "Upgrade",
                "Content-Type",
                "Content-Length",
            ],
            "{wire}"
        );
        assert!(wire.contains("\r\nContent-Length: 0\r\n"), "{wire}");
    }

    /// `TE: trailers` is re-added by the transform, the chunked coding follows
    /// the fixups, and both precede the content group.
    #[test]
    fn the_chunked_framing_follows_te_trailers_and_precedes_content() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/x".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("TE".to_string(), "trailers".to_string()),
                ("Content-Type".to_string(), "text/plain".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request_head_version(
            &req,
            "example.com",
            443,
            false,
            Some(BodyFraming::Chunked),
            false,
            true,
        ))
        .unwrap();
        assert_eq!(
            request_header_names(&wire),
            vec!["Host", "TE", "Transfer-Encoding", "Content-Type"],
            "{wire}"
        );
        assert!(!wire.contains("Content-Length"), "{wire}");
    }

    /// A realistic browser request: known headers in Kestrel's slots, then the
    /// client's unknown headers in their own order, with no body framing.
    #[test]
    fn a_browser_request_puts_known_headers_before_unknown_ones() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/page".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Connection".to_string(), "keep-alive".to_string()),
                ("X-Trace".to_string(), "t".to_string()),
                ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
                ("Accept".to_string(), "text/html".to_string()),
                ("X-Client".to_string(), "c".to_string()),
                ("Accept-Language".to_string(), "zh-CN".to_string()),
                ("Accept-Encoding".to_string(), "gzip, br".to_string()),
                ("Cookie".to_string(), "a=b".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert_eq!(
            request_header_names(&wire),
            vec![
                "Accept",
                "Host",
                "User-Agent",
                "Accept-Encoding",
                "Accept-Language",
                "Cookie",
                "X-Trace",
                "X-Client",
            ],
            "{wire}"
        );
        assert!(!wire.contains("Connection:"), "{wire}");
        assert!(!wire.contains("Content-Length"), "{wire}");
    }

    /// An asterisk-form target has an empty Kestrel Path, so the rebuilt URI is
    /// "/" - the origin sees `OPTIONS /`.
    #[test]
    fn an_asterisk_target_forwards_as_a_root_path() {
        assert_eq!(outbound_origin_path("*"), "/");
        assert_eq!(outbound_origin_path("/a%2Fb"), "/a%252Fb");
    }

    /// Kestrel's Content-Length setter takes the joined values and rejects
    /// anything but one non-negative integer.
    #[test]
    fn invalid_content_length_values_are_rejected() {
        let ok = response_head(200, &[("Content-Length", "5")]);
        assert_eq!(invalid_content_length(&ok), None);
        let zero = response_head(200, &[("Content-Length", "0")]);
        assert_eq!(invalid_content_length(&zero), None);
        let none = response_head(200, &[]);
        assert_eq!(invalid_content_length(&none), None);
        let abc = response_head(200, &[("Content-Length", "abc")]);
        assert_eq!(
            invalid_content_length(&abc).as_deref(),
            Some("Invalid Content-Length: \"abc\". Value must be a positive integral number.")
        );
        let dup = response_head(200, &[("Content-Length", "5"), ("Content-Length", "6")]);
        assert_eq!(
            invalid_content_length(&dup).as_deref(),
            Some("Invalid Content-Length: \"5,6\". Value must be a positive integral number.")
        );
        let overflow = response_head(200, &[("Content-Length", "99999999999999999999")]);
        assert_eq!(
            invalid_content_length(&overflow).as_deref(),
            Some(
                "Invalid Content-Length: \"99999999999999999999\". Value must be a positive integral number."
            )
        );
        let same = response_head(200, &[("Content-Length", "5"), ("Content-Length", "5")]);
        assert!(invalid_content_length(&same).is_some());
    }

    /// A known response header carrying a control character is what Kestrel's
    /// setter rejects while YARP copies the head; unknown names are written
    /// verbatim and TAB stays legal.
    /// `HeaderDescriptor.GetHeaderValue` replaces NUL, CR and LF bytes in a
    /// received value with spaces before anything downstream sees it, so a
    /// known header holding them no longer trips the Kestrel setter.
    #[tokio::test]
    async fn a_response_value_nul_or_cr_becomes_a_space() {
        let wire: &[u8] = b"HTTP/1.1 200 OK\r\nX-Odd: a\x00b\rc\r\nContent-Length: 0\r\n\r\n";
        let mut reader = wire;
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        let value = head
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("X-Odd"))
            .map(|(_, value)| value.as_str())
            .unwrap();
        assert_eq!(value, "a b c");

        let wire: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/\x00x\rY\r\nContent-Length: 0\r\n\r\n";
        let mut reader = wire;
        let head = read_response_head(&mut reader, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(response_head_rejection(&head), None);
    }

    /// Response trailer values pass through the same sanitize step.
    #[tokio::test]
    async fn response_trailer_values_sanitize_nul_and_cr() {
        let body: &[u8] = b"0\r\nA: x\x00y\rz\r\n\r\n";
        let mut reader = body;
        let mut writer = Vec::new();
        let head = response_head(200, &[("Transfer-Encoding", "chunked")]);
        let (_, _, trailers) =
            stream_response_body_decoded_with_trailers(&mut reader, &mut writer, &head, "GET")
                .await
                .unwrap();
        assert_eq!(trailers, vec![("A".to_string(), "x y z".to_string())]);
    }

    #[test]
    fn a_known_header_with_a_control_character_is_rejected_like_kestrel() {
        let bad = response_head(200, &[("Content-Type", "text/plain\u{7}")]);
        assert_eq!(
            response_head_rejection(&bad).as_deref(),
            Some("Invalid non-ASCII or control character in header: 0x0007")
        );
        let unknown = response_head(200, &[("X-Custom", "text\u{7}")]);
        assert_eq!(response_head_rejection(&unknown), None);
        let known_other = response_head(200, &[("X-Frame-Options", "text\u{7}")]);
        assert_eq!(
            response_head_rejection(&known_other).as_deref(),
            Some("Invalid non-ASCII or control character in header: 0x0007")
        );
        let tabbed = response_head(200, &[("Content-Type", "text\tplain")]);
        assert_eq!(response_head_rejection(&tabbed), None);
    }

    /// Kestrel's parser takes any ASCII name without SP/TAB/NUL; the token
    /// grammar belongs to the YARP request copy, not to the parser.
    #[tokio::test]
    async fn a_permissive_ascii_header_name_parses() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX(Foo: v\r\n\r\n")
            .await
            .unwrap();
        let req = task.await.unwrap().unwrap();
        assert!(req
            .headers
            .iter()
            .any(|(name, value)| name == "X(Foo" && value == "v"));
        assert!(!header_names_are_tokens(&req.headers));
    }

    /// A request header value keeps everything but NUL (`GetRequestHeaderString`
    /// with `checkForNewlineChars: false`); only the name is judged.
    #[tokio::test]
    async fn a_request_header_value_keeps_control_characters() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Odd: a\x01b\r\n\r\n")
            .await
            .unwrap();
        let req = task.await.unwrap().unwrap();
        let value = req
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("X-Odd"))
            .map(|(_, value)| value.as_str())
            .unwrap();
        assert_eq!(value, "a\u{1}b");
    }

    /// A NUL in a request value is `GetRequestHeaderString`'s
    /// `InvalidOperationException`: Kestrel ends the connection without a
    /// response. The proxy port's pre-parser hands a CONNECT over before
    /// Kestrel sees its headers, so those bytes tunnel through unchecked.
    #[tokio::test]
    async fn a_request_value_nul_closes_without_a_response() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Ctl: \x00\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(answer.is_empty(), "{:?}", String::from_utf8_lossy(&answer));
        assert!(task.await.unwrap().is_none());

        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nX-Ctl: \x00\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.method, "CONNECT");
    }

    #[tokio::test]
    async fn expect_continue_needs_a_body() {
        for (head, expects) in [
            (
                "GET / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n\r\n",
                false,
            ),
            (
                "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nExpect: 100-continue\r\n\r\n",
                false,
            ),
            (
                "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
                true,
            ),
            (
                "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
                true,
            ),
            // HTTP/1.0 does not define Expect: no interim response at all.
            (
                "POST / HTTP/1.0\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
                false,
            ),
            (
                "POST / HTTP/1.0\r\nConnection: keep-alive\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
                false,
            ),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client.write_all(head.as_bytes()).await.unwrap();
            let mut buf = [0u8; 256];
            let seen = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                client.read(&mut buf),
            )
            .await;
            let interim = matches!(seen, Ok(Ok(n)) if buf[..n].starts_with(b"HTTP/1.1 100 Continue"));
            assert_eq!(interim, expects, "{head}");
            assert!(task.await.unwrap().is_some(), "{head}");
        }
    }

    /// The port-80 redirect listener never reads the body, so Kestrel's lazy
    /// trigger for `100 Continue` never fires there.
    #[tokio::test]
    async fn the_no_body_reader_does_not_send_100_continue() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        // Hold the server side open long enough to observe the (absent) interim
        // reply: letting the task end would drop it and make the read an EOF.
        let task = tokio::spawn(async move {
            let parsed = read_request_head_without_100(&mut server).await;
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            parsed
        });
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let seen =
            tokio::time::timeout(std::time::Duration::from_millis(200), client.read(&mut buf))
                .await;
        assert!(
            seen.is_err(),
            "an interim 100 was sent: {:?}",
            seen.map(|read| read.map(|n| String::from_utf8_lossy(&buf[..n]).to_string()))
        );
        let (_, framing, _) = task.await.unwrap().unwrap();
        assert!(matches!(framing, BodyFraming::Length(5)));
    }

    /// The accelerator's proxy listener parses `CONNECT` with its own
    /// `HttpProxyMiddleware` (AspNetCore's `HttpParser`, headers ignored) before
    /// Kestrel's request pipeline, so the `Host` header is not compared with the
    /// request-line authority: the tunnel target comes from the request line
    /// alone. Kestrel's authority-form equality rule does not apply on this path.
    #[tokio::test]
    async fn connect_ignores_the_host_header() {
        for wire in [
            "CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\n\r\n",
            "CONNECT foo:443 HTTP/1.1\r\nHost: other\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
            client.write_all(wire.as_bytes()).await.unwrap();
            let (req, _, _) = task.await.unwrap().unwrap();
            assert_eq!(req.path, "foo:443", "{wire:?}");
        }

        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT foo:443 HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        assert!(task.await.unwrap().is_some());
    }

    /// `HttpProxyMiddleware` never inspects CONNECT headers, so an invalid
    /// framing value is accepted there; Kestrel rejects the same header on a
    /// request that reaches its pipeline.
    #[tokio::test]
    async fn connect_ignores_invalid_framing_headers() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\nContent-Length: abc\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.path, "foo:443");

        expect_400("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n").await;
    }

    /// A CONNECT whose authority fails Kestrel's character set is still a
    /// tunnel on the proxy port: `HttpProxyMiddleware` consumes it before
    /// Kestrel validates anything, so it passes the parser and only the dial
    /// can fail.
    #[tokio::test]
    async fn a_proxy_connect_with_an_invalid_authority_is_still_a_tunnel() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT bad_host:443 HTTP/1.1\r\nHost: bad_host:443\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.path, "bad_host:443");
    }

    /// An absolute-form CONNECT is consumed by the pre-parser as well: no Host
    /// comparison happens, the dial fails instead of a 400.
    #[tokio::test]
    async fn a_proxy_connect_with_an_absolute_target_skips_the_host_rule() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"CONNECT http://h/x HTTP/1.1\r\nHost: other\r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.path, "http://h/x");
    }

    /// The same kind of target on a non-CONNECT reaches Kestrel's authority
    /// rule and is answered with the pipeline's own 400, headers included.
    /// `Uri.TryCreate` parses `HTTP://` as a scheme, but Kestrel compares the
    /// bytes exactly, so that target is authority-form too.
    #[tokio::test]
    async fn a_proxy_authority_form_without_connect_is_a_kestrel_400() {
        for wire in [
            "GET bad_host:443 HTTP/1.1\r\nHost: bad_host:443\r\n\r\n",
            "GET HTTP://h/x HTTP/1.1\r\nHost: h\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
            client.write_all(wire.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            let text = String::from_utf8_lossy(&answer);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "{wire:?}: {text}"
            );
            assert!(text.contains("\r\nContent-Length: 0\r\n"), "{text}");
            assert!(task.await.unwrap().is_none(), "{wire:?}");
        }
    }

    /// A CONNECT is consumed before Kestrel, so its oversized or over-count
    /// headers are accepted; the same head on a re-parsed request is
    /// Kestrel's 431.
    #[tokio::test]
    async fn a_proxy_connect_is_not_held_to_kestrels_size_limits() {
        let mut wire = String::from("CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\n");
        for i in 0..150 {
            wire.push_str(&format!("X-Test-{i}: v\r\n"));
        }
        wire.push_str("\r\n");
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client.write_all(wire.as_bytes()).await.unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.path, "foo:443");

        let mut wire = String::from("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n");
        for i in 0..150 {
            wire.push_str(&format!("X-Test-{i}: v\r\n"));
        }
        wire.push_str("\r\n");
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client.write_all(wire.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let text = String::from_utf8_lossy(&answer);
        assert!(
            text.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "{text}"
        );
        assert!(task.await.unwrap().is_none());
    }

    /// The proxy port's first head is read before Kestrel's request timers
    /// exist: a head that stalls is never answered with 408, only the client
    /// closing ends it.
    #[tokio::test]
    async fn a_stalled_proxy_head_is_not_timed_out() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let mut task = tokio::spawn(async move { read_proxy_request_head(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut task)
                .await
                .is_err(),
            "the proxy port must wait for the rest of the head"
        );
        drop(client);
        assert!(task.await.unwrap().is_none());
    }

    /// A CONNECT that reaches Kestrel's pipeline (the decrypted leg and any
    /// request after the connection's first) is parsed like any other request:
    /// the Host rules and framing validation apply. Only the middleware path
    /// (`read_proxy_request_head`) skips both for the tunnel.
    #[tokio::test]
    async fn a_kestrel_parsed_connect_follows_the_pipeline_rules() {
        for wire in [
            "CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\n\r\n",
            "CONNECT foo:443 HTTP/1.0\r\n\r\n",
            "CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\nContent-Length: 0\r\n\r\n",
            "CONNECT /x HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request_head(&mut server).await });
            client.write_all(wire.as_bytes()).await.unwrap();
            assert!(task.await.unwrap().is_some(), "{wire:?}");
        }
        for wire in [
            "CONNECT foo:443 HTTP/1.1\r\n\r\n",
            "CONNECT foo:443 HTTP/1.1\r\nHost: other\r\n\r\n",
            "CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\nHost: foo:443\r\n\r\n",
            "CONNECT foo:bar HTTP/1.1\r\nHost: foo:bar\r\n\r\n",
            "CONNECT /x HTTP/1.1\r\nHost: bad_host:abc\r\n\r\n",
            "CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\nContent-Length: abc\r\n\r\n",
            "CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\nTransfer-Encoding: gzip\r\n\r\n",
        ] {
            expect_400(wire).await;
        }
        // A declared body is framed for the drain after YARP's 502.
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all(b"CONNECT foo:443 HTTP/1.1\r\nHost: foo:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .await
            .unwrap();
        let (_, framing, _) = task.await.unwrap().unwrap();
        assert_eq!(framing, BodyFraming::Chunked);
    }

    /// HttpClient rejects a response head over 64 KiB with its own message.
    #[tokio::test]
    async fn response_heads_have_httpclients_length_limit() {
        let big = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n", "a".repeat(70_000));
        let mut reader = big.as_bytes();
        assert_eq!(
            read_response_head_checked(&mut reader, std::time::Duration::from_secs(5))
                .await
                .unwrap_err(),
            HeadError::TooLarge
        );
        let mut reader: &[u8] = b"HTTP/9 200 OK\r\n\r\n";
        assert_eq!(
            read_response_head_checked(&mut reader, std::time::Duration::from_secs(5))
                .await
                .unwrap_err(),
            HeadError::Malformed
        );
        let mut reader: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(
            read_response_head_checked(&mut reader, std::time::Duration::from_secs(5))
                .await
                .is_ok()
        );
    }

    /// Kestrel's h2 `:path` rules for non-CONNECT requests (probe):
    /// origin-form only, `*` for OPTIONS, absolute/authority reset the stream.
    #[test]
    fn h2_path_forms_follow_kestrel() {
        assert!(!h2_path_rejected("GET", "/a"));
        assert!(!h2_path_rejected("OPTIONS", "*"));
        assert!(h2_path_rejected("GET", "*"));
        assert!(!h2_path_rejected("OPTIONS", "/a"));
        assert!(h2_path_rejected("GET", "http://example.com/x"));
        assert!(h2_path_rejected("GET", "foo"));
    }

    /// Kestrel's h2 request-line budget: method + scheme (5 for `https`) +
    /// `:authority`/Host + raw `:path`, inclusive of `MaxRequestLineSize`.
    #[test]
    fn h2_request_line_budget_is_kestrels() {
        let host = "example.com";
        let exact = 8 * 1024 - ("GET".len() + 5 + host.len());
        assert!(!h2_request_line_too_long("GET", host, &"/".repeat(exact)));
        assert!(h2_request_line_too_long(
            "GET",
            host,
            &"/".repeat(exact + 1)
        ));
    }

    /// Content headers follow the request group (Kestrel's known order then the
    /// unknown ones); inside the group `Content-Type` is first, a client-declared
    /// length follows it, and an empty content object's computed zero closes it.
    #[test]
    fn request_content_headers_are_written_last() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Content-Type".to_string(), "text/plain".to_string()),
                ("x-a".to_string(), "1".to_string()),
                ("Content-Language".to_string(), "en".to_string()),
                ("x-b".to_string(), "2".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        let order: Vec<&str> = wire
            .lines()
            .skip(1)
            .filter(|line| !line.is_empty())
            .map(|line| line.split(':').next().unwrap_or(""))
            .collect();
        assert_eq!(
            order,
            vec![
                "Host",
                "x-a",
                "x-b",
                "Content-Type",
                "Content-Language",
                "Content-Length"
            ],
            "{wire}"
        );
    }

    /// `Uri.Host` keeps the brackets of an IPv6 literal; the Host header does
    /// too, while the dial target stays bare.
    #[test]
    fn an_ipv6_host_is_written_in_brackets() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "::1", 8080, false)).unwrap();
        assert!(wire.contains("\r\nHost: [::1]\r\n"), "{wire}");
    }

    /// HTTP/1.0 keep-alive with a delimited body: Content-Length first, then
    /// `Connection: keep-alive`, then Date (Kestrel probe). HTTP/1.1 keeps the
    /// connection without a Connection header; a 1.0 client that did not ask
    /// gets `Connection: close`.
    #[tokio::test]
    async fn http10_keep_alive_headers_match_kestrel() {
        let head = response_head(200, &[("Content-Length", "2")]);
        let mut reader: &[u8] = b"ok";
        let mut writer = Vec::new();
        let (keep, _, _) = stream_response_body_inner(
            &mut reader,
            &mut writer,
            &head,
            "GET",
            true,
            None,
            Some((true, false)),
        )
        .await
        .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n"),
            "{text}"
        );
        assert!(text.ends_with("\r\n\r\nok"), "{text}");

        let mut reader: &[u8] = b"ok";
        let mut writer = Vec::new();
        let (keep, _, _) = stream_response_body_inner(
            &mut reader,
            &mut writer,
            &head,
            "GET",
            true,
            None,
            Some((false, false)),
        )
        .await
        .unwrap();
        assert!(keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(!text.contains("Connection"), "{text}");

        let mut reader: &[u8] = b"ok";
        let mut writer = Vec::new();
        let (keep, _, _) = stream_response_body_inner(
            &mut reader,
            &mut writer,
            &head,
            "GET",
            true,
            None,
            Some((true, true)),
        )
        .await
        .unwrap();
        assert!(!keep);
        let text = String::from_utf8_lossy(&writer);
        assert!(text.contains("\r\nConnection: close\r\n"), "{text}");
    }

    #[test]
    fn a_zero_content_length_is_its_number_not_its_spelling() {
        assert!(content_length_is_zero("0"));
        assert!(content_length_is_zero("00"));
        assert!(content_length_is_zero(" 000 "));
        assert!(!content_length_is_zero(""));
        assert!(!content_length_is_zero("0x0"));
        assert!(!content_length_is_zero("+0"));
        assert!(!content_length_is_zero("10"));
    }

    #[test]
    fn known_header_names_are_canonicalized() {
        assert_eq!(canonical_header_name("user-agent"), Some("User-Agent"));
        assert_eq!(canonical_header_name("USER-AGENT"), Some("User-Agent"));
        assert_eq!(canonical_header_name("etag"), Some("ETag"));
        assert_eq!(canonical_header_name("x-request-id"), Some("X-Request-ID"));
        assert_eq!(canonical_header_name("grpc-status"), Some("grpc-status"));
        assert_eq!(canonical_header_name("x-custom-header"), None);
    }

    /// Kestrel's response header order: Content-Type/Date/Server slots, the
    /// known block in bit order (repeated values as separate lines), framing
    /// headers in their slot, then unknown headers in insertion order.
    #[tokio::test]
    async fn response_headers_are_written_in_kestrels_order() {
        let head = response_head(
            200,
            &[
                ("x-unknown", "u1"),
                ("transfer-encoding", "chunked"),
                ("set-cookie", "a=b"),
                ("cache-control", "no-cache"),
                ("content-type", "text/plain"),
                ("set-cookie", "c=d"),
                ("server", "WattToolkit"),
            ],
        );
        let mut reader: &[u8] = b"5\r\nhello\r\n0\r\n\r\n";
        let mut writer = Vec::new();
        stream_response_body(&mut reader, &mut writer, &head, "GET")
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&writer);
        let lines: Vec<&str> = text.lines().take_while(|line| !line.is_empty()).collect();
        let names: Vec<&str> = lines
            .iter()
            .map(|line| line.split(':').next().unwrap_or(""))
            .collect();
        assert_eq!(
            names,
            vec![
                "HTTP/1.1 200 OK",
                "Content-Type",
                "Date",
                "Server",
                "Cache-Control",
                "Set-Cookie",
                "Set-Cookie",
                "Transfer-Encoding",
                "x-unknown",
            ],
            "{text}"
        );
        assert!(
            text.contains("\r\nSet-Cookie: a=b\r\nSet-Cookie: c=d\r\n"),
            "{text}"
        );
        assert!(text.ends_with("0\r\n\r\n"), "{text}");
    }

    /// A syntactically valid but unsupported version is a 505, like Kestrel:
    /// `GetKnownVersion` compares only the eight-byte HTTP/1.1 and HTTP/1.0
    /// tokens, so every other eight-byte spelling is unsupported.
    #[tokio::test]
    async fn an_unsupported_http_version_is_answered_505() {
        for version in ["HTTP/9.9", "HTTP/2.0", "HTTP/1.X", "HXTP/1.1"] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request(&mut server).await });
            client
                .write_all(format!("GET / {version}\r\nHost: example.com\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_reject(&answer, "505 HTTP Version Not Supported");
            assert!(task.await.unwrap().is_none());
        }
    }

    /// Kestrel's parser reads a fixed 8-byte version span: a longer token is a
    /// syntax error (400), not the 505 an 8-byte unsupported version earns.
    #[tokio::test]
    async fn a_version_token_of_another_width_is_a_syntax_error() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.10\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_reject(&answer, "400 Bad Request");
        assert!(task.await.unwrap().is_none());
    }

    /// `MessageBody.For`'s `LengthRequiredHttp10`: a 1.0 POST or PUT without a
    /// length or transfer coding is a 400; a 1.0 GET stays bodyless.
    #[tokio::test]
    async fn an_http10_post_without_framing_is_length_required() {
        for wire in [
            "POST / HTTP/1.0\r\nHost: example.com\r\n\r\n",
            "PUT / HTTP/1.0\r\nHost: example.com\r\n\r\n",
        ] {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request(&mut server).await });
            client.write_all(wire.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            assert_reject(&answer, "400 Bad Request");
            assert!(task.await.unwrap().is_none(), "{wire:?}");
        }
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        assert!(task.await.unwrap().is_some());
    }

    /// `ValidateNonOriginHostHeader` checks the Host grammar on asterisk-form
    /// requests as well.
    #[tokio::test]
    async fn an_asterisk_request_validates_its_host_header() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        client
            .write_all(b"OPTIONS * HTTP/1.1\r\nHost: a b\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_reject(&answer, "400 Bad Request");
        assert!(task.await.unwrap().is_none());
    }

    /// `Transfer-Encoding: chunked` alongside a length is accepted and the
    /// transfer coding wins (a Kestrel probe routes such a request normally).
    #[tokio::test]
    async fn te_wins_over_content_length_like_kestrel() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: CHUNKED\r\nContent-Length: 3\r\n\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let (req, framing, _) = task.await.unwrap().unwrap();
        assert_eq!(framing, BodyFraming::Chunked);
        assert_eq!(req.method, "POST");
    }

    /// An empty Host value is accepted for HTTP/1.1 (`AllowEmptyHosts`); a
    /// missing Host header is not.
    #[tokio::test]
    async fn an_empty_host_value_is_accepted() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request_head(&mut server).await });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: \r\n\r\n")
            .await
            .unwrap();
        let (req, _, _) = task.await.unwrap().unwrap();
        assert_eq!(req.header("Host"), Some(""));
    }

    /// Kestrel's `MaxRequestLineSize` (8 KiB): an over-long request line is answered
    /// 414 and the connection closes, rather than the client being left with a bare
    /// connection error. `KestrelBadHttpRequestException` maps
    /// `RequestLineTooLong` to `StatusCodes.Status414UriTooLong`.
    #[tokio::test]
    async fn an_overlong_request_line_is_answered_414() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        let path = "a".repeat(9000);
        client
            .write_all(format!("GET /{path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_reject(&answer, "414 URI Too Long");
        assert!(task.await.unwrap().is_none());
    }

    /// `MaxRequestHeaderCount` (100) and `MaxRequestHeadersTotalSize` (32 KiB) both
    /// answer 431 (`Status431RequestHeaderFieldsTooLarge`), like Kestrel.
    #[tokio::test]
    async fn a_header_section_over_the_limits_is_answered_431() {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        let mut request = String::from("GET / HTTP/1.1\r\nHost: example.com\r\n");
        for i in 0..101 {
            request.push_str(&format!("X-H{i}: v\r\n"));
        }
        request.push_str("\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_reject(&answer, "431 Request Header Fields Too Large");
        assert!(task.await.unwrap().is_none());

        // Few headers, but more than 32 KiB of them.
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let task = tokio::spawn(async move { read_request(&mut server).await });
        let value = "v".repeat(600);
        let mut request = String::from("GET / HTTP/1.1\r\nHost: example.com\r\n");
        for i in 0..60 {
            request.push_str(&format!("X-Long{i}: {value}\r\n"));
        }
        request.push_str("\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_reject(&answer, "431 Request Header Fields Too Large");
        assert!(task.await.unwrap().is_none());
    }
    /// `Http1Connection.OnReset` grants `MaxRequestHeadersTotalSize + 2` and
    /// `ParseHeaders` consumes the section through its terminating line, so
    /// the boundary sits just above the plain 32 KiB: a CRLF head of 32768
    /// header bytes passes and 32769 is a 431; a bare-LF head fits 32769 and
    /// fails at 32770.
    #[tokio::test]
    async fn the_header_size_boundary_matches_kestrels_budget() {
        async fn accepted(request: String) -> bool {
            let (mut client, mut server) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move { read_request(&mut server).await });
            client.write_all(request.as_bytes()).await.unwrap();
            task.await.unwrap().is_some()
        }
        fn request(terminator: &str, value_len: usize) -> String {
            let mut s = String::from("GET / HTTP/1.1");
            s.push_str(terminator);
            s.push_str("Host: a");
            s.push_str(terminator);
            s.push_str("X-L: ");
            s.push_str(&"v".repeat(value_len));
            s.push_str(terminator);
            s.push_str(terminator);
            s
        }
        // Header bytes: CRLF = 16 + value, bare LF = 14 + value.
        assert!(accepted(request("\r\n", 32752)).await);
        assert!(!accepted(request("\r\n", 32753)).await);
        assert!(accepted(request("\n", 32755)).await);
        assert!(!accepted(request("\n", 32756)).await);
    }

    #[tokio::test]
    async fn a_silent_upstream_is_abandoned_after_the_head_timeout() {
        // An upstream that accepts the connection and then never sends a byte
        // must be abandoned by the timeout, not waited on forever - this is the
        // real-machine PAC hang behind the silent 30 s gap in the log.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            // Keep the accepted socket alive without ever answering.
            std::mem::forget(sock);
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let started = std::time::Instant::now();
        let head = read_response_head(&mut stream, std::time::Duration::from_millis(300)).await;
        assert!(head.is_none(), "a silent upstream must yield no head");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the head read waited {:?}, the timeout did not fire",
            started.elapsed()
        );
    }

    /// A silent upstream inside the activity window is `RequestTimedOut`, not a
    /// malformed head: the two map to different statuses and bodies.
    #[tokio::test]
    async fn a_silent_response_head_is_reported_as_timed_out() {
        let (client, mut server) = tokio::io::duplex(64);
        // Keep the write half open so the reader sees silence, not EOF.
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            drop(client);
        });
        let started = std::time::Instant::now();
        let error = read_response_head_checked(&mut server, std::time::Duration::from_millis(200))
            .await
            .unwrap_err();
        assert_eq!(error, HeadError::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn an_upgrade_request_keeps_the_upgrade_handshake_headers() {
        // WebSocket negotiation is impossible if `Upgrade`/`Connection: Upgrade`
        // are stripped as ordinary hop-by-hop headers (P0-B in report section 7).
        // The token may sit on any Connection line and is re-added as spelled.
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Connection".to_string(), "keep-alive".to_string()),
                ("Connection".to_string(), "upgrade".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                (
                    "Sec-WebSocket-Key".to_string(),
                    "dGhlIHNhbXBsZQ==".to_string(),
                ),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(wire.contains("Upgrade: websocket\r\n"), "{wire}");
        assert!(wire.contains("Connection: upgrade\r\n"), "{wire}");
        assert_eq!(wire.matches("Connection:").count(), 1, "{wire}");
        assert!(!wire.contains("Connection: keep-alive"), "{wire}");
        assert!(
            wire.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\n"),
            "{wire}"
        );
    }

    /// `HttpForwarder` forces the outgoing upgrade request to GET
    /// (`destinationRequest.Method = HttpMethod.Get`), whatever the client
    /// spelled.
    #[test]
    fn an_upgrade_request_is_forwarded_as_get() {
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/socket".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Connection".to_string(), "upgrade".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(wire.starts_with("GET /socket HTTP/1.1\r\n"), "{wire}");
    }

    /// `HttpForwarder` re-adds Connection/Upgrade only for the two protocols it
    /// recognizes (`websocket`, `SPDY/*`); any other upgrade protocol is
    /// forwarded as a plain request with both headers excluded.
    #[test]
    fn an_unknown_upgrade_protocol_is_forwarded_without_its_handshake() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/socket".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Connection".to_string(), "upgrade".to_string()),
                ("Upgrade".to_string(), "h2c".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(!wire.contains("Upgrade:"), "{wire}");
        assert!(!wire.contains("Connection:"), "{wire}");
        let spdy = HttpRequest {
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Connection".to_string(), "upgrade".to_string()),
                ("Upgrade".to_string(), "SPDY/3.1".to_string()),
            ],
            ..req
        };
        let wire = String::from_utf8(write_request(&spdy, "example.com", 443, false)).unwrap();
        assert!(wire.contains("Upgrade: SPDY/3.1\r\n"), "{wire}");
        assert!(wire.contains("Connection: upgrade\r\n"), "{wire}");
    }

    #[test]
    fn a_normal_request_still_drops_hop_by_hop_headers() {
        let req = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Upgrade".to_string(), "h2c".to_string()),
                ("Proxy-Connection".to_string(), "keep-alive".to_string()),
                ("Proxy-Features".to_string(), "x".to_string()),
                ("Alt-Svc".to_string(), "h3=\":443\"".to_string()),
                ("TE".to_string(), "trailers".to_string()),
                ("Trailer".to_string(), "X-Checksum".to_string()),
                ("Connection".to_string(), "keep-alive".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&req, "example.com", 443, false)).unwrap();
        assert!(!wire.contains("Upgrade:"), "{wire}");
        assert!(!wire.contains("Proxy-Connection:"), "{wire}");
        let has = |name: &str| {
            wire.to_lowercase()
                .lines()
                .any(|line| line.starts_with(&format!("{name}:")))
        };
        assert!(!has("te"), "{wire}");
        assert!(has("trailer"), "{wire}");
        assert!(!has("proxy-features"), "{wire}");
        assert!(!has("alt-svc"), "{wire}");
        // .NET writes no Connection header for an HTTP/1.1 request it keeps
        // alive, and YARP's transformer stripped the client's one already.
        assert!(!has("connection"), "{wire}");
    }

    /// A method that must carry a body but has none is forwarded with an explicit
    /// zero length, exactly as `HttpConnection` writes it; a bodyless GET gets no
    /// such header.
    #[test]
    fn a_bodyless_post_carries_a_zero_length() {
        let post = HttpRequest {
            method: "POST".to_string(),
            path: "/submit".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&post, "example.com", 443, false)).unwrap();
        assert!(wire.contains("Content-Length: 0\r\n"), "{wire}");

        let get = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![("Host".to_string(), "example.com".to_string())],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&get, "example.com", 443, false)).unwrap();
        assert!(!wire.to_lowercase().contains("content-length"), "{wire}");
    }

    /// YARP's `AddHeader` creates an empty content object when a bodyless
    /// request carries a content header, so even a GET reaches the origin with
    /// `Content-Length: 0` next to that header.
    #[test]
    fn a_bodyless_request_with_a_content_header_carries_a_zero_length() {
        let get = HttpRequest {
            method: "GET".to_string(),
            path: "/".to_string(),
            headers: vec![
                ("Host".to_string(), "example.com".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body: Vec::new(),
        };
        let wire = String::from_utf8(write_request(&get, "example.com", 443, false)).unwrap();
        assert!(wire.contains("Content-Length: 0\r\n"), "{wire}");
        assert!(
            wire.contains("Content-Type: application/json\r\n"),
            "{wire}"
        );
    }
}

//! A small HTTP/1.1 server on the loopback interface: one thread per
//! connection, `Connection: close`, nothing else. The page asks for a handful
//! of JSON documents once a second, which is all this has to do well.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Headers are read into a buffer of at most this many bytes.
const MAX_HEAD: usize = 16 * 1024;
/// The largest body a request may carry; every payload here is a small document.
const MAX_BODY: usize = 64 * 1024;
/// Connections answered at the same time. A browser opens six to one origin.
const MAX_CONNECTIONS: usize = 32;

/// The request line and headers, plus the body when there is one.
pub struct Request {
    pub method: String,
    /// The path without its query string.
    pub path: String,
    pub query: String,
    /// Names are lower-cased; values are kept as they arrived.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
        }
    }

    pub fn text(status: u16, message: &str) -> Self {
        Self::new(
            status,
            "text/plain; charset=utf-8",
            message.as_bytes().to_vec(),
        )
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The request line and headers of `head`, which ends with the empty line.
fn parse_head(head: &str) -> Option<(String, String, String, Vec<(String, String)>)> {
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    Some((method, path.to_string(), query.to_string(), headers))
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let head_len = loop {
        if let Some(end) = find(&raw, b"\r\n\r\n") {
            break end + 4;
        }
        if raw.len() > MAX_HEAD {
            return None;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        raw.extend_from_slice(&chunk[..read]);
    };

    let (method, path, query, headers) = parse_head(std::str::from_utf8(&raw[..head_len]).ok()?)?;
    let length: usize = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0);
    if length > MAX_BODY {
        return None;
    }
    let mut body = raw[head_len..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// The page is only ever served from a loopback address the user typed or the
/// tray handed over, so the strict policy costs nothing here.
const SECURITY_HEADERS: &str = "Cache-Control: no-store\r\n\
     X-Content-Type-Options: nosniff\r\n\
     Referrer-Policy: no-referrer\r\n\
     Cross-Origin-Resource-Policy: same-origin\r\n\
     Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; \
     img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; \
     form-action 'none'\r\n";

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

fn write_response(stream: &mut TcpStream, response: &Response) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",
        response.status,
        reason(response.status),
        response.content_type,
        response.body.len(),
        SECURITY_HEADERS
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

static ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Releases this connection's slot however the thread ends.
struct Active;

impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Answer every connection until the listener fails, one thread each.
pub fn serve<F>(listener: TcpListener, handler: F)
where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        if ACTIVE.fetch_add(1, Ordering::Relaxed) >= MAX_CONNECTIONS {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
            let _ = write_response(&mut stream, &Response::text(503, "Service Unavailable"));
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }
        let handler = handler.clone();
        std::thread::spawn(move || {
            let _active = Active;
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            let response = match read_request(&mut stream) {
                Some(request) => handler(&request),
                None => Response::text(400, "Bad Request"),
            };
            let _ = write_response(&mut stream, &response);
            let _ = stream.shutdown(Shutdown::Both);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_line_and_its_headers_are_split() {
        let head = "POST /api/selection?x=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Wtlite-Token: abc\r\n\r\n";
        let (method, path, query, headers) = parse_head(head).expect("a well-formed head");
        assert_eq!(method, "POST");
        assert_eq!(path, "/api/selection");
        assert_eq!(query, "x=1");
        assert_eq!(
            headers,
            vec![
                ("host".to_string(), "127.0.0.1:8080".to_string()),
                ("x-wtlite-token".to_string(), "abc".to_string()),
            ]
        );

        // A path without a query, and a head that is not a request at all.
        let (method, path, query, _) =
            parse_head("GET / HTTP/1.1\r\n\r\n").expect("no headers is still a request");
        assert_eq!(
            (method.as_str(), path.as_str(), query.as_str()),
            ("GET", "/", "")
        );
        assert!(parse_head("nonsense\r\n\r\n").is_none());
        assert!(parse_head("GET / HTTP/1.1\r\nbroken header\r\n\r\n").is_none());
    }

    #[test]
    fn the_end_of_the_head_is_found() {
        assert_eq!(find(b"GET / HTTP/1.1\r\n\r\n", b"\r\n\r\n"), Some(14));
        assert_eq!(find(b"GET / HTTP/1.1\r\n", b"\r\n\r\n"), None);
    }
}

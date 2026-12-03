//! WinDivert DNS interception — mirrors the original DnsInterceptor.cs
//! (FastGithub-style): intercept UDP/53, rewrite the payload in place to answer
//! with the loopback address, swap IP/UDP addresses, then send the same packet
//! back. The DNS cache is flushed on start/stop so the OS actually re-queries.

use libloading::{Library, Symbol};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

type WinDivertOpenFn = unsafe extern "system" fn(*const i8, u32, i32, u64) -> *mut c_void;
// WinDivert 1.4 ABI (proved by probe): (handle, pPacket, packetLen, pAddr, pLen).
// The address struct comes BEFORE the length out-parameter.
type WinDivertRecvFn = unsafe extern "system" fn(
    *mut c_void, // handle
    *mut u8,     // pPacket (raw packet data)
    u32,         // packetLen (buffer size)
    *mut u8,     // pAddr (WINDIVERT_ADDRESS)
    *mut u32,    // pRecvLen [out]
) -> i32;
type WinDivertSendFn = unsafe extern "system" fn(
    *mut c_void, // handle
    *const u8,   // pPacket
    u32,         // packetLen
    *const u8,   // pAddr
    *mut u32,    // pSendLen [out]
) -> i32;
type WinDivertCloseFn = unsafe extern "system" fn(*mut c_void);
type WinDivertCalcChecksumsFn = unsafe extern "system" fn(*mut u8, u32, *const u8, u64) -> i32;

/// The original uses "udp.DstPort == 53" (no direction): the packet is modified
/// in place and sent back, so both directions are captured.
// Our own DNS lookups bind source port 53453 (see dns::OURS_DNS_SRC_PORT);
// exclude it so the hook never answers our own queries with 127.0.0.1.
const DNS_FILTER: &str = "udp.DstPort == 53 and udp.SrcPort != 53453";
const LAYER_NETWORK: u32 = 0;
/// WINDIVERT_ADDRESS layout: byte 8 = Layer(4b)+Event(4b); byte 9 = flags
/// (Sniffed=0x01, Outbound=0x02, Loopback=0x04, Impostor=0x08, IPv6=0x10, ...).
/// Mirrors WinDivertSharp's WinDivertAddress marshalled struct exactly.
const FLAG_OUTBOUND: u8 = 0x02;
const FLAG_LOOPBACK: u8 = 0x04;
const FLAG_IMPOSTOR: u8 = 0x08;
const FLAG_IPV6: u8 = 0x10;
const ADDR_FLAGS_OFF: usize = 9;

/// `DnsInterceptor.Dispose`: the original starts `sc stop WinDivert1.4` when
/// the interceptor is disposed (shell execute off, no window), which unloads
/// the driver once no handle remains. The process is not waited for and its
/// exit status is ignored, exactly like the original's `using var p`.
pub fn stop_driver() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("sc")
        .args(["stop", "WinDivert1.4"])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache();
}
#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
}

pub struct DnsInterceptRuntime {
    pub domains: Arc<RwLock<Vec<String>>>,
    pub log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    stop: Arc<AtomicBool>,
    /// The open handle and its close function, shared with [`DnsStopHandle`] so
    /// a stop from another thread can unblock a waiting `WinDivertRecv`.
    handle: Arc<Mutex<Option<(isize, WinDivertCloseFn)>>>,
}

/// Cross-thread stop control for the DNS hook.
///
/// The flag alone only stops the loop at its next iteration; the original's
/// cancellation callback also closes the handle, which is what wakes a
/// `WinDivertRecv` that is already blocked. Closing happens at most once: the
/// stop path and the loop's own cleanup both `take()` the cell.
#[derive(Clone)]
pub struct DnsStopHandle {
    stop: Arc<AtomicBool>,
    handle: Arc<Mutex<Option<(isize, WinDivertCloseFn)>>>,
}

impl DnsStopHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let mut handle = self.handle.lock().unwrap();
        if let Some((raw, close)) = handle.take() {
            unsafe { close(raw as *mut c_void) };
        }
    }
}

/// The TCP port rewrite uses the same cross-thread stop control: the original
/// `TcpInterceptor` also closes its handle from the cancellation callback.
pub type TcpStopHandle = DnsStopHandle;

impl DnsInterceptRuntime {
    pub fn new(
        domains: Arc<RwLock<Vec<String>>>,
        log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    ) -> Self {
        Self {
            domains,
            log_tx,
            stop: Arc::new(AtomicBool::new(false)),
            handle: Arc::new(Mutex::new(None)),
        }
    }

    pub fn stop_handle(&self) -> DnsStopHandle {
        DnsStopHandle {
            stop: self.stop.clone(),
            handle: self.handle.clone(),
        }
    }

    fn send_log(&self, msg: String) {
        log::info!(target: "wtlite_core::proxy", "{msg}");
        let _ = self.log_tx.send(msg);
    }

    pub fn run(self: &Arc<Self>) -> bool {
        let lib = match unsafe { Library::new("WinDivert.dll") } {
            Ok(l) => l,
            Err(e) => {
                self.send_log(format!(
                    "[WinDivert] WinDivert.dll not found: {e}. DNS 拦截不可用。"
                ));
                return false;
            }
        };
        let open: Symbol<WinDivertOpenFn> = match unsafe { lib.get(b"WinDivertOpen") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertOpen symbol missing: {e}"));
                return false;
            }
        };
        let recv: Symbol<WinDivertRecvFn> = match unsafe { lib.get(b"WinDivertRecv") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertRecv symbol missing: {e}"));
                return false;
            }
        };
        let send: Symbol<WinDivertSendFn> = match unsafe { lib.get(b"WinDivertSend") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertSend symbol missing: {e}"));
                return false;
            }
        };
        let close: Symbol<WinDivertCloseFn> = match unsafe { lib.get(b"WinDivertClose") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertClose symbol missing: {e}"));
                return false;
            }
        };
        let calc_checksums: Symbol<WinDivertCalcChecksumsFn> =
            match unsafe { lib.get(b"WinDivertHelperCalcChecksums") } {
                Ok(s) => s,
                Err(e) => {
                    self.send_log(format!(
                        "[WinDivert] WinDivertHelperCalcChecksums symbol missing: {e}"
                    ));
                    return false;
                }
            };

        // The original pre-loads the driver with "false" because the first load
        // often throws; doing it here keeps the real open clean.
        unsafe {
            let pre = std::ffi::CString::new("false").unwrap();
            let h = open(pre.as_ptr(), LAYER_NETWORK, 0, 0);
            if !(h.is_null() || (h as isize) == -1) {
                close(h);
            }
        }

        let filter = match std::ffi::CString::new(DNS_FILTER) {
            Ok(f) => f,
            Err(_) => return false,
        };
        let handle = unsafe { open(filter.as_ptr(), LAYER_NETWORK, 0, 0) };
        if handle.is_null() || (handle as isize) == -1 {
            let err = unsafe { GetLastError() };
            self.send_log(format!(
                "[WinDivert] WinDivertOpen 失败 GetLastError={err:#x} (需要管理员权限 / WinDivert 驱动未安装)"
            ));
            return false;
        }
        {
            let mut cell = self.handle.lock().unwrap();
            let close_fn: WinDivertCloseFn = *close;
            *cell = Some((handle as isize, close_fn));
        }
        self.send_log("[WinDivert] DNS 拦截已启动".to_string());
        unsafe { DnsFlushResolverCache() };

        let mut buf = vec![0u8; 65535];
        let mut addr = vec![0u8; 64];
        let mut len: u32 = 0;
        let mut failed = false;

        while !self.stop.load(Ordering::Relaxed) {
            let ok = unsafe {
                recv(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    addr.as_mut_ptr(),
                    &mut len,
                )
            };
            if ok == 0 {
                // A stop closes the handle from another thread; the aborted
                // receive is the normal way out, not an error.
                if self.stop.load(Ordering::Relaxed) {
                    break;
                }
                let err = unsafe { GetLastError() };
                self.send_log(format!(
                    "[WinDivert] WinDivertRecv 失败 GetLastError={err:#x}"
                ));
                failed = true;
                break;
            }
            let n = len as usize;
            if n == 0 || n > buf.len() {
                continue;
            }
            // Modify in place (mirrors ModifyDnsPacket).
            // Pass the whole buffer (not a slice trimmed to the packet length):
            // the DNS response is longer than the query, so it must be able to
            // grow into the spare room.
            let domains_guard = self
                .domains
                .read()
                .unwrap_or_else(|poison| poison.into_inner());
            let intercepted = match modify_dns_packet(&mut buf, &mut len, &mut addr, &domains_guard)
            {
                Some(domain) => {
                    // Mirror the original: recompute all checksums after rewriting.
                    // WinDivertSharp: All = 0 (calculate everything); 0xF would skip all.
                    unsafe {
                        calc_checksums(buf.as_mut_ptr(), len, addr.as_ptr(), 0);
                    }
                    self.send_log(format!(
                        "[DNS] 拦截 {domain} -> 127.0.0.1 | len={} addr[8..16]={:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x}",
                        len,
                        addr[8], addr[9], addr[10], addr[11], addr[12], addr[13], addr[14], addr[15]
                    ));
                    true
                }
                // Not one of ours: reinject unchanged. The original logs the
                // intercepts only; pass-through traffic stays silent.
                None => false,
            };
            let _ = intercepted;
            unsafe {
                let mut sent: u32 = 0;
                let r = send(handle, buf.as_ptr(), len, addr.as_ptr(), &mut sent);
                if r == 0 {
                    let err = unsafe { GetLastError() };
                    self.send_log(format!(
                        "[WinDivert] WinDivertSend 失败 GetLastError={err:#x}"
                    ));
                }
            }
        }
        let pending = self.handle.lock().unwrap().take();
        if let Some((raw, close_fn)) = pending {
            unsafe { close_fn(raw as *mut c_void) };
        }
        unsafe { DnsFlushResolverCache() };
        self.send_log("[WinDivert] DNS 拦截已停止".to_string());
        !failed
    }
}

/// A loopback port rewrite - the original's `TcpInterceptor`
/// (`PacketIntercept/TcpInterceptor.cs`, registered for 22/9418/80/443 in
/// `ServiceCollectionExtensions.AddPacketIntercept`, of which this program only
/// serves the last two because the SSH and git listeners are commented out in
/// `KestrelServerOptionsExtensions`).
///
/// Both the hosts file and the DNS interceptor tell clients that an accelerated
/// name is `127.0.0.1`, and clients then dial the *standard* port. The original
/// does not insist on that port: Kestrel binds the first free TCP port from it
/// upwards (`GetAvailableTcpPort(443)`), and this hook moves the destination port
/// of every outgoing loopback segment to the port that was actually bound and the
/// source port of the answer back, so neither end of the connection notices. It
/// is the difference between "443 is taken, so hosts acceleration does not work"
/// and the original keeping working on exactly that machine.
pub struct TcpRedirectRuntime {
    /// The port clients dial: 443 or 80.
    pub standard_port: u16,
    /// The port the listener actually got.
    pub bound_port: u16,
    pub log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    stop: Arc<AtomicBool>,
    /// Same purpose as the DNS hook's cell: a stop from another thread closes
    /// the handle and thereby wakes a blocked `WinDivertRecv`.
    handle: Arc<Mutex<Option<(isize, WinDivertCloseFn)>>>,
}

impl TcpRedirectRuntime {
    pub fn new(
        standard_port: u16,
        bound_port: u16,
        log_tx: tokio::sync::mpsc::UnboundedSender<String>,
    ) -> Self {
        Self {
            standard_port,
            bound_port,
            log_tx,
            stop: Arc::new(AtomicBool::new(false)),
            handle: Arc::new(Mutex::new(None)),
        }
    }

    pub fn stop_handle(&self) -> TcpStopHandle {
        TcpStopHandle {
            stop: self.stop.clone(),
            handle: self.handle.clone(),
        }
    }

    fn send_log(&self, msg: String) {
        log::info!(target: "wtlite_core::proxy", "{msg}");
        let _ = self.log_tx.send(msg);
    }

    /// `TcpInterceptor.InterceptAsync`. The two loops in this file (DNS here, TCP
    /// below) are deliberately parallel rather than shared: the DNS hook is the
    /// load-bearing one and its body is not touched by this feature.
    ///
    /// Returns as soon as the standard port was bound after all - the original's
    /// `if (oldServerPort == newServerPort) return;`.
    pub fn run(self: &Arc<Self>) -> bool {
        if self.standard_port == self.bound_port {
            return true;
        }
        let lib = match unsafe { Library::new("WinDivert.dll") } {
            Ok(l) => l,
            Err(e) => {
                self.send_log(format!(
                    "[WinDivert] WinDivert.dll 不可用，回环端口改写放弃（{e}）"
                ));
                return false;
            }
        };
        let open: Symbol<WinDivertOpenFn> = match unsafe { lib.get(b"WinDivertOpen") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertOpen 符号缺失: {e}"));
                return false;
            }
        };
        let recv: Symbol<WinDivertRecvFn> = match unsafe { lib.get(b"WinDivertRecv") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertRecv 符号缺失: {e}"));
                return false;
            }
        };
        let send: Symbol<WinDivertSendFn> = match unsafe { lib.get(b"WinDivertSend") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertSend 符号缺失: {e}"));
                return false;
            }
        };
        let close: Symbol<WinDivertCloseFn> = match unsafe { lib.get(b"WinDivertClose") } {
            Ok(s) => s,
            Err(e) => {
                self.send_log(format!("[WinDivert] WinDivertClose 符号缺失: {e}"));
                return false;
            }
        };
        let calc_checksums: Symbol<WinDivertCalcChecksumsFn> =
            match unsafe { lib.get(b"WinDivertHelperCalcChecksums") } {
                Ok(s) => s,
                Err(e) => {
                    self.send_log(format!(
                        "[WinDivert] WinDivertHelperCalcChecksums 符号缺失: {e}"
                    ));
                    return false;
                }
            };

        // The original's filter, character for character, with the two directions
        // in one hook: the outbound segment carries the standard destination port
        // and the answer carries the bound source port.
        let filter_text = format!(
            "loopback and (tcp.DstPort == {} or tcp.SrcPort == {})",
            self.standard_port, self.bound_port
        );
        let filter = match std::ffi::CString::new(filter_text) {
            Ok(f) => f,
            Err(_) => return false,
        };
        let handle = unsafe { open(filter.as_ptr(), LAYER_NETWORK, 0, 0) };
        if handle.is_null() || (handle as isize) == -1 {
            let err = unsafe { GetLastError() };
            self.send_log(format!(
                "[WinDivert] WinDivertOpen 失败 GetLastError={err:#x}（回环端口改写不可用：需要管理员权限或 WinDivert 驱动）"
            ));
            return false;
        }
        {
            let mut cell = self.handle.lock().unwrap();
            let close_fn: WinDivertCloseFn = *close;
            *cell = Some((handle as isize, close_fn));
        }
        // The original logs one line per address family at start-up and nothing per
        // packet - a per-packet log would drown the panel.
        self.send_log(format!(
            "[WinDivert] 127.0.0.1:{} <=> 127.0.0.1:{}",
            self.standard_port, self.bound_port
        ));
        self.send_log(format!(
            "[WinDivert] [::1]:{} <=> [::1]:{}",
            self.standard_port, self.bound_port
        ));

        let mut buf = vec![0u8; 65535];
        let mut addr = vec![0u8; 64];
        let mut len: u32 = 0;
        let mut failed = false;
        while !self.stop.load(Ordering::Relaxed) {
            let ok = unsafe {
                recv(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    addr.as_mut_ptr(),
                    &mut len,
                )
            };
            if ok == 0 {
                if self.stop.load(Ordering::Relaxed) {
                    break;
                }
                let err = unsafe { GetLastError() };
                self.send_log(format!(
                    "[WinDivert] WinDivertRecv 失败 GetLastError={err:#x}"
                ));
                failed = true;
                break;
            }
            if len == 0 || (len as usize) > buf.len() {
                continue;
            }
            if modify_tcp_ports(
                &mut buf,
                len,
                &mut addr,
                self.standard_port,
                self.bound_port,
            ) {
                // `WinDivertHelperCalcChecksums(..., ChecksumHelperParam.All)`.
                unsafe { calc_checksums(buf.as_mut_ptr(), len, addr.as_ptr(), 0) };
            }
            // The hook holds the packet until it is reinjected, modified or not.
            unsafe {
                let mut sent: u32 = 0;
                if send(handle, buf.as_ptr(), len, addr.as_ptr(), &mut sent) == 0 {
                    let err = GetLastError();
                    self.send_log(format!(
                        "[WinDivert] WinDivertSend 失败 GetLastError={err:#x}"
                    ));
                }
            }
        }
        let pending = self.handle.lock().unwrap().take();
        if let Some((raw, close_fn)) = pending {
            unsafe { close_fn(raw as *mut c_void) };
        }
        self.send_log(format!(
            "[WinDivert] 回环端口改写已停止（{} => {}）",
            self.standard_port, self.bound_port
        ));
        !failed
    }
}

/// The original's `ModifyTcpPacket`.
///
/// Only a segment whose **source** is the loopback address is touched
/// (`SrcAddr.Equals(IPAddress.Loopback) == false -> return`), which is what keeps
/// the hook from rewriting traffic that merely passes through this machine. The
/// filter guarantees one of the two ports matches, so the port that is not the
/// destination is answered as the source - the same unconditional `else` the
/// original writes.
fn modify_tcp_ports(packet: &mut [u8], len: u32, addr: &mut [u8], old: u16, new: u16) -> bool {
    let n = len as usize;
    if n < 4 || old == new {
        return false;
    }
    let version = packet[0] >> 4;
    let Some(tcp) = transport_offset(packet, n, 6) else {
        return false;
    };
    // `WinDivertHelperParsePacket`: the fixed TCP header must be complete and
    // its data offset must cover at least that header and fit the packet. A
    // packet failing this is not modified, like the original's parse failure.
    if n < tcp + 20 {
        return false;
    }
    let data_offset = usize::from(packet[tcp + 12] >> 4) * 4;
    if data_offset < 20 || n < tcp + data_offset {
        return false;
    }
    if version == 4 {
        if packet[12..16] != [127, 0, 0, 1] {
            return false;
        }
    } else {
        let src = &packet[8..24];
        if src[..15].iter().any(|&b| b != 0) || src[15] != 1 {
            return false;
        }
    }
    let dst = u16::from_be_bytes([packet[tcp + 2], packet[tcp + 3]]);
    if dst == old {
        packet[tcp + 2..tcp + 4].copy_from_slice(&new.to_be_bytes());
    } else {
        packet[tcp..tcp + 2].copy_from_slice(&old.to_be_bytes());
    }
    // `winDivertAddress.Impostor = true`: the packet was changed by us, so the
    // checksum helper must rebuild them.
    if addr.len() > ADDR_FLAGS_OFF {
        addr[ADDR_FLAGS_OFF] |= FLAG_IMPOSTOR;
    }
    true
}

/// Test-only entry point so the rewrite can be checked without a driver.
pub fn windivert_modify_tcp_ports(
    packet: &mut [u8],
    len: u32,
    addr: &mut [u8],
    old: u16,
    new: u16,
) -> bool {
    modify_tcp_ports(packet, len, addr, old, new)
}

/// Rewrite a DNS query packet in place so it becomes a response pointing at the
/// loopback address. Returns the intercepted domain when rewritten.
/// Test-only entry point so the rewrite logic can be checked without a driver.
pub fn windivert_modify_dns_packet(
    packet: &mut [u8],
    len: &mut u32,
    addr: &mut [u8],
    domains: &[String],
) -> Option<String> {
    modify_dns_packet(packet, len, addr, domains)
}

/// The transport-header offset `WinDivertHelperParsePacket` would find for
/// `want` (6 = TCP, 17 = UDP), or `None` when the packet does not parse:
/// IPv4 through the IHL, IPv6 by walking the extension chain exactly like
/// `WinDivertSkipExtHeaders` (hop-by-hop/routing/destination `(b+1)*8`,
/// fragment 8, authentication `(b+2)*4`). The IP length field must equal the
/// captured size; the original answers or rewrites nothing when the parse
/// fails (`DnsInterceptor`/`TcpInterceptor` throw and the packet is reinjected).
fn transport_offset(packet: &[u8], n: usize, want: u8) -> Option<usize> {
    match packet.first()? >> 4 {
        4 => {
            if n < 20 || packet[9] != want {
                return None;
            }
            if usize::from(u16::from_be_bytes([packet[2], packet[3]])) != n {
                return None;
            }
            let ihl = (usize::from(packet[0] & 0x0f)) * 4;
            if ihl < 20 || n < ihl {
                return None;
            }
            Some(ihl)
        }
        6 => {
            if n < 40 {
                return None;
            }
            if usize::from(u16::from_be_bytes([packet[4], packet[5]])) != n - 40 {
                return None;
            }
            let mut next = packet[6];
            let mut off = 40usize;
            loop {
                if next == want {
                    return Some(off);
                }
                match next {
                    0 | 43 | 60 => {
                        if off + 8 > n {
                            return None;
                        }
                        let len = (usize::from(packet[off + 1]) + 1) * 8;
                        if off + len > n {
                            return None;
                        }
                        next = packet[off];
                        off += len;
                    }
                    44 => {
                        if off + 8 > n {
                            return None;
                        }
                        next = packet[off];
                        off += 8;
                    }
                    51 => {
                        if off + 8 > n {
                            return None;
                        }
                        let len = (usize::from(packet[off + 1]) + 2) * 4;
                        if off + len > n {
                            return None;
                        }
                        next = packet[off];
                        off += len;
                    }
                    _ => return None,
                }
            }
        }
        _ => None,
    }
}

fn modify_dns_packet(
    packet: &mut [u8],
    len: &mut u32,
    addr: &mut [u8],
    domains: &[String],
) -> Option<String> {
    let n = *len as usize;
    if n < 1 {
        return None;
    }
    // The original DnsInterceptor handles both IPv4 and IPv6 (`IPv4Header` /
    // `IPv6Header` branches) through `WinDivertHelperParsePacket`.
    let version = packet[0] >> 4;
    let Some(udp) = transport_offset(packet, n, 17) else {
        return None;
    };
    if n < udp + 8 + 12 {
        return None;
    }
    // Like `WinDivertHelperParsePacket`, the UDP length field must cover
    // exactly the bytes that follow the extension chain.
    if usize::from(u16::from_be_bytes([packet[udp + 4], packet[udp + 5]])) != n - udp {
        return None;
    }
    let dns = udp + 8;
    // Only answer standard queries (`Request.OperationCode == OperationCode.Query`
    // and `Questions.Count > 0` in the original DnsInterceptor).
    if packet[dns + 2] & 0x80 != 0 || packet[dns + 2] & 0x78 != 0 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([packet[dns + 4], packet[dns + 5]]));
    if qdcount == 0 {
        return None;
    }
    // `Response.FromRequest` echoes every question verbatim; only the first one
    // decides the match and names the single answer record.
    let name_start = dns + 12;
    let mut labels: Vec<String> = Vec::new();
    let mut first_name_end = 0usize;
    let mut qtype = 0u16;
    let mut i = name_start;
    let mut questions_end = 0usize;
    for q in 0..qdcount {
        let mut name_end = None;
        while i < n {
            let l = packet[i] as usize;
            if l == 0 {
                i += 1;
                name_end = Some(i);
                break;
            }
            i += 1;
            if i + l > n {
                return None;
            }
            if q == 0 {
                labels.push(String::from_utf8_lossy(&packet[i..i + l]).to_string());
            }
            i += l;
        }
        let Some(end) = name_end else {
            return None;
        };
        if i + 4 > n {
            return None;
        }
        if q == 0 {
            first_name_end = end;
            qtype = u16::from_be_bytes([packet[i], packet[i + 1]]);
            if qtype != 1 && qtype != 28 {
                return None;
            }
        }
        i += 4;
        questions_end = i;
    }
    if labels.is_empty() {
        return None;
    }
    let domain = labels.join(".");
    // `DnsInterceptor.cs` L112 asks the manifest - `reverseProxyConfig.IsMatch(
    // question.Name)` - so this is the same `DomainPattern` match as everywhere
    // else: a `*.github.com` entry answers `codeload.github.com` from loopback and
    // leaves `notgithub.com` to the real resolver.
    let matched = domains
        .iter()
        .any(|blob| crate::fwd::pattern_matches(blob, &domain));
    if !matched {
        return None;
    }

    // Build the response payload: header + question + one answer record. A gets
    // 127.0.0.1, AAAA gets ::1, exactly like the original DnsInterceptor.
    //
    // `DNS.Protocol`'s `Response()` sets only the QR bit and `FromRequest`
    // copies the id and questions - RD, RA, AA, AD and the opcode all stay
    // clear in the synthesized answer. The library also has no name
    // compression: the record name is the parsed question name re-encoded
    // label by label. The wire name here is already uncompressed, so its bytes
    // are the same sequence.
    let mut resp = Vec::new();
    resp.extend_from_slice(&packet[dns..dns + 2]); // transaction id
    resp.extend_from_slice(&[0x80, 0x00]);
    resp.extend_from_slice(&(qdcount as u16).to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x01]); // ancount = 1
    resp.extend_from_slice(&[0x00, 0x00]); // nscount
    resp.extend_from_slice(&[0x00, 0x00]); // arcount
    resp.extend_from_slice(&packet[name_start..questions_end]); // questions
    resp.extend_from_slice(&packet[name_start..first_name_end]); // answer name
    resp.extend_from_slice(&qtype.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x01]); // class IN
    resp.extend_from_slice(&300u32.to_be_bytes()); // ttl 5 min (original)
    if qtype == 1 {
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[127, 0, 0, 1]);
    } else {
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&[0u8; 15]);
        resp.push(1); // ::1
    }

    if dns + resp.len() > packet.len() {
        return None;
    }
    packet[dns..dns + resp.len()].copy_from_slice(&resp);
    let new_len = dns + resp.len();
    *len = new_len as u32;

    match version {
        4 => {
            let ihl = udp;
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&packet[12..16]);
            dst.copy_from_slice(&packet[16..20]);
            packet[12..16].copy_from_slice(&dst);
            packet[16..20].copy_from_slice(&src);
            packet[2..4].copy_from_slice(&(new_len as u16).to_be_bytes());
            packet[10..12].copy_from_slice(&[0, 0]);
            let csum = ip_checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&csum.to_be_bytes());
        }
        6 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            dst.copy_from_slice(&packet[24..40]);
            packet[8..24].copy_from_slice(&dst);
            packet[24..40].copy_from_slice(&src);
            // IPv6 payload length excludes the fixed 40-byte header but covers
            // the extension chain, the UDP header and the DNS payload; IPv6 has
            // no header checksum, and the UDP checksum is recomputed by
            // WinDivertHelperCalcChecksums after this function returns.
            let payload_len = udp - 40 + 8 + resp.len();
            packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        }
        _ => unreachable!(),
    }

    // Swap UDP ports and fix the length.
    let sp = [packet[udp], packet[udp + 1]];
    packet[udp] = packet[udp + 2];
    packet[udp + 1] = packet[udp + 3];
    packet[udp + 2] = sp[0];
    packet[udp + 3] = sp[1];
    packet[udp + 4..udp + 6].copy_from_slice(&(resp.len() as u16 + 8).to_be_bytes());
    packet[udp + 6..udp + 8].copy_from_slice(&[0, 0]);

    // Mark as impostor and set the direction like the original
    // (WinDivertSharp: winDivertAddress.Impostor = true;
    //  Direction = Loopback ? Outbound : Inbound).
    if addr.len() > ADDR_FLAGS_OFF {
        let flags = addr[ADDR_FLAGS_OFF];
        let mut new_flags = flags | FLAG_IMPOSTOR;
        if flags & FLAG_LOOPBACK != 0 {
            new_flags |= FLAG_OUTBOUND;
        } else {
            new_flags &= !FLAG_OUTBOUND;
        }
        if version == 6 {
            new_flags |= FLAG_IPV6;
        } else {
            new_flags &= !FLAG_IPV6;
        }
        addr[ADDR_FLAGS_OFF] = new_flags;
    }
    Some(domain)
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 + UDP DNS query for `name` of type `qtype`, laid out like a captured
    /// packet. The returned length is the packet length; the buffer has spare room
    /// behind it, exactly like the receive buffer the hook rewrites in place.
    fn dns_query(name: &str, qtype: u16) -> (Vec<u8>, u32, Vec<u8>) {
        let mut question = Vec::new();
        for label in name.split('.') {
            question.push(label.len() as u8);
            question.extend_from_slice(label.as_bytes());
        }
        question.push(0);
        question.extend_from_slice(&qtype.to_be_bytes());
        question.extend_from_slice(&1u16.to_be_bytes()); // class IN

        let udp_len = 8 + 12 + question.len();
        let total = 20 + udp_len;
        let mut packet = vec![0u8; total + 512];
        packet[0] = 0x45; // IPv4, 5-word header
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64; // ttl
        packet[9] = 17; // UDP
        packet[12..16].copy_from_slice(&[192, 168, 0, 2]); // source address
        packet[16..20].copy_from_slice(&[8, 8, 8, 8]); // destination address
        let udp = 20;
        packet[udp..udp + 2].copy_from_slice(&51000u16.to_be_bytes()); // source port
        packet[udp + 2..udp + 4].copy_from_slice(&53u16.to_be_bytes()); // destination
        packet[udp + 4..udp + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let dns = udp + 8;
        packet[dns..dns + 2].copy_from_slice(&0x1234u16.to_be_bytes()); // transaction id
        packet[dns + 2..dns + 4].copy_from_slice(&[0x01, 0x00]); // standard query, RD
        packet[dns + 4..dns + 6].copy_from_slice(&1u16.to_be_bytes()); // qdcount
        packet[dns + 12..dns + 12 + question.len()].copy_from_slice(&question);
        (packet, total as u32, vec![0u8; 64])
    }

    fn dns_query_v6(domain: &str, qtype: u16) -> (Vec<u8>, u32, Vec<u8>) {
        let mut question = Vec::new();
        for label in domain.split('.') {
            question.push(label.len() as u8);
            question.extend_from_slice(label.as_bytes());
        }
        question.push(0);
        question.extend_from_slice(&qtype.to_be_bytes());
        question.extend_from_slice(&1u16.to_be_bytes()); // class IN
        let udp_len = 12 + question.len();
        let total = 40 + 8 + udp_len;
        let mut packet = vec![0u8; total + 512];
        packet[0] = 0x60; // IPv6
        packet[4..6].copy_from_slice(&((udp_len + 8) as u16).to_be_bytes());
        packet[6] = 17; // UDP
        packet[7] = 64; // hop limit
                        // Source 2001:db8::2, destination 2001:db8::53.
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[24..40].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
        ]);
        let udp = 40;
        packet[udp..udp + 2].copy_from_slice(&51000u16.to_be_bytes());
        packet[udp + 2..udp + 4].copy_from_slice(&53u16.to_be_bytes());
        packet[udp + 4..udp + 6].copy_from_slice(&((udp_len + 8) as u16).to_be_bytes());
        let dns = udp + 8;
        packet[dns..dns + 2].copy_from_slice(&0x1234u16.to_be_bytes());
        packet[dns + 2..dns + 4].copy_from_slice(&[0x01, 0x00]);
        packet[dns + 4..dns + 6].copy_from_slice(&1u16.to_be_bytes());
        packet[dns + 12..dns + 12 + question.len()].copy_from_slice(&question);
        (packet, total as u32, vec![0u8; 64])
    }

    fn intercept_set() -> Vec<String> {
        vec!["*.steamcommunity.com".to_string()]
    }

    #[test]
    fn an_a_query_is_answered_with_the_loopback_address() {
        let domains = intercept_set();
        let (mut packet, mut len, mut addr) = dns_query("store.steamcommunity.com", 1);
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains).as_deref(),
            Some("store.steamcommunity.com")
        );
        let payload = &packet[28..len as usize];
        assert_eq!(&payload[2..4], &[0x80, 0x00]); // QR only, like DNS.Protocol
        assert_eq!(&payload[6..8], &[0x00, 0x01]); // ancount = 1

        // The answer name is the question name re-encoded, not a 0xC00C pointer.
        let qname_end = 12 + payload[12..].iter().position(|&b| b == 0).unwrap();
        let qname = &payload[12..=qname_end];
        let answer_name = qname_end + 5; // question name + qtype/qclass
        assert_eq!(&payload[answer_name..answer_name + qname.len()], qname);
        assert_eq!(&payload[payload.len() - 4..], &[127, 0, 0, 1]); // the A record
    }

    #[test]
    fn an_aaaa_query_is_answered_with_ipv6_loopback() {
        let domains = intercept_set();
        let (mut packet, query_len, mut addr) = dns_query("store.steamcommunity.com", 28);
        let mut len = query_len;
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains).as_deref(),
            Some("store.steamcommunity.com")
        );
        let payload = &packet[28..len as usize];
        assert_eq!(&payload[2..4], &[0x80, 0x00]); // QR only, like DNS.Protocol
        assert_eq!(&payload[6..8], &[0x00, 0x01]); // ancount = 1
        assert_eq!(
            &payload[payload.len() - 16..],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ); // ::1
        assert!(len > query_len);
    }

    #[test]
    fn every_question_is_echoed_and_the_first_names_the_answer() {
        let domains = intercept_set();
        let (mut packet, total, mut addr) = dns_query("store.steamcommunity.com", 1);
        // Append a second question (example.test A IN) and fix up the lengths.
        let dns = 20 + 8;
        let q1_end = {
            let mut i = dns + 12;
            while packet[i] != 0 {
                i += 1 + packet[i] as usize;
            }
            i + 1 + 4 // question name + qtype/qclass
        };
        let second: &[u8] = b"\x07example\x04test\x00\x00\x01\x00\x01";
        packet[q1_end..q1_end + second.len()].copy_from_slice(second);
        packet[dns + 4..dns + 6].copy_from_slice(&2u16.to_be_bytes());
        let new_total = total + second.len() as u32;
        packet[2..4].copy_from_slice(&(new_total as u16).to_be_bytes());
        let udp = 20;
        packet[udp + 4..udp + 6].copy_from_slice(&((new_total - 20) as u16).to_be_bytes());
        let mut len = new_total;
        let questions = packet[dns + 12..q1_end + second.len()].to_vec();
        let first_name = packet[dns + 12..q1_end - 4].to_vec();
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains).as_deref(),
            Some("store.steamcommunity.com")
        );
        let payload = &packet[28..len as usize];
        assert_eq!(&payload[4..6], &[0x00, 0x02]); // every question echoed
        assert_eq!(&payload[12..12 + questions.len()], &questions[..]);
        let answer_name = 12 + questions.len();
        assert_eq!(
            &payload[answer_name..answer_name + first_name.len()],
            &first_name[..]
        );
        assert_eq!(&payload[payload.len() - 4..], &[127, 0, 0, 1]);
    }

    #[test]
    fn an_ipv6_a_query_is_rewritten_in_place_and_answered() {
        let domains = intercept_set();
        let (mut packet, query_len, mut addr) = dns_query_v6("store.steamcommunity.com", 1);
        let mut len = query_len;
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains).as_deref(),
            Some("store.steamcommunity.com")
        );
        assert_eq!(packet[0] >> 4, 6);
        assert_eq!(
            &packet[8..24],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53]
        ); // former destination is now source
        assert_eq!(
            &packet[24..40],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        let payload = &packet[48..len as usize];
        assert_eq!(&payload[6..8], &[0x00, 0x01]);
        assert_eq!(&payload[payload.len() - 4..], &[127, 0, 0, 1]);
        assert_ne!(addr[9] & FLAG_IPV6, 0);
    }

    #[test]
    fn an_ipv6_query_behind_a_hop_by_hop_header_is_answered() {
        let domains = intercept_set();
        let (mut packet, total, mut addr) = dns_query_v6("store.steamcommunity.com", 1);
        // Insert an 8-byte hop-by-hop header between the IPv6 header and UDP,
        // the way WinDivertHelperParsePacket expects packets to be located.
        packet.copy_within(40..total as usize, 48);
        packet[40] = 17; // next header: UDP
        packet[41] = 0; // header length: 8 bytes
        packet[6] = 0; // IPv6 next header: hop-by-hop options
        let total = total + 8;
        packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        let mut len = total;
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains).as_deref(),
            Some("store.steamcommunity.com")
        );
        let payload = &packet[56..len as usize];
        assert_eq!(&payload[2..4], &[0x80, 0x00]);
        assert_eq!(&payload[6..8], &[0x00, 0x01]);
        assert_eq!(&payload[payload.len() - 4..], &[127, 0, 0, 1]);
        // The payload length covers the extension header, UDP and the answer.
        assert_eq!(
            u16::from_be_bytes([packet[4], packet[5]]) as usize,
            8 + 8 + (len as usize - 56)
        );
    }

    #[test]
    fn a_non_query_opcode_is_left_alone() {
        let domains = intercept_set();
        let (mut packet, mut len, mut addr) = dns_query("store.steamcommunity.com", 1);
        packet[20 + 8 + 2] |= 0x08; // Opcode = IQUERY (bits 3..6)
        let before = packet.clone();
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains),
            None
        );
        assert_eq!(packet, before);
    }

    #[test]
    fn a_truncated_ipv6_packet_does_not_panic() {
        let domains = intercept_set();
        let (mut packet, _, mut addr) = dns_query_v6("store.steamcommunity.com", 1);
        packet.truncate(50); // shorter than IPv6 + UDP + DNS headers
        let mut len = packet.len() as u32;
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains),
            None
        );
    }

    #[test]
    fn a_query_outside_the_intercept_set_is_left_alone() {
        let domains = intercept_set();
        let (mut packet, mut len, mut addr) = dns_query("example.test", 1);
        let before = packet.clone();
        let before_len = len;
        assert_eq!(
            windivert_modify_dns_packet(&mut packet, &mut len, &mut addr, &domains),
            None
        );
        assert_eq!(packet, before);
        assert_eq!(len, before_len);
    }
    /// A loopback TCP segment with `src`/`dst` ports, IPv4 or IPv6.
    fn tcp_segment(v6: bool, src_port: u16, dst_port: u16, src_addr: [u8; 16]) -> Vec<u8> {
        let mut packet = vec![0u8; 128];
        let tcp = if v6 {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&20u16.to_be_bytes()); // IPv6 payload
            packet[6] = 6; // next header: TCP
            packet[8..24].copy_from_slice(&src_addr);
            packet[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            40
        } else {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&60u16.to_be_bytes()); // IP total length
            packet[9] = 6; // protocol: TCP
            packet[12..16].copy_from_slice(&src_addr[..4]);
            packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
            20
        };
        packet[tcp..tcp + 2].copy_from_slice(&src_port.to_be_bytes());
        packet[tcp + 2..tcp + 4].copy_from_slice(&dst_port.to_be_bytes());
        packet[tcp + 12] = 0x50; // data offset: 5 words
        packet
    }

    /// `TcpInterceptor.ModifyTcpPacket`: the outbound segment moves to the bound
    /// port, the answer comes back with the standard port as its source, and
    /// nothing else is touched.
    #[test]
    fn a_loopback_segment_moves_to_the_bound_port_and_back() {
        let loopback4 = [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loopback6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        let mut packet = tcp_segment(false, 51234, 443, loopback4);
        let mut addr = vec![0u8; 64];
        assert!(windivert_modify_tcp_ports(
            &mut packet,
            60,
            &mut addr,
            443,
            444
        ));
        assert_eq!(&packet[22..24], &444u16.to_be_bytes(), "dst port moved");
        assert_eq!(&packet[20..22], &51234u16.to_be_bytes());
        assert_eq!(addr[9] & FLAG_IMPOSTOR, FLAG_IMPOSTOR);

        // The reply: the listener answers from the port it holds, and the client
        // must see the standard port as the source.
        let mut reply = tcp_segment(false, 444, 51234, loopback4);
        let mut addr = vec![0u8; 64];
        assert!(windivert_modify_tcp_ports(
            &mut reply, 60, &mut addr, 443, 444
        ));
        assert_eq!(&reply[20..22], &443u16.to_be_bytes(), "src port restored");

        // IPv6 loopback (:1 address, 40-byte header).
        let mut six = tcp_segment(true, 51234, 443, loopback6);
        let mut addr = vec![0u8; 64];
        assert!(windivert_modify_tcp_ports(
            &mut six, 60, &mut addr, 443, 444
        ));
        assert_eq!(&six[42..44], &444u16.to_be_bytes());

        // A v6 source that is not ::1 is somebody else's traffic.
        let mut foreign6 = tcp_segment(
            true,
            51234,
            443,
            [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1],
        );
        let mut addr = vec![0u8; 64];
        let before = foreign6.clone();
        assert!(!windivert_modify_tcp_ports(
            &mut foreign6,
            60,
            &mut addr,
            443,
            444
        ));
        assert_eq!(foreign6, before);
    }

    #[test]
    fn an_ipv6_segment_behind_a_hop_by_hop_header_is_rewritten() {
        let loopback6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut packet = tcp_segment(true, 51234, 443, loopback6);
        // The segment is 60 bytes (payload 20); insert an 8-byte hop-by-hop
        // header before the TCP header the way WinDivert would locate it.
        packet.copy_within(40..60, 48);
        packet[40] = 6; // next header: TCP
        packet[41] = 0; // header length: 8 bytes
        packet[6] = 0; // IPv6 next header: hop-by-hop options
        packet[4..6].copy_from_slice(&28u16.to_be_bytes());
        let mut addr = vec![0u8; 64];
        assert!(windivert_modify_tcp_ports(
            &mut packet,
            68,
            &mut addr,
            443,
            444
        ));
        assert_eq!(&packet[50..52], &444u16.to_be_bytes(), "dst port moved");
        assert_eq!(addr[9] & FLAG_IMPOSTOR, FLAG_IMPOSTOR);
    }

    /// Segments the hook must leave alone: another source address, another
    /// protocol, and the case where the standard port was bound after all.
    #[test]
    fn only_loopback_tcp_on_the_watched_ports_is_rewritten() {
        let lan = [192, 168, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut packet = tcp_segment(false, 51234, 443, lan);
        let mut addr = vec![0u8; 64];
        let before = packet.clone();
        assert!(!windivert_modify_tcp_ports(
            &mut packet,
            60,
            &mut addr,
            443,
            444
        ));
        assert_eq!(packet, before, "a non-loopback source is not ours to move");

        let mut udp = tcp_segment(
            false,
            51234,
            443,
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        udp[9] = 17; // UDP
        let mut addr = vec![0u8; 64];
        assert!(!windivert_modify_tcp_ports(
            &mut udp, 60, &mut addr, 443, 444
        ));

        // old == new: `InterceptAsync` returns before this point, and a rewrite
        // here would be a no-op anyway.
        let mut same = tcp_segment(
            false,
            51234,
            443,
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let mut addr = vec![0u8; 64];
        assert!(!windivert_modify_tcp_ports(
            &mut same, 60, &mut addr, 443, 443
        ));

        // `WinDivertHelperParsePacket` requires the IP length field to equal the
        // captured size: a capture cut short of what the header declares is
        // refused, and so is one cut below a complete TCP header.
        let mut short = tcp_segment(
            false,
            51234,
            443,
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        short.truncate(30);
        let mut addr = vec![0u8; 64];
        assert!(!windivert_modify_tcp_ports(
            &mut short, 22, &mut addr, 443, 444
        ));
        assert!(!windivert_modify_tcp_ports(
            &mut short, 30, &mut addr, 443, 444
        ));
        short[2..4].copy_from_slice(&30u16.to_be_bytes());
        assert!(!windivert_modify_tcp_ports(
            &mut short, 30, &mut addr, 443, 444
        ));
        assert_eq!(&short[22..24], &443u16.to_be_bytes());
    }

    /// The TCP rewrite's stop handle shares the runtime's flag: the manager's
    /// stop must reach the loop (and the handle cell) rather than a copy.
    #[test]
    fn the_tcp_stop_handle_shares_the_runtime_flag() {
        let (log_tx, _log_rx) = tokio::sync::mpsc::unbounded_channel();
        let runtime = TcpRedirectRuntime::new(80, 81, log_tx);
        let control = runtime.stop_handle();
        control.stop();
        assert!(runtime.stop.load(Ordering::Relaxed));
        assert!(runtime.handle.lock().unwrap().is_none());
    }

    /// The cross-thread stop sets the loop's flag and closes the handle at most
    /// once - closing is what unblocks a `WinDivertRecv` already waiting, and a
    /// second stop must not call into a freed handle.
    #[test]
    fn the_dns_stop_handle_closes_the_handle_once() {
        static CLOSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        unsafe extern "system" fn fake_close(_: *mut c_void) {
            CLOSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let handle = Arc::new(Mutex::new(Some((1isize, fake_close as WinDivertCloseFn))));
        let control = DnsStopHandle {
            stop: stop.clone(),
            handle: handle.clone(),
        };
        control.stop();
        control.stop();
        assert!(stop.load(Ordering::Relaxed));
        assert!(handle.lock().unwrap().is_none());
        assert_eq!(CLOSED.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}

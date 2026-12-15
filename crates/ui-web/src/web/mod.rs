//! The loopback server that hands the UI to the browser and answers its calls.
//!
//! Nothing here is reachable from outside the machine: the listener binds an
//! ephemeral port on `127.0.0.1`, every `/api` call has to carry the token this
//! run generated, and the page itself is served from the executable.

mod api;
mod assets;
mod dto;
mod http;

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};

use crate::app::App;

/// Where the UI lives for this run. The port and the token are new every time
/// the program starts, so a page left open from an earlier run can not reach
/// this one - it answers 401 and the page asks for a fresh link.
pub struct Web {
    port: u16,
    token: String,
}

impl Web {
    /// The address the browser is sent to. The token sits in the fragment,
    /// which a browser never sends to a server and no other page can read.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#{}", self.port, self.token)
    }
}

fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed: 0x{status:08X}"));
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Bind the loopback port and start answering. The server thread lives as long
/// as the process: closing the page never stops it.
pub fn start(app: Arc<Mutex<App>>) -> Result<Web, String> {
    let token = random_token()?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let state = Arc::new(api::State {
        app,
        token: token.clone(),
        port,
    });
    std::thread::spawn(move || {
        http::serve(listener, move |request| api::handle(&state, request));
    });
    log::info!("web ui on 127.0.0.1:{port}");
    Ok(Web { port, token })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Serves the real page for a manual browser check, so the UI can be driven
    /// without the tray shell (which needs an elevated process). `App::for_test`
    /// owns no settings file, so nothing done through this page can reach the
    /// machine; the address is printed because the token is only ever handed out
    /// in the URL fragment.
    ///
    /// `cargo test -p wtlite-ui-web -- --ignored web::tests::serve_the_page --nocapture --exact --test-threads=1`
    /// and create the file `WTLITE_STOP` names to end it.
    #[test]
    #[ignore]
    fn serve_the_page() {
        let app = Arc::new(Mutex::new(App::for_test()));
        let web = start(app.clone()).expect("the server starts");
        println!("WTLITE_URL={}", web.url());
        let stop = std::env::var("WTLITE_STOP")
            .ok()
            .map(std::path::PathBuf::from);
        // The shell's 300 ms ticker, so logs, toasts and the nettest answers
        // move exactly as they do in the running program.
        while !stop.as_ref().is_some_and(|path| path.exists()) {
            std::thread::sleep(Duration::from_millis(300));
            app.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .tick();
        }
    }

    #[test]
    fn the_url_carries_the_token_in_its_fragment() {
        let web = Web {
            port: 4711,
            token: "abc".into(),
        };
        assert_eq!(web.url(), "http://127.0.0.1:4711/#abc");
    }

    /// Two runs never hand out the same token, so a page from an earlier run
    /// can not talk to this one.
    #[test]
    fn every_token_is_a_new_one() {
        let (a, b) = (
            random_token().expect("a token"),
            random_token().expect("a token"),
        );
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
}

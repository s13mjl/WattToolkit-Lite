//! Command line, mirroring `Startup.Commands`: the `-clt` option selects a
//! client start (`c`), `proxy on|off|toggle` or `shutdown`; `-silence` is the
//! option the boot task passes to keep the window hidden.

pub struct Cli {
    pub silence: bool,
    pub proxy: Option<&'static str>,
    pub shutdown: bool,
}

impl Cli {
    pub fn parse(args: &[String]) -> Self {
        let mut cli = Cli {
            silence: args.iter().any(|a| a == "-silence" || a == "--silence"),
            proxy: None,
            shutdown: false,
        };
        if let Some(i) = args.iter().position(|a| a == "-clt") {
            match args.get(i + 1).map(String::as_str) {
                Some("proxy") => {
                    cli.proxy = Some(match args.get(i + 2).map(String::as_str) {
                        Some("on") => "proxy on",
                        Some("off") => "proxy off",
                        _ => "proxy toggle",
                    });
                }
                Some("shutdown") => cli.shutdown = true,
                _ => {}
            }
        }
        cli
    }

    /// The line a later launch writes to the first instance's pipe (`show` when
    /// it carries no command), the same strings `Startup.Commands` sends.
    pub fn pipe_line(&self) -> &'static str {
        if self.shutdown {
            "shutdown"
        } else {
            self.proxy.unwrap_or("show")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        let owned: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        Cli::parse(&owned)
    }

    #[test]
    fn a_plain_launch_shows_the_existing_instance() {
        let cli = parse(&[]);
        assert!(!cli.silence && !cli.shutdown);
        assert_eq!(cli.proxy, None);
        assert_eq!(cli.pipe_line(), "show");

        let client = parse(&["-clt", "c", "-silence"]);
        assert!(client.silence);
        assert_eq!(client.pipe_line(), "show");
    }

    #[test]
    fn proxy_commands_carry_their_status() {
        assert_eq!(parse(&["-clt", "proxy", "on"]).proxy, Some("proxy on"));
        assert_eq!(parse(&["-clt", "proxy", "off"]).proxy, Some("proxy off"));
        assert_eq!(
            parse(&["-clt", "proxy", "toggle"]).proxy,
            Some("proxy toggle")
        );
        // A missing status toggles, like the original's optional on/off values.
        let toggle = parse(&["-clt", "proxy"]);
        assert_eq!(toggle.proxy, Some("proxy toggle"));
        assert_eq!(toggle.pipe_line(), "proxy toggle");
        // The proxy command is a silent start.
        assert!(!toggle.silence);
    }

    #[test]
    fn shutdown_is_recognized() {
        let cli = parse(&["-clt", "shutdown"]);
        assert!(cli.shutdown);
        assert_eq!(cli.pipe_line(), "shutdown");
    }

    #[test]
    fn silence_is_accepted_in_both_spellings() {
        assert!(parse(&["-silence"]).silence);
        assert!(parse(&["--silence"]).silence);
        assert!(parse(&["-clt", "c", "-silence"]).silence);
    }
}

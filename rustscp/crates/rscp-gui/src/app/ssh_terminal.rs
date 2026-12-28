//! Opening a terminal of another program for a site. That program gets only a part of the settings,
//! so it is not started when it would connect in another way than RustSCP.

use super::*;
use rscp_core::ProxyConfig;
use std::io::Read;

fn uses_proxy(config: &SessionConfig) -> bool {
    match &config.proxy {
        ProxyConfig::None => false,
        ProxyConfig::Socks5 { host, .. } | ProxyConfig::HttpConnect { host, .. } => {
            !host.trim().is_empty()
        }
    }
}

fn uses_tunnel(config: &SessionConfig) -> bool {
    config.ssh_tunnel.as_ref().is_some_and(|tunnel| tunnel.enabled && !tunnel.host.is_empty())
}

/// Whether the server is reached through another computer. A session URL does not tell that.
pub(super) fn needs_route(config: &SessionConfig) -> bool {
    uses_proxy(config) || uses_tunnel(config)
}

fn is_named_ppk(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("ppk"))
}

/// Whether only PuTTY and RustSCP can read the key. When the file cannot be opened, its name decides.
fn is_putty_key(path: &Path) -> bool {
    const HEADER: &[u8] = b"PuTTY-User-Key-File-";
    let mut start = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|file| file.take(HEADER.len() as u64).read_to_end(&mut start));
    match read {
        Ok(_) => start == HEADER,
        Err(_) => is_named_ppk(path),
    }
}

fn private_key(config: &SessionConfig) -> Option<&Path> {
    match &config.auth {
        AuthMethod::PrivateKey { path, .. } => Some(path),
        _ => None,
    }
}

/// Why the terminal would connect in another way than the site does, or could not log in. `program`
/// is the one from Preferences, otherwise it is OpenSSH.
fn terminal_obstacle(
    config: &SessionConfig,
    program: Option<&Path>,
    txt: &UiText,
) -> Option<&'static str> {
    let is_putty = program.is_some_and(rscp_win_shell::is_putty_program);
    if !matches!(config.protocol, Protocol::Sftp | Protocol::Scp) {
        // The backend tells that there is no terminal for it.
        None
    } else if uses_proxy(config) {
        Some(txt.term_err_proxy)
    } else if !is_putty && private_key(config).is_some_and(is_putty_key) {
        Some(txt.term_err_ppk)
    } else if is_putty && uses_tunnel(config) {
        Some(txt.term_err_putty_jump)
    } else {
        None
    }
}

impl RustScpApp {
    /// Opens a terminal for each site, in the directory given with it. The ones for which that is not
    /// possible are told in one message, and do not stop the others.
    pub(super) fn open_ssh_terminals(
        &mut self,
        sites: impl IntoIterator<Item = (SessionConfig, String)>,
    ) {
        let txt = UiText::for_lang(self.prefs.lang);
        let program = self.terminal_program();
        let is_putty = program.as_deref().is_some_and(rscp_win_shell::is_putty_program);
        let mut refused = Vec::new();
        for (mut config, remote_dir) in sites {
            let name = match config.name.trim() {
                "" => ServerIdentity::new(&config, None).to_string(),
                name => name.to_string(),
            };
            // The path of the key can have variables, which the terminal would not expand.
            if let AuthMethod::PrivateKey { path, .. } = &mut config.auth {
                *path = expand_local_path(path);
            }
            if let Some(reason) = terminal_obstacle(&config, program.as_deref(), txt) {
                refused.push(format!("{name}: {reason}"));
                continue;
            }
            let is_for_putty = |key: &Path| is_named_ppk(key) || is_putty_key(key);
            if is_putty && private_key(&config).is_some_and(|key| !is_for_putty(key)) {
                let message = format!(
                    "{name}: PuTTY reads only keys in its own format, so it is opened without the \
                     key of the site."
                );
                self.push_log(LogLevel::Warn, message);
            }
            let _ = self.cmd_tx.send(UiCommand::OpenSshTerminal {
                config: Box::new(config),
                remote_dir,
                program: program.clone(),
            });
        }
        if !refused.is_empty() {
            self.log_error(refused.join("\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands::tests::{sent, Headless};
    use super::*;

    fn site(name: &str) -> SessionConfig {
        SessionConfig {
            name: name.into(),
            host: "server".into(),
            username: "me".into(),
            ..Default::default()
        }
    }

    fn with_key(name: &str, path: &Path) -> SessionConfig {
        SessionConfig {
            auth: AuthMethod::PrivateKey {
                path: path.to_path_buf(),
                passphrase: None,
            },
            ..site(name)
        }
    }

    fn socks(host: &str) -> ProxyConfig {
        ProxyConfig::Socks5 {
            host: host.into(),
            port: 1080,
            username: None,
            password: None,
        }
    }

    /// The site that a terminal is opened for.
    fn opened(cmd: UiCommand) -> Option<String> {
        match cmd {
            UiCommand::OpenSshTerminal { config, .. } => Some(config.name),
            _ => None,
        }
    }

    #[test]
    fn terminal_never_goes_around_the_proxy() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let http = ProxyConfig::HttpConnect {
            host: "proxy".into(),
            port: 3128,
            username: None,
            password: None,
        };
        for proxy in [socks("proxy"), http] {
            let config = SessionConfig {
                proxy,
                ..site("inner")
            };
            assert!(needs_route(&config));
            ui.app.tabs[0].config = Some(config.clone());
            ui.app.trigger_open_ssh_terminal();
            assert_eq!(sent(&mut commands, opened), None);
            let message = format!("inner: {}", txt.term_err_proxy);
            assert_eq!(ui.app.error_messages, [message.as_str()]);
            ui.app.error_messages.clear();
            ui.app.handle_login_action(LoginAction::OpenSshTerminal(Box::new(config)), txt);
            assert_eq!(sent(&mut commands, opened), None);
            assert_eq!(ui.app.error_messages, [message]);
            ui.app.error_messages.clear();
        }
        // It is not in use.
        ui.app.tabs[0].config = Some(SessionConfig {
            proxy: socks(" "),
            ..site("outer")
        });
        ui.app.trigger_open_ssh_terminal();
        assert_eq!(sent(&mut commands, opened).as_deref(), Some("outer"));
        assert!(ui.app.error_messages.is_empty());
    }

    #[test]
    fn putty_key_needs_putty() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let (putty_key, openssh_key) = (ui.dir.path().join("id_server"), ui.dir.path().join("id"));
        std::fs::write(&putty_key, "PuTTY-User-Key-File-3: ssh-ed25519\n").unwrap();
        std::fs::write(&openssh_key, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        for (program, key, refusal) in [
            ("", &putty_key, Some(txt.term_err_ppk)),
            ("C:\\tools\\mintty.exe", &putty_key, Some(txt.term_err_ppk)),
            ("C:\\tools\\putty.exe", &putty_key, None),
            ("", &openssh_key, None),
            ("C:\\tools\\putty.exe", &openssh_key, None),
        ] {
            ui.app.prefs.custom_terminal_path = program.into();
            ui.app.logs.clear();
            ui.app.open_ssh_terminals([(with_key("site", key), String::new())]);
            assert_eq!(sent(&mut commands, opened).is_none(), refusal.is_some(), "{program}");
            let told = refusal.map(|reason| format!("site: {reason}"));
            assert_eq!(ui.app.error_messages, Vec::from_iter(told), "{program}");
            ui.app.error_messages.clear();
            let is_warned = ui.app.logs.iter().any(|log| log.level == LogLevel::Warn);
            assert_eq!(is_warned, !program.is_empty() && refusal.is_none() && *key == openssh_key);
        }
        assert!(is_putty_key(Path::new("no such directory/key.PPK")));
        assert!(!is_putty_key(Path::new("no such directory/key")));
    }

    #[cfg(windows)]
    #[test]
    fn path_of_a_key_can_have_variables() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        std::env::set_var("RUSTSCP_TEST_KEYS", ui.dir.path());
        let key = ui.dir.path().join("id_server");
        std::fs::write(&key, "PuTTY-User-Key-File-3: ssh-ed25519\n").unwrap();
        let config = with_key("site", Path::new(r"%RUSTSCP_TEST_KEYS%\id_server"));
        // Only the file tells that it is a key of PuTTY, so it has to be found.
        ui.app.prefs.custom_terminal_path = String::new();
        ui.app.open_ssh_terminals([(config.clone(), String::new())]);
        assert_eq!(sent(&mut commands, opened), None);
        assert_eq!(ui.app.error_messages, [format!("site: {}", txt.term_err_ppk)]);
        ui.app.prefs.custom_terminal_path = r"C:\tools\putty.exe".into();
        ui.app.open_ssh_terminals([(config, String::new())]);
        let given = sent(&mut commands, |cmd| match cmd {
            UiCommand::OpenSshTerminal { config, .. } => {
                private_key(&config).map(Path::to_path_buf)
            }
            _ => None,
        });
        assert_eq!(given, Some(key));
    }

    #[test]
    fn putty_is_refused_for_a_site_with_a_tunnel() {
        let txt = UiText::for_lang(Lang::En);
        let mut config = site("site");
        config.ssh_tunnel = Some(SshTunnelConfig {
            enabled: true,
            host: "bastion".into(),
            port: 22,
            username: "me".into(),
            auth: AuthMethod::Agent,
        });
        let putty = Some(Path::new("putty.exe"));
        assert_eq!(terminal_obstacle(&config, putty, txt), Some(txt.term_err_putty_jump));
        assert_eq!(terminal_obstacle(&config, None, txt), None, "OpenSSH gets the tunnel");
        assert!(needs_route(&config));
        config.ssh_tunnel.as_mut().unwrap().enabled = false;
        assert_eq!(terminal_obstacle(&config, putty, txt), None);
        assert!(!needs_route(&config));
    }

    #[test]
    fn sites_of_a_folder_are_opened_except_the_refused_ones() {
        let mut ui = Headless::new();
        let (_events, mut commands) = ui.detach_backend();
        let txt = UiText::for_lang(Lang::En);
        let behind_proxy = |name: &str| SessionConfig {
            proxy: socks("proxy"),
            ..site(name)
        };
        let ftp = SessionConfig {
            protocol: Protocol::Ftp,
            ..behind_proxy("ftp")
        };
        let sites = vec![behind_proxy("a"), site("b"), ftp, behind_proxy("c"), site("d")];
        ui.app.handle_login_action(LoginAction::OpenSshTerminalMultiple(sites), txt);
        assert_eq!(sent(&mut commands, opened).as_deref(), Some("b"));
        assert_eq!(sent(&mut commands, opened).as_deref(), Some("d"));
        assert_eq!(sent(&mut commands, opened), None);
        let [message] = &ui.app.error_messages[..] else {
            panic!("one message expected: {:?}", ui.app.error_messages);
        };
        assert_eq!(*message, format!("a: {0}\nc: {0}", txt.term_err_proxy));
    }
}

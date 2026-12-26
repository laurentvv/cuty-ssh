use crate::config::{
    HostKeyCheckResult, PortForwardType, ProtocolType, SessionProfile, SshAuthMethod,
    split_user_and_host, verify_or_record_known_host,
};
use crate::ssh::ppk::{
    KeyInspection, build_ssh_copy_id_script, inspect_key_file, load_private_key_any,
};
use anyhow::{Context, Result};
use portable_pty::{CommandBuilder, NativePtySystem, PtySize, PtySystem};
use russh::keys::ssh_key::{HashAlg, PrivateKey, PublicKey};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyBase64, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, client};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct SftpFileEntry {
    pub name: String,
    pub full_path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub permissions: u32,
    pub mtime: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RemoteServerMetrics {
    pub hostname: String,
    pub kernel: String,
    pub uptime: String,
    pub load_avg: String,
    pub cpu_load_1m: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_pct: f32,
    pub disk_summary: String,
}

#[derive(Debug, Clone)]
pub struct HostProbeResult {
    pub session_id: Option<Uuid>,
    pub label: String,
    pub host: String,
    pub port: u16,
    pub reachable: bool,
    pub latency_ms: u64,
    pub banner: String,
}

#[derive(Debug, Clone)]
pub struct CidrCalculation {
    pub input_ip: String,
    pub prefix: u8,
    pub netmask: String,
    pub wildcard: String,
    pub network_address: String,
    pub broadcast_address: String,
    pub first_usable: String,
    pub last_usable: String,
    pub usable_hosts: u64,
}

pub mod cli;
mod mirror;

/// Disconnect reason emitted when the user asked for the disconnection (never auto-reconnected).
pub const USER_DISCONNECT_REASON: &str = "Déconnecté par l'utilisateur";

/// Prefix of the disconnect reason emitted when the remote shell exited on its
/// own (exit status received). A deliberate close, never auto-reconnected.
pub const REMOTE_EXIT_REASON: &str = "Session terminée";

#[derive(Debug)]
pub enum BackendCommand {
    SendInput(Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
    },
    ProvideSecret(String),
    RunLocalScript(PathBuf),
    DeployPublicKey {
        openssh_public_key: String,
        private_key_path: String,
        key_comment: String,
    },
    RefreshTelemetry,
    /// Starts (or stops, when already listening) a local SOCKS5 proxy over the session.
    ToggleSocks(u16),
    SftpListDir(String),
    SftpUpload {
        local_path: PathBuf,
        remote_path: String,
    },
    SftpDownload {
        remote_path: String,
        local_path: PathBuf,
    },
    SftpMkdir(String),
    /// `chmod`: `mode` holds the permission bits (e.g. `0o755`).
    SftpChmod {
        remote_path: String,
        mode: u32,
    },
    /// Creates `link_path` as a symbolic link pointing to `target`.
    SftpSymlink {
        target: String,
        link_path: String,
    },
    /// Computes the SHA-256 of a remote file by streaming it over SFTP.
    SftpSha256(String),
    /// One-way directory mirror (`upload`: local -> remote, otherwise remote -> local).
    SftpMirror {
        local_dir: PathBuf,
        remote_dir: String,
        upload: bool,
        delete_extra: bool,
        dry_run: bool,
    },
    SftpDelete {
        remote_path: String,
        is_dir: bool,
    },
    SftpRename {
        old_path: String,
        new_path: String,
    },
    /// Asks for the working directory of the interactive shell of the SSH
    /// session; answered with [`BackendEvent::ShellCwd`].
    QueryShellCwd,
    Disconnect,
}

#[derive(Debug, Clone)]
pub enum BackendEvent {
    Connected {
        banner_info: String,
        host_key_fingerprint: Option<String>,
        auth_used: String,
    },
    Output(Vec<u8>),
    StatusMessage(String),
    ErrorMessage(String),
    PromptSecret {
        title: String,
        prompt: String,
        is_passphrase: bool,
    },
    /// A session unlocked a private key file (passphrase typed or stored):
    /// the UI keeps the key in the memory of the integrated agent. Boxed: a
    /// key held directly would triple the size of every `BackendEvent`.
    KeyUnlocked {
        key: Box<PrivateKey>,
        key_path: String,
    },
    PublicKeyDeployed {
        private_key_path: String,
        key_comment: String,
        already_present: bool,
    },
    TelemetryUpdated(RemoteServerMetrics),
    /// Port of the active one-click SOCKS5 proxy, `None` when stopped.
    SocksState(Option<u16>),
    /// The SFTP subsystem is up; `home` is the login directory
    /// (`realpath "."`), the expansion of `~` in a shell prompt.
    SftpReady {
        home: String,
    },
    /// Answer to [`BackendCommand::QueryShellCwd`]: the working directory of
    /// the interactive shell, `None` when the server cannot report it.
    ShellCwd(Option<String>),
    SftpDirListed {
        current_path: String,
        entries: Vec<SftpFileEntry>,
    },
    SftpProgress {
        filename: String,
        transferred: u64,
        total: u64,
        is_upload: bool,
        done: bool,
    },
    SftpStatus(String),
    SftpHashResult {
        remote_path: String,
        sha256: String,
        size: u64,
    },
    SftpMirrorReport {
        lines: Vec<String>,
        summary: String,
        dry_run: bool,
    },
    Disconnected(String),
}

pub struct SessionHandle {
    pub cmd_tx: UnboundedSender<BackendCommand>,
    pub evt_rx: UnboundedReceiver<BackendEvent>,
}

impl SessionHandle {
    pub fn spawn(
        rt: &tokio::runtime::Handle,
        profile: SessionProfile,
        jump_profile: Option<SessionProfile>,
        initial_cols: u16,
        initial_rows: u16,
    ) -> Self {
        let (cmd_tx, cmd_rx) = unbounded_channel();
        let (evt_tx, evt_rx) = unbounded_channel();

        match profile.protocol {
            ProtocolType::Ssh => {
                rt.spawn(async move {
                    if let Err(e) = run_ssh_session(
                        profile,
                        jump_profile,
                        initial_cols,
                        initial_rows,
                        cmd_rx,
                        evt_tx.clone(),
                    )
                    .await
                    {
                        let _ = evt_tx
                            .send(BackendEvent::ErrorMessage(format!("Erreur SSH : {:#}", e)));
                        let _ = evt_tx.send(BackendEvent::Disconnected(format!("Échec : {}", e)));
                    }
                });
            }
            ProtocolType::Telnet | ProtocolType::RawTcp => {
                let is_telnet = profile.protocol == ProtocolType::Telnet;
                rt.spawn(async move {
                    if let Err(e) = run_tcp_or_telnet_session(
                        profile,
                        is_telnet,
                        initial_cols,
                        initial_rows,
                        cmd_rx,
                        evt_tx.clone(),
                    )
                    .await
                    {
                        let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                            "Erreur {} : {:#}",
                            if is_telnet { "Telnet" } else { "Raw TCP" },
                            e
                        )));
                        let _ = evt_tx.send(BackendEvent::Disconnected(format!("Échec : {}", e)));
                    }
                });
            }
            ProtocolType::LocalShell => {
                std::thread::spawn(move || {
                    if let Err(e) = run_local_pty_session(
                        profile,
                        initial_cols,
                        initial_rows,
                        cmd_rx,
                        evt_tx.clone(),
                    ) {
                        let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                            "Erreur Shell Local : {:#}",
                            e
                        )));
                        let _ = evt_tx.send(BackendEvent::Disconnected(format!("Échec : {}", e)));
                    }
                });
            }
        }

        Self { cmd_tx, evt_rx }
    }
}

struct SshClientHandler {
    host: String,
    port: u16,
    server_fingerprint: Arc<Mutex<Option<String>>>,
    evt_tx: UnboundedSender<BackendEvent>,
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let (alg, fp_raw, b64) = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key: pk, .. } => (
                pk.algorithm().to_string(),
                pk.fingerprint(HashAlg::Sha256).to_string(),
                pk.public_key_base64(),
            ),
            PublicKeyOrCertificate::Certificate(cert) => {
                let _ = self.evt_tx.send(BackendEvent::ErrorMessage(format!(
                    "🚨 Certificat hôte SSH refusé pour {}:{} ({}) : la vérification d'autorité de certification (@cert-authority) n'est pas configurée.",
                    self.host,
                    self.port,
                    cert.algorithm()
                )));
                return Ok(false);
            }
        };

        let check_res = verify_or_record_known_host(&self.host, self.port, &alg, &fp_raw, &b64);
        match check_res {
            HostKeyCheckResult::TrustedMatch {
                fingerprint,
                algorithm,
            } => {
                let label = format!("🛡 TOFU Vérifié: {} ({})", fingerprint, algorithm);
                if let Ok(mut guard) = self.server_fingerprint.lock() {
                    *guard = Some(label);
                }
                Ok(true)
            }
            HostKeyCheckResult::NewlyTrusted {
                fingerprint,
                algorithm,
            } => {
                let label = format!("🆕 TOFU Enregistré: {} ({})", fingerprint, algorithm);
                if let Ok(mut guard) = self.server_fingerprint.lock() {
                    *guard = Some(label);
                }
                let _ = self.evt_tx.send(BackendEvent::StatusMessage(format!(
                    "🆕 Nouvelle clé d'hôte enregistrée dans known_hosts (TOFU) : {} ({})",
                    fingerprint, algorithm
                )));
                Ok(true)
            }
            HostKeyCheckResult::Mismatch {
                expected_fingerprint,
                actual_fingerprint,
                algorithm,
            } => {
                let _ = self.evt_tx.send(BackendEvent::ErrorMessage(format!(
                    "🚨 ALERTE SÉCURITÉ MITM — La clé SSH de {}:{} ({}) a changé ! Attendu : {} | Reçu : {}. Révoquez l'ancienne clé dans '🛡 Known Hosts' si le serveur a été réinstallé.",
                    self.host, self.port, algorithm, expected_fingerprint, actual_fingerprint
                )));
                Ok(false)
            }
            HostKeyCheckResult::StoreError(err) => {
                let _ = self.evt_tx.send(BackendEvent::ErrorMessage(format!(
                    "🚨 Erreur de lecture de known_hosts.json (connexion bloquée par sécurité) : {err}"
                )));
                Ok(false)
            }
        }
    }
}

async fn wait_for_secret_input(
    cmd_rx: &mut UnboundedReceiver<BackendCommand>,
    evt_tx: &UnboundedSender<BackendEvent>,
    title: &str,
    prompt: &str,
    is_passphrase: bool,
) -> Result<String> {
    let _ = evt_tx.send(BackendEvent::PromptSecret {
        title: title.to_string(),
        prompt: prompt.to_string(),
        is_passphrase,
    });
    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            BackendCommand::ProvideSecret(secret) => return Ok(secret),
            BackendCommand::Disconnect => anyhow::bail!("Connexion annulée par l'utilisateur"),
            _ => {}
        }
    }
    anyhow::bail!("Canal fermé en attente de saisie")
}

/// Loads the private key file of a session: asks for its passphrase when the
/// key is encrypted and the profile stores none, and again when the stored or
/// typed one is wrong. The unlocked key is handed over to the UI with
/// [`BackendEvent::KeyUnlocked`], so that the integrated agent keeps it in
/// memory like the "load every session key" button does.
async fn unlock_session_key(
    cmd_rx: &mut UnboundedReceiver<BackendCommand>,
    evt_tx: &UnboundedSender<BackendEvent>,
    path: &Path,
    passphrase: &str,
) -> Result<(PrivateKey, KeyInspection)> {
    let inspection = inspect_key_file(path)?;
    let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
        "Chargement de la clé {} ({})...",
        inspection.format_name, inspection.algorithm
    )));

    let mut pass = passphrase.to_string();
    if inspection.is_encrypted && pass.is_empty() {
        pass = wait_for_secret_input(
            cmd_rx,
            evt_tx,
            "Passphrase de clé PuTTY (.ppk) / SSH",
            &format!(
                "Entrez la passphrase pour déverrouiller la clé\n{} ({}) :",
                path.display(),
                inspection.format_name
            ),
            true,
        )
        .await?;
    }

    let priv_key = match load_private_key_any(path, Some(&pass)) {
        Ok(key) => key,
        Err(_) => {
            let retry_pass = wait_for_secret_input(
                cmd_rx,
                evt_tx,
                "Passphrase requise ou erronée (.ppk / SSH)",
                &format!("Passphrase pour {} :", path.display()),
                true,
            )
            .await?;
            load_private_key_any(path, Some(&retry_pass))?
        }
    };
    let _ = evt_tx.send(BackendEvent::KeyUnlocked {
        key: Box::new(priv_key.clone()),
        key_path: path.to_string_lossy().into_owned(),
    });
    Ok((priv_key, inspection))
}

pub(crate) fn rsa_hash_candidates(preferred: Option<HashAlg>) -> Vec<Option<HashAlg>> {
    let mut list = Vec::with_capacity(4);
    for candidate in [
        preferred,
        Some(HashAlg::Sha512),
        Some(HashAlg::Sha256),
        None,
    ] {
        if !list.contains(&candidate) {
            list.push(candidate);
        }
    }
    list
}

#[cfg(windows)]
/// Tries the integrated Cuty Agent pipe. Returns `(agent_reachable, authenticated_via)`
/// — `agent_reachable` is true whenever the pipe answered (even with 0 keys or failed
/// auth), which lets the caller skip the WM "Pageant" fallback: when our agent runs,
/// the hidden "Pageant" window IS this same vault, and re-trying it would only burn
/// the server's `MaxAuthTries` budget with duplicate attempts.
async fn try_authenticate_with_native_agent(
    session: &mut client::Handle<SshClientHandler>,
    username: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> (bool, Option<String>) {
    if let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_named_pipe(
        crate::ssh::agent_server::pipe_name(),
    )
    .await
    {
        let Ok(identities) = agent.request_identities().await else {
            return (true, None);
        };
        if identities.is_empty() {
            return (true, None);
        }
        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
            "Cuty Agent détecté ({} clé(s))...",
            identities.len()
        )));
        let rsa_hash = session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        for id in identities {
            let pubkey: PublicKey = id.public_key().into_owned();
            let alg_is_rsa = pubkey.algorithm().is_rsa();
            let candidates = if alg_is_rsa {
                rsa_hash_candidates(rsa_hash)
            } else {
                vec![None]
            };
            let comment = id.comment().to_string();
            let fp = pubkey.fingerprint(HashAlg::Sha256).to_string();
            for hash_alg in candidates {
                if let Ok(res) = session
                    .authenticate_publickey_with(username, pubkey.clone(), hash_alg, &mut agent)
                    .await
                    && res.success()
                {
                    return (
                        true,
                        Some(format!(
                            "Cuty Agent — clé {} [{}]",
                            if comment.is_empty() {
                                "sans nom"
                            } else {
                                &comment
                            },
                            fp
                        )),
                    );
                }
            }
        }
        return (true, None);
    }
    (false, None)
}

#[cfg(windows)]
async fn try_authenticate_with_pageant(
    session: &mut client::Handle<SshClientHandler>,
    username: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Option<String> {
    if let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_pageant().await
        && let Ok(identities) = agent.request_identities().await
        && !identities.is_empty()
    {
        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
            "Pageant détecté ({} clé(s) chargée(s)) — tentative d'authentification...",
            identities.len()
        )));
        let rsa_hash = session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        for id in identities {
            let pubkey: PublicKey = id.public_key().into_owned();
            let alg_is_rsa = pubkey.algorithm().is_rsa();
            let candidates = if alg_is_rsa {
                rsa_hash_candidates(rsa_hash)
            } else {
                vec![None]
            };
            let comment = id.comment().to_string();
            let fp = pubkey.fingerprint(HashAlg::Sha256).to_string();
            for hash_alg in candidates {
                if let Ok(res) = session
                    .authenticate_publickey_with(username, pubkey.clone(), hash_alg, &mut agent)
                    .await
                    && res.success()
                {
                    return Some(format!(
                        "Pageant (PuTTY Agent) — clé {} [{}]",
                        if comment.is_empty() {
                            "sans nom"
                        } else {
                            &comment
                        },
                        fp
                    ));
                }
            }
        }
    }
    None
}

#[cfg(windows)]
async fn try_authenticate_with_openssh_agent(
    session: &mut client::Handle<SshClientHandler>,
    username: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Option<String> {
    if let Ok(mut agent) =
        russh::keys::agent::client::AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
            .await
        && let Ok(identities) = agent.request_identities().await
        && !identities.is_empty()
    {
        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
            "Agent OpenSSH Windows détecté ({} clé(s))...",
            identities.len()
        )));
        let rsa_hash = session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        for id in identities {
            let pubkey: PublicKey = id.public_key().into_owned();
            let alg_is_rsa = pubkey.algorithm().is_rsa();
            let candidates = if alg_is_rsa {
                rsa_hash_candidates(rsa_hash)
            } else {
                vec![None]
            };
            let fp = pubkey.fingerprint(HashAlg::Sha256).to_string();
            for hash_alg in candidates {
                if let Ok(res) = session
                    .authenticate_publickey_with(username, pubkey.clone(), hash_alg, &mut agent)
                    .await
                    && res.success()
                {
                    return Some(format!("Agent OpenSSH Windows [{}]", fp));
                }
            }
        }
    }
    None
}

pub(crate) fn parse_inline_proxy_jump(spec: &str) -> Option<SessionProfile> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (user_part, host_port_part) = split_user_and_host(
        trimmed,
        &std::env::var("USERNAME").unwrap_or_else(|_| "root".to_string()),
    );
    let (host, port) = if let Some(rest) = host_port_part.strip_prefix('[') {
        if let Some((ipv6, tail)) = rest.split_once(']') {
            let p = tail
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(22);
            (ipv6.to_string(), p)
        } else {
            return None;
        }
    } else if host_port_part.matches(':').count() == 1
        && let Some((h, p_str)) = host_port_part.rsplit_once(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        (h.to_string(), p)
    } else {
        (host_port_part, 22)
    };
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(SessionProfile {
        name: format!("Bastion ({host})"),
        host,
        port,
        username: user_part,
        protocol: ProtocolType::Ssh,
        try_pageant: true,
        ssh_auth: SshAuthMethod::Agent {
            use_pageant: true,
            use_openssh_agent: true,
        },
        ..Default::default()
    })
}

/// Whether a keyboard-interactive prompt asks for the account password (EN/FR/DE/ES).
pub(crate) fn is_password_prompt(prompt: &str) -> bool {
    let p = prompt.to_lowercase();
    ["password", "mot de passe", "passwort", "contraseña"]
        .iter()
        .any(|k| p.contains(k))
}

/// Runs a keyboard-interactive exchange (PAM, OTP, 2FA...). The stored password answers the
/// first password-looking prompt only; any other prompt is asked to the user, masked unless
/// the server allows echo. Returns whether the server accepted the authentication.
async fn run_keyboard_interactive(
    session: &mut client::Handle<SshClientHandler>,
    username: &str,
    stored_password: &str,
    cmd_rx: &mut UnboundedReceiver<BackendCommand>,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Result<bool> {
    let mut password_used = false;
    let mut cur = session
        .authenticate_keyboard_interactive_start(username, None)
        .await?;
    loop {
        match cur {
            client::KeyboardInteractiveAuthResponse::Success => return Ok(true),
            client::KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            client::KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let mut answers = Vec::with_capacity(prompts.len());
                for p in prompts {
                    let ans = if !password_used
                        && !stored_password.is_empty()
                        && is_password_prompt(&p.prompt)
                    {
                        password_used = true;
                        stored_password.to_string()
                    } else {
                        wait_for_secret_input(
                            cmd_rx,
                            evt_tx,
                            if name.is_empty() {
                                "Authentification Interactive"
                            } else {
                                &name
                            },
                            &format!("{}\n{}", instructions, p.prompt),
                            !p.echo,
                        )
                        .await?
                    };
                    answers.push(ans);
                }
                cur = session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?;
            }
        }
    }
}

async fn authenticate_ssh_handle(
    session: &mut client::Handle<SshClientHandler>,
    profile: &SessionProfile,
    cmd_rx: &mut UnboundedReceiver<BackendCommand>,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Result<(String, String)> {
    let mut username = profile.username.trim().to_string();
    if username.is_empty() {
        username = wait_for_secret_input(
            cmd_rx,
            evt_tx,
            "Identifiant SSH",
            &format!("Nom d'utilisateur pour {} :", profile.host),
            false,
        )
        .await?;
    }

    let mut authenticated_via: Option<String> = None;

    // 1. Try the integrated Cuty Agent first. Only when it is NOT reachable do
    // the external fallbacks apply (external pageant.exe window / Windows
    // OpenSSH Agent) — when our agent runs, the hidden "Pageant" window is our
    // own vault, and querying the fallbacks would duplicate the exact same
    // failed auth attempts on the server (it disconnects after ~6 attempts).
    #[cfg(windows)]
    {
        let should_try_agents =
            profile.try_pageant || matches!(profile.ssh_auth, SshAuthMethod::Agent { .. });
        let mut native_reachable = false;
        if should_try_agents {
            let (reachable, authed) =
                try_authenticate_with_native_agent(session, &username, evt_tx).await;
            native_reachable = reachable;
            authenticated_via = authed;
        }

        let should_try_pageant = should_try_agents
            || matches!(
                profile.ssh_auth,
                SshAuthMethod::Agent {
                    use_pageant: true,
                    ..
                }
            );
        if authenticated_via.is_none() && should_try_pageant && !native_reachable {
            authenticated_via = try_authenticate_with_pageant(session, &username, evt_tx).await;
        }

        let should_try_openssh_agent = should_try_agents
            || matches!(
                profile.ssh_auth,
                SshAuthMethod::Agent {
                    use_openssh_agent: true,
                    ..
                }
            );
        if authenticated_via.is_none() && should_try_openssh_agent {
            authenticated_via =
                try_authenticate_with_openssh_agent(session, &username, evt_tx).await;
        }
    }

    // 2. Authenticate with the configured method if Agent/Pageant has not authenticated yet
    if authenticated_via.is_none() {
        match &profile.ssh_auth {
            SshAuthMethod::PrivateKeyFile {
                key_path,
                passphrase,
                cert_path,
            } => {
                if !key_path.trim().is_empty() {
                    let path = PathBuf::from(key_path.trim());
                    let (priv_key, inspection) =
                        unlock_session_key(cmd_rx, evt_tx, &path, passphrase).await?;

                    let rsa_hash = session
                        .best_supported_rsa_hash()
                        .await
                        .ok()
                        .flatten()
                        .flatten();
                    let priv_key_arc = Arc::new(priv_key);

                    let mut key_accepted = false;
                    if !cert_path.trim().is_empty() {
                        let cert = russh::keys::load_openssh_certificate(cert_path.trim())?;
                        // russh 0.66: for RSA keys the hash sets both the
                        // certificate type in the request and the signature;
                        // non-RSA keys carry no hash.
                        let cert_hash = if priv_key_arc.algorithm().is_rsa() {
                            rsa_hash
                        } else {
                            None
                        };
                        let res = session
                            .authenticate_openssh_cert(
                                &username,
                                PrivateKeyWithHashAlg::new(Arc::clone(&priv_key_arc), cert_hash),
                                cert,
                            )
                            .await?;
                        key_accepted = res.success();
                    } else {
                        let candidates = if priv_key_arc.algorithm().is_rsa() {
                            rsa_hash_candidates(rsa_hash)
                        } else {
                            vec![None]
                        };
                        for hash_alg in candidates {
                            let res = session
                                .authenticate_publickey(
                                    &username,
                                    PrivateKeyWithHashAlg::new(Arc::clone(&priv_key_arc), hash_alg),
                                )
                                .await?;
                            if res.success() {
                                key_accepted = true;
                                break;
                            }
                        }
                    }

                    if key_accepted {
                        authenticated_via = Some(format!(
                            "{} [{}]",
                            inspection.format_name, inspection.fingerprint_sha256
                        ));
                    } else {
                        let _ = evt_tx.send(BackendEvent::StatusMessage(
                            "Clé refusée par le serveur, repli sur mot de passe...".to_string(),
                        ));
                    }
                }
            }
            SshAuthMethod::Agent { .. } => {}
            SshAuthMethod::KeyboardInteractive => {
                if let Ok(true) =
                    run_keyboard_interactive(session, &username, &profile.password, cmd_rx, evt_tx)
                        .await
                {
                    authenticated_via = Some("Keyboard-Interactive (PAM/2FA)".to_string());
                }
            }
            SshAuthMethod::Password => {}
        }
    }

    // 3. Password authentication (automatic password or interactive prompt)
    if authenticated_via.is_none() {
        let mut pwd = profile.password.clone();
        if pwd.is_empty() {
            pwd = wait_for_secret_input(
                cmd_rx,
                evt_tx,
                "Mot de passe SSH",
                &format!("Mot de passe pour {}@{} :", username, profile.host),
                true,
            )
            .await?;
        }
        let res = session.authenticate_password(&username, &pwd).await?;
        let kbdint_offered = matches!(
            &res,
            client::AuthResult::Failure { remaining_methods, .. }
                if remaining_methods.contains(&russh::MethodKind::KeyboardInteractive)
        );
        if res.success() {
            authenticated_via = Some(if !profile.password.is_empty() {
                "Mot de passe automatique".to_string()
            } else {
                "Mot de passe SSH".to_string()
            });
        } else if kbdint_offered
            && run_keyboard_interactive(session, &username, &pwd, cmd_rx, evt_tx).await?
        {
            // Many PAM servers refuse `password` but accept the same secret (and a 2FA code)
            // through keyboard-interactive.
            authenticated_via = Some("Keyboard-Interactive (PAM/2FA)".to_string());
        } else {
            let retry_pwd = wait_for_secret_input(
                cmd_rx,
                evt_tx,
                "Échec d'authentification — Réessayer",
                &format!("Mot de passe pour {}@{} :", username, profile.host),
                true,
            )
            .await?;
            let res2 = session.authenticate_password(&username, &retry_pwd).await?;
            if res2.success() {
                authenticated_via = Some("Mot de passe SSH".to_string());
            } else {
                anyhow::bail!(
                    "Authentification SSH refusée pour {}@{}",
                    username,
                    profile.host
                );
            }
        }
    }

    let auth_used = authenticated_via.unwrap_or_else(|| "SSH2".to_string());
    Ok((username, auth_used))
}

async fn run_ssh_session(
    mut profile: SessionProfile,
    jump_profile: Option<SessionProfile>,
    initial_cols: u16,
    initial_rows: u16,
    mut cmd_rx: UnboundedReceiver<BackendCommand>,
    evt_tx: UnboundedSender<BackendEvent>,
) -> Result<()> {
    let (parsed_user, clean_host) = split_user_and_host(&profile.host, &profile.username);
    profile.username = parsed_user;
    profile.host = clean_host;

    let ssh_config = Arc::new(client::Config {
        inactivity_timeout: if profile.keepalive_secs > 0 {
            Some(Duration::from_secs(
                (profile.keepalive_secs as u64 * 3).max(60),
            ))
        } else {
            None
        },
        keepalive_interval: if profile.keepalive_secs > 0 {
            Some(Duration::from_secs(profile.keepalive_secs as u64))
        } else {
            None
        },
        ..Default::default()
    });

    let effective_jump = jump_profile.or_else(|| parse_inline_proxy_jump(&profile.proxy_jump));
    let mut _bastion_guard: Option<client::Handle<SshClientHandler>> = None;

    let server_fp = Arc::new(Mutex::new(None));
    let handler = SshClientHandler {
        host: profile.host.trim().to_string(),
        port: profile.port,
        server_fingerprint: Arc::clone(&server_fp),
        evt_tx: evt_tx.clone(),
    };

    let mut session = if let Some(mut bastion) = effective_jump {
        let (b_user, b_host) = split_user_and_host(&bastion.host, &bastion.username);
        bastion.username = b_user;
        bastion.host = b_host;
        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
            "🔀 Connexion au Bastion ProxyJump {}:{} ({})...",
            bastion.host, bastion.port, bastion.name
        )));
        let bastion_fp = Arc::new(Mutex::new(None));
        let bastion_handler = SshClientHandler {
            host: bastion.host.trim().to_string(),
            port: bastion.port,
            server_fingerprint: bastion_fp,
            evt_tx: evt_tx.clone(),
        };
        let mut bastion_session = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(
                Arc::clone(&ssh_config),
                (&bastion.host[..], bastion.port),
                bastion_handler,
            ),
        )
        .await
        .context("Délai dépassé lors de la connexion au Bastion ProxyJump")?
        .context("Échec de connexion SSH au Bastion ProxyJump")?;

        let _ = authenticate_ssh_handle(&mut bastion_session, &bastion, &mut cmd_rx, &evt_tx)
            .await
            .with_context(|| format!("Échec d'authentification sur le Bastion {}", bastion.host))?;

        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
            "🔀 Tunnel Bastion établi -> ouverture canal direct-tcpip vers {}:{}...",
            profile.host, profile.port
        )));
        let jump_ch = bastion_session
            .channel_open_direct_tcpip(profile.host.trim(), profile.port as u32, "127.0.0.1", 0)
            .await
            .with_context(|| {
                format!(
                    "Le Bastion {} n'a pas pu joindre la cible {}:{}",
                    bastion.host, profile.host, profile.port
                )
            })?;

        let target_sess = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect_stream(Arc::clone(&ssh_config), jump_ch.into_stream(), handler),
        )
        .await
        .context("Délai dépassé lors du handshake SSH à travers le Bastion")?
        .context("Échec de la session SSH à travers le Bastion")?;

        _bastion_guard = Some(bastion_session);
        target_sess
    } else {
        let addr = format!("{}:{}", profile.host.trim(), profile.port);
        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
            "Connexion SSH2 vers {}...",
            addr
        )));
        tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(
                Arc::clone(&ssh_config),
                (&profile.host[..], profile.port),
                handler,
            ),
        )
        .await
        .context("Délai d'attente dépassé lors de la connexion TCP/SSH")?
        .context("Échec de l'établissement de la session SSH")?
    };

    let (username, auth_used) =
        authenticate_ssh_handle(&mut session, &profile, &mut cmd_rx, &evt_tx).await?;
    let fp = server_fp.lock().ok().and_then(|g| g.clone());

    // Start port forwarding rules (-L / -R / -D) with automatic abort-on-drop
    // so local listeners and Arc<Handle> are never leaked after disconnect.
    struct TunnelGuard(Vec<tokio::task::JoinHandle<()>>);
    impl Drop for TunnelGuard {
        fn drop(&mut self) {
            for task in self.0.drain(..) {
                task.abort();
            }
        }
    }
    struct QuickSocksGuard(Option<(u16, tokio::task::JoinHandle<()>)>);
    impl Drop for QuickSocksGuard {
        fn drop(&mut self) {
            if let Some((_, task)) = self.0.take() {
                task.abort();
            }
        }
    }

    let session = Arc::new(session);
    let mut tunnel_tasks = TunnelGuard(Vec::new());
    let mut quick_socks = QuickSocksGuard(None);
    for rule in &profile.port_forwards {
        if !rule.enabled {
            continue;
        }
        match rule.forward_type {
            PortForwardType::Local => {
                let bind_addr = format!("{}:{}", rule.bind_address, rule.bind_port);
                let target_host = rule.target_host.clone();
                let target_port = rule.target_port as u32;
                let sess_clone = Arc::clone(&session);
                let evt_clone = evt_tx.clone();
                tunnel_tasks.0.push(tokio::spawn(async move {
                    match TcpListener::bind(&bind_addr).await {
                        Ok(listener) => {
                            let _ = evt_clone.send(BackendEvent::StatusMessage(format!(
                                "Tunnel Local actif : {} -> {}:{}",
                                bind_addr, target_host, target_port
                            )));
                            while let Ok((mut local_stream, peer)) = listener.accept().await {
                                let sess_inner = Arc::clone(&sess_clone);
                                let th = target_host.clone();
                                tokio::spawn(async move {
                                    if let Ok(channel) = sess_inner
                                        .channel_open_direct_tcpip(
                                            th,
                                            target_port,
                                            peer.ip().to_string(),
                                            peer.port() as u32,
                                        )
                                        .await
                                    {
                                        let mut ch_stream = channel.into_stream();
                                        let _ = tokio::io::copy_bidirectional(
                                            &mut local_stream,
                                            &mut ch_stream,
                                        )
                                        .await;
                                    }
                                });
                            }
                        }
                        Err(e) => {
                            let _ = evt_clone.send(BackendEvent::ErrorMessage(format!(
                                "Échec tunnel local {} : {}",
                                bind_addr, e
                            )));
                        }
                    }
                }));
            }
            PortForwardType::Dynamic => {
                let bind = format!("{}:{}", rule.bind_address, rule.bind_port);
                match start_socks_proxy(Arc::clone(&session), &bind).await {
                    Ok(task) => {
                        tunnel_tasks.0.push(task);
                        let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
                            "SOCKS5 actif : {bind}"
                        )));
                    }
                    Err(e) => {
                        let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                            "Échec SOCKS5 {bind} : {e}"
                        )));
                    }
                }
            }
            PortForwardType::Remote => {
                if let Err(e) = session
                    .tcpip_forward(&rule.bind_address, rule.bind_port as u32)
                    .await
                {
                    let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                        "Échec tunnel distant {}:{} : {}",
                        rule.bind_address, rule.bind_port, e
                    )));
                }
            }
        }
    }

    // Open main PTY + Shell channel
    let mut channel = session.channel_open_session().await?;
    if profile.agent_forwarding {
        let _ = channel.agent_forward(false).await;
    }
    channel
        .request_pty(
            true,
            "xterm-256color",
            initial_cols as u32,
            initial_rows as u32,
            0,
            0,
            &[],
        )
        .await?;
    channel.request_shell(true).await?;

    let _ = evt_tx.send(BackendEvent::Connected {
        banner_info: format!("{}@{}:{}", username, profile.host, profile.port),
        host_key_fingerprint: fp,
        auth_used,
    });

    // Open dedicated background SFTP session for the integrated explorer
    let sftp_session: Arc<tokio::sync::Mutex<Option<SftpSession>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    {
        let sess_sftp = Arc::clone(&session);
        let sftp_holder = Arc::clone(&sftp_session);
        let evt_sftp = evt_tx.clone();
        tokio::spawn(async move {
            if let Ok(sftp_ch) = sess_sftp.channel_open_session().await
                && sftp_ch.request_subsystem(true, "sftp").await.is_ok()
                && let Ok(sftp) = SftpSession::new(sftp_ch.into_stream()).await
            {
                let start_dir = sftp
                    .canonicalize(".")
                    .await
                    .unwrap_or_else(|_| "/".to_string());
                let _ = evt_sftp.send(BackendEvent::SftpReady {
                    home: start_dir.clone(),
                });
                if let Ok(entries) = list_sftp_directory(&sftp, &start_dir).await {
                    let _ = evt_sftp.send(BackendEvent::SftpDirListed {
                        current_path: start_dir,
                        entries,
                    });
                }
                *sftp_holder.lock().await = Some(sftp);
            }
        });
    }

    // Collect initial remote Linux server telemetry in background
    {
        let sess_telem = Arc::clone(&session);
        let evt_telem = evt_tx.clone();
        tokio::spawn(async move {
            if let Some(metrics) = fetch_remote_telemetry(&sess_telem).await {
                let _ = evt_telem.send(BackendEvent::TelemetryUpdated(metrics));
            }
        });
    }

    // Automatic execution of startup command (if configured)
    if !profile.startup_command.trim().is_empty() {
        let cmd_line = format!("{}\n", profile.startup_command.trim());
        let _ = channel.data(cmd_line.as_bytes()).await;
    }

    // Automatic execution of local script on remote session (if configured at startup)
    if !profile.local_script_path.trim().is_empty() {
        let script_path = PathBuf::from(profile.local_script_path.trim());
        if let Ok(script_content) = std::fs::read_to_string(&script_path) {
            let normalized = script_content.replace("\r\n", "\n");
            let _ = channel.data(normalized.as_bytes()).await;
            if !normalized.ends_with('\n') {
                let _ = channel.data(&b"\n"[..]).await;
            }
        }
    }

    let mut expect_rules = profile.logon_expect_rules.clone();
    let mut recent_text_window = String::new();

    let anti_idle_interval = if profile.keepalive_secs > 0 && !profile.anti_idle_string.is_empty() {
        Some(Duration::from_secs(profile.keepalive_secs as u64))
    } else {
        None
    };
    let mut anti_idle_timer =
        tokio::time::interval(anti_idle_interval.unwrap_or(Duration::from_secs(3600)));
    anti_idle_timer.tick().await;

    loop {
        tokio::select! {
            msg_opt = channel.wait() => {
                match msg_opt {
                    Some(ChannelMsg::Data { data }) => {
                        let bytes = data.to_vec();
                        let _ = evt_tx.send(BackendEvent::Output(bytes.clone()));

                        // Evaluate Expect/Logon automation rules
                        if expect_rules.iter().any(|r| r.enabled) {
                            recent_text_window.push_str(&String::from_utf8_lossy(&bytes));
                            if recent_text_window.len() > 2048 {
                                drain_prefix_utf8_safe(&mut recent_text_window, 1024);
                            }
                            for rule in &mut expect_rules {
                                if rule.enabled && !rule.trigger_prompt.is_empty() && recent_text_window.contains(&rule.trigger_prompt) {
                                    rule.enabled = false; // Execute once per connection
                                    let resp = format!("{}\n", rule.send_response);
                                    if rule.delay_ms > 0 {
                                        tokio::time::sleep(Duration::from_millis(rule.delay_ms)).await;
                                    }
                                    let _ = channel.data(resp.as_bytes()).await;
                                    recent_text_window.clear();
                                }
                            }
                        }
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        let _ = evt_tx.send(BackendEvent::Output(data.to_vec()));
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        let _ = evt_tx.send(BackendEvent::Disconnected(format!(
                            "{REMOTE_EXIT_REASON} (code de sortie : {})",
                            exit_status
                        )));
                        break;
                    }
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                        let _ = evt_tx.send(BackendEvent::Disconnected(
                            "Connexion SSH fermée par l'hôte distant".to_string(),
                        ));
                        break;
                    }
                    _ => {}
                }
            }
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(BackendCommand::SendInput(bytes)) => {
                        channel.data(&bytes[..]).await?;
                    }
                    Some(BackendCommand::Resize { cols, rows }) => {
                        let _ = channel.window_change(cols as u32, rows as u32, 0, 0).await;
                    }
                    Some(BackendCommand::ToggleSocks(port)) => {
                        if let Some((p, task)) = quick_socks.0.take() {
                            task.abort();
                            let _ = evt_tx.send(BackendEvent::SocksState(None));
                            let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
                                "SOCKS5 arrêté (127.0.0.1:{p})"
                            )));
                        } else {
                            let bind = format!("127.0.0.1:{port}");
                            match start_socks_proxy(Arc::clone(&session), &bind).await {
                                Ok(task) => {
                                    quick_socks.0 = Some((port, task));
                                    let _ = evt_tx.send(BackendEvent::SocksState(Some(port)));
                                    let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
                                        "SOCKS5 actif : {bind}"
                                    )));
                                }
                                Err(e) => {
                                    let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                                        "Échec SOCKS5 {bind} : {e}"
                                    )));
                                }
                            }
                        }
                    }
                    Some(BackendCommand::RefreshTelemetry) => {
                        let sess_telem = Arc::clone(&session);
                        let evt_telem = evt_tx.clone();
                        tokio::spawn(async move {
                            if let Some(metrics) = fetch_remote_telemetry(&sess_telem).await {
                                let _ = evt_telem.send(BackendEvent::TelemetryUpdated(metrics));
                            }
                        });
                    }
                    Some(BackendCommand::RunLocalScript(path)) => {
                        match std::fs::read_to_string(&path) {
                            Ok(content) => {
                                let normalized = content.replace("\r\n", "\n");
                                channel.data(normalized.as_bytes()).await?;
                                if !normalized.ends_with('\n') {
                                    channel.data(&b"\n"[..]).await?;
                                }
                                let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
                                    "Script local exécuté : {}",
                                    path.display()
                                )));
                            }
                            Err(e) => {
                                let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                                    "Impossible de lire le script {:?} : {}",
                                    path, e
                                )));
                            }
                        }
                    }
                    Some(BackendCommand::DeployPublicKey {
                        openssh_public_key,
                        private_key_path,
                        key_comment,
                    }) => {
                        match build_ssh_copy_id_script(&openssh_public_key) {
                            Ok(script) => {
                                let mut exec_done = false;
                                if let Ok(mut exec_ch) = session.channel_open_session().await
                                    && exec_ch.exec(true, script.as_str()).await.is_ok()
                                {
                                    let mut out = Vec::new();
                                    const MAX_DEPLOY_OUT: usize = 64 * 1024;
                                    let _ = tokio::time::timeout(Duration::from_secs(6), async {
                                        while let Some(msg) = exec_ch.wait().await {
                                            match msg {
                                                ChannelMsg::Data { data } => {
                                                    let remaining =
                                                        MAX_DEPLOY_OUT.saturating_sub(out.len());
                                                    if remaining == 0 {
                                                        break;
                                                    }
                                                    out.extend_from_slice(
                                                        &data[..data.len().min(remaining)],
                                                    );
                                                }
                                                ChannelMsg::Eof | ChannelMsg::Close => break,
                                                _ => {}
                                            }
                                        }
                                    })
                                    .await;
                                    let out_str = String::from_utf8_lossy(&out);
                                    if out_str.contains("CUTY_SSH_KEY_INSTALLED_OK")
                                        || out_str.contains("CUTY_SSH_KEY_ALREADY_PRESENT")
                                    {
                                        exec_done = true;
                                        let already_present =
                                            out_str.contains("CUTY_SSH_KEY_ALREADY_PRESENT");
                                        let _ = evt_tx.send(BackendEvent::PublicKeyDeployed {
                                            private_key_path: private_key_path.clone(),
                                            key_comment: key_comment.clone(),
                                            already_present,
                                        });
                                    }
                                }
                                if !exec_done {
                                    // Never inject raw shell commands into the interactive PTY
                                    // (could corrupt a foreground program like vim/sudo).
                                    let _ = evt_tx.send(BackendEvent::ErrorMessage(
                                        "Échec ssh-copy-id : le canal SSH exec n'a pas confirmé l'installation de la clé publique.".to_string(),
                                    ));
                                }
                            }
                            Err(e) => {
                                let _ = evt_tx.send(BackendEvent::ErrorMessage(format!(
                                    "Erreur ssh-copy-id : {}",
                                    e
                                )));
                            }
                        }
                    }
                    Some(BackendCommand::SftpListDir(dir)) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            if let Some(sftp) = guard.as_ref() {
                                let resolved = sftp.canonicalize(&dir).await.unwrap_or(dir);
                                match list_sftp_directory(sftp, &resolved).await {
                                    Ok(entries) => {
                                        let _ = evt_c.send(BackendEvent::SftpDirListed {
                                            current_path: resolved,
                                            entries,
                                        });
                                    }
                                    Err(e) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Erreur SFTP : {}",
                                            e
                                        )));
                                    }
                                }
                            } else {
                                let _ = evt_c.send(BackendEvent::SftpStatus(
                                    "Sous-système SFTP non disponible sur ce serveur".to_string(),
                                ));
                            }
                        });
                    }
                    Some(BackendCommand::SftpUpload { local_path, remote_path }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(run_sftp_upload(
                            sftp_ref,
                            evt_c,
                            local_path,
                            remote_path,
                        ));
                    }
                    Some(BackendCommand::SftpDownload { remote_path, local_path }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(run_sftp_download(
                            sftp_ref,
                            evt_c,
                            remote_path,
                            local_path,
                        ));
                    }
                    Some(BackendCommand::SftpChmod { remote_path, mode }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            let Some(sftp) = guard.as_ref() else { return };
                            let attrs = russh_sftp::protocol::FileAttributes {
                                permissions: Some(mode & 0o7777),
                                ..Default::default()
                            };
                            match sftp.set_metadata(remote_path.clone(), attrs).await {
                                Ok(()) => {
                                    let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                        "chmod {:04o} {}",
                                        mode & 0o7777,
                                        remote_path
                                    )));
                                    refresh_parent_listing(sftp, &remote_path, &evt_c).await;
                                }
                                Err(e) => {
                                    let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                        "Erreur chmod : {e}"
                                    )));
                                }
                            }
                        });
                    }
                    Some(BackendCommand::SftpSymlink { target, link_path }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            let Some(sftp) = guard.as_ref() else { return };
                            // OpenSSH's sftp-server reads the first SSH_FXP_SYMLINK field as the
                            // link *target* (the RFC draft names it the other way round).
                            match sftp.symlink(target.clone(), link_path.clone()).await {
                                Ok(()) => {
                                    let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                        "Lien créé : {link_path} -> {target}"
                                    )));
                                    refresh_parent_listing(sftp, &link_path, &evt_c).await;
                                }
                                Err(e) => {
                                    let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                        "Erreur lien symbolique : {e}"
                                    )));
                                }
                            }
                        });
                    }
                    Some(BackendCommand::SftpSha256(remote_path)) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            let Some(sftp) = guard.as_ref() else { return };
                            match sha256_remote_file(sftp, &remote_path).await {
                                Ok((sha256, size)) => {
                                    let _ = evt_c.send(BackendEvent::SftpHashResult {
                                        remote_path,
                                        sha256,
                                        size,
                                    });
                                }
                                Err(e) => {
                                    let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                        "Erreur SHA-256 : {e}"
                                    )));
                                }
                            }
                        });
                    }
                    Some(BackendCommand::SftpMirror {
                        local_dir,
                        remote_dir,
                        upload,
                        delete_extra,
                        dry_run,
                    }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            let Some(sftp) = guard.as_ref() else { return };
                            match mirror::run_mirror(
                                sftp,
                                &local_dir,
                                &remote_dir,
                                upload,
                                delete_extra,
                                dry_run,
                                &evt_c,
                            )
                            .await
                            {
                                Ok(sum) => {
                                    let summary = if dry_run {
                                        format!("{} action(s) prévue(s)", sum.lines.len())
                                    } else {
                                        format!(
                                            "{} copié(s), {} supprimé(s), {} erreur(s)",
                                            sum.copied, sum.deleted, sum.errors
                                        )
                                    };
                                    let _ = evt_c.send(BackendEvent::SftpMirrorReport {
                                        lines: sum.lines,
                                        summary,
                                        dry_run,
                                    });
                                    if !dry_run {
                                        refresh_dir_listing(sftp, &remote_dir, &evt_c).await;
                                    }
                                }
                                Err(e) => {
                                    let _ = evt_c.send(BackendEvent::SftpMirrorReport {
                                        lines: Vec::new(),
                                        summary: format!("Erreur miroir : {e:#}"),
                                        dry_run,
                                    });
                                }
                            }
                        });
                    }
                    Some(BackendCommand::SftpMkdir(remote_dir)) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            if let Some(sftp) = guard.as_ref() {
                                match sftp.create_dir(&remote_dir).await {
                                    Ok(_) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Dossier créé : {}",
                                            remote_dir
                                        )));
                                    }
                                    Err(e) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Erreur création dossier : {}",
                                            e
                                        )));
                                    }
                                }
                            }
                        });
                    }
                    Some(BackendCommand::SftpRename { old_path, new_path }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            if let Some(sftp) = guard.as_ref() {
                                match sftp.rename(&old_path, &new_path).await {
                                    Ok(_) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Renommé : {} -> {}",
                                            old_path, new_path
                                        )));
                                    }
                                    Err(e) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Erreur renommage : {}",
                                            e
                                        )));
                                    }
                                }
                            }
                        });
                    }
                    Some(BackendCommand::SftpDelete { remote_path, is_dir }) => {
                        let sftp_ref = Arc::clone(&sftp_session);
                        let evt_c = evt_tx.clone();
                        tokio::spawn(async move {
                            let guard = sftp_ref.lock().await;
                            if let Some(sftp) = guard.as_ref() {
                                let res = if is_dir {
                                    sftp.remove_dir(&remote_path).await
                                } else {
                                    sftp.remove_file(&remote_path).await
                                };
                                match res {
                                    Ok(_) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Supprimé : {}",
                                            remote_path
                                        )));
                                    }
                                    Err(e) => {
                                        let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                                            "Erreur suppression : {}",
                                            e
                                        )));
                                    }
                                }
                            }
                        });
                    }
                    Some(BackendCommand::QueryShellCwd) => {
                        let sess_cwd = Arc::clone(&session);
                        let evt_cwd = evt_tx.clone();
                        tokio::spawn(async move {
                            let cwd = probe_shell_cwd(&sess_cwd).await;
                            let _ = evt_cwd.send(BackendEvent::ShellCwd(cwd));
                        });
                    }
                    Some(BackendCommand::Disconnect) | None => {
                        let _ = channel.eof().await;
                        let _ = session
                            .disconnect(Disconnect::ByApplication, "Closed by user", "fr")
                            .await;
                        let _ = evt_tx
                            .send(BackendEvent::Disconnected(USER_DISCONNECT_REASON.to_string()));
                        break;
                    }
                    _ => {}
                }
            }
            _ = anti_idle_timer.tick(), if anti_idle_interval.is_some() => {
                if !profile.anti_idle_string.is_empty() {
                    let _ = channel.data(profile.anti_idle_string.as_bytes()).await;
                }
            }
        }
    }

    Ok(())
}

/// Drains the oldest bytes of `s` so at most `keep_bytes` remain, aligning to a
/// valid UTF-8 character boundary so multi-byte network output can never panic.
fn drain_prefix_utf8_safe(s: &mut String, keep_bytes: usize) {
    if s.len() <= keep_bytes {
        return;
    }
    let mut drain = s.len() - keep_bytes;
    while drain < s.len() && !s.is_char_boundary(drain) {
        drain += 1;
    }
    s.drain(..drain);
}

/// Minimal SOCKS5 server side (RFC 1928): no authentication, CONNECT only.
/// Returns the requested destination `(host, port)` after answering the greeting.
async fn socks5_negotiate<S>(s: &mut S) -> Result<(String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    anyhow::ensure!(head[0] == 5, "not a SOCKS5 client");
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xFF]).await?;
        anyhow::bail!("no acceptable SOCKS5 auth method");
    }
    s.write_all(&[5, 0]).await?;

    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    anyhow::ensure!(req[0] == 5 && req[2] == 0, "bad SOCKS5 request");
    if req[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        anyhow::bail!("unsupported SOCKS5 command {}", req[1]);
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            anyhow::ensure!(len[0] > 0, "empty SOCKS5 domain");
            let mut name = vec![0u8; len[0] as usize];
            s.read_exact(&mut name).await?;
            let domain = String::from_utf8(name).context("invalid SOCKS5 host name")?;
            anyhow::ensure!(
                !domain.chars().any(|c| c.is_control() || c.is_whitespace()),
                "invalid characters in SOCKS5 domain"
            );
            domain
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        other => {
            s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            anyhow::bail!("unsupported SOCKS5 address type {other}");
        }
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    let port_num = u16::from_be_bytes(port);
    anyhow::ensure!(port_num > 0, "invalid SOCKS5 port 0");
    Ok((host, port_num))
}

/// Parses an HTTP `CONNECT host:port HTTP/1.x` request head. Only CONNECT is supported;
/// rejects body-carrying headers (`Content-Length`/`Transfer-Encoding`) to prevent smuggling.
fn parse_http_connect(head: &str) -> Option<(String, u16)> {
    let mut lines = head.lines();
    let line = lines.next()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let authority = parts.next()?;
    let version = parts.next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return None;
    }
    for header in lines {
        if let Some((name, _)) = header.split_once(':') {
            let n = name.trim();
            if n.eq_ignore_ascii_case("content-length")
                || n.eq_ignore_ascii_case("transfer-encoding")
            {
                return None;
            }
        }
    }
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, tail) = rest.split_once(']')?;
        (ipv6, tail.strip_prefix(':')?)
    } else {
        authority.rsplit_once(':')?
    };
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Reads an HTTP proxy request head (up to the blank line, 8 KiB max) and returns the
/// requested `CONNECT` destination. Other methods get a `405` and an error.
async fn http_connect_negotiate<S>(s: &mut S) -> Result<(String, u16)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        anyhow::ensure!(head.len() < 8192, "HTTP proxy request too large");
        s.read_exact(&mut byte).await?;
        head.push(byte[0]);
    }
    match parse_http_connect(&String::from_utf8_lossy(&head)) {
        Some(dest) => Ok(dest),
        None => {
            s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\n\r\n")
                .await?;
            anyhow::bail!("only HTTP CONNECT is supported");
        }
    }
}

/// Binds `bind` and serves SOCKS5 and HTTP CONNECT clients (detected from the first byte)
/// through SSH `direct-tcpip` channels, bounded by concurrency and handshake timeouts.
async fn start_socks_proxy(
    session: Arc<client::Handle<SshClientHandler>>,
    bind: &str,
) -> Result<tokio::task::JoinHandle<()>> {
    const MAX_PROXY_CONNS: usize = 256;
    const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

    let listener = TcpListener::bind(bind).await?;
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNS));
    Ok(tokio::spawn(async move {
        while let Ok((mut local, peer)) = listener.accept().await {
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                drop(local);
                continue;
            };
            let session = Arc::clone(&session);
            tokio::spawn(async move {
                let _permit = permit;
                let mut first = [0u8; 1];
                let peek_ok = tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, local.peek(&mut first))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(0);
                if peek_ok == 0 {
                    return;
                }
                let http = first[0] != 5;
                let negotiated = tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, async {
                    if http {
                        http_connect_negotiate(&mut local).await
                    } else {
                        socks5_negotiate(&mut local).await
                    }
                })
                .await;
                let Ok(Ok((host, port))) = negotiated else {
                    return;
                };
                match session
                    .channel_open_direct_tcpip(
                        host,
                        port as u32,
                        peer.ip().to_string(),
                        peer.port() as u32,
                    )
                    .await
                {
                    Ok(channel) => {
                        let ok_reply: &[u8] = if http {
                            b"HTTP/1.1 200 Connection Established\r\n\r\n"
                        } else {
                            &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
                        };
                        if local.write_all(ok_reply).await.is_ok() {
                            let mut stream = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut local, &mut stream).await;
                        }
                    }
                    Err(_) => {
                        let fail_reply: &[u8] = if http {
                            b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
                        } else {
                            &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]
                        };
                        let _ = local.write_all(fail_reply).await;
                    }
                }
            });
        }
    }))
}

async fn list_sftp_directory(sftp: &SftpSession, dir: &str) -> Result<Vec<SftpFileEntry>> {
    let read_dir = sftp.read_dir(dir).await?;
    let mut list = Vec::new();
    for entry in read_dir {
        let meta = entry.metadata();
        let ft = entry.file_type();
        list.push(SftpFileEntry {
            name: entry.file_name(),
            full_path: entry.path(),
            is_dir: ft.is_dir(),
            is_symlink: ft.is_symlink(),
            size: meta.size.unwrap_or(0),
            permissions: meta.permissions.unwrap_or(0),
            mtime: meta.mtime.unwrap_or(0),
        });
    }
    list.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    Ok(list)
}

/// Suffix of the in-progress file of an SFTP transfer (resumable).
const PART_SUFFIX: &str = ".cutypart";

/// Offset to resume a transfer from: the partial size if it is strictly inside the file.
fn resume_offset(existing: u64, total: u64) -> u64 {
    if existing > 0 && existing < total {
        existing
    } else {
        0
    }
}

/// Streams a remote file through SHA-256. Returns `(hex digest, size)`.
async fn sha256_remote_file(sftp: &SftpSession, remote_path: &str) -> Result<(String, u64)> {
    use sha2::{Digest, Sha256};
    let mut file = sftp.open(remote_path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), size))
}

/// Re-lists `dir` and publishes it to the UI (errors ignored: purely a refresh).
async fn refresh_dir_listing(
    sftp: &SftpSession,
    dir: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) {
    if let Ok(entries) = list_sftp_directory(sftp, dir).await {
        let _ = evt_tx.send(BackendEvent::SftpDirListed {
            current_path: dir.to_string(),
            entries,
        });
    }
}

/// Re-lists the folder containing `path`.
async fn refresh_parent_listing(
    sftp: &SftpSession,
    path: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) {
    if let Some((parent, _)) = path.rsplit_once('/') {
        let dir = if parent.is_empty() { "/" } else { parent };
        refresh_dir_listing(sftp, dir, evt_tx).await;
    }
}

/// Body of the `BackendCommand::SftpUpload` handler: locks the shared SFTP
/// session for the whole transfer (uploads are serialized), transfers a file
/// or a whole tree, then reports status and refreshes the remote listing.
/// Extracted as a function so tests run the exact production code path.
pub(crate) async fn run_sftp_upload(
    sftp_ref: Arc<tokio::sync::Mutex<Option<SftpSession>>>,
    evt_c: UnboundedSender<BackendEvent>,
    local_path: PathBuf,
    remote_path: String,
) {
    let guard = sftp_ref.lock().await;
    let Some(sftp) = guard.as_ref() else {
        return;
    };
    let is_dir = tokio::fs::metadata(&local_path)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let result = if is_dir {
        upload_sftp_tree(sftp, &local_path, &remote_path, &evt_c).await
    } else {
        upload_sftp_file(sftp, &local_path, &remote_path, &evt_c).await
    };
    match result {
        Ok(bytes_len) => {
            let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                "Upload réussi : {} ({} octets)",
                remote_path, bytes_len
            )));
            if is_dir {
                // Mark the folder's queue entry as completed;
                // its children were reported individually.
                let _ = evt_c.send(BackendEvent::SftpProgress {
                    filename: remote_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&remote_path)
                        .to_string(),
                    transferred: bytes_len,
                    total: bytes_len,
                    is_upload: true,
                    done: true,
                });
            }
            if let Some((parent_dir, _)) = remote_path.rsplit_once('/') {
                let dir = if parent_dir.is_empty() {
                    "/"
                } else {
                    parent_dir
                };
                if let Ok(entries) = list_sftp_directory(sftp, dir).await {
                    let _ = evt_c.send(BackendEvent::SftpDirListed {
                        current_path: dir.to_string(),
                        entries,
                    });
                }
            }
        }
        Err(e) => {
            let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                "Échec upload SFTP : {}",
                e
            )));
        }
    }
}

/// Body of the `BackendCommand::SftpDownload` handler, extracted like
/// [`run_sftp_upload`] so tests exercise the production code path.
pub(crate) async fn run_sftp_download(
    sftp_ref: Arc<tokio::sync::Mutex<Option<SftpSession>>>,
    evt_c: UnboundedSender<BackendEvent>,
    remote_path: String,
    local_path: PathBuf,
) {
    let guard = sftp_ref.lock().await;
    let Some(sftp) = guard.as_ref() else {
        return;
    };
    let is_dir = sftp
        .metadata(&remote_path)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let result = if is_dir {
        download_sftp_tree(sftp, &remote_path, &local_path, &evt_c).await
    } else {
        download_sftp_file(sftp, &remote_path, &local_path, &evt_c).await
    };
    match result {
        Ok(bytes_len) => {
            let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                "Téléchargé vers {} ({} octets)",
                local_path.display(),
                bytes_len
            )));
            if is_dir {
                // Mark the folder's queue entry as completed;
                // its children were reported individually.
                let _ = evt_c.send(BackendEvent::SftpProgress {
                    filename: remote_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&remote_path)
                        .to_string(),
                    transferred: bytes_len,
                    total: bytes_len,
                    is_upload: false,
                    done: true,
                });
            }
        }
        Err(e) => {
            let _ = evt_c.send(BackendEvent::SftpStatus(format!(
                "Échec téléchargement SFTP : {}",
                e
            )));
        }
    }
}

async fn upload_sftp_file(
    sftp: &SftpSession,
    local_path: &Path,
    remote_path: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Result<u64> {
    let filename = local_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| remote_path.to_string());
    let meta = tokio::fs::metadata(local_path).await?;
    let total = meta.len();
    let mut local_file = tokio::fs::File::open(local_path).await?;

    // Data goes to `<name>.cutypart` and is renamed once complete, so an interrupted
    // transfer can resume from the bytes already on the server.
    let part_path = format!("{remote_path}{PART_SUFFIX}");
    let existing = sftp
        .metadata(&part_path)
        .await
        .ok()
        .and_then(|m| m.size)
        .unwrap_or(0);
    let resume_from = resume_offset(existing, total);
    let mut remote_file = if resume_from > 0 {
        let mut f = sftp.open_with_flags(&part_path, OpenFlags::WRITE).await?;
        f.seek(std::io::SeekFrom::Start(resume_from)).await?;
        local_file
            .seek(std::io::SeekFrom::Start(resume_from))
            .await?;
        f
    } else {
        sftp.open_with_flags(
            &part_path,
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
        )
        .await?
    };

    let mut buf = vec![0u8; 64 * 1024];
    let mut transferred: u64 = resume_from;
    let _ = evt_tx.send(BackendEvent::SftpProgress {
        filename: filename.clone(),
        transferred,
        total,
        is_upload: true,
        done: false,
    });

    loop {
        let n = local_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        remote_file.write_all(&buf[..n]).await?;
        transferred += n as u64;
        let _ = evt_tx.send(BackendEvent::SftpProgress {
            filename: filename.clone(),
            transferred,
            total,
            is_upload: true,
            done: false,
        });
    }
    remote_file.flush().await?;
    remote_file.shutdown().await?;
    drop(remote_file);
    if sftp.metadata(remote_path).await.is_ok() {
        let _ = sftp.remove_file(remote_path).await;
    }
    sftp.rename(&part_path, remote_path).await?;
    let _ = evt_tx.send(BackendEvent::SftpProgress {
        filename,
        transferred,
        total,
        is_upload: true,
        done: true,
    });
    Ok(transferred)
}

/// Returns true if `c` is a Unicode bidirectional override/isolate control
/// character that can disguise file extensions (e.g., RLO `\u{202E}`).
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Validates a single untrusted remote SFTP entry name so joining it onto a
/// local directory can never escape the target root on Windows or Unix.
///
/// Rejects empty strings, `.`, `..`, path separators (`/` and `\`), colons
/// (Windows drive letters and NTFS Alternate Data Streams), NUL / control /
/// BiDi characters, trailing dots or spaces, and Windows reserved device names.
pub(crate) fn validate_sftp_entry_name(name: &str) -> Result<&str> {
    if name.is_empty() || name == "." || name == ".." {
        anyhow::bail!("invalid remote SFTP entry name: {name:?}");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        anyhow::bail!("unsafe trailing dot/space in remote SFTP entry name: {name:?}");
    }
    if name
        .chars()
        .any(|c| matches!(c, '/' | '\\' | ':' | '\0') || c.is_control() || is_bidi_control(c))
    {
        anyhow::bail!("unsafe character in remote SFTP entry name: {name:?}");
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        anyhow::bail!("Windows reserved device name in remote SFTP entry: {name:?}");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(name),
        _ => anyhow::bail!("non-normal path component in remote SFTP entry: {name:?}"),
    }
}

/// Safely joins a single validated remote SFTP entry name beneath `base`,
/// refusing symlinks and ensuring canonical containment when `base` exists.
pub(crate) fn safe_join_under(base: &Path, name: &str) -> Result<PathBuf> {
    let clean = validate_sftp_entry_name(name)?;
    let joined = base.join(clean);
    if let Ok(meta) = std::fs::symlink_metadata(&joined)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!(
            "refusing to write through local symlink: {}",
            joined.display()
        );
    }
    if let (Ok(canon_base), Ok(canon_parent)) = (
        std::fs::canonicalize(base),
        joined
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing parent"))
            .and_then(|p| std::fs::canonicalize(p).map_err(Into::into)),
    ) && !canon_parent.starts_with(&canon_base)
    {
        anyhow::bail!(
            "resolved local target escapes base directory: {}",
            joined.display()
        );
    }
    Ok(joined)
}

/// Safely joins a `/`-separated relative path (used by SFTP mirror) beneath `base`,
/// validating every segment and refusing symlink escapes.
pub(crate) fn safe_join_rel_under(base: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() {
        anyhow::bail!("empty relative SFTP path");
    }
    let mut cur = base.to_path_buf();
    for seg in rel.split('/') {
        let clean = validate_sftp_entry_name(seg)?;
        cur = cur.join(clean);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            anyhow::bail!("refusing to traverse local symlink: {}", cur.display());
        }
    }
    Ok(cur)
}

/// Attaches a Windows Mark-of-the-Web (`Zone.Identifier` ADS, ZoneId=3) to an
/// SFTP-downloaded file so Windows SmartScreen and Office Protected View treat
/// it as coming from an untrusted remote source.
pub(crate) fn write_mark_of_the_web(path: &Path) {
    #[cfg(windows)]
    {
        let mut ads = path.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        let _ = std::fs::write(ads, b"[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

fn check_download_size(expected: Option<u64>, received: u64) -> Result<()> {
    if let Some(size) = expected
        && received < size
    {
        anyhow::bail!("Incomplete SFTP download: received {received} of {size} bytes");
    }
    Ok(())
}

async fn download_sftp_file(
    sftp: &SftpSession,
    remote_path: &str,
    local_path: &Path,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Result<u64> {
    if let Ok(meta) = tokio::fs::symlink_metadata(local_path).await
        && meta.file_type().is_symlink()
    {
        anyhow::bail!(
            "refusing to overwrite local symlink: {}",
            local_path.display()
        );
    }
    let filename = local_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| remote_path.to_string());
    let total = sftp
        .metadata(remote_path)
        .await
        .ok()
        .and_then(|m| m.size)
        .unwrap_or(0);
    let mut remote_file = sftp.open(remote_path).await?;

    // Same scheme as uploads: write to `<name>.cutypart`, resume it if a previous try was cut.
    let mut part_name = local_path.as_os_str().to_owned();
    part_name.push(PART_SUFFIX);
    let part_path = PathBuf::from(part_name);
    if let Ok(meta) = tokio::fs::symlink_metadata(&part_path).await
        && meta.file_type().is_symlink()
    {
        anyhow::bail!(
            "refusing to write through partial symlink: {}",
            part_path.display()
        );
    }
    let existing = tokio::fs::metadata(&part_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let resume_from = resume_offset(existing, total);
    let mut local_file = if resume_from > 0 {
        remote_file
            .seek(std::io::SeekFrom::Start(resume_from))
            .await?;
        tokio::fs::OpenOptions::new()
            .append(true)
            .open(&part_path)
            .await?
    } else {
        tokio::fs::File::create(&part_path).await?
    };

    let mut buf = vec![0u8; 64 * 1024];
    let mut transferred: u64 = resume_from;
    let _ = evt_tx.send(BackendEvent::SftpProgress {
        filename: filename.clone(),
        transferred,
        total,
        is_upload: false,
        done: false,
    });

    loop {
        let n = remote_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        local_file.write_all(&buf[..n]).await?;
        transferred += n as u64;
        let _ = evt_tx.send(BackendEvent::SftpProgress {
            filename: filename.clone(),
            transferred,
            total: total.max(transferred),
            is_upload: false,
            done: false,
        });
    }
    local_file.flush().await?;
    drop(local_file);
    check_download_size(Some(total), transferred)?;
    write_mark_of_the_web(&part_path);
    tokio::fs::rename(&part_path, local_path).await?;
    let _ = evt_tx.send(BackendEvent::SftpProgress {
        filename,
        transferred,
        total: total.max(transferred),
        is_upload: false,
        done: true,
    });
    Ok(transferred)
}

/// Joins a remote directory path and a name with a single `/` separator.
pub(crate) fn join_remote(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// Recursively downloads a remote directory tree into `local_dir`.
/// Symlinks are skipped, like the mirror tool. Returns the bytes transferred.
/// A failed child is reported and skipped so one unreadable file does not
/// abort the whole folder. Iterative with an explicit stack: async recursion
/// would need boxing.
pub(crate) async fn download_sftp_tree(
    sftp: &SftpSession,
    remote_root: &str,
    local_root: &Path,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Result<u64> {
    tokio::fs::create_dir_all(local_root).await?;
    let mut total = 0u64;
    let mut stack = vec![(remote_root.to_string(), local_root.to_path_buf())];
    while let Some((remote_dir, local_dir)) = stack.pop() {
        for entry in list_sftp_directory(sftp, &remote_dir).await? {
            if entry.name == "." || entry.name == ".." || entry.is_symlink {
                continue;
            }
            let local_child = match safe_join_under(&local_dir, &entry.name) {
                Ok(p) => p,
                Err(e) => {
                    let _ = evt_tx.send(BackendEvent::SftpStatus(format!(
                        "Entrée SFTP distante ignorée (nom dangereux) {} : {e}",
                        entry.full_path
                    )));
                    continue;
                }
            };
            if entry.is_dir {
                tokio::fs::create_dir_all(&local_child).await?;
                stack.push((entry.full_path.clone(), local_child));
            } else {
                match download_sftp_file(sftp, &entry.full_path, &local_child, evt_tx).await {
                    Ok(n) => total += n,
                    Err(e) => {
                        let _ = evt_tx.send(BackendEvent::SftpStatus(format!(
                            "Erreur téléchargement {} : {e}",
                            entry.full_path
                        )));
                    }
                }
            }
        }
    }
    Ok(total)
}

/// Recursively uploads a local directory tree to `remote_dir`
/// (symlinks are skipped). Returns the bytes transferred. A failed child is
/// reported and skipped so one locked file does not abort the whole folder.
pub(crate) async fn upload_sftp_tree(
    sftp: &SftpSession,
    local_root: &Path,
    remote_root: &str,
    evt_tx: &UnboundedSender<BackendEvent>,
) -> Result<u64> {
    // Missing parents are common when the target folder is new on the server;
    // a real permission failure surfaces on the first file transfer.
    let _ = sftp.create_dir(remote_root).await;
    let mut total = 0u64;
    let mut stack = vec![(local_root.to_path_buf(), remote_root.to_string())];
    while let Some((local_dir, remote_dir)) = stack.pop() {
        let mut rd = tokio::fs::read_dir(&local_dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            let remote_child = join_remote(&remote_dir, &name);
            let ft = entry.file_type().await?;
            if ft.is_dir() {
                let _ = sftp.create_dir(&remote_child).await;
                stack.push((entry.path(), remote_child));
            } else if ft.is_file() {
                match upload_sftp_file(sftp, &entry.path(), &remote_child, evt_tx).await {
                    Ok(n) => total += n,
                    Err(e) => {
                        let _ = evt_tx.send(BackendEvent::SftpStatus(format!(
                            "Erreur envoi {} : {e}",
                            entry.path().display()
                        )));
                    }
                }
            }
        }
    }
    Ok(total)
}

/// Telnet connection (RFC 854 IAC, NAWS, TTYPE, SGA + Auto-login) and Raw TCP
async fn run_tcp_or_telnet_session(
    mut profile: SessionProfile,
    is_telnet: bool,
    initial_cols: u16,
    initial_rows: u16,
    mut cmd_rx: UnboundedReceiver<BackendCommand>,
    evt_tx: UnboundedSender<BackendEvent>,
) -> Result<()> {
    let (parsed_user, clean_host) = split_user_and_host(&profile.host, &profile.username);
    profile.username = parsed_user;
    profile.host = clean_host;

    let addr = format!("{}:{}", profile.host.trim(), profile.port);
    let _ = evt_tx.send(BackendEvent::StatusMessage(format!(
        "Connexion {} vers {}...",
        if is_telnet { "Telnet" } else { "Raw TCP" },
        addr
    )));

    let mut stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .context("Délai dépassé lors de la connexion TCP")?
        .context("Impossible de se connecter à l'hôte")?;

    let _ = evt_tx.send(BackendEvent::Connected {
        banner_info: addr.clone(),
        host_key_fingerprint: None,
        auth_used: if is_telnet {
            "Telnet RFC 854".to_string()
        } else {
            "Raw TCP".to_string()
        },
    });

    if !profile.startup_command.trim().is_empty() && !is_telnet {
        let cmd = format!("{}\r\n", profile.startup_command.trim());
        let _ = stream.write_all(cmd.as_bytes()).await;
    }

    let mut buf = [0u8; 4096];
    let mut cur_cols = initial_cols;
    let mut cur_rows = initial_rows;
    let mut auto_user_sent = false;
    let mut auto_pass_sent = false;
    let mut user_interacted = false;
    let connected_at = std::time::Instant::now();
    let mut recent_text = String::new();

    loop {
        tokio::select! {
            read_res = stream.read(&mut buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = evt_tx.send(BackendEvent::Disconnected("Connexion TCP fermée par l'hôte".to_string()));
                        break;
                    }
                    Ok(n) => {
                        let chunk = &buf[..n];
                        let display_bytes = if is_telnet {
                            process_telnet_iac(chunk, &mut stream, cur_cols, cur_rows).await?
                        } else {
                            chunk.to_vec()
                        };

                        if !display_bytes.is_empty() {
                            let _ = evt_tx.send(BackendEvent::Output(display_bytes.clone()));

                            // Telnet-only logon automation: restricted to initial 30 s window,
                            // disarmed once the user interacts manually, and matched at prompt end.
                            if is_telnet
                                && !user_interacted
                                && connected_at.elapsed() < Duration::from_secs(30)
                                && ((profile.auto_login && !auto_user_sent && !profile.username.is_empty())
                                    || (profile.auto_password && !auto_pass_sent && !profile.password.is_empty()))
                            {
                                recent_text.push_str(&String::from_utf8_lossy(&display_bytes));
                                if recent_text.len() > 1024 {
                                    drain_prefix_utf8_safe(&mut recent_text, 512);
                                }
                                let tail = recent_text.trim_end().to_lowercase();
                                if profile.auto_login
                                    && !auto_user_sent
                                    && !profile.username.is_empty()
                                    && (tail.ends_with("login:") || tail.ends_with("username:"))
                                {
                                    auto_user_sent = true;
                                    let u = format!("{}\r\n", profile.username);
                                    let _ = stream.write_all(u.as_bytes()).await;
                                    recent_text.clear();
                                } else if profile.auto_password
                                    && !auto_pass_sent
                                    && !profile.password.is_empty()
                                    && (auto_user_sent || profile.username.is_empty())
                                    && tail.ends_with("password:")
                                {
                                    auto_pass_sent = true;
                                    let p = format!("{}\r\n", profile.password);
                                    let _ = stream.write_all(p.as_bytes()).await;
                                    recent_text.clear();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = evt_tx.send(BackendEvent::Disconnected(format!("Erreur lecture TCP : {}", e)));
                        break;
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(BackendCommand::SendInput(bytes)) => {
                        user_interacted = true;
                        stream.write_all(&bytes).await?;
                    }
                    Some(BackendCommand::Resize { cols, rows }) => {
                        cur_cols = cols;
                        cur_rows = rows;
                        if is_telnet {
                            let naws = [
                                255, 250, 31,
                                (cols >> 8) as u8, (cols & 0xFF) as u8,
                                (rows >> 8) as u8, (rows & 0xFF) as u8,
                                255, 240,
                            ];
                            let _ = stream.write_all(&naws).await;
                        }
                    }
                    Some(BackendCommand::Disconnect) | None => {
                        let _ = evt_tx
                            .send(BackendEvent::Disconnected(USER_DISCONNECT_REASON.to_string()));
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn process_telnet_iac(
    input: &[u8],
    stream: &mut TcpStream,
    cols: u16,
    rows: u16,
) -> Result<Vec<u8>> {
    const IAC: u8 = 255;
    const DONT: u8 = 254;
    const DO: u8 = 253;
    const WONT: u8 = 252;
    const WILL: u8 = 251;
    const SB: u8 = 250;
    const SE: u8 = 240;

    const OPT_ECHO: u8 = 1;
    const OPT_SGA: u8 = 3;
    const OPT_TTYPE: u8 = 24;
    const OPT_NAWS: u8 = 31;

    let mut clean = Vec::with_capacity(input.len());
    let mut reply = Vec::new();
    let mut i = 0;

    while i < input.len() {
        if input[i] != IAC {
            clean.push(input[i]);
            i += 1;
            continue;
        }
        if i + 1 >= input.len() {
            break;
        }
        let cmd = input[i + 1];
        if cmd == IAC {
            clean.push(IAC);
            i += 2;
            continue;
        }
        if (cmd == DO || cmd == DONT || cmd == WILL || cmd == WONT) && i + 2 < input.len() {
            let opt = input[i + 2];
            match (cmd, opt) {
                (DO, OPT_TTYPE) => {
                    reply.extend_from_slice(&[IAC, WILL, OPT_TTYPE]);
                }
                (DO, OPT_NAWS) => {
                    reply.extend_from_slice(&[
                        IAC,
                        WILL,
                        OPT_NAWS,
                        IAC,
                        SB,
                        OPT_NAWS,
                        (cols >> 8) as u8,
                        (cols & 0xFF) as u8,
                        (rows >> 8) as u8,
                        (rows & 0xFF) as u8,
                        IAC,
                        SE,
                    ]);
                }
                (DO, OPT_SGA) => {
                    reply.extend_from_slice(&[IAC, WILL, OPT_SGA]);
                }
                (DO, o) => {
                    reply.extend_from_slice(&[IAC, WONT, o]);
                }
                (WILL, OPT_ECHO) | (WILL, OPT_SGA) => {
                    reply.extend_from_slice(&[IAC, DO, opt]);
                }
                (WILL, o) => {
                    reply.extend_from_slice(&[IAC, DONT, o]);
                }
                _ => {}
            }
            i += 3;
        } else if cmd == SB {
            let mut end = i + 2;
            while end + 1 < input.len() && !(input[end] == IAC && input[end + 1] == SE) {
                end += 1;
            }
            if i + 3 < input.len() && input[i + 2] == OPT_TTYPE && input[i + 3] == 1 {
                reply.extend_from_slice(&[IAC, SB, OPT_TTYPE, 0]);
                reply.extend_from_slice(b"xterm-256color");
                reply.extend_from_slice(&[IAC, SE]);
            }
            i = (end + 2).min(input.len());
        } else {
            i += 2;
        }
    }

    if !reply.is_empty() {
        stream.write_all(&reply).await?;
    }
    Ok(clean)
}

/// Windows Local Shell via ConPTY (`portable-pty`): PowerShell, CMD, WSL, Cygwin
fn run_local_pty_session(
    profile: SessionProfile,
    initial_cols: u16,
    initial_rows: u16,
    mut cmd_rx: UnboundedReceiver<BackendCommand>,
    evt_tx: UnboundedSender<BackendEvent>,
) -> Result<()> {
    let pty_system = NativePtySystem::default();
    let pair = pty_system.openpty(PtySize {
        rows: initial_rows.max(5),
        cols: initial_cols.max(20),
        pixel_width: 0,
        pixel_height: 0,
    })?;

    let raw_shell = if profile.local_shell_cmd.trim().is_empty() {
        "powershell.exe".to_string()
    } else {
        profile.local_shell_cmd.trim().to_string()
    };
    let shell_cmd = resolve_system_shell_executable(&raw_shell);

    let cmd = CommandBuilder::new(&shell_cmd);
    let mut child = pair
        .slave
        .spawn_command(cmd)
        .with_context(|| format!("Impossible de démarrer le shell local '{}'", shell_cmd))?;
    drop(pair.slave);

    let _ = evt_tx.send(BackendEvent::Connected {
        banner_info: format!("Shell Local ({})", shell_cmd),
        host_key_fingerprint: None,
        auth_used: "Windows ConPTY".to_string(),
    });

    let mut reader = pair.master.try_clone_reader()?;
    let mut writer = pair.master.take_writer()?;

    if !profile.startup_command.trim().is_empty() {
        let line = format!("{}\r\n", profile.startup_command.trim());
        let _ = writer.write_all(line.as_bytes());
    }

    let evt_reader = evt_tx.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = evt_reader.send(BackendEvent::Disconnected(
                        "Processus shell local terminé".to_string(),
                    ));
                    break;
                }
                Ok(n) => {
                    if evt_reader
                        .send(BackendEvent::Output(buf[..n].to_vec()))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = evt_reader
                        .send(BackendEvent::Disconnected("Shell local fermé".to_string()));
                    break;
                }
            }
        }
    });

    while let Some(cmd) = cmd_rx.blocking_recv() {
        match cmd {
            BackendCommand::SendInput(bytes) => {
                let _ = writer.write_all(&bytes);
                let _ = writer.flush();
            }
            BackendCommand::Resize { cols, rows } => {
                let _ = pair.master.resize(PtySize {
                    rows: rows.max(5),
                    cols: cols.max(20),
                    pixel_width: 0,
                    pixel_height: 0,
                });
            }
            BackendCommand::RunLocalScript(path) => {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    let _ = writer.write_all(content.as_bytes());
                    let _ = writer.write_all(b"\r\n");
                    let _ = writer.flush();
                }
            }
            BackendCommand::Disconnect => {
                let _ = child.kill();
                break;
            }
            _ => {}
        }
    }

    Ok(())
}

/// Resolves standard bare Windows shell names to their `%SystemRoot%\System32`
/// absolute paths so portable launches cannot be hijacked by a planted binary in CWD.
fn resolve_system_shell_executable(shell: &str) -> String {
    #[cfg(windows)]
    {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys32 = PathBuf::from(sysroot).join("System32");
        if shell.eq_ignore_ascii_case("powershell.exe") {
            let p = sys32
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            if p.exists() {
                return p.to_string_lossy().into_owned();
            }
        } else if shell.eq_ignore_ascii_case("cmd.exe") {
            let p = sys32.join("cmd.exe");
            if p.exists() {
                return p.to_string_lossy().into_owned();
            }
        } else if shell.eq_ignore_ascii_case("wsl.exe") {
            let p = sys32.join("wsl.exe");
            if p.exists() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    shell.to_string()
}

/// Maximum bytes buffered from short-lived background SSH `exec` probes (prevents client OOM DoS).
const MAX_PROBE_BYTES: usize = 64 * 1024;

/// Collects non-intrusive system metrics (hostname, kernel, uptime, loadavg, RAM, root disk)
/// over a short-lived SSH exec channel without disturbing the interactive terminal.
async fn fetch_remote_telemetry(
    session: &client::Handle<SshClientHandler>,
) -> Option<RemoteServerMetrics> {
    let mut ch = session.channel_open_session().await.ok()?;
    let script = concat!(
        "hostname 2>/dev/null || echo unknown; ",
        "uname -sr 2>/dev/null || echo Linux; ",
        "uptime -p 2>/dev/null || uptime 2>/dev/null || echo -; ",
        "cat /proc/loadavg 2>/dev/null || echo 0.00; ",
        "free -m 2>/dev/null | awk '/^Mem:/ {print $3, $2}'; ",
        "df -P -h / 2>/dev/null | awk 'NR==2 {print $5, $3 \"/\" $2}'"
    );
    ch.exec(true, script).await.ok()?;

    let mut out = Vec::new();
    let collect_res = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let remaining = MAX_PROBE_BYTES.saturating_sub(out.len());
                    if remaining == 0 {
                        break;
                    }
                    out.extend_from_slice(&data[..data.len().min(remaining)]);
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
    })
    .await;
    if collect_res.is_err() && out.is_empty() {
        return None;
    }

    let text = String::from_utf8_lossy(&out);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }

    let hostname = lines.first().copied().unwrap_or("remote").to_string();
    let kernel = lines.get(1).copied().unwrap_or("Linux").to_string();
    let uptime = lines.get(2).copied().unwrap_or("-").to_string();
    let load_raw = lines.get(3).copied().unwrap_or("0.00");
    let load_parts: Vec<&str> = load_raw.split_whitespace().collect();
    let cpu_load_1m = load_parts
        .first()
        .and_then(|s| s.parse::<f32>().ok())
        .unwrap_or(0.0);
    let load_avg = if load_parts.len() >= 3 {
        format!("{} {} {}", load_parts[0], load_parts[1], load_parts[2])
    } else {
        load_raw.to_string()
    };

    let (mem_used_mb, mem_total_mb) = lines
        .get(4)
        .map(|l| {
            let mut it = l.split_whitespace();
            let used = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let total = it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            (used, total)
        })
        .unwrap_or((0, 0));

    let (disk_used_pct, disk_summary) = lines
        .get(5)
        .map(|l| {
            let mut it = l.split_whitespace();
            let pct_str = it.next().unwrap_or("0%").trim_end_matches('%');
            let pct = pct_str.parse::<f32>().unwrap_or(0.0);
            let summary = it.next().unwrap_or("").to_string();
            (pct, summary)
        })
        .unwrap_or((0.0, String::new()));

    Some(RemoteServerMetrics {
        hostname,
        kernel,
        uptime,
        load_avg,
        cpu_load_1m,
        mem_used_mb,
        mem_total_mb,
        disk_used_pct,
        disk_summary,
    })
}

/// Tag the shell cwd probe answers with.
const SHELL_CWD_TAG: &str = "CUTY_CWD=";

/// `sh` body of the shell cwd probe. Among the children of the server-side
/// session process (`$PPID`, the parent of every channel of the connection),
/// the one that owns a controlling terminal is the PTY shell; this very
/// probe runs in another child, skipped through `$$`. The `/proc/<pid>/stat`
/// fields after `pid (comm)` are `state ppid pgrp session tty_nr …`, so
/// `$2` is the parent and `$5` the controlling terminal. POSIX builtins and
/// globbing only (no external tool), on a single line and without single
/// quotes or `!`, so that every login shell (sh, bash, zsh, csh, fish)
/// passes it unchanged to `sh -c`.
const SHELL_CWD_PROBE: &str = concat!(
    "for f in /proc/[0-9]*/stat; do ",
    "read -r s < \"$f\" 2>/dev/null || continue; ",
    "s=${s##*) }; set -- $s; ",
    "[ \"$2\" = \"$PPID\" ] || continue; ",
    "[ \"$5\" = \"0\" ] && continue; ",
    "p=${f#/proc/}; p=${p%/stat}; ",
    "[ \"$p\" = \"$$\" ] && continue; ",
    "(cd \"/proc/$p/cwd\" 2>/dev/null && printf \"CUTY_CWD=%s\\n\" \"$(pwd -P)\") && break; ",
    "done"
);

/// Working directory the probe reported, or `None` for anything else (no
/// procfs, a server that refuses `exec`, a `ForceCommand` wrapper…).
fn parse_shell_cwd_probe(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let line = text.lines().rev().find(|l| l.starts_with(SHELL_CWD_TAG))?;
    let path = line[SHELL_CWD_TAG.len()..].trim_end_matches('\r');
    (path.starts_with('/') && path.len() < 4096 && !path.chars().any(char::is_control))
        .then(|| path.to_string())
}

/// Reads the working directory of the interactive shell out of procfs over a
/// short-lived SSH exec channel, without typing anything into the terminal
/// (a keystroke would land in vim, or in a `sudo` password prompt). `None`
/// when the server cannot report it.
async fn probe_shell_cwd<H: client::Handler>(session: &client::Handle<H>) -> Option<String> {
    let mut ch = session.channel_open_session().await.ok()?;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        ch.exec(true, format!("exec sh -c '{SHELL_CWD_PROBE}'"))
            .await
            .ok()?;
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let remaining = MAX_PROBE_BYTES.saturating_sub(out.len());
                    if remaining == 0 {
                        break;
                    }
                    out.extend_from_slice(&data[..data.len().min(remaining)]);
                }
                ChannelMsg::Failure => return None,
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        Some(())
    })
    .await
    .ok()??;
    parse_shell_cwd_probe(&out)
}

/// Client identification (RFC 4253 §4.2) sent by the reachability probe once an
/// SSH banner has been read. Closing the socket without it makes sshd log
/// `error: kex_exchange_identification: Connection closed by remote host` on
/// every probe; with it, the disconnection is an information-level line only.
/// The software name carries an underscore because RFC 4253 excludes whitespace
/// and `-` from `softwareversion`.
const PROBE_CLIENT_IDENT: &str = concat!("SSH-2.0-cuty_ssh_", env!("CARGO_PKG_VERSION"), "\r\n");

/// Probes a TCP host/port, measures connection latency in milliseconds, and grabs
/// the server's initial SSH/Telnet protocol banner if sent within 450 ms. When
/// that banner starts with `SSH-`, a client identification is sent before the
/// socket is closed (RFC 4253 §4.2), without waiting for the server's answer.
pub async fn probe_tcp_and_banner(
    session_id: Option<Uuid>,
    label: String,
    raw_host: String,
    port: u16,
) -> HostProbeResult {
    let (_, clean_host) = split_user_and_host(&raw_host, "");
    let host = if clean_host.is_empty() {
        raw_host.trim().to_string()
    } else {
        clean_host
    };
    let start = std::time::Instant::now();
    let connect_res = tokio::time::timeout(
        Duration::from_millis(2500),
        TcpStream::connect((host.as_str(), port)),
    )
    .await;

    match connect_res {
        Ok(Ok(mut stream)) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let mut buf = [0u8; 256];
            let read =
                tokio::time::timeout(Duration::from_millis(450), stream.read(&mut buf)).await;
            let received = match &read {
                Ok(Ok(n)) => &buf[..*n],
                _ => &[][..],
            };
            // Only an SSH version string as the very first bytes on the wire is
            // answered; Telnet, raw TCP and other protocols never are.
            let is_ssh = received.starts_with(b"SSH-");
            let banner = match read {
                Ok(Ok(n)) if n > 0 => {
                    let s = String::from_utf8_lossy(&buf[..n]);
                    s.lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(96)
                        .collect::<String>()
                        .trim()
                        .to_string()
                }
                _ => "Port TCP ouvert (pas de bannière immédiate)".to_string(),
            };
            if is_ssh {
                // A failed write (peer already gone) leaves the probe result unchanged.
                let _ = stream.write_all(PROBE_CLIENT_IDENT.as_bytes()).await;
            }
            HostProbeResult {
                session_id,
                label,
                host,
                port,
                reachable: true,
                latency_ms,
                banner,
            }
        }
        Ok(Err(e)) => HostProbeResult {
            session_id,
            label,
            host,
            port,
            reachable: false,
            latency_ms: start.elapsed().as_millis() as u64,
            banner: format!("Connexion refusée / injoignable ({})", e),
        },
        Err(_) => HostProbeResult {
            session_id,
            label,
            host,
            port,
            reachable: false,
            latency_ms: 2500,
            banner: "Délai d'attente dépassé (Timeout > 2500 ms)".to_string(),
        },
    }
}

/// Calculates IPv4 subnet parameters from a CIDR string (`192.168.1.102/24` or `10.0.0.1`).
pub fn calculate_ipv4_cidr(input: &str) -> Result<CidrCalculation> {
    let trimmed = input.trim();
    let (ip_part, prefix_part) = if let Some((ip, p)) = trimmed.split_once('/') {
        (ip.trim(), p.trim())
    } else {
        (trimmed, "24")
    };

    let octets: Vec<u8> = ip_part
        .split('.')
        .map(|o| o.parse::<u8>())
        .collect::<std::result::Result<Vec<u8>, _>>()
        .context("Adresse IPv4 invalide (attendu: A.B.C.D)")?;
    if octets.len() != 4 {
        anyhow::bail!("Adresse IPv4 invalide : 4 octets requis");
    }

    let prefix: u8 = prefix_part.parse::<u8>().context("Préfixe CIDR invalide")?;
    if prefix > 32 {
        anyhow::bail!("Le préfixe CIDR doit être compris entre 0 et 32");
    }

    let ip_u32 = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let mask_u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let wildcard_u32 = !mask_u32;
    let net_u32 = ip_u32 & mask_u32;
    let bcast_u32 = net_u32 | wildcard_u32;

    let (first_u32, last_u32, usable_hosts) = if prefix == 32 {
        (net_u32, net_u32, 1)
    } else if prefix == 31 {
        (net_u32, bcast_u32, 2)
    } else {
        let total = 1u64 << (32 - prefix);
        (net_u32 + 1, bcast_u32 - 1, total.saturating_sub(2))
    };

    let fmt_ip = |v: u32| {
        let b = v.to_be_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    };

    Ok(CidrCalculation {
        input_ip: fmt_ip(ip_u32),
        prefix,
        netmask: fmt_ip(mask_u32),
        wildcard: fmt_ip(wildcard_u32),
        network_address: fmt_ip(net_u32),
        broadcast_address: fmt_ip(bcast_u32),
        first_usable: fmt_ip(first_u32),
        last_usable: fmt_ip(last_u32),
        usable_hosts,
    })
}

/// In-process SSH + SFTP server for integration tests: a real russh server
/// (password auth, random Ed25519 host key) exposing an SFTP subsystem backed
/// by a plain temp directory. Modeled on the russh-sftp 4.0.0 `server` example,
/// so tests exercise the production client code end to end over the network
/// stack (loopback) without any external process.
#[cfg(test)]
mod sftp_test_server {
    use super::*;
    use russh::keys::Algorithm;
    use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _};
    use russh::server::{Handler as SshHandler, Session as SshServerSession};
    use russh::{Channel, ChannelId};
    use russh_sftp::protocol::{
        Attrs, Data, File, FileAttributes, Handle, Name, SftpHandle, Status, StatusCode, Version,
    };
    use russh_sftp::server;
    use std::collections::{HashMap, HashSet};
    use std::io::Seek;
    use std::net::SocketAddr;

    #[derive(Clone)]
    struct TestSshServer {
        root: PathBuf,
        /// Bytes every `exec` request answers with (`None`: the request is refused).
        exec_reply: Option<&'static [u8]>,
        /// Command line of every `exec` request the server received.
        exec_log: Arc<tokio::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl russh::server::Server for TestSshServer {
        type Handler = TestSshSession;

        fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
            TestSshSession {
                root: self.root.clone(),
                channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
                exec_reply: self.exec_reply,
                exec_log: Arc::clone(&self.exec_log),
            }
        }
    }

    struct TestSshSession {
        root: PathBuf,
        channels: Arc<tokio::sync::Mutex<HashMap<ChannelId, Channel<Msg>>>>,
        exec_reply: Option<&'static [u8]>,
        exec_log: Arc<tokio::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl SshHandler for TestSshSession {
        type Error = anyhow::Error;

        async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut SshServerSession,
        ) -> Result<()> {
            self.channels.lock().await.insert(channel.id(), channel);
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel_id: ChannelId,
            name: &str,
            session: &mut SshServerSession,
        ) -> Result<()> {
            if name == "sftp" {
                let channel = self
                    .channels
                    .lock()
                    .await
                    .remove(&channel_id)
                    .expect("channel opened before subsystem request");
                session.channel_success(channel_id)?;
                let handler = FsSftpHandler {
                    root: self.root.clone(),
                    listed_dirs: HashSet::new(),
                };
                server::run(channel.into_stream(), handler).await;
            } else {
                session.channel_failure(channel_id)?;
            }
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel_id: ChannelId,
            data: &[u8],
            session: &mut SshServerSession,
        ) -> Result<()> {
            self.exec_log.lock().await.push(data.to_vec());
            let Some(reply) = self.exec_reply else {
                session.channel_failure(channel_id)?;
                return Ok(());
            };
            session.channel_success(channel_id)?;
            session.data(channel_id, reply.to_vec())?;
            session.eof(channel_id)?;
            session.close(channel_id)?;
            Ok(())
        }
    }

    /// SFTP handler backed by the real filesystem under `root`.
    /// Virtual absolute paths (`/a.txt`) map to `root/a.txt`.
    struct FsSftpHandler {
        root: PathBuf,
        listed_dirs: HashSet<String>,
    }

    impl FsSftpHandler {
        fn map(&self, path: &str) -> PathBuf {
            let p = path.trim();
            if p.is_empty() || p == "." || p == "/" {
                return self.root.clone();
            }
            self.root.join(p.trim_start_matches('/'))
        }

        /// This server stores the path itself in its handles (opaque bytes on the wire).
        fn handle_path(handle: &SftpHandle) -> String {
            String::from_utf8_lossy(handle.as_bytes()).into_owned()
        }

        fn fs_attrs(id: u32, md: &std::fs::Metadata) -> Attrs {
            let perms = if md.is_dir() { 0o755 } else { 0o644 };
            Attrs {
                id,
                attrs: FileAttributes {
                    size: Some(md.len()),
                    permissions: Some(perms),
                    mtime: md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as u32),
                    ..Default::default()
                },
            }
        }

        fn ok_status(id: u32) -> Status {
            Status {
                id,
                status_code: StatusCode::Ok,
                error_message: "Ok".to_string(),
                language_tag: "en-US".to_string(),
            }
        }
    }

    impl server::Handler for FsSftpHandler {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, Self::Error> {
            Ok(Version::new())
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<Handle, Self::Error> {
            let path = self.map(&filename);
            if pflags.contains(OpenFlags::READ) {
                std::fs::File::open(&path).map_err(|_| StatusCode::NoSuchFile)?;
            } else if pflags.contains(OpenFlags::CREATE) {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true);
                if pflags.contains(OpenFlags::TRUNCATE) {
                    opts.truncate(true);
                }
                opts.open(&path).map_err(|_| StatusCode::PermissionDenied)?;
            } else {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .map_err(|_| StatusCode::NoSuchFile)?;
            }
            Ok(Handle {
                id,
                handle: filename.into(),
            })
        }

        async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
            Ok(Self::ok_status(id))
        }

        async fn read(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            len: u32,
        ) -> Result<Data, Self::Error> {
            let path = self.map(&Self::handle_path(&handle));
            let mut f = std::fs::File::open(&path).map_err(|_| StatusCode::NoSuchFile)?;
            f.seek(std::io::SeekFrom::Start(offset))
                .map_err(|_| StatusCode::Failure)?;
            let mut buf = vec![0u8; len as usize];
            let n = f.read(&mut buf).map_err(|_| StatusCode::Failure)?;
            if n == 0 {
                return Err(StatusCode::Eof);
            }
            buf.truncate(n);
            Ok(Data { id, data: buf })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            data: Vec<u8>,
        ) -> Result<Status, Self::Error> {
            let path = self.map(&Self::handle_path(&handle));
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .map_err(|_| StatusCode::NoSuchFile)?;
            f.seek(std::io::SeekFrom::Start(offset))
                .map_err(|_| StatusCode::Failure)?;
            f.write_all(&data).map_err(|_| StatusCode::Failure)?;
            Ok(Self::ok_status(id))
        }

        async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            let md =
                std::fs::symlink_metadata(self.map(&path)).map_err(|_| StatusCode::NoSuchFile)?;
            Ok(Self::fs_attrs(id, &md))
        }

        async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
            let path = Self::handle_path(&handle);
            let md = std::fs::metadata(self.map(&path)).map_err(|_| StatusCode::NoSuchFile)?;
            Ok(Self::fs_attrs(id, &md))
        }

        async fn setstat(
            &mut self,
            id: u32,
            _path: String,
            _attrs: FileAttributes,
        ) -> Result<Status, Self::Error> {
            Ok(Self::ok_status(id))
        }

        async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
            let mapped = self.map(&path);
            if mapped.is_dir() {
                Ok(Handle {
                    id,
                    handle: path.into(),
                })
            } else {
                Err(StatusCode::NoSuchFile)
            }
        }

        async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
            let handle = Self::handle_path(&handle);
            if !self.listed_dirs.insert(handle.clone()) {
                return Err(StatusCode::Eof);
            }
            let dir = self.map(&handle);
            let mut files = Vec::new();
            for entry in std::fs::read_dir(&dir).map_err(|_| StatusCode::Failure)? {
                let entry = entry.map_err(|_| StatusCode::Failure)?;
                let attrs = entry
                    .metadata()
                    .map(|md| Self::fs_attrs(id, &md).attrs)
                    .unwrap_or_default();
                files.push(File::new(
                    entry.file_name().to_string_lossy().to_string(),
                    attrs,
                ));
            }
            Ok(Name { id, files })
        }

        async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
            let path = self.map(&filename);
            if path.is_file() {
                std::fs::remove_file(&path).map_err(|_| StatusCode::Failure)?;
                Ok(Self::ok_status(id))
            } else {
                Err(StatusCode::NoSuchFile)
            }
        }

        async fn mkdir(
            &mut self,
            id: u32,
            path: String,
            _attrs: FileAttributes,
        ) -> Result<Status, Self::Error> {
            std::fs::create_dir_all(self.map(&path)).map_err(|_| StatusCode::Failure)?;
            Ok(Self::ok_status(id))
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
            // Canonical view: everything lives under the virtual root "/".
            let p = path.trim();
            let canonical = if p.is_empty() || p == "." || p == "/" {
                "/".to_string()
            } else {
                format!("/{}", p.trim_start_matches('/'))
            };
            Ok(Name {
                id,
                files: vec![File::new(canonical, FileAttributes::dummy())],
            })
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
            let md = std::fs::metadata(self.map(&path)).map_err(|_| StatusCode::NoSuchFile)?;
            let mut reply = Self::fs_attrs(id, &md);
            // Simulate a file shrinking between STAT and OPEN, regardless of read size.
            if path == "/early-eof.bin" {
                reply.attrs.size = Some(md.len() + 1);
            }
            Ok(reply)
        }

        async fn rename(
            &mut self,
            id: u32,
            oldpath: String,
            newpath: String,
        ) -> Result<Status, Self::Error> {
            // OpenSSH semantics: rename fails when the target exists (the
            // production uploader removes the target first).
            let (from, to) = (self.map(&oldpath), self.map(&newpath));
            if to.exists() {
                return Err(StatusCode::Failure);
            }
            std::fs::rename(&from, &to).map_err(|_| StatusCode::Failure)?;
            Ok(Self::ok_status(id))
        }
    }

    /// Client handler accepting any host key (in-process test server, live checks).
    pub(crate) struct AcceptAnyHostKey;

    impl client::Handler for AcceptAnyHostKey {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _server_public_key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Starts the in-process server on a random loopback port.
    /// Returns `(port, root_dir)`.
    pub(crate) async fn start() -> (u16, PathBuf) {
        let (port, root, _exec_log) = start_inner(None).await;
        (port, root)
    }

    /// Same server, where every `exec` request answers `reply`. Returns
    /// `(port, root_dir, exec_log)`.
    pub(crate) async fn start_with_exec(
        reply: &'static [u8],
    ) -> (u16, PathBuf, Arc<tokio::sync::Mutex<Vec<Vec<u8>>>>) {
        start_inner(Some(reply)).await
    }

    pub(crate) async fn start_inner(
        exec_reply: Option<&'static [u8]>,
    ) -> (u16, PathBuf, Arc<tokio::sync::Mutex<Vec<Vec<u8>>>>) {
        let root = std::env::temp_dir().join(format!("cuty_sftp_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("create test server root");
        let config = Arc::new(russh::server::Config {
            keys: vec![
                russh::keys::PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                    .expect("generate host key"),
            ],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let exec_log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let mut server = TestSshServer {
            root: root.clone(),
            exec_reply,
            exec_log: Arc::clone(&exec_log),
        };
        tokio::spawn(async move {
            let _ = server.run_on_socket(config, &listener).await;
        });
        (port, root, exec_log)
    }

    /// Connects and authenticates to the test server like the production
    /// backend does (any host key, password auth).
    pub(crate) async fn connect(port: u16) -> client::Handle<AcceptAnyHostKey> {
        let config = Arc::new(russh::client::Config::default());
        let mut session = client::connect(config, ("127.0.0.1", port), AcceptAnyHostKey)
            .await
            .expect("client connect");
        let auth = session
            .authenticate_password("test", "test")
            .await
            .expect("password auth");
        assert!(auth.success(), "password auth accepted");
        session
    }

    /// Connects and authenticates with a private key (any host key), for
    /// checks against a live SSH server.
    pub(crate) async fn connect_key(
        host: &str,
        port: u16,
        user: &str,
        key_path: &Path,
    ) -> client::Handle<AcceptAnyHostKey> {
        let mut session = client::connect(
            Arc::new(client::Config::default()),
            (host, port),
            AcceptAnyHostKey,
        )
        .await
        .expect("client connect");
        let key = Arc::new(load_private_key_any(key_path, Some("")).expect("load private key"));
        let auth = session
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, None))
            .await
            .expect("public key auth");
        assert!(auth.success(), "public key auth accepted");
        session
    }

    /// Connects a client exactly like the production backend does and wraps
    /// the SFTP session in the shared `Arc<Mutex<Option<_>>>` holder.
    /// Returns the event channel so tests observe backend events.
    pub(crate) async fn connect_sftp(
        port: u16,
    ) -> (
        Arc<tokio::sync::Mutex<Option<SftpSession>>>,
        UnboundedSender<BackendEvent>,
        UnboundedReceiver<BackendEvent>,
    ) {
        let session = connect(port).await;
        let channel = session
            .channel_open_session()
            .await
            .expect("open session channel");
        channel
            .request_subsystem(true, "sftp")
            .await
            .expect("request sftp subsystem");
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .expect("init sftp session");
        let (evt_tx, evt_rx) = unbounded_channel();
        (
            Arc::new(tokio::sync::Mutex::new(Some(sftp))),
            evt_tx,
            evt_rx,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_offset_only_inside_the_file() {
        assert_eq!(resume_offset(0, 100), 0);
        assert_eq!(resume_offset(40, 100), 40);
        assert_eq!(resume_offset(100, 100), 0);
        assert_eq!(resume_offset(150, 100), 0);
    }

    #[tokio::test]
    async fn socks5_negotiate_parses_domain_connect() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move { socks5_negotiate(&mut server).await });
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        let host = b"example.org";
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        assert_eq!(
            srv.await.unwrap().unwrap(),
            ("example.org".to_string(), 443)
        );
    }

    #[test]
    fn http_connect_request_line_is_parsed() {
        assert_eq!(
            parse_http_connect("CONNECT example.org:443 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some(("example.org".to_string(), 443))
        );
        assert_eq!(
            parse_http_connect("connect [::1]:8080 HTTP/1.1\r\n\r\n"),
            Some(("::1".to_string(), 8080))
        );
        assert_eq!(parse_http_connect("GET http://a/ HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_http_connect("CONNECT nohost HTTP/1.1\r\n\r\n"), None);
    }

    #[tokio::test]
    async fn http_connect_negotiate_reads_head_and_rejects_get() {
        let (mut client, mut server) = tokio::io::duplex(512);
        let srv = tokio::spawn(async move { http_connect_negotiate(&mut server).await });
        client
            .write_all(b"CONNECT db.internal:5432 HTTP/1.1\r\nHost: db.internal:5432\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            srv.await.unwrap().unwrap(),
            ("db.internal".to_string(), 5432)
        );

        let (mut client, mut server) = tokio::io::duplex(512);
        let srv = tokio::spawn(async move { http_connect_negotiate(&mut server).await });
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(srv.await.unwrap().is_err());
        let mut reply = [0u8; 12];
        client.read_exact(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 405"));
    }

    #[tokio::test]
    async fn socks5_negotiate_rejects_bind_command() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move { socks5_negotiate(&mut server).await });
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        client
            .write_all(&[5, 2, 0, 1, 1, 2, 3, 4, 0, 80])
            .await
            .unwrap();
        assert!(srv.await.unwrap().is_err());
    }

    /// One-shot loopback server for the probe tests: sends `server_bytes`
    /// (nothing when `None`), then collects every byte the probed client writes
    /// until it closes the connection.
    async fn serve_banner_then_collect(
        server_bytes: Option<&[u8]>,
    ) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        // The server task must own its bytes (`tokio::spawn` needs `'static`).
        let server_bytes = server_bytes.map(<[u8]>::to_vec);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            if let Some(bytes) = server_bytes {
                sock.write_all(&bytes).await.unwrap();
            }
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) => break received,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    // A reset instead of a clean close is what sshd reports as
                    // "Connection reset by peer".
                    Err(e) => panic!("probe did not close the connection cleanly: {e}"),
                }
            }
        });
        (port, server)
    }

    /// Waits for the probe to hang up and returns what the loopback server received.
    async fn collected(server: tokio::task::JoinHandle<Vec<u8>>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("probe must close the connection without waiting for the server")
            .unwrap()
    }

    /// RFC 4253 §4.2: `SSH-protoversion-softwareversion SP comments CR LF`, 255
    /// characters at most including CR LF; `protoversion` is `2.0`;
    /// `softwareversion` is printable US-ASCII without whitespace nor `-`.
    fn assert_rfc4253_identification(line: &[u8]) {
        assert!(line.ends_with(b"\r\n"), "not CRLF-terminated: {line:?}");
        assert!(line.len() <= 255, "{} characters, limit is 255", line.len());
        let body = std::str::from_utf8(&line[..line.len() - 2]).expect("ASCII identification");
        let rest = body
            .strip_prefix("SSH-2.0-")
            .unwrap_or_else(|| panic!("wrong protocol version prefix: {body:?}"));
        let (software, comment) = match rest.split_once(' ') {
            Some((software, comment)) => (software, Some(comment)),
            None => (rest, None),
        };
        assert!(!software.is_empty(), "empty softwareversion");
        assert!(
            software
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b'-'),
            "softwareversion must be printable US-ASCII without whitespace nor '-': {software:?}"
        );
        if let Some(comment) = comment {
            assert!(
                comment.bytes().all(|b| (0x20..=0x7e).contains(&b)),
                "non-printable comment: {comment:?}"
            );
        }
    }

    /// Regression test for the Fleet Ping flooding sshd journals with
    /// `error: kex_exchange_identification: Connection closed by remote host`:
    /// an SSH banner must be answered with a conformant client identification
    /// (RFC 4253 §4.2) before the probe closes the connection.
    #[tokio::test]
    async fn probe_sends_client_identification_after_ssh_banner() {
        let (port, server) = serve_banner_then_collect(Some(b"SSH-2.0-OpenSSH_8.4\r\n")).await;
        let res =
            probe_tcp_and_banner(None, "srv".to_string(), "127.0.0.1".to_string(), port).await;
        assert!(res.reachable);
        assert_eq!(res.banner, "SSH-2.0-OpenSSH_8.4");

        let received = collected(server).await;
        assert_rfc4253_identification(&received);
        assert_eq!(received, PROBE_CLIENT_IDENT.as_bytes());
    }

    /// Telnet, raw TCP and other protocols must never receive SSH bytes.
    #[tokio::test]
    async fn probe_sends_nothing_after_non_ssh_banner() {
        let telnet_banner =
            b"\xff\xfb\x01\xff\xfb\x03\r\nUser Access Verification\r\n\r\nPassword: ";
        let (port, server) = serve_banner_then_collect(Some(telnet_banner)).await;
        let res = probe_tcp_and_banner(None, "sw".to_string(), "127.0.0.1".to_string(), port).await;
        assert!(res.reachable);

        let received = collected(server).await;
        assert!(received.is_empty(), "non-SSH peer received {received:?}");
    }

    /// No banner within 450 ms: same result as before, and nothing sent.
    #[tokio::test]
    async fn probe_sends_nothing_without_banner() {
        let (port, server) = serve_banner_then_collect(None).await;
        let res =
            probe_tcp_and_banner(None, "raw".to_string(), "127.0.0.1".to_string(), port).await;
        assert!(res.reachable);
        assert_eq!(res.banner, "Port TCP ouvert (pas de bannière immédiate)");

        let received = collected(server).await;
        assert!(received.is_empty(), "silent peer received {received:?}");
    }

    /// Regression test for "selecting several files only copies the first":
    /// several concurrent `SftpUpload` commands (one spawned task per file,
    /// serialized on the shared session mutex) must ALL reach the server,
    /// exactly like the real backend path does.
    #[tokio::test]
    async fn sftp_concurrent_uploads_all_complete() {
        let (port, server_root) = sftp_test_server::start().await;
        let local_dir = std::env::temp_dir().join(format!("cuty_sftp_up_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&local_dir).unwrap();

        // Three files: the 200 KB one crosses the 64 KB chunk boundary.
        let contents: Vec<Vec<u8>> = vec![
            (0..200_000).map(|i| (i % 251) as u8).collect(),
            b"hello world".to_vec(),
            (0..1_000).map(|i| (i % 7) as u8).collect(),
        ];
        let names = ["a_big.bin", "b_small.txt", "c_mid.bin"];
        let mut paths = Vec::new();
        for (name, data) in names.iter().zip(&contents) {
            let p = local_dir.join(name);
            std::fs::write(&p, data).unwrap();
            paths.push(p);
        }

        let (sftp_ref, evt_tx, mut evt_rx) = sftp_test_server::connect_sftp(port).await;

        // Same spawn-per-command pattern as the BackendCommand::SftpUpload arm.
        let mut tasks = Vec::new();
        for (p, name) in paths.iter().zip(names.iter()) {
            let sftp_ref = Arc::clone(&sftp_ref);
            let evt_tx = evt_tx.clone();
            tasks.push(tokio::spawn(run_sftp_upload(
                sftp_ref,
                evt_tx,
                p.clone(),
                format!("/{name}"),
            )));
        }
        drop(evt_tx);
        for t in tasks {
            t.await.expect("upload task panicked");
        }

        // Every file must exist server-side with the exact bytes.
        for (name, data) in names.iter().zip(&contents) {
            let target = server_root.join(name);
            let written = std::fs::read(&target)
                .unwrap_or_else(|e| panic!("read {name} on server side: {e}"));
            assert_eq!(written, *data, "content mismatch for {name}");
            assert!(!server_root.join(format!("{name}{PART_SUFFIX}")).exists());
        }
        // The status events report three successful uploads.
        let mut ok = 0;
        while let Ok(evt) = evt_rx.try_recv() {
            if let BackendEvent::SftpStatus(msg) = evt
                && msg.starts_with("Upload réussi")
            {
                ok += 1;
            }
        }
        assert_eq!(ok, 3, "exactly three successful upload statuses");

        std::fs::remove_dir_all(&local_dir).ok();
        std::fs::remove_dir_all(&server_root).ok();
    }

    /// Download mirror of the concurrent-uploads test.
    #[tokio::test]
    async fn sftp_concurrent_downloads_all_complete() {
        let (port, server_root) = sftp_test_server::start().await;
        let local_dir = std::env::temp_dir().join(format!("cuty_sftp_dl_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&local_dir).unwrap();

        let contents: Vec<Vec<u8>> = vec![
            (0..130_000).map(|i| (i % 13) as u8).collect(),
            b"tiny".to_vec(),
            (0..9_999).map(|i| (i % 3) as u8).collect(),
        ];
        let names = ["r_big.bin", "r_tiny.txt", "r_mid.bin"];
        for (name, data) in names.iter().zip(&contents) {
            std::fs::write(server_root.join(name), data).unwrap();
        }

        let (sftp_ref, evt_tx, _evt_rx) = sftp_test_server::connect_sftp(port).await;

        let mut tasks = Vec::new();
        for name in names.iter() {
            let sftp_ref = Arc::clone(&sftp_ref);
            let evt_tx = evt_tx.clone();
            tasks.push(tokio::spawn(run_sftp_download(
                sftp_ref,
                evt_tx,
                format!("/{name}"),
                local_dir.join(name),
            )));
        }
        drop(evt_tx);
        for t in tasks {
            t.await.expect("download task panicked");
        }

        for (name, data) in names.iter().zip(&contents) {
            let target = local_dir.join(name);
            let got = std::fs::read(&target).unwrap_or_else(|e| panic!("read {name} locally: {e}"));
            assert_eq!(got, *data, "content mismatch for {name}");
            assert!(!local_dir.join(format!("{name}{PART_SUFFIX}")).exists());
        }

        std::fs::remove_dir_all(&local_dir).ok();
        std::fs::remove_dir_all(&server_root).ok();
    }

    #[test]
    fn shell_cwd_probe_answer_is_parsed() {
        assert_eq!(
            parse_shell_cwd_probe(b"CUTY_CWD=/srv/www\r\n"),
            Some("/srv/www".to_string())
        );
        // A banner printed first does not matter, the last tagged line wins,
        // and spaces survive (the directory is a single `printf` argument).
        assert_eq!(
            parse_shell_cwd_probe(b"Welcome\nCUTY_CWD=/a\nCUTY_CWD=/srv/my files\n"),
            Some("/srv/my files".to_string())
        );
        // Nothing tagged, or a path that is not an absolute clean one.
        for raw in [
            &b""[..],
            &b"sh: /proc/[0-9]*/stat: not found\n"[..],
            &b"CUTY_CWD=relative\n"[..],
            &b"CUTY_CWD=\x1b[0m/a\n"[..],
            &b"CUTY_CWD=/a\nCUTY_CWD=/b\x08c\n"[..],
        ] {
            assert_eq!(parse_shell_cwd_probe(raw), None, "{raw:?}");
        }
    }

    /// The script is wrapped in single quotes by the exec command: it must
    /// stay quotable by every login shell, csh and fish included.
    #[test]
    fn shell_cwd_probe_script_stays_shell_agnostic() {
        assert!(
            !SHELL_CWD_PROBE.contains(['\'', '\n', '!']),
            "{SHELL_CWD_PROBE:?}"
        );
    }

    /// The probe opens its own exec channel and reads the tagged answer,
    /// exactly like the `BackendCommand::QueryShellCwd` arm does.
    #[tokio::test]
    async fn shell_cwd_probe_reads_the_exec_channel_answer() {
        let (port, _root, exec_log) =
            sftp_test_server::start_with_exec(b"Welcome\nCUTY_CWD=/srv/reports\n").await;
        let session = sftp_test_server::connect(port).await;
        assert_eq!(
            probe_shell_cwd(&session).await,
            Some("/srv/reports".to_string())
        );

        let log = exec_log.lock().await;
        assert_eq!(log.len(), 1, "one exec request");
        let command = String::from_utf8(log[0].clone()).expect("UTF-8 command");
        assert_eq!(command, format!("exec sh -c '{SHELL_CWD_PROBE}'"));
    }

    /// A server without procfs answers nothing; one that refuses `exec`
    /// answers with a failure: `None` both times, never an error.
    #[tokio::test]
    async fn shell_cwd_probe_is_none_when_the_server_cannot_answer() {
        let (port, _root, _log) = sftp_test_server::start_with_exec(b"").await;
        let session = sftp_test_server::connect(port).await;
        assert_eq!(probe_shell_cwd(&session).await, None);

        let (port, _root, _log) = sftp_test_server::start_inner(None).await;
        let session = sftp_test_server::connect(port).await;
        assert_eq!(probe_shell_cwd(&session).await, None);
    }

    /// Live check against a real sshd (OpenSSH process tree, procfs). Opt-in:
    /// `CUTY_LIVE_SSH=user@host:port CUTY_LIVE_KEY=id_ed25519 cargo test live_ -- --ignored`
    #[tokio::test]
    #[ignore = "needs a live SSH server: set CUTY_LIVE_SSH and CUTY_LIVE_KEY"]
    async fn live_shell_cwd_probe_reads_the_pty_shell_directory() {
        let target = std::env::var("CUTY_LIVE_SSH").expect("CUTY_LIVE_SSH=user@host:port");
        let (user, host_port) = target.rsplit_once('@').expect("user@host:port");
        let (host, port) = host_port.rsplit_once(':').expect("host:port");
        let key_path = PathBuf::from(std::env::var("CUTY_LIVE_KEY").expect("CUTY_LIVE_KEY"));
        let session = sftp_test_server::connect_key(
            host,
            port.parse().expect("numeric port"),
            user,
            &key_path,
        )
        .await;

        async fn wait_cwd(
            session: &client::Handle<sftp_test_server::AcceptAnyHostKey>,
            want: &str,
        ) {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while probe_shell_cwd(session).await.as_deref() != Some(want) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "probe never reported {want}"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }

        // Same PTY + shell channel as the production session.
        let channel = session.channel_open_session().await.expect("shell channel");
        channel
            .request_pty(true, "xterm-256color", 110, 32, 0, 0, &[])
            .await
            .expect("request pty");
        channel.request_shell(true).await.expect("request shell");

        // The shell is up: the probe answers with its login directory.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let login_dir = loop {
            if let Some(dir) = probe_shell_cwd(&session).await {
                break dir;
            }
            assert!(std::time::Instant::now() < deadline, "probe never answered");
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        assert!(login_dir.starts_with('/'), "{login_dir}");

        // The probe reads the shell, not the exec channel: both start in the
        // login directory, then only the shell moves.
        channel.data(&b"cd /var/log\n"[..]).await.expect("send cd");
        wait_cwd(&session, "/var/log").await;

        // Spaces in a directory name survive the whole round trip.
        channel
            .data(&b"mkdir -p \"/tmp/cuty probe dir\" && cd \"/tmp/cuty probe dir\"\n"[..])
            .await
            .expect("send cd to a directory with spaces");
        wait_cwd(&session, "/tmp/cuty probe dir").await;
        channel
            .data(&b"cd / && rmdir \"/tmp/cuty probe dir\"\n"[..])
            .await
            .expect("clean up");
        wait_cwd(&session, "/").await;
    }

    /// Live check of the production backend loop (PTY shell, SFTP subsystem,
    /// the `QueryShellCwd` arm) against a real sshd. Run it on its own: it
    /// moves the working directory to a temporary folder so that the TOFU
    /// host key store never touches the portable config of the developer.
    /// `CUTY_LIVE_SSH=user@host:port CUTY_LIVE_KEY=id_ed25519 cargo test live_backend -- --ignored`
    #[tokio::test]
    #[ignore = "needs a live SSH server: set CUTY_LIVE_SSH and CUTY_LIVE_KEY"]
    async fn live_backend_reports_the_sftp_home_and_the_shell_cwd() {
        let target = std::env::var("CUTY_LIVE_SSH").expect("CUTY_LIVE_SSH=user@host:port");
        let (user, host_port) = target.rsplit_once('@').expect("user@host:port");
        let (host, port) = host_port.rsplit_once(':').expect("host:port");
        let key_path = PathBuf::from(std::env::var("CUTY_LIVE_KEY").expect("CUTY_LIVE_KEY"));

        let isolated = std::env::temp_dir().join(format!("cuty_live_backend_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&isolated).expect("create the isolated working directory");
        let previous_cwd = std::env::current_dir().expect("current directory");
        std::env::set_current_dir(&isolated).expect("move to the isolated working directory");

        let profile = SessionProfile {
            host: host.to_string(),
            port: port.parse().expect("numeric port"),
            username: user.to_string(),
            ssh_auth: SshAuthMethod::PrivateKeyFile {
                key_path: key_path.to_string_lossy().into_owned(),
                passphrase: String::new(),
                cert_path: String::new(),
            },
            try_pageant: false,
            startup_command: "cd /var/log".to_string(),
            ..Default::default()
        };
        let mut handle =
            SessionHandle::spawn(&tokio::runtime::Handle::current(), profile, None, 110, 32);

        // The SFTP subsystem comes up on the login directory and lists it.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let (mut home, mut home_listed) = (None, false);
        while home.is_none() || !home_listed {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let evt = tokio::time::timeout(left, handle.evt_rx.recv())
                .await
                .expect("SFTP subsystem not ready in time")
                .expect("backend closed");
            match evt {
                BackendEvent::SftpReady { home: dir } => home = Some(dir),
                BackendEvent::SftpDirListed { current_path, .. } => {
                    home_listed = Some(&current_path) == home.as_ref();
                }
                BackendEvent::ErrorMessage(msg) => panic!("backend error: {msg}"),
                _ => {}
            }
        }
        let home = home.expect("SftpReady");
        assert!(home.starts_with('/'), "{home}");

        // The startup command moved the shell: the probe reports where it is.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let _ = handle.cmd_tx.send(BackendCommand::QueryShellCwd);
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let evt = tokio::time::timeout(left, handle.evt_rx.recv())
                .await
                .expect("no answer to the shell cwd probe")
                .expect("backend closed");
            match evt {
                BackendEvent::ShellCwd(cwd) => {
                    assert!(
                        cwd.is_some(),
                        "the server cannot report the shell directory"
                    );
                    if cwd.as_deref() == Some("/var/log") {
                        break;
                    }
                }
                BackendEvent::ErrorMessage(msg) => panic!("backend error: {msg}"),
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let _ = handle.cmd_tx.send(BackendCommand::Disconnect);
        std::env::set_current_dir(previous_cwd).expect("restore the working directory");
        std::fs::remove_dir_all(&isolated).ok();
    }
    /// Writes a key file for the `unlock_session_key` checks: an encrypted
    /// OpenSSH key when `passphrase` is given, a plain one otherwise. Returns
    /// its path and its OpenSSH public key line.
    fn write_test_key(dir: &Path, name: &str, passphrase: Option<&str>) -> (PathBuf, String) {
        use crate::ssh::ppk::{generate_new_ssh_key, generate_openssh_key_encrypted};
        use russh::keys::ssh_key::LineEnding;

        let (pem, public) = match passphrase {
            Some(pass) => generate_openssh_key_encrypted("unlock-test", pass)
                .expect("generate an encrypted key"),
            None => {
                let key = generate_new_ssh_key("ed25519", "unlock-test").expect("generate a key");
                let pem = key.to_openssh(LineEnding::LF).expect("OpenSSH private key");
                let public = key.public_key().to_openssh().expect("OpenSSH public key");
                (pem, public)
            }
        };
        let path = dir.join(name);
        std::fs::write(&path, pem.as_str()).expect("write the key file");
        (path, public)
    }

    /// Events sent so far: titles of the passphrase prompts, and the keys
    /// handed over (public key line, key file path).
    fn take_unlock_events(
        evt_rx: &mut UnboundedReceiver<BackendEvent>,
    ) -> (Vec<String>, Vec<(String, String)>) {
        let mut prompts = Vec::new();
        let mut unlocked = Vec::new();
        while let Ok(evt) = evt_rx.try_recv() {
            match evt {
                BackendEvent::PromptSecret { title, .. } => prompts.push(title),
                BackendEvent::KeyUnlocked { key, key_path } => {
                    unlocked.push((key.public_key().to_openssh().expect("public key"), key_path))
                }
                _ => {}
            }
        }
        (prompts, unlocked)
    }

    fn temp_key_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cuty_unlock_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create the key directory");
        dir
    }

    #[tokio::test]
    async fn unlock_session_key_hands_over_a_plain_key_without_prompting() {
        let dir = temp_key_dir();
        let (path, public) = write_test_key(&dir, "plain_key", None);
        let (cmd_tx, mut cmd_rx) = unbounded_channel();
        let (evt_tx, mut evt_rx) = unbounded_channel();

        // The prompt would never be answered: the timeout catches an unexpected one.
        let (key, inspection) = tokio::time::timeout(
            Duration::from_secs(5),
            unlock_session_key(&mut cmd_rx, &evt_tx, &path, ""),
        )
        .await
        .expect("a plain key needs no passphrase")
        .expect("the key loads");
        assert!(!inspection.is_encrypted);
        assert_eq!(key.public_key().to_openssh().unwrap(), public);
        let (prompts, unlocked) = take_unlock_events(&mut evt_rx);
        assert!(prompts.is_empty(), "{prompts:?}");
        assert_eq!(unlocked, [(public, path.to_string_lossy().into_owned())]);
        drop(cmd_tx);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Unlocks `path` with `stored_passphrase`, answering every passphrase
    /// prompt with the next entry of `answers` after checking the prompt
    /// title. Returns what `unlock_session_key` returned.
    async fn unlock_answering(
        path: &Path,
        stored_passphrase: &str,
        expected_titles: &[&str],
        answers: &[&str],
    ) -> (
        Result<(PrivateKey, KeyInspection)>,
        UnboundedReceiver<BackendEvent>,
    ) {
        let (cmd_tx, mut cmd_rx) = unbounded_channel();
        let (evt_tx, mut evt_rx) = unbounded_channel();
        let unlock = unlock_session_key(&mut cmd_rx, &evt_tx, path, stored_passphrase);
        let answer = async {
            for (title, passphrase) in expected_titles.iter().zip(answers) {
                loop {
                    match evt_rx.recv().await {
                        Some(BackendEvent::PromptSecret {
                            title: asked,
                            is_passphrase,
                            ..
                        }) => {
                            assert_eq!(asked, *title);
                            assert!(is_passphrase);
                            break;
                        }
                        // Status lines sent before the prompt.
                        Some(_) => continue,
                        None => panic!("backend events closed before the prompt"),
                    }
                }
                cmd_tx
                    .send(BackendCommand::ProvideSecret(passphrase.to_string()))
                    .expect("answer the prompt");
            }
        };
        (
            tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(unlock, answer).0
            })
            .await
            .expect("unlock_session_key did not finish"),
            evt_rx,
        )
    }

    #[tokio::test]
    async fn unlock_session_key_asks_for_the_passphrase_then_hands_the_key_over() {
        let dir = temp_key_dir();
        let (path, public) = write_test_key(&dir, "locked_key", Some("secret"));

        let (result, mut evt_rx) = unlock_answering(
            &path,
            "",
            &["Passphrase de clé PuTTY (.ppk) / SSH"],
            &["secret"],
        )
        .await;
        assert_eq!(
            result
                .expect("the typed passphrase unlocks the key")
                .0
                .public_key()
                .to_openssh()
                .unwrap(),
            public
        );
        // The prompt was consumed by `unlock_answering`, which checked its title.
        let (_, unlocked) = take_unlock_events(&mut evt_rx);
        assert_eq!(unlocked, [(public, path.to_string_lossy().into_owned())]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unlock_session_key_asks_again_when_the_stored_passphrase_is_wrong() {
        let dir = temp_key_dir();
        let (path, public) = write_test_key(&dir, "locked_key", Some("secret"));

        let (result, mut evt_rx) = unlock_answering(
            &path,
            "wrong",
            &["Passphrase requise ou erronée (.ppk / SSH)"],
            &["secret"],
        )
        .await;
        assert_eq!(
            result
                .expect("the retyped passphrase unlocks the key")
                .0
                .public_key()
                .to_openssh()
                .unwrap(),
            public
        );
        let (_, unlocked) = take_unlock_events(&mut evt_rx);
        assert_eq!(unlocked, [(public, path.to_string_lossy().into_owned())]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unlock_session_key_hands_over_nothing_when_the_passphrase_stays_wrong() {
        let dir = temp_key_dir();
        let (path, _) = write_test_key(&dir, "locked_key", Some("secret"));

        let (result, mut evt_rx) = unlock_answering(
            &path,
            "",
            &[
                "Passphrase de clé PuTTY (.ppk) / SSH",
                "Passphrase requise ou erronée (.ppk / SSH)",
            ],
            &["wrong", "wrong again"],
        )
        .await;
        assert!(result.is_err(), "the key stays locked");
        let (_, unlocked) = take_unlock_events(&mut evt_rx);
        assert!(
            unlocked.is_empty(),
            "a key that never unlocked is not handed over"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod kbdint_tests {
    use super::{
        is_password_prompt, safe_join_rel_under, safe_join_under, validate_sftp_entry_name,
    };
    use std::path::Path;

    #[test]
    fn password_prompts_are_detected_in_several_languages() {
        for p in ["Password: ", "Mot de passe :", "Passwort:", "Contraseña:"] {
            assert!(is_password_prompt(p), "{p}");
        }
        for p in ["Verification code: ", "One-time token:", "Code OTP"] {
            assert!(!is_password_prompt(p), "{p}");
        }
    }

    #[test]
    fn sftp_entry_validation_blocks_traversal_drive_unc_ads_and_reserved_names() {
        for bad in [
            "",
            ".",
            "..",
            "../evil.txt",
            r"..\..\Startup\run.bat",
            r"C:\Windows\win.ini",
            r"\Windows\win.ini",
            r"\\attacker\share\file.txt",
            "notes.txt:hidden_stream",
            "CON",
            "nul.txt",
            "COM1",
            "LPT9.log",
            "trailing_dot.",
            "trailing_space ",
            "bad\0name.txt",
            "esc\x1bname.txt",
            "invoice\u{202E}gpj.exe",
        ] {
            assert!(
                validate_sftp_entry_name(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        for good in ["readme.txt", ".bashrc", "archive.tar.gz", "notes (1).md"] {
            assert_eq!(validate_sftp_entry_name(good).unwrap(), good);
        }
        let base = std::env::temp_dir().join("cuty_sftp_safe_join_test");
        assert!(safe_join_under(&base, "ok.txt").is_ok());
        assert!(safe_join_under(&base, r"..\escape.txt").is_err());
        assert!(safe_join_rel_under(&base, "sub/dir/file.txt").is_ok());
        assert!(safe_join_rel_under(&base, "sub/../escape.txt").is_err());
        assert!(safe_join_rel_under(Path::new("."), "").is_err());
    }

    #[test]
    fn drain_prefix_utf8_safe_never_panics_on_multibyte_boundaries() {
        let mut s = "é".repeat(600); // 1200 bytes (2-byte UTF-8 chars)
        super::drain_prefix_utf8_safe(&mut s, 513); // odd keep_bytes would split 'é'
        assert!(s.len() <= 513);
        let mut s3 = "€".repeat(500); // 1500 bytes (3-byte UTF-8 chars)
        super::drain_prefix_utf8_safe(&mut s3, 512);
        assert!(s3.len() <= 512);
    }

    #[test]
    fn parse_http_connect_rejects_smuggling_and_zero_port() {
        assert_eq!(
            super::parse_http_connect(
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            ),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            super::parse_http_connect("CONNECT [::1]:8443 HTTP/1.1\r\n\r\n"),
            Some(("::1".to_string(), 8443))
        );
        assert!(super::parse_http_connect("CONNECT example.com:0 HTTP/1.1\r\n\r\n").is_none());
        assert!(
            super::parse_http_connect(
                "CONNECT example.com:443 HTTP/1.1\r\nContent-Length: 5\r\n\r\n"
            )
            .is_none()
        );
        assert!(
            super::parse_http_connect(
                "CONNECT example.com:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            .is_none()
        );
        assert!(super::parse_http_connect("CONNECT example.com:443 BOGUS\r\n\r\n").is_none());
    }
}

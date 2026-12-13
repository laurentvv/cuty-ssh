# Cuty-SSH Privacy Policy

**Effective date:** December 13, 2026
**Applies to:** the Cuty-SSH desktop application for Windows, installed or portable
**Publisher:** Laurent Volff ("we", "us")

Cuty-SSH is a local desktop application: an SSH client, terminal and file-transfer tool. It has no user accounts and no cloud service. This policy describes what the application does with the information it handles.

## 1. Summary

- **We collect nothing.** Cuty-SSH sends no information about you, or about your use of the application, to us or to anyone acting for us.
- **There is no telemetry**: no usage analytics, no crash or error reports, no advertising identifiers, no automatic update checks.
- **Your data stays on your device.** Everything Cuty-SSH saves is written to one folder, `cuty-ssh-portable`, next to `cuty-ssh.exe`.
- **Connections go only where you point them.** Cuty-SSH connects to the hosts, ports, bastions and proxies you configure. The one exception is a periodic reachability check of the hosts in your session list (section 5).

This policy covers the application. Downloading it from GitHub is subject to GitHub's own terms and privacy policy.

## 2. Information collected

We collect no personal information. To work, the application reads and creates information on your device. That information is used only to provide the features you use, inside the Cuty-SSH process:

| Information | Used for |
|---|---|
| Session profiles: host name or IP address, port, user name, protocol, folder, tags, start-up commands, snippets | Opening the sessions you save |
| Passwords, private-key passphrases and the answers you record for logon prompts | Authenticating to those hosts |
| SSH keys (PuTTY `.ppk`, OpenSSH, PEM, PKCS#8) that you select, import or generate with Cuty-SSH | Authenticating to those hosts |
| The public keys of the SSH servers you connect to | Detecting a changed or impersonated server |
| What you type and what a server displays during a session; the files you transfer | The terminal, the SFTP client, and the recordings and logs you choose to use |
| Clipboard content | Only when you copy or paste |
| Files and settings you ask Cuty-SSH to import: the OpenSSH `~/.ssh/config` file, PuTTY saved sessions stored in the Windows Registry (`HKCU\Software\SimonTatham\PuTTY\Sessions`), Bitvise `.tlp` and `.bscp` profiles | The import features. Only connection settings are read; PuTTY passwords are not imported |
| Your Windows account name, security identifier and profile folder | Finding your `~/.ssh` folder, protecting key files with an owner-only access list, and naming the primary key that Cuty-SSH creates (section 5) |

## 3. Storage and persistence

All persistent data lives in `cuty-ssh-portable`, the folder next to `cuty-ssh.exe` (with the installer: `%LOCALAPPDATA%\Programs\Cuty-SSH\cuty-ssh-portable`). The only data stored outside that folder is listed in the last two rows of the table. Files you export or download yourself (audit exports, SFTP downloads, converted keys, the exported user guide) go where you choose.

| Location | Content | Protection |
|---|---|---|
| `config.json` | Session profiles, folders, tags, snippets and interface preferences (language, theme). | Passwords, key passphrases and recorded logon answers are encrypted with Windows DPAPI (`CryptProtectData`) before they are written. Only the Windows account that saved them can decrypt them. They are never written in clear text: if encryption fails, the save is refused. The other fields (host names, user names, key file paths, commands) are stored as plain text because they are not secrets. |
| `Sessions\` | One settings file per session, written while portable mode is enabled (it is by default): host, port, user name, protocol, key file path, start-up command, folder. | Contains no password or passphrase. |
| `known_hosts.json` | For each SSH server you trusted: host, port, key algorithm, SHA-256 fingerprint, public key, first-seen and last-seen dates. | Public key material only. |
| `audit_log.json` | Connect, disconnect, error and key-deployment events: session name, protocol, target `host:port`, date and time, duration, a detail line. | Never contains passwords, keys or terminal content. |
| `keys\` | Keys you generate, and the primary key that Cuty-SSH creates the first time it needs one (`id_cuty_primary.ppk`, `id_cuty_primary`, `id_cuty_primary.pub`). | Private key files are written with an access list limited to your Windows account. A key is encrypted with its passphrase only if it was generated with one. The primary key created automatically, and the keys you convert and save with the Key Manager, have no passphrase and rely on that access list alone. |
| `recordings\` | The session recordings you start (Asciinema `.cast`): everything the server displayed and everything you typed. | Plain files. Treat them as sensitive. |
| `logs\` | Terminal output of the sessions for which you enabled *Automatically record session logs to cuty-ssh-portable/logs/*. | Plain files. |
| `HKCU\Software\CutySSH` (Windows Registry) | Two values written by the installer: installation folder and Start Menu shortcut. They are removed when Cuty-SSH is uninstalled. | The application itself never writes to the Registry. |
| `cuty-ssh-crash.log` (in the folder the application was started from) | Written only when the graphical application fails to start. Contains the start-up error message. | Local file. Never sent anywhere. |

In memory, decrypted secrets and private keys are held in RAM only while they are used, and are wiped from memory when released. Keys loaded into the built-in SSH agent (Cuty Agent) are decrypted in memory and are never written to disk by the agent.

## 4. Processing

All processing takes place locally, in the Cuty-SSH process on your device. We never receive or see your information.

- Credentials are decrypted in memory only, to authenticate you to the host of the session you open.
- On every SSH connection, the server's public key is compared with the fingerprint you already trusted (trust on first use). A changed key blocks the connection.
- Telnet and Raw TCP are unencrypted protocols by design. Anything you send in such a session, including a password, travels in clear text to that host.
- Files transferred over SFTP are read from, and written to, the local paths you choose.

## 5. Transmission and sharing

Nothing is transmitted to us. Cuty-SSH communicates only with the machines you point it at:

- **Your sessions.** Everything you type, display and transfer goes to the host of that session, directly or through the bastion, jump host or proxy you configured.
- **Reachability checks.** While the application is open, every 45 seconds it opens a TCP connection to the host and port of each saved session, reads the server's greeting and, for SSH servers, sends the version string `SSH-2.0-cuty_ssh_<version>` before closing. No credentials are sent. Those servers can therefore see that a computer on your network runs Cuty-SSH.
- **Server status bar.** Every SSH session runs read-only commands over that session when it opens (`hostname`, `uname`, `uptime`, `/proc/loadavg`, `free`, `df`), and again when you ask for a refresh, to display the load, memory and disk usage of the server. The results appear in the window only: they are not saved and not sent anywhere else. You can hide the bar; the commands still run when the session opens. Other small read-only probe commands are also sent over your own session so that the interface can follow it, for example to track the current folder of the shell.
- **Key deployment (`ssh-copy-id`).** When you ask Cuty-SSH to deploy a public key, it sends that public key to the server, which adds it to your `authorized_keys` file. The comment attached to the primary key created automatically by Cuty-SSH contains your Windows account name (`<name>@cuty-ssh-primary`), and is visible to anyone who can read that file on the server.
- **Built-in SSH agent.** Other programs running under your Windows account, such as PuTTY or WinSCP, can ask the built-in Cuty Agent to sign with the keys you loaded into it. Access is restricted to your account, and connections from other computers are rejected.
- **Local proxy and port forwarding.** A proxy or a forwarded port listens on `127.0.0.1` by default. Other programs on your computer can use it. It becomes reachable from the network only if you choose another address.
- **Links and files you open.** Clicking a hyperlink in the terminal, or opening a file from the SFTP browser, hands it to your default browser or application.

We do not sell, rent, share or disclose information. The application relies on no third-party service that would receive information from it.

## 6. Telemetry and diagnostics

Cuty-SSH sends none: no usage data, no device identifier, no crash dump, no error report, no automatic update check. Diagnostics exist only as local files that you create yourself (audit log, session logs, recordings).

## 7. Retention and deletion

Data is kept until you delete it. Nothing is kept by us, and nothing expires on its own.

- Delete a session in the session manager to remove its profile, with its stored password or passphrase, from `config.json`.
- Remove trusted servers in `Tools ▾ → Known Hosts`, and clear the audit log in `Tools ▾ → Audit`.
- Delete recordings, logs and keys by deleting the files in `recordings\`, `logs\` and `keys\`.
- Delete the `cuty-ssh-portable` folder to remove everything Cuty-SSH has stored.
- Uninstalling Cuty-SSH removes the program, its Start Menu shortcut and the installer's Registry values. It does **not** delete `cuty-ssh-portable`: delete that folder yourself if you want your data removed.
- Passwords and passphrases protected with DPAPI cannot be decrypted by another Windows account or on another computer. After copying the `cuty-ssh-portable` folder elsewhere, they have to be entered again.

## 8. Your controls

You decide what Cuty-SSH stores:

- Leave the password and passphrase fields of a session empty to use Cuty-SSH without stored secrets. Type them when prompted, or authenticate with an SSH agent.
- Keep session logging off, and do not start a recording, if you do not want session content on disk.
- Hide the server status bar from the terminal header.
- Generate keys with a passphrase, or use your existing keys, if you do not want a key file without passphrase on disk.
- Review the `cuty-ssh-portable` folder at any time: it holds plain JSON and text files, and nothing is stored in a hidden location.

## 9. Changes to this policy

A new version is published at this address with a new effective date. Significant changes are also listed in the release notes.

## 10. Contact

- Questions about this policy: [open an issue](https://github.com/laurentvv/cuty-ssh/issues).
- Security issues: [private vulnerability reporting](https://github.com/laurentvv/cuty-ssh/security/advisories/new).

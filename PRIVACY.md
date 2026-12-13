# Cuty-SSH Privacy Policy

**Effective date:** December 13, 2026
**Applies to:** the Cuty-SSH desktop application for Windows, installed or portable
**Publisher:** Laurent Volff ("we", "us")

Cuty-SSH is a local desktop application: an SSH client, terminal and file-transfer tool. It has no user accounts and no cloud service. This policy describes what the application does with the information it handles.

## 1. Summary

- **We collect nothing.** Cuty-SSH sends no information about you, or about your use of the application, to us or to anyone acting for us.
- **There is no telemetry**: no usage analytics, no crash or error reports, no advertising identifiers, no automatic update checks.
- **Your data stays on your device**, in one folder, `cuty-ssh-portable`, next to `cuty-ssh.exe`. The few exceptions are listed in section 3.
- **Cuty-SSH connects to the hosts of your session list, through the bastions and proxies set on them, and to the hosts you enter yourself.** That list is wider than what you type yourself: it starts with sample sessions, and the sessions saved in PuTTY are imported at every start. All of them are checked for reachability while the application is open (section 5).

This policy covers the application. Downloading it from GitHub is subject to GitHub's own terms and privacy policy.

## 2. Information collected

We collect no personal information. To work, the application reads and creates information on your device. That information is used only to provide the features you use, inside the Cuty-SSH process:

| Information | Used for |
|---|---|
| Session profiles: host name or IP address, port, user name, protocol, folder, tags, start-up commands, snippets | Opening the sessions in your list |
| Passwords, private-key passphrases and the answers you record for logon prompts | Authenticating to those hosts |
| SSH keys (PuTTY `.ppk`, OpenSSH, PEM, PKCS#8) that you select, import or generate with Cuty-SSH | Authenticating to those hosts |
| The public keys of the SSH servers you connect to | Detecting a changed or impersonated server |
| What you type and what a server displays during a session; the files you transfer | The terminal, the SFTP client, and the recordings and logs you enable |
| Clipboard content | When you copy or paste, and whenever you select text in the terminal, because a selection is placed in the clipboard by default |
| Sessions saved in PuTTY, read from the Windows Registry (`HKCU\Software\SimonTatham\PuTTY\Sessions`) at every start | Adding your PuTTY sessions to the list. Only connection settings are read; PuTTY passwords are not imported |
| Files you import on request: the OpenSSH `~/.ssh/config` file, KiTTY session files, Bitvise `.tlp` and `.bscp` profiles, Cuty-SSH session files | The import commands |
| Your Windows account name, security identifier and profile folder | Finding your `~/.ssh` folder, protecting key files with an owner-only access list, and naming a primary key when Cuty-SSH has to create one (section 5) |

## 3. Storage and persistence

All persistent data lives in `cuty-ssh-portable`, the folder next to `cuty-ssh.exe` (with the installer: `%LOCALAPPDATA%\Programs\Cuty-SSH\cuty-ssh-portable`), except the three rows marked **outside this folder**. Files you export, download or save yourself (audit exports, SFTP downloads, generated and converted keys) go where you choose.

| Location | Content | Protection |
|---|---|---|
| `config.json` | Session profiles (the sample sessions and the ones imported from PuTTY included), folders, tags, snippets and interface preferences (language, theme). | Passwords, key passphrases and recorded logon answers are encrypted with Windows DPAPI (`CryptProtectData`) before they are written. Only the Windows account that saved them can decrypt them. They are never written in clear text: if encryption fails, the save is refused. The other fields (host names, user names, key file paths, commands) are stored as plain text because they are not secrets. |
| `Sessions\` | One settings file per session, written while portable mode is enabled (it is by default): host, port, user name, protocol, key file path, start-up command, folder. | Contains no password or passphrase. The file of a session you delete or rename is not removed (section 7). |
| `known_hosts.json` | For each SSH server you trusted: host, port, key algorithm, SHA-256 fingerprint, public key, first-seen and last-seen dates. | Public key material only. |
| `%TEMP%\cuty_ssh_edit\` **outside this folder** | Copies of the remote files you open or edit from the SFTP browser. | Plain files. They are deleted when the session tab is closed. If Cuty-SSH stops while the tab is open, or another program still holds the file, they may remain there until you delete this folder. |
| `audit_log.json` | Connect, disconnect and error events of sessions opened from the window: session name, protocol, target `host:port`, date and time, duration, a detail line. The most recent 10,000 events are kept. | Never contains passwords, keys or terminal content. |
| `keys\` | The primary key, when Cuty-SSH has to create one (`id_cuty_primary.ppk`, `id_cuty_primary`, `id_cuty_primary.pub`), and the keys you put there yourself. | Private key files written by Cuty-SSH get an access list limited to your Windows account. The primary key created by Cuty-SSH has no passphrase and relies on that access list alone. Access lists apply on NTFS volumes: on FAT, exFAT or network drives, that key file has no other protection. |
| Keys you generate or convert with the Key Manager | Saved where the file dialog points. | A generated key is encrypted with the passphrase entered in the dialog, and gets the access list of the folder you choose. A converted key is saved without passphrase, with the same access list as the `keys\` row. |
| `recordings\` | The session recordings you start (Asciinema `.cast`): what the server displayed during the session. | Plain files. Treat them as sensitive. What you type is not recorded as such: it appears only where the server echoes it. |
| `logs\` | Terminal output of the sessions for which you enabled *Automatically record session logs to cuty-ssh-portable/logs/*. | Plain files. |
| `user-guide.html` | The built-in user guide, when you export it. | Documentation only. |
| `HKCU\Software\CutySSH` (Windows Registry) **outside this folder** | Two values written by the installer: installation folder and Start Menu shortcut. They are removed when Cuty-SSH is uninstalled. | The application itself never writes to the Registry. |
| `cuty-ssh-crash.log` (in the folder the application was started from) **outside this folder** | Written only when the graphical application fails to start. Contains the start-up error message. | Local file. Never sent anywhere. |

In memory, at every start Cuty-SSH decrypts the stored passwords, passphrases and recorded answers of all your sessions, and keeps them in its own memory for as long as it is open, so that sessions can connect without asking again. They are not written to disk in clear text. The memory Windows uses to decrypt them is cleared right after use. Keys held by the built-in SSH agent stay in memory and are never written to disk by the agent.

## 4. Processing

All processing takes place locally, in the Cuty-SSH process on your device. We never receive or see your information.

- Credentials are decrypted in memory when Cuty-SSH starts (section 3), and used to authenticate you to the host of the session you open.
- On every SSH connection, the server's public key is compared with the fingerprint you already trusted (trust on first use). A changed key blocks the connection.
- Telnet and Raw TCP are unencrypted protocols by design. Anything you send in such a session, including a password, travels in clear text to that host.
- Files transferred over SFTP are read from, and written to, the local paths you choose.

## 5. Transmission and sharing

Nothing is transmitted to us. Cuty-SSH communicates with the machines in your session list, through the bastions and proxies set on them, and with the machines you address yourself:

- **Your sessions.** Everything you type, display and transfer goes to the host of that session, directly or through the bastion, jump host or proxy you configured. With **Broadcast** on, what you type goes to every connected session in the window that is not in read-only mode, including the ones not on screen, whether or not the split view is on.
- **Hosts you enter yourself.** Quick Connect, the command line and the network tools connect to the host and port you give them. These hosts are not saved in the session list, except when you deploy your key from such a session.
- **What the session list contains.** It starts with five sample sessions, two of which point to private network addresses, until you delete them. Every session saved in PuTTY is added to it at each start, with its host, port, user name, protocol, key file path and start-up command.
- **Reachability checks.** While the application is open, every 45 seconds, Cuty-SSH opens a TCP connection to the host and port of every session in the list, reads the server's greeting and, for SSH servers, sends the version string `SSH-2.0-cuty_ssh_<version>` before closing. No credentials are sent. The check is a direct connection from your computer: it does not follow the bastion, jump host or proxy of the session, even when the session itself does. Those servers can therefore see that a computer on your network runs Cuty-SSH.
- **Server status bar.** Every SSH session runs read-only commands over that session when it opens (`hostname`, `uname`, `uptime`, `/proc/loadavg`, `free`, `df`), and again when you ask for a refresh, to display the load, memory and disk usage of the server. The results appear in the window only: they are not saved and not sent anywhere else. You can hide the bar; the commands still run when the session opens. Other small read-only probe commands are also sent over your own session so that the interface can follow it, for example to track the current folder of the shell.
- **Key deployment (`ssh-copy-id`).** When you ask Cuty-SSH to deploy a public key, it sends that public key to the server, which adds it to your `authorized_keys` file. The key is the one you configured; failing that, the first found among `cuty-ssh-portable\keys\id_cuty_primary.ppk`, `~\.ssh\id_ed25519` and `~\.ssh\id_rsa`; failing that, Cuty-SSH creates `id_cuty_primary`. The comment of a key created by Cuty-SSH contains your Windows account name (`<name>@cuty-ssh-primary`) and is visible to anyone who can read that file on the server.
- **SSH agent.** Cuty Agent starts with the application by default. It holds the keys you load into it, and every key that a session unlocks while Cuty-SSH is open, so that later sessions need no passphrase. On every SSH connection, Cuty-SSH first offers the server each public key held by Cuty Agent. When Cuty Agent is not running, it offers the keys of an external Pageant instead. It then offers the keys of the Windows OpenSSH agent. The session option *Automatically try authentication via Pageant & Windows OpenSSH Agent* turns this off for a saved session that authenticates with a password or a key file, with three limits: it is switched back on at every start, and at each PuTTY sync, for any saved session that has the same name as a PuTTY session whose agent option is on; it has no effect on a session whose authentication method is the agent; and it does not exist for Quick Connect, the command line and the bastion of a session with an inline jump host, which always offer the keys. An open session keeps the setting it had when it was opened, and so does a tab duplicated from it: open the session again for the change to apply. Other programs running under your Windows account, such as PuTTY or WinSCP, can ask Cuty Agent to sign with those keys, and can add or remove keys. When Cuty-SSH itself runs with administrator rights, programs running with administrator rights under another account of the same Windows session can use it as well. Connections from other computers are rejected.
- **Local proxy and port forwarding.** A proxy or a forwarded port listens on `127.0.0.1` by default. Other programs on your computer can use it. It becomes reachable from the network only if you choose another address.
- **Links and files you open.** Clicking a hyperlink in the terminal, or opening a file from the SFTP browser, hands it to your default browser or application.

We do not sell, rent, share or disclose information. The application relies on no third-party service that would receive information from it.

## 6. Telemetry and diagnostics

Cuty-SSH sends none: no usage data, no device identifier, no crash dump, no error report, no automatic update check. Diagnostics exist only as local files that you create yourself (audit log, session logs, recordings).

## 7. Retention and deletion

Data is kept until you delete it. Nothing is kept by us.

- Delete a session in the session manager to remove it, with its stored password or passphrase, from `config.json`. Two traces survive: its settings file in `Sessions\` is not removed, and a session imported from PuTTY is imported again at the next start. Delete the `Sessions\` file by hand, and remove the session from PuTTY to stop it from coming back.
- Remove trusted servers in `Tools ▾ → Known Hosts`, and clear the audit log in `Tools ▾ → Audit`.
- Delete recordings, logs and keys by deleting the files in `recordings\`, `logs\` and `keys\`.
- Delete the `cuty-ssh-portable` folder to remove everything Cuty-SSH has stored there, and the `cuty_ssh_edit` folder in `%TEMP%` to remove the temporary copies.
- Uninstalling Cuty-SSH removes the program, its Start Menu shortcut and the installer's Registry values. It does **not** delete `cuty-ssh-portable`: delete that folder yourself if you want your data removed.
- Passwords and passphrases protected with DPAPI cannot be decrypted by another Windows account or on another computer. After copying the `cuty-ssh-portable` folder elsewhere, they have to be entered again.

## 8. Your controls

You decide what Cuty-SSH stores and where it connects:

- Leave the password and passphrase fields of a session empty to use Cuty-SSH without stored secrets. Type them when prompted, or authenticate with an SSH agent.
- Delete the sample sessions you do not use: they are checked like any other session.
- Turn off *Automatically try authentication via Pageant & Windows OpenSSH Agent* on a saved session whose server must not see your other public keys. This does not hold for a session that has the same name as a PuTTY session whose agent option is on, for sessions that authenticate through an agent, nor for Quick Connect, the command line and inline bastions (section 5). A session that is already open keeps its old setting, and so does a tab duplicated from it, until you open the session again.
- Keep **Broadcast** off unless you want what you type to reach every connected session that is not read-only, including those not on screen.
- Keep session logging off, and do not start a recording, if you do not want session content on disk.
- Hide the server status bar with the **Telemetry** button of the session's toolbar.
- Give a passphrase when you generate a key, and save keys in a folder only your Windows account can read.
- Turn off the automatic start of the built-in agent if other programs under your account must not be able to use its keys.
- Avoid `-pw` and `-passphrase` on the command line: the secret then sits in the command line of the process, where other programs on your computer can read it, and your shell may keep it in its history.
- Review the `cuty-ssh-portable` folder at any time: it holds plain JSON and text files.

## 9. Changes to this policy

A new version is published at this address with a new effective date. Significant changes are also listed in the release notes.

## 10. Contact

- Questions about this policy: [open an issue](https://github.com/laurentvv/cuty-ssh/issues).
- Security issues: [private vulnerability reporting](https://github.com/laurentvv/cuty-ssh/security/advisories/new).

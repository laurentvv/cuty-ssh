# Cuty-SSH v0.11.3 — Dependency Refresh: russh 0.66 Security Fixes, egui 0.38

## 🛡 Why Update

Cuty-SSH v0.11.3 is a maintenance release. It brings no new feature of its own, but it picks up the upstream security fixes and improvements of the SSH engine, the GUI toolkit and the Win32 bindings.

### 🔒 SSH Engine — russh 0.65.4 → 0.66.1
* **Certificate role confusion fixed**: an OpenSSH host certificate is no longer accepted where a user certificate is expected, and vice versa.
* **Agent hardening**: a `LOCK` request with an empty passphrase is refused, and repeated unlock attempts are throttled.
* **Post-quantum key exchange**: the ML-KEM hybrid key exchanges (`mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`) are compiled in, together with support for the hybrid ML-DSA keys (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`).
* **Same algorithm coverage as before**: russh now gates every cipher, key exchange and key family behind a Cargo feature. Cuty-SSH enables the upstream default set on the pure-Rust **ring** backend, plus DSA keys for legacy servers. 3DES and sntrup stay disabled.
* **OpenSSH certificate login**: the RSA hash used for a certificate login now selects both the certificate type announced to the server and the signature algorithm.
* **ssh-key 0.7.0-rc.13 / ssh-encoding 0.4.0-rc.2**: the native Cuty Agent, the Pageant `WM_COPYDATA` bridge and the agent probe example were rebuilt on the new message decoder.

### 🖥 GUI — egui / eframe / egui_extras 0.37 → 0.38
* Smoother touchpad flick-scrolling on Windows.
* Fixed a panic with immediate viewports and screenshot requests that never completed on them.
* Fixed transparent child viewports with the wgpu backend.
* No repaint when the window is merely moved (lower idle GPU usage).

### 🪟 Win32 Bindings — windows-sys 0.61.2 → 0.101.0
* Version numbering is now shared by all windows-rs crates. The raw bindings were regenerated with updated linking support and the Rust 2024 edition. Win32 API usage is unchanged.

### 📦 Other Dependencies
* 41 semver-compatible updates, including **serde_json 1.0.157**, **sha2 0.11.3**, **curve25519-dalek 5.1.0**, **getrandom 0.4.4**, **accesskit 0.39.3** and the font shaping stack (**skrifa 0.49**, **harfrust 0.15**, **vello_cpu 0.4**).

### ✅ Quality Gate
* Built with Rust 1.100.1 (`stable-x86_64-pc-windows-msvc`): `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test` all green (118 passed, 2 ignored live-server tests).

---

## 📦 Downloads & Verification

| Asset | Format | Description |
| :--- | :--- | :--- |
| **`cuty-ssh-v0.11.3-windows-x64.msi`** | MSI Installer | WiX Windows 64-bit installer with Start Menu shortcut |
| **`cuty-ssh-v0.11.3-windows-x64.zip`** | Portable ZIP | Zero-install archive with `cuty-ssh.exe`, license and documentation |
| **`cuty-ssh.exe`** | Standalone EXE | Single standalone binary, ready to run anywhere |

**Full Changelog**: https://github.com/laurentvv/cuty-ssh/compare/v0.11.2...v0.11.3

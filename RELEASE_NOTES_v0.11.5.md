# Cuty-SSH v0.11.5 — Dark Theme Pinned on All Systems + Dependency Refresh

## 🛡 Why Update

Cuty-SSH v0.11.5 fixes a real UI bug on light-themed Windows machines and refreshes the dependency stack, including a russh fix for a malformed-zlib stream rejection in the SSH compression layer.

### 🎨 UI Fix — White Buttons on Light-Themed Windows
* On any Windows machine whose **apps setting is Light**, the UI rendered as a broken half-light cockpit: plain buttons, dropdowns, checkboxes and toolbar chips came out **white** while the panels stayed dark.
* Root cause: egui's default `ThemePreference::System` follows the OS theme, and on light systems the active style switched to egui's built-in light palette, overriding the custom dark visuals for visuals-driven widgets (panels kept their colors only because they are painted with explicit fills).
* Fix: Cuty-SSH only defines a dark palette, so the theme preference is now pinned to Dark — no system theme event can flip the active style anymore. On dark-themed systems the rendering is unchanged.
* Verified in a clean Windows Sandbox with the OS in both light and dark themes.

### 🔒 SSH Engine — russh 0.66.1 → 0.66.2
* Compression hardening: a zlib stream end inside a packet is now rejected (malformed-stream handling in the flate2 compression path).
* ssh-key dependency moved to the 0.7.0 final release (Cuty-SSH's agent, Pageant bridge and `.ppk` modules compile on it unchanged — all 19 call sites stable from the release candidate).

### 🖥 GUI — egui 0.38.0 → 0.38.1
* Documentation-only patch release; no behavior change expected and none observed in the sandbox verification.

### 🧰 Toolchain & Other Dependencies
* The Rust toolchain is now pinned per repository via `rust-toolchain.toml` (`1.100.1`, current stable) so every build, clippy run and test uses the same compiler.
* ~60 semver-compatible updates via `cargo update`, including **tokio 1.54.2**, **serde 1.0.230**, **ml-kem 0.3.8** and **ml-dsa 0.1.3** (post-quantum key types).

### ✅ Quality Gate
* Built with Rust 1.100.1 (`stable-x86_64-pc-windows-msvc`): `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test` green (114 passed, 2 ignored live-server tests; 4 `test_cli_binary_*` child-process tests fail only in the local agent shell — a documented environment limitation, unchanged since v0.11.3).

---

## 📦 Downloads & Verification

| Asset | Format | Description |
| :--- | :--- | :--- |
| **`cuty-ssh-v0.11.5-windows-x64.msi`** | MSI Installer | WiX Windows 64-bit installer with Start Menu shortcut |
| **`cuty-ssh-v0.11.5-windows-x64.zip`** | Portable ZIP | Zero-install archive with `cuty-ssh.exe`, license and documentation |
| **`cuty-ssh.exe`** | Standalone EXE | Single standalone binary, ready to run anywhere |

**Full Changelog**: https://github.com/laurentvv/cuty-ssh/compare/v0.11.4...v0.11.5

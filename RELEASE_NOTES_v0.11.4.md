# Cuty-SSH v0.11.4 — Zero Runtime Prerequisites: Static CRT Linking

## 🛡 Why Update

Cuty-SSH v0.11.4 fixes the one remaining install-time dependency: the binary no longer requires the **Visual C++ Redistributable**. On a clean Windows 10/11 machine, the released v0.11.3 binary failed to launch with `STATUS_DLL_NOT_FOUND` (`0xC0000135`) because `VCRUNTIME140.dll` is not part of the operating system — this was caught by the Windows Package Manager (winget) validation pipeline and is now fixed for good, on every distribution channel (MSI, portable ZIP, standalone EXE).

### 🔧 Static CRT Linking
* The CRT (VC runtime + UCRT) is now statically linked into every binary built for `x86_64-pc-windows-msvc` (`-C target-feature=+crt-static` in `.cargo/config.toml`).
* `dumpbin /dependents` on the release binary no longer lists `VCRUNTIME140.dll` — the only remaining imports are operating-system DLLs (`kernel32`, `user32`, `gdi32`, `dwrite`, `opengl32`, `dxgi`, WS2_32, UCRT API sets…).
* Verified in a clean Windows Sandbox (no VC++ Redistributable installed): the released v0.11.3 binary shows the system error *"VCRUNTIME140.dll is missing"*, while the v0.11.4 binary launches the full GUI.

### 📦 No Functionality Change
* No code change: the fix is build configuration only (`rustflags`), so features, CLI flags and session formats are identical to v0.11.3.
* The binary grows by roughly 0.25 MB (~230 KB, statically linked runtime) and stays fully portable.

### ✅ Quality Gate
* `cargo fmt --check` and `cargo clippy --all-targets` green; `cargo test` 114 passed, 2 ignored (live-server), 4 `test_cli_binary_*` child-process tests fail in the local agent shell only — a documented environment limitation since October 2026, unrelated to this change (they spawn a pre-built exe that this isolated shell cannot launch).

---

## 📦 Downloads & Verification

| Asset | Format | Description |
| :--- | :--- | :--- |
| **`cuty-ssh-v0.11.4-windows-x64.msi`** | MSI Installer | WiX Windows 64-bit installer with Start Menu shortcut |
| **`cuty-ssh-v0.11.4-windows-x64.zip`** | Portable ZIP | Zero-install archive with `cuty-ssh.exe`, license and documentation |
| **`cuty-ssh.exe`** | Standalone EXE | Single standalone binary, ready to run anywhere |

**Full Changelog**: https://github.com/laurentvv/cuty-ssh/compare/v0.11.3...v0.11.4

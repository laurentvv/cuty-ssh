# Cuty-SSH v0.11.6 — Sidebar Drag Fix, Centered Quick Actions, Dashboard Gutters

## 🛡 Why Update

Cuty-SSH v0.11.6 fixes the sessions-sidebar resize behavior reported by the Windows Package Manager validation team and polishes the cockpit layout.

### 🖱 Sidebar — the Dragged Width Now Sticks
* **What you saw**: dragging the sidebar divider to the left resized the panel during the drag, but it snapped back to its previous width on release, and the panel inflated itself up to its maximum width at startup.
* **Root cause** (egui 0.38 `Panel` semantics): egui persists the panel's *content-driven* outer rect. Sections of the sidebar that are wider than the current width — the quick-connect grid — re-inflated the persisted size every frame, so as soon as the pointer was released the panel returned to the content width, and grew to its maximum at startup.
* **Fix**: the app keeps the persisted panel size equal to the last width the user actually chose — measured from the pointer, like egui's own resize, so oversized content cannot inflate the captured width. **Dragging the divider left now resizes the sidebar up to its minimum width and the size sticks**; **dragging it fully to the left hides the sidebar** (re-open via the « Sessions » toolbar button), and the sidebar no longer inflates itself. The chosen width is kept for the whole session (per-session by design: no eframe persistence).

### 🎯 Quick Actions Row — Actually Centered
* The « Nouvelle session / Clés & Cuty Agent / Charger les clés / Ping serveurs » row sits centered under the hero title again: a plain `horizontal` child spans the full width inside `vertical_centered`, which silently defeated the centering.

### 📏 Cockpit Gutters
* The welcome dashboard now has 14 pt horizontal gutters: no cockpit element (title, buttons, search bar, session cards) is glued to the panel edge anymore, including in narrow windows. Terminals and tabs are untouched.

### 📦 Other Changes
* Lockfile: `async-io 2.7.0`, `block-buffer 0.12.3` (transitive, semver-compatible).

### ✅ Quality Gate
* `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test` green (114 passed, 2 ignored live-server tests; 4 `test_cli_binary_*` child-process tests fail only in the local agent shell — documented environment limitation, unchanged since v0.11.3).
* Fix verified live on Windows: drag-resize sticks, full-left drag hides, quick actions centered, gutters present at narrow window sizes.

---

## 📦 Downloads & Verification

| Asset | Format | Description |
| :--- | :--- | :--- |
| **`cuty-ssh-v0.11.6-windows-x64.msi`** | MSI Installer | WiX Windows 64-bit installer with Start Menu shortcut |
| **`cuty-ssh-v0.11.6-windows-x64.zip`** | Portable ZIP | Zero-install archive with `cuty-ssh.exe`, license and documentation |
| **`cuty-ssh.exe`** | Standalone EXE | Single standalone binary, ready to run anywhere |

**Full Changelog**: https://github.com/laurentvv/cuty-ssh/compare/v0.11.5...v0.11.6

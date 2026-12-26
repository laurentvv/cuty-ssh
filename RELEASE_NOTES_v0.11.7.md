# Cuty-SSH v0.11.7 — Safer SFTP downloads and easier session search

## What's new

- **Keep the existing file when a download fails.** The CLI now downloads to a separate temporary file. The desktop client keeps its resumable `.cutypart` file and replaces the destination in one step. Both reject a transfer that ends before the advertised byte count. Folder downloads apply this protection to each file individually. (#60)
- **Find sessions inside collapsed folders.** Search opens folders with matching sessions, even when every session in a folder matches. Clear the search to restore your previous folder layout. (#60)
- **Resize the sidebar more precisely.** The divider follows the pointer even when a wide session card would otherwise expand the panel. The chosen width lasts for the current session. (#57)

## Installation and release checks

The English and French guides now include WinGet installation instructions (#59). The release tools check the three GitHub assets and compare the published MSI with the local installer before submitting a new package version (#56, #58, #61).

WinGet updates are available after Microsoft accepts the manifest and refreshes the catalog. For immediate installation, use the MSI below.

## Local validation

Formatting, Clippy, and the development build passed. The test suite passed 120 tests. Two tests requiring a live SSH server were ignored.

## Windows x64 downloads

| File | Use |
| --- | --- |
| `cuty-ssh-v0.11.7-windows-x64.msi` | Install with a Start Menu shortcut |
| `cuty-ssh-v0.11.7-windows-x64.zip` | Extract the portable executable, license and both guides |
| `cuty-ssh.exe` | Run the standalone application |

[Full changelog](https://github.com/laurentvv/cuty-ssh/compare/v0.11.6...v0.11.7)

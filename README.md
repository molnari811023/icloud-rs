# icloud-rs

Modular, pure-Rust client library and CLI for Apple iCloud webservices.

- **Zero Python dependencies** — single native binary (`icloud-rs`) + reusable Rust library crate (`icloud_rs`).
- **Full Apple authentication:** SRP-6a (RFC 5054 2048-bit, `s2k`/`s2k_fo`), HSA2 trusted-device WebSocket push 2FA (SPAKE2+ on P-256 + AES-256-GCM), SMS 2FA fallback, `2sv/trust`, OS keyring integration.
- **Persistent sessions without `/tmp`:** stored in `~/.local/share/icloud-rs/sessions` (`0600`) or any custom path via `--session-dir` / `ICLOUD_SESSION_DIR`.
- **Machine-readable `--json` output** on every command (ready for `LiTunes`, `conky-nextgen`, and shell scripts).
- **Modular architecture:** each Apple service lives in its own isolated `src/services/<service>.rs` module.

## Supported Services (13 modules)

`auth`, `doctor`, `account`, `devices` (Find My), `contacts`, `calendar`, `hidemyemail`, `drive`, `photos`, `reminders`, `notes`, `mail`, `invites`.

## Quick Start

```bash
# Sign in (SRP-6a + native 2FA push popup on iPhone/iPad/Mac)
icloud-rs -u you@icloud.com auth login

# Check session and Apple's advertised webservices
icloud-rs -u you@icloud.com doctor

# Examples with --json
icloud-rs -u you@icloud.com --json devices list --locate
icloud-rs -u you@icloud.com --json account storage
icloud-rs -u you@icloud.com drive ls /
icloud-rs -u you@icloud.com mail folders
icloud-rs -u you@icloud.com mail messages --folder 31

# Detailed help for any command
icloud-rs --help
icloud-rs drive --help
```

## Debugging

Debug logging is **disabled by default**. Pass `-v` / `--verbose` (or set `ICLOUD_DEBUG=1`) to enable redacted debug logs to stderr and `~/.local/share/icloud-rs/logs/debug.log` (`0600`).

## Arch Linux Package

```bash
makepkg -Cf --clean
sudo pacman -U icloud-rs-0.1.0-1-x86_64.pkg.tar.zst
```

## License

`GPL-3.0-or-later`

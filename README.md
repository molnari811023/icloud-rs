# icloud-rs

Modular, pure-Rust client library and CLI for Apple iCloud webservices.

- **Zero Python dependencies** — single native binary (`icloud-rs`) + reusable Rust library crate (`icloud_rs`).
- **Full Apple authentication:** SRP-6a (RFC 5054 2048-bit, `s2k`/`s2k_fo`), HSA2 trusted-device WebSocket push 2FA (SPAKE2+ on P-256 + AES-256-GCM), multi-number SMS 2FA fallback (`sms` / `sms <N>`), `2sv/trust`, and native OS keyring integration (Linux Secret Service, macOS Keychain, Windows Credential Manager — passwords are saved only after authentication succeeds and cleared on `auth logout` unless `--keep-password` is passed).
- **Persistent sessions without `/tmp`:** collision-free SHA-256 filenames stored atomically (`0600`) in `~/.local/share/icloud-rs/sessions` (or any custom path via `--session-dir` / `ICLOUD_SESSION_DIR`).
- **Consistent machine-readable `--json` output** on every command (interactive prompts go to `stderr` so `stdout` stays pure JSON — ready for `LiTunes`, `conky-nextgen`, and shell scripts).
- **Streaming transfers & safe two-way sync:** Drive and Photos downloads/uploads stream directly from/to disk without buffering entire files in RAM; `drive sync` validates relative paths, fails fast on API errors, and preserves conflict copies transactionally.
- **Modular architecture:** each Apple service lives in its own isolated `src/services/<service>.rs` module.

## Supported Services (13 modules)

- `auth`: SRP-6a login, HSA2 trusted-device push & SMS 2FA, `status`, `logout`, OS keyring
- `doctor`: local session check + Apple advertised webservices
- `account`: storage usage, paired devices, Family Sharing
- `devices` (Find My): live location (`--locate` with auto-poll), battery, play sound
- `contacts`: list contacts, MeCard
- `calendar`: calendars, events, `add`, `delete`
- `hidemyemail`: list, generate, reserve, deactivate, reactivate, delete
- `drive`: `ls`, `download`, `upload`, `sync` (two-way incremental folder sync with `--watch`, `--delete`, `--dry-run`, conflict copies), `mkdir`, `delete`
- `photos`: `albums`, `list --album`, `download`, `upload`, `delete`
- `reminders`: `lists`, `list`, `add`, `complete`, `delete` (native topotext CRDT)
- `notes`: `folders`, `list`, `read`, `create --attach <IMG|AUDIO>`, `attach`, `delete` (native `NoteStoreProto` + CloudKit `Media`/`Attachment`)
- `mail`: `folders`, `messages`, `read` (RFC 2047 + QP + UTF-8/ISO-8859-2), `send --attach`, `flag`, `delete`
- `invites`: Apple Invites events

## Quick Start

```bash
# Sign in (SRP-6a + native 2FA push popup on iPhone/iPad/Mac)
icloud-rs -u you@icloud.com auth login --save-password

# Check session and Apple's advertised webservices
icloud-rs -u you@icloud.com doctor

# Examples with --json
icloud-rs -u you@icloud.com --json devices list --locate
icloud-rs -u you@icloud.com --json account storage
icloud-rs -u you@icloud.com drive upload ./Report.pdf /Documents
icloud-rs -u you@icloud.com drive sync ~/iCloudDrive / --watch --interval 15
icloud-rs -u you@icloud.com notes create --title "Idea" --body "Hello" --attach ./photo.png --attach ./voice.m4a
icloud-rs -u you@icloud.com mail send --to friend@example.com --subject "Hi" --body "Hello" --attach ./file.txt

# Detailed help for any command
icloud-rs --help
icloud-rs notes --help
icloud-rs mail send --help

# Shell completions (bash / zsh / fish / elvish / powershell)
icloud-rs completions bash > ~/.local/share/bash-completion/completions/icloud-rs
icloud-rs completions zsh  > ~/.zfunc/_icloud-rs
```

## Debugging

Debug logging is **disabled by default**. Pass `-v` / `--verbose` (or set `ICLOUD_DEBUG=1`) to enable redacted debug logs to stderr and `~/.local/share/icloud-rs/logs/debug.log` (`0600`).

## Arch Linux Installation

### Option 1: Install from AUR (Recommended, prebuilt)

Install [`icloud-rs-bin`](https://aur.archlinux.org/packages/icloud-rs-bin) with your AUR helper (no compilation required):

```bash
yay -S icloud-rs-bin    # or: paru -S icloud-rs-bin
```

### Option 2: Build locally from source

```bash
makepkg -Csi
```

## License

`GPL-3.0-or-later`

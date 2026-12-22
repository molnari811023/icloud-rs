use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};

use icloud_rs::auth::LoginOutcome;
use icloud_rs::{ClientConfig, IcloudClient, debug_log, session};

#[derive(Parser, Debug)]
#[command(
    name = "icloud-rs",
    version,
    about = "Modular native Rust CLI for Apple iCloud webservices",
    long_about = "Modular native Rust CLI for Apple iCloud webservices.\n\
        Supports SRP-6a + HSA2 trusted-device push & SMS 2FA, persistent 0600 sessions,\n\
        machine-readable --json output, and all 13 iCloud service modules.",
    after_help = "Examples:\n  \
        icloud-rs -u you@icloud.com auth login\n  \
        icloud-rs -u you@icloud.com doctor\n  \
        icloud-rs -u you@icloud.com --json devices list --locate\n  \
        icloud-rs -u you@icloud.com drive ls /\n  \
        icloud-rs -u you@icloud.com mail folders\n\n\
        Run 'icloud-rs <COMMAND> --help' for detailed help on any subcommand."
)]
struct Cli {
    /// Apple ID email address (or set ICLOUD_APPLE_ID)
    #[arg(long, short = 'u', env = "ICLOUD_APPLE_ID", global = true)]
    apple_id: Option<String>,

    /// Directory to store session and cookie files (default: ~/.local/share/icloud-rs/sessions)
    #[arg(long, env = "ICLOUD_SESSION_DIR", global = true)]
    session_dir: Option<PathBuf>,

    /// Use China mainland iCloud endpoints (.cn)
    #[arg(long, env = "ICLOUD_CHINA", global = true)]
    china: bool,

    /// Enable redacted debug logging to stderr and ~/.local/share/icloud-rs/logs/debug.log
    #[arg(long, short = 'v', global = true)]
    verbose: bool,

    /// Output machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Manage authentication, 2FA, and saved sessions
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com auth login\n  icloud-rs -u you@icloud.com auth status\n  icloud-rs -u you@icloud.com auth logout")]
    Auth {
        #[command(subcommand)]
        action: AuthCmd,
    },
    /// Inspect local session files and Apple's advertised webservices
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com doctor\n  icloud-rs -u you@icloud.com --json doctor")]
    Doctor,
    /// Inspect iCloud account metadata (storage, paired devices, Family Sharing)
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com account storage\n  icloud-rs -u you@icloud.com account devices\n  icloud-rs -u you@icloud.com account family")]
    Account {
        #[command(subcommand)]
        action: AccountCmd,
    },
    /// Work with Find My devices (battery, live location, play sound)
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com devices list --locate\n  icloud-rs -u you@icloud.com --json devices list --locate\n  icloud-rs -u you@icloud.com devices sound <DEVICE_ID>")]
    Devices {
        #[command(subcommand)]
        action: DevicesCmd,
    },
    /// Inspect iCloud contacts and MeCard
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com contacts me\n  icloud-rs -u you@icloud.com contacts list\n  icloud-rs -u you@icloud.com --json contacts list")]
    Contacts {
        #[command(subcommand)]
        action: ContactsCmd,
    },
    /// Inspect and manage calendars and events
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com calendar calendars\n  icloud-rs -u you@icloud.com calendar events --days 30\n  icloud-rs -u you@icloud.com calendar add --title \"Meeting\" --start \"2026-12-20 14:00\" --end \"2026-12-20 15:00\"\n  icloud-rs -u you@icloud.com calendar delete <CALENDAR_GUID> <EVENT_GUID>")]
    Calendar {
        #[command(subcommand)]
        action: CalendarCmd,
    },
    /// Manage Hide My Email aliases
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com hidemyemail list\n  icloud-rs -u you@icloud.com hidemyemail generate")]
    Hidemyemail {
        #[command(subcommand)]
        action: HideMyEmailCmd,
    },
    /// Browse, download, upload, two-way sync, create folders, and delete items in iCloud Drive
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com drive ls /\n  icloud-rs -u you@icloud.com drive download /Report.pdf ./Report.pdf\n  icloud-rs -u you@icloud.com drive upload ./Report.pdf /Documents\n  icloud-rs -u you@icloud.com drive sync ~/iCloudDrive / --watch --interval 15\n  icloud-rs -u you@icloud.com drive mkdir / Backups\n  icloud-rs -u you@icloud.com drive delete /Old.txt")]
    Drive {
        #[command(subcommand)]
        action: DriveCmd,
    },
    /// Browse, download, upload, and delete iCloud Photos and albums
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com photos albums\n  icloud-rs -u you@icloud.com photos list --album WhatsApp --limit 20\n  icloud-rs -u you@icloud.com photos download IMG_0004.HEIC ./IMG_0004.HEIC\n  icloud-rs -u you@icloud.com photos upload ./photo.jpg\n  icloud-rs -u you@icloud.com photos delete <RECORD_ID>")]
    Photos {
        #[command(subcommand)]
        action: PhotosCmd,
    },
    /// Inspect and manage iCloud Reminders lists and items
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com reminders lists\n  icloud-rs -u you@icloud.com reminders list --include-completed\n  icloud-rs -u you@icloud.com reminders add \"Buy milk\" --due 2026-12-20\n  icloud-rs -u you@icloud.com reminders complete <REMINDER_ID>\n  icloud-rs -u you@icloud.com reminders delete <REMINDER_ID>")]
    Reminders {
        #[command(subcommand)]
        action: RemindersCmd,
    },
    /// Inspect, read, create, attach media, and delete iCloud Notes
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com notes folders\n  icloud-rs -u you@icloud.com notes list --limit 50\n  icloud-rs -u you@icloud.com notes read \"Shopping List\"\n  icloud-rs -u you@icloud.com notes create --title \"Idea\" --body \"Write Rust CLI\" --attach ./photo.jpg --attach ./voice.m4a\n  icloud-rs -u you@icloud.com notes attach <NOTE_ID> ./photo.jpg\n  icloud-rs -u you@icloud.com notes delete <NOTE_ID>")]
    Notes {
        #[command(subcommand)]
        action: NotesCmd,
    },
    /// Read, send, flag, and delete iCloud Mail messages
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com mail folders\n  icloud-rs -u you@icloud.com mail messages --folder INBOX --limit 25\n  icloud-rs -u you@icloud.com mail read --folder INBOX 1\n  icloud-rs -u you@icloud.com mail send --to friend@example.com --subject \"Hi\" --body \"Hello\" --attach ./file.txt\n  icloud-rs -u you@icloud.com mail flag <MSG_ID> --flag flagged\n  icloud-rs -u you@icloud.com mail delete <MSG_ID>")]
    Mail {
        #[command(subcommand)]
        action: MailCmd,
    },
    /// Inspect Apple Invites events
    #[command(after_help = "Example:\n  icloud-rs -u you@icloud.com invites list")]
    Invites {
        #[command(subcommand)]
        action: InvitesCmd,
    },
    /// Generate shell completion scripts (bash, zsh, fish, elvish, powershell)
    #[command(after_help = "Examples:\n  icloud-rs completions bash > ~/.local/share/bash-completion/completions/icloud-rs\n  icloud-rs completions zsh > ~/.zfunc/_icloud-rs")]
    Completions {
        /// Target shell (bash, zsh, fish, elvish, powershell)
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand, Debug)]
enum AuthCmd {
    /// Sign in with SRP-6a + 2FA (trusted-device push or SMS) and save a trusted session
    Login {
        /// Force a fresh SRP login even if a cached session exists
        #[arg(long)]
        force: bool,
        /// Save the Apple ID password in the OS keyring
        #[arg(long)]
        save_password: bool,
    },
    /// Check current authentication status without prompting
    Status,
    /// Log out and clear local session/cookie files
    Logout {
        /// Keep the current browser trust token on Apple's side
        #[arg(long)]
        keep_trusted: bool,
        /// Sign out from all web browser sessions
        #[arg(long)]
        all_sessions: bool,
        /// Keep saved password in the OS keyring instead of deleting it
        #[arg(long)]
        keep_password: bool,
    },
}

#[derive(Subcommand, Debug)]
enum AccountCmd {
    /// Show iCloud storage usage and category breakdown
    Storage,
    /// List paired Apple devices on the account
    Devices,
    /// List Family Sharing members
    Family,
}

#[derive(Subcommand, Debug)]
enum DevicesCmd {
    /// List Find My devices (optionally requesting fresh live location)
    List {
        /// Request fresh live location updates from devices
        #[arg(long)]
        locate: bool,
        /// Include Family Sharing devices
        #[arg(long, default_value_t = true)]
        with_family: bool,
    },
    /// Play a Find My alert sound on a device
    Sound {
        /// Device ID (from 'devices list')
        device_id: String,
        /// Alert message displayed on the device
        #[arg(long, default_value = "Find My iPhone Alert")]
        subject: String,
    },
}

#[derive(Subcommand, Debug)]
enum ContactsCmd {
    /// List all iCloud contacts
    List,
    /// Show the account's own MeCard
    Me,
}

#[derive(Subcommand, Debug)]
enum CalendarCmd {
    /// List calendar collections
    Calendars,
    /// List upcoming events within the next N days
    Events {
        /// Number of days ahead to fetch
        #[arg(long, default_value_t = 14)]
        days: i64,
    },
    /// Add a new calendar event
    Add {
        /// Event title
        #[arg(long)]
        title: String,
        /// Start date/time ('YYYY-MM-DD HH:MM', 'YYYY-MM-DDTHH:MM', or 'YYYY-MM-DD')
        #[arg(long)]
        start: String,
        /// Optional end date/time (defaults to +1 hour or +1 day for all-day)
        #[arg(long)]
        end: Option<String>,
        /// Target calendar GUID or name (defaults to first writable calendar)
        #[arg(long)]
        calendar: Option<String>,
        /// Optional event location
        #[arg(long)]
        location: Option<String>,
        /// Mark as an all-day event
        #[arg(long)]
        all_day: bool,
    },
    /// Delete a calendar event by calendar GUID (pguid) and event GUID
    Delete {
        /// Calendar GUID (pguid from 'calendar events --json' or 'calendar calendars')
        calendar_guid: String,
        /// Event GUID (from 'calendar events --json')
        event_guid: String,
    },
}

#[derive(Subcommand, Debug)]
enum HideMyEmailCmd {
    /// List Hide My Email aliases
    List,
    /// Generate a new candidate Hide My Email address
    Generate,
    /// Reserve a generated Hide My Email address
    Reserve {
        /// Candidate alias returned by 'hidemyemail generate'
        email: String,
        /// Display label for the alias
        #[arg(long)]
        label: String,
        /// Optional note for the alias
        #[arg(long, default_value = "Generated by icloud-rs")]
        note: String,
    },
    /// Deactivate an alias by anonymousId
    Deactivate {
        /// Alias anonymousId (from 'hidemyemail list')
        anonymous_id: String,
    },
    /// Reactivate an alias by anonymousId
    Reactivate {
        /// Alias anonymousId (from 'hidemyemail list')
        anonymous_id: String,
    },
    /// Permanently delete an alias by anonymousId
    Delete {
        /// Alias anonymousId (from 'hidemyemail list')
        anonymous_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum DriveCmd {
    /// List items in an iCloud Drive folder
    Ls {
        /// Remote folder path (e.g. / or /Documents)
        #[arg(default_value = "/")]
        path: String,
    },
    /// Download a file from iCloud Drive
    Download {
        /// Remote file path (e.g. /Report.pdf)
        remote_path: String,
        /// Local destination file path
        dest: PathBuf,
    },
    /// Upload a local file to an iCloud Drive folder
    Upload {
        /// Local file path to upload
        local_path: PathBuf,
        /// Remote destination folder (default: /)
        #[arg(default_value = "/")]
        remote_folder: String,
    },
    /// Create a folder in iCloud Drive
    Mkdir {
        /// Remote parent folder path (e.g. /)
        parent_path: String,
        /// New folder name
        name: String,
    },
    /// Move a file or folder to iCloud Drive Trash
    Delete {
        /// Remote file or folder path
        remote_path: String,
    },
    /// Two-way incremental sync between a local folder and an iCloud Drive folder
    Sync {
        /// Local directory to keep in sync
        local_dir: PathBuf,
        /// Remote iCloud Drive folder (default: /)
        #[arg(default_value = "/")]
        remote_folder: String,
        /// Sync direction: both (default), up (local -> iCloud), or down (iCloud -> local)
        #[arg(long, default_value = "both")]
        direction: String,
        /// Propagate deletions detected since the previous sync pass
        #[arg(long)]
        delete: bool,
        /// Preview planned sync actions without modifying any files
        #[arg(long)]
        dry_run: bool,
        /// Keep running continuously, polling every --interval seconds (Ctrl-C to stop)
        #[arg(long)]
        watch: bool,
        /// Polling interval in seconds when --watch is enabled (min 5)
        #[arg(long, default_value_t = 15)]
        interval: u64,
        /// Exclude filename/path or suffix glob like '*.tmp' (repeatable)
        #[arg(long)]
        exclude: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum PhotosCmd {
    /// List iCloud Photo albums
    Albums,
    /// List recent iCloud Photos (optionally filtered by album)
    List {
        /// Filter by album name or ID (from 'photos albums')
        #[arg(long)]
        album: Option<String>,
        /// Maximum number of photos to return
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Download a photo by filename or record ID
    Download {
        /// Photo filename or CloudKit record ID (from 'photos list')
        filename: String,
        /// Local destination file path
        dest: PathBuf,
    },
    /// Upload a local photo or video to iCloud Photos
    Upload {
        /// Local image or video file path
        local_path: PathBuf,
    },
    /// Move a photo to Recently Deleted by record ID
    Delete {
        /// CloudKit record ID (from 'photos list')
        record_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum RemindersCmd {
    /// List reminder lists
    Lists,
    /// List reminder items
    List {
        /// Include completed reminders
        #[arg(long)]
        include_completed: bool,
        /// Maximum number of reminders to return
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Add a new reminder
    Add {
        /// Reminder title
        title: String,
        /// Optional notes/description
        #[arg(long)]
        notes: Option<String>,
        /// Target reminder list ID (defaults to first list)
        #[arg(long)]
        list: Option<String>,
        /// Optional due date (YYYY-MM-DD or RFC3339 timestamp)
        #[arg(long)]
        due: Option<String>,
        /// Priority (0=none, 1=high, 5=medium, 9=low)
        #[arg(long, default_value_t = 0)]
        priority: i64,
    },
    /// Mark a reminder as completed (or uncompleted with --undo)
    Complete {
        /// Reminder record ID (from 'reminders list --json')
        reminder_id: String,
        /// Mark as not completed instead
        #[arg(long)]
        undo: bool,
    },
    /// Delete a reminder by record ID
    Delete {
        /// Reminder record ID (from 'reminders list --json')
        reminder_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum NotesCmd {
    /// List note folders
    Folders,
    /// List notes
    List {
        /// Include notes in Recently Deleted
        #[arg(long)]
        include_deleted: bool,
        /// Maximum number of notes to return
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Read full decoded body text of a note by ID or title
    Read {
        /// Note record ID or title (from 'notes list')
        id_or_title: String,
    },
    /// Create a new note (with optional image/audio/file attachments)
    Create {
        /// Note title
        #[arg(long)]
        title: String,
        /// Note body text
        #[arg(long, default_value = "")]
        body: String,
        /// Optional target folder ID (defaults to DefaultFolder-CloudKit)
        #[arg(long)]
        folder: Option<String>,
        /// Image, audio, or file attachment path (can be repeated)
        #[arg(long)]
        attach: Vec<PathBuf>,
    },
    /// Attach an image, audio recording, or file to an existing note
    Attach {
        /// Note record ID or title (from 'notes list')
        note_id: String,
        /// Local image, audio, or file path to attach
        file: PathBuf,
    },
    /// Move a note to Recently Deleted (or permanently delete with --permanent)
    Delete {
        /// Note record ID (from 'notes list --json')
        note_id: String,
        /// Permanently mark as deleted instead of moving to Recently Deleted
        #[arg(long)]
        permanent: bool,
    },
}

#[derive(Subcommand, Debug)]
enum MailCmd {
    /// List mail folders and their IDs
    Folders,
    /// List messages in a folder
    Messages {
        /// Folder identifier (from 'mail folders', e.g. 31)
        #[arg(long, default_value = "INBOX")]
        folder: String,
        /// Maximum number of messages to return
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Download and read a full email message by folder and UID
    Read {
        /// Folder name or ID (from 'mail folders', e.g. INBOX or 31)
        #[arg(long, default_value = "INBOX")]
        folder: String,
        /// Message UID (from 'mail messages')
        uid: i64,
    },
    /// Send a new email message via iCloud Mail
    Send {
        /// Recipient email address (can be repeated)
        #[arg(long, required = true)]
        to: Vec<String>,
        /// CC recipient email address (optional, repeatable)
        #[arg(long)]
        cc: Vec<String>,
        /// Email subject
        #[arg(long)]
        subject: String,
        /// Plain-text email body
        #[arg(long)]
        body: String,
        /// Optional From address override (defaults to Apple ID)
        #[arg(long)]
        from: Option<String>,
        /// File attachment path (can be repeated, max 20 MiB per file)
        #[arg(long)]
        attach: Vec<PathBuf>,
    },
    /// Set or clear a message flag (seen / flagged)
    Flag {
        /// Message identifier (from 'mail messages --json')
        message_id: String,
        /// Flag name: 'seen' or 'flagged'
        #[arg(long, default_value = "seen")]
        flag: String,
        /// Clear the flag instead of setting it
        #[arg(long)]
        clear: bool,
    },
    /// Move a message to Trash (or permanently delete with --permanent)
    Delete {
        /// Message identifier (from 'mail messages --json')
        message_id: String,
        /// Permanently destroy instead of moving to Trash
        #[arg(long)]
        permanent: bool,
    },
}

#[derive(Subcommand, Debug)]
enum InvitesCmd {
    /// List Apple Invites events
    List,
}

fn require_apple_id(cli: &Cli) -> Result<String> {
    if let Some(id) = &cli.apple_id
        && !id.trim().is_empty()
    {
        return Ok(id.trim().to_string());
    }
    eprint!("Apple ID: ");
    io::stderr().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim().to_string();
    if trimmed.is_empty() {
        bail!("Apple ID is required (pass --apple-id or set ICLOUD_APPLE_ID)");
    }
    Ok(trimmed)
}

enum TwoFactorChoice {
    Code(String),
    Sms(usize),
}

fn prompt_2fa_code(label: &str, max_sms_phones: usize) -> Result<TwoFactorChoice> {
    let allow_sms = max_sms_phones > 0;
    loop {
        eprint!("{label}");
        io::stderr().flush()?;
        let mut buf = String::new();
        let n = io::stdin().read_line(&mut buf)?;
        if n == 0 {
            bail!("EOF while waiting for 2FA code");
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if allow_sms {
            let lower = trimmed.to_ascii_lowercase();
            if lower == "sms" {
                return Ok(TwoFactorChoice::Sms(0));
            }
            if let Some(rest) = lower.strip_prefix("sms") {
                let idx_str = rest.trim();
                if let Ok(one_based) = idx_str.parse::<usize>()
                    && one_based >= 1
                    && one_based <= max_sms_phones
                {
                    return Ok(TwoFactorChoice::Sms(one_based - 1));
                }
                eprintln!(
                    "Invalid phone index '{idx_str}'. Enter a number between 1 and {max_sms_phones} (e.g. 'sms 1')."
                );
                continue;
            }
        }
        if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
            return Ok(TwoFactorChoice::Code(trimmed.to_string()));
        }
        eprintln!(
            "Please enter a 6-digit numeric code{}.",
            if allow_sms {
                " (or 'sms' / 'sms <N>')"
            } else {
                ""
            }
        );
    }
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let json_mode = cli.json;
    if let Err(err) = run(cli).await {
        if json_mode {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "error": format!("{err:#}"),
                })
            );
        } else {
            eprintln!("Error: {err:#}");
        }
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    debug_log::init(cli.verbose);

    if let Commands::Completions { shell } = cli.command {
        let mut cmd = Cli::command();
        let mut buf = Vec::new();
        clap_complete::generate(shell, &mut cmd, "icloud-rs", &mut buf);
        if let Err(e) = std::io::stdout().write_all(&buf)
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
        return Ok(());
    }

    let apple_id = require_apple_id(&cli)?;
    let config = ClientConfig::new(&apple_id)
        .with_session_dir(cli.session_dir.clone())
        .with_china_mainland(cli.china);
    let mut client = IcloudClient::new(config).context("failed to initialize iCloud client")?;

    match cli.command {
        Commands::Auth { action } => match action {
            AuthCmd::Status => {
                let status = client.auth_status().await;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    println!(
                        "Apple ID:        {}",
                        status.apple_id.as_deref().unwrap_or(&apple_id)
                    );
                    println!("Authenticated:   {}", status.authenticated);
                    println!("Trusted session: {}", status.trusted_session);
                    println!("Requires 2FA:    {}", status.requires_2fa);
                    if let Some(name) = &status.full_name {
                        println!("Name:            {name}");
                    }
                    if let Some(dsid) = &status.dsid {
                        println!("DSID:            {dsid}");
                    }
                    println!("Session dir:     {}", client.http().paths.dir.display());
                }
            }
            AuthCmd::Login {
                force,
                save_password,
            } => {
                let cached_pw = session::get_keyring_password(client.apple_id())
                    .ok()
                    .flatten();
                let used_cached_pw = cached_pw.is_some() && !force;
                let (password, entered_pw) = match cached_pw {
                    Some(pw) if !force => (Some(pw), None),
                    _ => {
                        let pw = rpassword::prompt_password("Password: ")?;
                        (Some(pw.clone()), Some(pw))
                    }
                };

                let outcome = match client.authenticate(password.as_deref(), force).await {
                    Ok(out) => out,
                    Err(e) => {
                        if used_cached_pw
                            && matches!(e, icloud_rs::error::IcloudError::FailedLogin { .. })
                        {
                            let _ = session::delete_keyring_password(client.apple_id());
                        }
                        return Err(e.into());
                    }
                };

                let two_factor_verified = match outcome {
                    LoginOutcome::Authenticated(_) => false,
                    LoginOutcome::TwoFactorRequired {
                        delivery,
                        trusted_phones,
                        mut bridge,
                    } => {
                        if bridge.is_some() {
                            eprintln!(
                                "2FA prompt sent to your trusted Apple device(s) (mode: {delivery})."
                            );
                        } else {
                            eprintln!("Two-factor authentication required (mode: {delivery}).");
                        }
                        if !trusted_phones.is_empty() {
                            eprintln!("Trusted phone numbers available for SMS fallback:");
                            for (idx, p) in trusted_phones.iter().enumerate() {
                                eprintln!(
                                    "  [{}] {}",
                                    idx + 1,
                                    p.number_with_dial_code.as_deref().unwrap_or("unknown")
                                );
                            }
                            let prompt = if trusted_phones.len() > 1 {
                                "Enter 6-digit code from your Apple device (or 'sms' / 'sms <N>'): "
                            } else {
                                "Enter 6-digit code from your Apple device (or type 'sms' to request SMS): "
                            };
                            match prompt_2fa_code(prompt, trusted_phones.len())? {
                                TwoFactorChoice::Sms(idx) => {
                                    let phone = &trusted_phones[idx];
                                    client.request_sms_2fa(phone).await?;
                                    match prompt_2fa_code("Enter 6-digit SMS code: ", 0)? {
                                        TwoFactorChoice::Code(sms_code) => {
                                            client.verify_sms_2fa(phone, &sms_code).await?;
                                        }
                                        TwoFactorChoice::Sms(_) => unreachable!(),
                                    }
                                }
                                TwoFactorChoice::Code(code) => {
                                    if let Some(ref mut b) = bridge {
                                        client.verify_bridge_2fa(b, &code).await?;
                                    } else {
                                        client.verify_trusted_device_2fa(&code).await?;
                                    }
                                }
                            }
                        } else {
                            match prompt_2fa_code("Enter 6-digit 2FA code: ", 0)? {
                                TwoFactorChoice::Code(code) => {
                                    if let Some(ref mut b) = bridge {
                                        client.verify_bridge_2fa(b, &code).await?;
                                    } else {
                                        client.verify_trusted_device_2fa(&code).await?;
                                    }
                                }
                                TwoFactorChoice::Sms(_) => unreachable!(),
                            }
                        }
                        true
                    }
                };

                // Save password to keyring ONLY after authentication (and any 2FA) succeeded.
                let mut password_saved = false;
                if save_password && let Some(ref pw) = entered_pw {
                    session::set_keyring_password(client.apple_id(), pw)?;
                    password_saved = true;
                }

                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "authenticated": true,
                            "apple_id": client.apple_id(),
                            "two_factor_verified": two_factor_verified,
                            "password_saved": password_saved,
                            "session_dir": client.http().paths.dir.display().to_string(),
                        }))?
                    );
                } else if two_factor_verified {
                    println!(
                        "2FA verified and trusted session saved to {}.",
                        client.http().paths.dir.display()
                    );
                } else {
                    println!(
                        "Signed in successfully as {} (trusted session saved).",
                        client.apple_id()
                    );
                }
            }
            AuthCmd::Logout {
                keep_trusted,
                all_sessions,
                keep_password,
            } => {
                let _ = client.auth_status().await;
                let outcome = client.logout(keep_trusted, all_sessions).await?;
                let mut keyring_cleared = false;
                let mut keyring_error: Option<String> = None;
                if !keep_password {
                    match session::delete_keyring_password(client.apple_id()) {
                        Ok(()) => keyring_cleared = true,
                        Err(e) => keyring_error = Some(e.to_string()),
                    }
                }
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "remote_status": outcome.remote_status,
                            "remote_confirmed": outcome.remote_confirmed,
                            "remote_error": outcome.remote_error,
                            "local_cleared": outcome.local_cleared,
                            "keyring_cleared": keyring_cleared,
                            "keyring_error": keyring_error,
                        }))?
                    );
                } else {
                    println!(
                        "Logged out (remote_status={:?}, remote_confirmed={}, local_cleared={}, keyring_cleared={}).",
                        outcome.remote_status,
                        outcome.remote_confirmed,
                        outcome.local_cleared,
                        keyring_cleared,
                    );
                    if let Some(err) = &outcome.remote_error {
                        eprintln!("Warning: {err}");
                    }
                    if let Some(err) = &keyring_error {
                        eprintln!("Warning: failed to clear keyring password: {err}");
                    }
                }
            }
        },
        Commands::Doctor => {
            let report = client.doctor().await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Session dir:  {} (session={}, cookies={})",
                    report.session_dir, report.session_file_exists, report.cookie_file_exists
                );
                println!(
                    "Auth:         authenticated={} trusted={} requires_2fa={}",
                    report.auth.authenticated,
                    report.auth.trusted_session,
                    report.auth.requires_2fa
                );
                println!("\nAdvertised webservices:");
                for ws in &report.webservices {
                    let marker = if ws.url.is_some() {
                        "OK"
                    } else if ws.required {
                        "MISSING"
                    } else {
                        "OPT"
                    };
                    println!(
                        "  [{marker:<7}] {:<20} {} ({})",
                        ws.key, ws.status, ws.description
                    );
                }
            }
        }
        Commands::Account { action } => {
            client.ensure_authenticated().await?;
            let acc = client.account()?;
            match action {
                AccountCmd::Storage => {
                    let usage = acc.storage_usage().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&usage)?);
                    } else {
                        println!(
                            "Used: {} / {} ({:.1}%, free: {})",
                            format_bytes(usage.used_bytes),
                            format_bytes(usage.total_bytes),
                            usage.used_percent,
                            format_bytes(usage.available_bytes),
                        );
                        for cat in &usage.media_breakdown {
                            println!(
                                "  - {:<16} {}",
                                cat.display_label,
                                format_bytes(cat.bytes)
                            );
                        }
                    }
                }
                AccountCmd::Devices => {
                    let devices = acc.devices().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&devices)?);
                    } else {
                        for d in &devices {
                            println!(
                                "- {} ({}) OS: {}",
                                d.name,
                                d.model_display_name,
                                d.os_version.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                AccountCmd::Family => {
                    let family = acc.family().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&family)?);
                    } else if family.is_empty() {
                        println!("No family members found.");
                    } else {
                        for m in &family {
                            println!(
                                "- {} <{}>{}",
                                m.full_name,
                                m.apple_id,
                                if m.is_organizer { " [Organizer]" } else { "" }
                            );
                        }
                    }
                }
            }
        }
        Commands::Devices { action } => {
            client.ensure_authenticated().await?;
            let svc = client.devices()?;
            match action {
                DevicesCmd::List {
                    locate,
                    with_family,
                } => {
                    let devices = svc.list(with_family, locate).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&devices)?);
                    } else {
                        for d in &devices {
                            let batt = d
                                .battery_level
                                .map(|b| format!("{:.0}%", b * 100.0))
                                .unwrap_or_else(|| "-".into());
                            let loc = d
                                .location
                                .as_ref()
                                .map(|l| format!("{:.5}, {:.5}", l.latitude, l.longitude))
                                .unwrap_or_else(|| "no location".into());
                            println!(
                                "- {} ({}) | Battery: {} | Loc: {} | ID: {}",
                                d.name, d.model_display_name, batt, loc, d.id
                            );
                        }
                    }
                }
                DevicesCmd::Sound { device_id, subject } => {
                    svc.play_sound(&device_id, &subject).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": true,
                                "device_id": device_id,
                                "subject": subject,
                            }))?
                        );
                    } else {
                        println!("Play sound request sent to {device_id}.");
                    }
                }
            }
        }
        Commands::Contacts { action } => {
            client.ensure_authenticated().await?;
            let svc = client.contacts()?;
            match action {
                ContactsCmd::List => {
                    let contacts = svc.list().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&contacts)?);
                    } else if contacts.is_empty() {
                        println!("No contacts found.");
                    } else {
                        for c in &contacts {
                            let name = format!(
                                "{} {}",
                                c.first_name.as_deref().unwrap_or(""),
                                c.last_name.as_deref().unwrap_or("")
                            )
                            .trim()
                            .to_string();
                            let display = if name.is_empty() {
                                c.company_name.as_deref().unwrap_or("(unnamed)")
                            } else {
                                &name
                            };
                            println!(
                                "- {} | Phones: {} | Emails: {}",
                                display,
                                c.phones.join(", "),
                                c.emails.join(", ")
                            );
                        }
                    }
                }
                ContactsCmd::Me => {
                    let me = svc.me().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&me)?);
                    } else if let Some(c) = me {
                        println!(
                            "{} {} | Phones: {} | Emails: {}",
                            c.first_name.as_deref().unwrap_or(""),
                            c.last_name.as_deref().unwrap_or(""),
                            c.phones.join(", "),
                            c.emails.join(", ")
                        );
                    } else {
                        println!("No MeCard found.");
                    }
                }
            }
        }
        Commands::Calendar { action } => {
            client.ensure_authenticated().await?;
            let svc = client.calendar()?;
            match action {
                CalendarCmd::Calendars => {
                    let cals = svc.calendars().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&cals)?);
                    } else {
                        for c in &cals {
                            println!("- {} ({})", c.title, c.guid);
                        }
                    }
                }
                CalendarCmd::Events { days } => {
                    let events = svc.events(days).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&events)?);
                    } else if events.is_empty() {
                        println!("No events in the next {days} day(s).");
                    } else {
                        for e in &events {
                            println!(
                                "- {} | {} -> {} (pguid={} guid={})",
                                e.title,
                                e.start_date.as_deref().unwrap_or("-"),
                                e.end_date.as_deref().unwrap_or("-"),
                                e.pguid,
                                e.guid
                            );
                        }
                    }
                }
                CalendarCmd::Add {
                    title,
                    start,
                    end,
                    calendar,
                    location,
                    all_day,
                } => {
                    let res = svc
                        .add_event(
                            &title,
                            &start,
                            end.as_deref(),
                            calendar.as_deref(),
                            location.as_deref(),
                            all_day,
                        )
                        .await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Added calendar event '{title}' starting {start}.");
                    }
                }
                CalendarCmd::Delete {
                    calendar_guid,
                    event_guid,
                } => {
                    let res = svc.delete_event(&calendar_guid, &event_guid).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Deleted calendar event {event_guid}.");
                    }
                }
            }
        }
        Commands::Hidemyemail { action } => {
            client.ensure_authenticated().await?;
            let svc = client.hidemyemail()?;
            match action {
                HideMyEmailCmd::List => {
                    let list = svc.list().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&list)?);
                    } else if list.is_empty() {
                        println!("No Hide My Email aliases.");
                    } else {
                        for a in &list {
                            println!(
                                "- {} [{}] ({}) id={}",
                                a.hme,
                                if a.is_active { "active" } else { "inactive" },
                                a.label,
                                a.anonymous_id
                            );
                        }
                    }
                }
                HideMyEmailCmd::Generate => {
                    let email = svc.generate().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "hme": email }))?);
                    } else {
                        println!("{email}");
                    }
                }
                HideMyEmailCmd::Reserve { email, label, note } => {
                    let res = svc.reserve(&email, &label, &note).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Reserved Hide My Email alias {email} (label: {label}).");
                    }
                }
                HideMyEmailCmd::Deactivate { anonymous_id } => {
                    let res = svc.set_active(&anonymous_id, false).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Deactivated Hide My Email alias {anonymous_id}.");
                    }
                }
                HideMyEmailCmd::Reactivate { anonymous_id } => {
                    let res = svc.set_active(&anonymous_id, true).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Reactivated Hide My Email alias {anonymous_id}.");
                    }
                }
                HideMyEmailCmd::Delete { anonymous_id } => {
                    let res = svc.delete(&anonymous_id).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Deleted Hide My Email alias {anonymous_id}.");
                    }
                }
            }
        }
        Commands::Drive { action } => {
            client.ensure_authenticated().await?;
            let svc = client.drive()?;
            match action {
                DriveCmd::Ls { path } => {
                    let items = svc.list(&path).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&items)?);
                    } else if items.is_empty() {
                        println!("(empty folder)");
                    } else {
                        for it in &items {
                            let sz = it.size.map(format_bytes).unwrap_or_else(|| "-".into());
                            println!("- [{:<6}] {} ({})", it.item_type, it.name, sz);
                        }
                    }
                }
                DriveCmd::Download { remote_path, dest } => {
                    let bytes = svc.download(&remote_path, &dest).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "remote_path": remote_path,
                                "dest": dest.display().to_string(),
                                "bytes": bytes,
                            }))?
                        );
                    } else {
                        println!(
                            "Downloaded {} ({}) -> {}",
                            remote_path,
                            format_bytes(bytes),
                            dest.display()
                        );
                    }
                }
                DriveCmd::Upload {
                    local_path,
                    remote_folder,
                } => {
                    let res = svc.upload(&local_path, &remote_folder).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Uploaded {} -> {}",
                            local_path.display(),
                            remote_folder
                        );
                    }
                }
                DriveCmd::Mkdir { parent_path, name } => {
                    let res = svc.mkdir(&parent_path, &name).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Created folder '{name}' in '{parent_path}'.");
                    }
                }
                DriveCmd::Delete { remote_path } => {
                    let res = svc.delete(&remote_path).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Moved '{remote_path}' to Trash.");
                    }
                }
                DriveCmd::Sync {
                    local_dir,
                    remote_folder,
                    direction,
                    delete,
                    dry_run,
                    watch,
                    interval,
                    exclude,
                } => {
                    use icloud_rs::services::drive_sync::{
                        SyncDirection, SyncOptions, sync_once, watch_sync,
                    };
                    let dir = match direction.to_ascii_lowercase().as_str() {
                        "both" => SyncDirection::Both,
                        "up" => SyncDirection::Up,
                        "down" => SyncDirection::Down,
                        other => {
                            anyhow::bail!(
                                "invalid --direction '{other}' (expected: both, up, or down)"
                            );
                        }
                    };
                    let opts = SyncOptions {
                        direction: dir,
                        delete,
                        dry_run,
                        excludes: exclude,
                        ..Default::default()
                    };
                    let json_out = cli.json;
                    if watch {
                        if !json_out {
                            println!(
                                "Watching {} <-> iCloud:{} every {}s (Ctrl-C to stop)...",
                                local_dir.display(),
                                remote_folder,
                                interval.max(5)
                            );
                        }
                        watch_sync(
                            &svc,
                            &local_dir,
                            &remote_folder,
                            &opts,
                            interval,
                            |rep| {
                                if json_out {
                                    if let Ok(s) = serde_json::to_string(rep) {
                                        println!("{s}");
                                    }
                                } else if rep.has_changes() || !rep.errors.is_empty() {
                                    print_sync_report(rep);
                                }
                            },
                            |err| {
                                if json_out {
                                    println!(
                                        "{}",
                                        serde_json::json!({
                                            "ok": false,
                                            "error": err.to_string(),
                                        })
                                    );
                                } else {
                                    eprintln!("Sync pass error: {err}");
                                }
                            },
                        )
                        .await?;
                    } else {
                        let rep = sync_once(&svc, &local_dir, &remote_folder, &opts).await?;
                        if json_out {
                            println!("{}", serde_json::to_string_pretty(&rep)?);
                        } else {
                            print_sync_report(&rep);
                        }
                    }
                }
            }
        }
        Commands::Photos { action } => {
            client.ensure_authenticated().await?;
            let svc = client.photos()?;
            match action {
                PhotosCmd::Albums => {
                    let albums = svc.albums().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&albums)?);
                    } else if albums.is_empty() {
                        println!("No albums found.");
                    } else {
                        for a in &albums {
                            println!("- {} ({})", a.title, a.id);
                        }
                    }
                }
                PhotosCmd::List { album, limit } => {
                    let photos = match album {
                        Some(ref alb) => svc.list_in_album(alb, limit).await?,
                        None => svc.list(limit).await?,
                    };
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&photos)?);
                    } else if photos.is_empty() {
                        println!("No photos found.");
                    } else {
                        for p in &photos {
                            let sz = p.size.map(format_bytes).unwrap_or_else(|| "-".into());
                            let fav = if p.is_favorite { " ★" } else { "" };
                            println!("- {}{} ({}) id={}", p.filename, fav, sz, p.id);
                        }
                    }
                }
                PhotosCmd::Download { filename, dest } => {
                    let photos = svc.list(100).await?;
                    let target = photos
                        .into_iter()
                        .find(|p| p.filename == filename || p.id == filename)
                        .ok_or_else(|| {
                            anyhow::anyhow!("photo '{filename}' not found in recent 100 items")
                        })?;
                    let url = target
                        .download_url
                        .ok_or_else(|| anyhow::anyhow!("photo '{filename}' has no download URL"))?;
                    let bytes = svc.download(&url, &dest).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "filename": target.filename,
                                "id": target.id,
                                "dest": dest.display().to_string(),
                                "bytes": bytes,
                            }))?
                        );
                    } else {
                        println!(
                            "Downloaded {} ({}) -> {}",
                            target.filename,
                            format_bytes(bytes),
                            dest.display()
                        );
                    }
                }
                PhotosCmd::Upload { local_path } => {
                    let res = svc.upload(&local_path).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Uploaded {} to iCloud Photos.", local_path.display());
                    }
                }
                PhotosCmd::Delete { record_id } => {
                    let res = svc.delete(&record_id).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Moved photo {record_id} to Recently Deleted.");
                    }
                }
            }
        }
        Commands::Reminders { action } => {
            client.ensure_authenticated().await?;
            let svc = client.reminders()?;
            match action {
                RemindersCmd::Lists => {
                    let lists = svc.lists().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&lists)?);
                    } else if lists.is_empty() {
                        println!("No reminder lists found.");
                    } else {
                        for l in &lists {
                            println!("- {} ({})", l.name, l.id);
                        }
                    }
                }
                RemindersCmd::List {
                    include_completed,
                    limit,
                } => {
                    let items = svc.items(include_completed, limit).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&items)?);
                    } else if items.is_empty() {
                        println!("No reminders found.");
                    } else {
                        for r in &items {
                            let mark = if r.completed { "[x]" } else { "[ ]" };
                            println!("- {mark} {} ({})", r.title, r.id);
                        }
                    }
                }
                RemindersCmd::Add {
                    title,
                    notes,
                    list,
                    due,
                    priority,
                } => {
                    let res = svc
                        .add(
                            &title,
                            notes.as_deref(),
                            list.as_deref(),
                            due.as_deref(),
                            priority,
                        )
                        .await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Added reminder '{title}'.");
                    }
                }
                RemindersCmd::Complete { reminder_id, undo } => {
                    let res = svc.set_completed(&reminder_id, !undo).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "Marked reminder {reminder_id} as {}.",
                            if undo { "incomplete" } else { "completed" }
                        );
                    }
                }
                RemindersCmd::Delete { reminder_id } => {
                    let res = svc.delete(&reminder_id).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Deleted reminder {reminder_id}.");
                    }
                }
            }
        }
        Commands::Notes { action } => {
            client.ensure_authenticated().await?;
            let svc = client.notes()?;
            match action {
                NotesCmd::Folders => {
                    let folders = svc.folders().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&folders)?);
                    } else if folders.is_empty() {
                        println!("No note folders found.");
                    } else {
                        for f in &folders {
                            println!("- {} ({})", f.title, f.id);
                        }
                    }
                }
                NotesCmd::List {
                    include_deleted,
                    limit,
                } => {
                    let notes = svc.list(include_deleted, limit).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&notes)?);
                    } else if notes.is_empty() {
                        println!("No notes found.");
                    } else {
                        for n in &notes {
                            let lock = if n.is_locked { " [locked]" } else { "" };
                            let snip = n
                                .snippet
                                .as_deref()
                                .map(|s| format!(" — {s}"))
                                .unwrap_or_default();
                            println!("- {}{}{}", n.title, lock, snip);
                        }
                    }
                }
                NotesCmd::Read { id_or_title } => {
                    let note = svc.read(&id_or_title).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&note)?);
                    } else {
                        println!("# {}\n\n{}", note.title, note.body);
                    }
                }
                NotesCmd::Create {
                    title,
                    body,
                    folder,
                    attach,
                } => {
                    let res = svc
                        .create(&title, &body, folder.as_deref(), &attach)
                        .await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if attach.is_empty() {
                        println!("Created note '{title}'.");
                    } else {
                        println!(
                            "Created note '{title}' with {} attachment(s).",
                            attach.len()
                        );
                    }
                }
                NotesCmd::Attach { note_id, file } => {
                    let res = svc.attach(&note_id, &file).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!("Attached {} to note {note_id}.", file.display());
                    }
                }
                NotesCmd::Delete { note_id, permanent } => {
                    let res = svc.delete(&note_id, permanent).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "{} note {note_id}.",
                            if permanent {
                                "Permanently deleted"
                            } else {
                                "Moved to Recently Deleted:"
                            }
                        );
                    }
                }
            }
        }
        Commands::Mail { action } => {
            client.ensure_authenticated().await?;
            let svc = client.mail()?;
            match action {
                MailCmd::Folders => {
                    let folders = svc.folders().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&folders)?);
                    } else if folders.is_empty() {
                        println!("No mail folders found.");
                    } else {
                        for f in &folders {
                            println!("- {} ({} msgs) id={}", f.name, f.message_count, f.id);
                        }
                    }
                }
                MailCmd::Messages { folder, limit } => {
                    let msgs = svc.messages(&folder, limit).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&msgs)?);
                    } else if msgs.is_empty() {
                        println!("No messages in folder '{folder}'.");
                    } else {
                        for m in &msgs {
                            let unread = if m.unread { "*" } else { " " };
                            println!("- [{unread}] [uid={}] {} — {}", m.uid, m.from, m.subject);
                        }
                    }
                }
                MailCmd::Read { folder, uid } => {
                    let msg = svc.read(&folder, uid).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&msg)?);
                    } else {
                        if let Some(ref f) = msg.from {
                            println!("From:    {f}");
                        }
                        if let Some(ref s) = msg.subject {
                            println!("Subject: {s}");
                        }
                        if let Some(ref d) = msg.date {
                            println!("Date:    {d}");
                        }
                        println!("\n{}", msg.body_text);
                    }
                }
                MailCmd::Send {
                    to,
                    cc,
                    subject,
                    body,
                    from,
                    attach,
                } => {
                    let res = svc
                        .send(from.as_deref(), &to, &cc, &subject, &body, &attach)
                        .await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else if attach.is_empty() {
                        println!("Email sent to {} (subject: {subject}).", to.join(", "));
                    } else {
                        println!(
                            "Email sent to {} (subject: {subject}, {} attachment(s)).",
                            to.join(", "),
                            attach.len()
                        );
                    }
                }
                MailCmd::Flag {
                    message_id,
                    flag,
                    clear,
                } => {
                    let res = svc.set_flag(&message_id, &flag, !clear).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "{} flag '{flag}' on message {message_id}.",
                            if clear { "Cleared" } else { "Set" }
                        );
                    }
                }
                MailCmd::Delete {
                    message_id,
                    permanent,
                } => {
                    let res = svc.delete_message(&message_id, permanent).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "{} message {message_id}.",
                            if permanent {
                                "Permanently deleted"
                            } else {
                                "Moved to Trash:"
                            }
                        );
                    }
                }
            }
        }
        Commands::Invites { action } => {
            client.ensure_authenticated().await?;
            let svc = client.invites()?;
            match action {
                InvitesCmd::List => {
                    let events = svc.list().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&events)?);
                    } else if events.is_empty() {
                        println!("No Apple Invites events found.");
                    } else {
                        for ev in &events {
                            println!(
                                "- {} ({})",
                                ev.title,
                                ev.location.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
            }
        }
        Commands::Completions { .. } => unreachable!("handled before auth"),
    }

    Ok(())
}

fn print_sync_report(rep: &icloud_rs::services::drive_sync::SyncReport) {
    let prefix = if rep.dry_run { "[dry-run] " } else { "" };
    for p in &rep.created_local_dirs {
        println!("{prefix}+ mkdir local:  {p}");
    }
    for p in &rep.created_remote_dirs {
        println!("{prefix}+ mkdir remote: {p}");
    }
    for p in &rep.uploaded {
        println!("{prefix}^ uploaded:     {p}");
    }
    for p in &rep.downloaded {
        println!("{prefix}v downloaded:   {p}");
    }
    for p in &rep.deleted_local {
        println!("{prefix}- deleted local:  {p}");
    }
    for p in &rep.deleted_remote {
        println!("{prefix}- deleted remote: {p}");
    }
    for p in &rep.conflicts {
        println!("{prefix}! conflict:     {p}");
    }
    for e in &rep.errors {
        eprintln!("{prefix}ERROR: {e}");
    }
    println!(
        "{prefix}Sync summary: {} uploaded, {} downloaded, {} conflicts, {} unchanged, {} errors.",
        rep.uploaded.len(),
        rep.downloaded.len(),
        rep.conflicts.len(),
        rep.unchanged,
        rep.errors.len()
    );
}

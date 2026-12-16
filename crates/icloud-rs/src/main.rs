use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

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
    /// Inspect calendars and upcoming events
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com calendar calendars\n  icloud-rs -u you@icloud.com calendar events --days 30")]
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
    /// Browse, download, create folders, and delete items in iCloud Drive
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com drive ls /\n  icloud-rs -u you@icloud.com drive download /Report.pdf ./Report.pdf\n  icloud-rs -u you@icloud.com drive mkdir / Backups")]
    Drive {
        #[command(subcommand)]
        action: DriveCmd,
    },
    /// Browse and download iCloud Photos and albums
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com photos albums\n  icloud-rs -u you@icloud.com photos list --limit 20\n  icloud-rs -u you@icloud.com photos download IMG_0004.HEIC ./IMG_0004.HEIC")]
    Photos {
        #[command(subcommand)]
        action: PhotosCmd,
    },
    /// Inspect iCloud Reminders lists and items
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com reminders lists\n  icloud-rs -u you@icloud.com reminders list --include-completed")]
    Reminders {
        #[command(subcommand)]
        action: RemindersCmd,
    },
    /// Inspect iCloud Notes folders and notes
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com notes folders\n  icloud-rs -u you@icloud.com notes list --limit 50")]
    Notes {
        #[command(subcommand)]
        action: NotesCmd,
    },
    /// Read iCloud Mail folders and messages
    #[command(after_help = "Examples:\n  icloud-rs -u you@icloud.com mail folders\n  icloud-rs -u you@icloud.com mail messages --folder 31 --limit 25")]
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
}

#[derive(Subcommand, Debug)]
enum PhotosCmd {
    /// List iCloud Photo albums
    Albums,
    /// List recent iCloud Photos
    List {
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
    print!("Apple ID: ");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim().to_string();
    if trimmed.is_empty() {
        bail!("Apple ID is required (pass --apple-id or set ICLOUD_APPLE_ID)");
    }
    Ok(trimmed)
}

fn prompt_2fa_code(label: &str, allow_sms: bool) -> Result<String> {
    loop {
        print!("{label}");
        io::stdout().flush()?;
        let mut buf = String::new();
        let n = io::stdin().read_line(&mut buf)?;
        if n == 0 {
            bail!("EOF while waiting for 2FA code");
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if allow_sms && trimmed.eq_ignore_ascii_case("sms") {
            return Ok("sms".to_string());
        }
        if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
            return Ok(trimmed.to_string());
        }
        println!(
            "Please enter a 6-digit numeric code{}.",
            if allow_sms { " (or 'sms')" } else { "" }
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
async fn main() -> Result<()> {
    let cli = Cli::parse();
    debug_log::init(cli.verbose);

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
                let password = match cached_pw {
                    Some(pw) if !force => Some(pw),
                    _ => {
                        let pw = rpassword::prompt_password("Password: ")?;
                        if save_password {
                            session::set_keyring_password(client.apple_id(), &pw)?;
                        }
                        Some(pw)
                    }
                };

                match client.authenticate(password.as_deref(), force).await? {
                    LoginOutcome::Authenticated(_) => {
                        println!(
                            "Signed in successfully as {} (trusted session saved).",
                            client.apple_id()
                        );
                    }
                    LoginOutcome::TwoFactorRequired {
                        delivery,
                        trusted_phones,
                        mut bridge,
                    } => {
                        if bridge.is_some() {
                            println!(
                                "2FA prompt sent to your trusted Apple device(s) (mode: {delivery})."
                            );
                        } else {
                            println!("Two-factor authentication required (mode: {delivery}).");
                        }
                        if !trusted_phones.is_empty() {
                            println!("Trusted phone numbers available for SMS fallback:");
                            for (idx, p) in trusted_phones.iter().enumerate() {
                                println!(
                                    "  [{}] {}",
                                    idx + 1,
                                    p.number_with_dial_code.as_deref().unwrap_or("unknown")
                                );
                            }
                            let choice = prompt_2fa_code(
                                "Enter 6-digit code from your Apple device (or type 'sms' to request SMS): ",
                                true,
                            )?;
                            if choice.eq_ignore_ascii_case("sms") {
                                let phone = &trusted_phones[0];
                                client.request_sms_2fa(phone).await?;
                                let sms_code =
                                    prompt_2fa_code("Enter 6-digit SMS code: ", false)?;
                                client.verify_sms_2fa(phone, &sms_code).await?;
                            } else if let Some(ref mut b) = bridge {
                                client.verify_bridge_2fa(b, &choice).await?;
                            } else {
                                client.verify_trusted_device_2fa(&choice).await?;
                            }
                        } else {
                            let code = prompt_2fa_code("Enter 6-digit 2FA code: ", false)?;
                            if let Some(ref mut b) = bridge {
                                client.verify_bridge_2fa(b, &code).await?;
                            } else {
                                client.verify_trusted_device_2fa(&code).await?;
                            }
                        }
                        println!(
                            "2FA verified and trusted session saved to {}.",
                            client.http().paths.dir.display()
                        );
                    }
                }
            }
            AuthCmd::Logout {
                keep_trusted,
                all_sessions,
            } => {
                let _ = client.auth_status().await;
                let remote = client.logout(keep_trusted, all_sessions).await?;
                println!("Logged out (remote_confirmed={remote}, local session cleared).");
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
                    println!("Play sound request sent to {device_id}.");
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
                                "- {} | {} -> {}",
                                e.title,
                                e.start_date.as_deref().unwrap_or("-"),
                                e.end_date.as_deref().unwrap_or("-")
                            );
                        }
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
                        println!("{}", serde_json::json!({ "hme": email }));
                    } else {
                        println!("{email}");
                    }
                }
                HideMyEmailCmd::Reserve { email, label, note } => {
                    let res = svc.reserve(&email, &label, &note).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                HideMyEmailCmd::Deactivate { anonymous_id } => {
                    let res = svc.set_active(&anonymous_id, false).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                HideMyEmailCmd::Reactivate { anonymous_id } => {
                    let res = svc.set_active(&anonymous_id, true).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                HideMyEmailCmd::Delete { anonymous_id } => {
                    let res = svc.delete(&anonymous_id).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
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
                    println!(
                        "Downloaded {} ({}) -> {}",
                        remote_path,
                        format_bytes(bytes),
                        dest.display()
                    );
                }
                DriveCmd::Mkdir { parent_path, name } => {
                    let res = svc.mkdir(&parent_path, &name).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
                }
                DriveCmd::Delete { remote_path } => {
                    let res = svc.delete(&remote_path).await?;
                    println!("{}", serde_json::to_string_pretty(&res)?);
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
                PhotosCmd::List { limit } => {
                    let photos = svc.list(limit).await?;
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
                    println!(
                        "Downloaded {} ({}) -> {}",
                        target.filename,
                        format_bytes(bytes),
                        dest.display()
                    );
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
                            println!("- {mark} {}", r.title);
                        }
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
                            println!("- [{unread}] {} — {}", m.from, m.subject);
                        }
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
    }

    Ok(())
}

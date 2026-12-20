//! Stark Onboard — set up new staff and remove leavers in Microsoft 365, Google Workspace
//! and on Macs, with one command.
//! Copyright 2026 Stark Mechanical Kernel (StarkMK). Apache License 2.0; see LICENSE and NOTICE.

mod google;
mod http;
mod mac;
mod microsoft;
mod model;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use model::*;
use serde_json::json;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

pub const EXAMPLE_CONFIG: &str = include_str!("../onboard.example.toml");

#[derive(Parser)]
#[command(name = "stark-onboard", version, about = "Set up new staff and remove leavers in Microsoft 365, Google Workspace and on Macs. By StarkMK.")]
struct Cli {
    /// Config file.
    #[arg(long, global = true, env = "STARK_ONBOARD_CONFIG", default_value = "onboard.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write an example config file to start from.
    Init,
    /// Test the connection to every service in the config.
    Check,
    /// Set up a new person everywhere.
    Join {
        #[arg(long)]
        first: String,
        #[arg(long)]
        last: String,
        /// Work email address (also the Microsoft and Google sign-in name).
        #[arg(long)]
        email: String,
        /// Role from the config (decides licences, groups and the type of Mac account).
        #[arg(long)]
        role: String,
        /// Mac account name (default: the part of the email before @).
        #[arg(long)]
        username: Option<String>,
        /// Only these services: microsoft, google, mac (comma-separated).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Show what would happen without changing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove a leaver's access everywhere.
    Leave {
        #[arg(long)]
        email: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Show the log of what was done.
    Log {
        #[arg(long, default_value_t = 20)]
        last: usize,
    },
}

fn want(only: &[String], service: &str) -> bool {
    only.is_empty() || only.iter().any(|o| o.eq_ignore_ascii_case(service))
}

fn log_path() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("stark-onboard").join("log.jsonl")
}

fn now_iso() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// Appends one line per run. Never contains passwords.
fn write_log(action: &str, who: &str, rep: &Report) -> Result<()> {
    let path = log_path();
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let line = json!({
        "at": now_iso(),
        "action": action,
        "person": who,
        "by": std::env::var("SUDO_USER").or_else(|_| std::env::var("USER")).unwrap_or_default(),
        "steps": rep.steps,
    });
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(f, "{line}")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn print_report(rep: &Report) {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let paint = |c: &str, t: &str| if color { format!("\x1b[{c}m{t}\x1b[0m") } else { t.to_string() };
    let mut last = "";
    for s in &rep.steps {
        if s.service != last {
            last = s.service;
            println!("\n{}", paint("1", s.service));
        }
        let mark = match s.outcome {
            Outcome::Done => paint("32", "✓"),
            Outcome::Skipped => paint("2", "–"),
            Outcome::Planned => paint("36", "○"),
            Outcome::Failed => paint("31", "✗"),
        };
        println!("  {mark} {:<38} {}", s.action, paint("2", &s.detail));
    }
    if !rep.secrets.is_empty() {
        println!("\n{}", paint("1", "Temporary passwords (shown once; give them to the person and they must change them at first sign-in):"));
        for (what, pw) in &rep.secrets {
            println!("  {what}: {pw}");
        }
    }
    let failed = rep.failed();
    println!();
    if rep.dry_run {
        println!("{}", paint("36", "Dry run: nothing was changed. Run again without --dry-run to do it."));
    } else if failed == 0 {
        println!("{}", paint("32", "Done."));
    } else {
        println!("{}", paint("31", &format!("{failed} step(s) failed. Fix the cause and run the same command again; finished steps are skipped.")));
    }
}

fn confirm(prompt: &str) -> Result<bool> {
    print!("{prompt} [y/N] ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(s.trim().to_lowercase().as_str(), "y" | "yes"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Init = cli.cmd {
        if cli.config.exists() {
            bail!("{} already exists", cli.config.display());
        }
        std::fs::write(&cli.config, EXAMPLE_CONFIG)?;
        println!("Wrote {}. Fill in your services and roles, then run `stark-onboard check`.", cli.config.display());
        return Ok(());
    }
    if let Cmd::Log { last } = cli.cmd {
        let text = std::fs::read_to_string(log_path()).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for l in &lines[lines.len().saturating_sub(last)..] {
            let v: serde_json::Value = serde_json::from_str(l).unwrap_or_default();
            let steps = v["steps"].as_array().map(|a| a.len()).unwrap_or(0);
            let failed = v["steps"].as_array().map(|a| a.iter().filter(|s| s["outcome"] == "failed").count()).unwrap_or(0);
            println!("{}  {:<6} {:<32} by {:<10} {steps} steps{}", v["at"].as_str().unwrap_or(""), v["action"].as_str().unwrap_or(""), v["person"].as_str().unwrap_or(""), v["by"].as_str().unwrap_or(""), if failed > 0 { format!(", {failed} failed") } else { String::new() });
        }
        if lines.is_empty() {
            println!("Nothing logged yet ({}).", log_path().display());
        }
        return Ok(());
    }

    let cfg = Config::load(&cli.config)?;
    let http = http::RealHttp::new();
    let runner = mac::RealRunner;
    let ms_cfg = cfg.microsoft.clone().filter(|m| m.enabled);
    let g_cfg = cfg.google.clone().filter(|g| g.enabled);
    let mac_on = cfg.mac.as_ref().map(|m| m.enabled).unwrap_or(false);

    match cli.cmd {
        Cmd::Check => {
            println!("{} ({})", cfg.organisation, cfg.domain);
            let mut ok = true;
            let mut line = |name: &str, r: Result<String>| match r {
                Ok(t) => println!("  ✓ {name:<18} {t}"),
                Err(e) => { ok = false; println!("  ✗ {name:<18} {e:#}") }
            };
            if let Some(m) = ms_cfg { line("Microsoft 365", microsoft::Microsoft::new(&http, m).check()); }
            if let Some(g) = g_cfg { line("Google Workspace", google::Google::new(&http, g).check()); }
            if mac_on { line("Mac", mac::Mac::new(&runner).check()); }
            println!("  Roles: {}", cfg.roles.keys().cloned().collect::<Vec<_>>().join(", "));
            if !ok { std::process::exit(1); }
        }
        Cmd::Join { first, last, email, role, username, only, dry_run } => {
            let email = email.trim().to_lowercase();
            if !valid_email(&email) {
                bail!("'{email}' is not a valid email address");
            }
            if !email.ends_with(&format!("@{}", cfg.domain)) {
                eprintln!("Note: {email} is not in your domain {}.", cfg.domain);
            }
            let r = cfg.role(&role)?.clone();
            let p = Person { first: first.trim().into(), last: last.trim().into(), username: mac_username(username.as_deref().unwrap_or_else(|| email.split('@').next().unwrap_or(""))), email: email.clone() };
            println!("{} {} <{}> as {role}{}", if dry_run { "Planning to set up" } else { "Setting up" }, p.full_name(), p.email, if dry_run { " (dry run)" } else { "" });
            let mut rep = Report { dry_run, ..Default::default() };
            if let Some(m) = ms_cfg.filter(|_| want(&only, "microsoft")) { microsoft::Microsoft::new(&http, m).join(&p, &r, &mut rep); }
            if let Some(g) = g_cfg.filter(|_| want(&only, "google")) { google::Google::new(&http, g).join(&p, &r, &mut rep); }
            if mac_on && want(&only, "mac") { mac::Mac::new(&runner).join(&p, &r, &mut rep); }
            print_report(&rep);
            if !dry_run { write_log("join", &email, &rep).context("writing the log")?; }
            if rep.failed() > 0 { std::process::exit(1); }
        }
        Cmd::Leave { email, username, only, dry_run, yes } => {
            let email = email.trim().to_lowercase();
            if !valid_email(&email) {
                bail!("'{email}' is not a valid email address");
            }
            if !dry_run && !yes && !confirm(&format!("Remove all access for {email}?"))? {
                println!("Nothing changed.");
                return Ok(());
            }
            let user = mac_username(username.as_deref().unwrap_or_else(|| email.split('@').next().unwrap_or("")));
            let mut rep = Report { dry_run, ..Default::default() };
            if let Some(m) = ms_cfg.filter(|_| want(&only, "microsoft")) { microsoft::Microsoft::new(&http, m).leave(&email, &cfg.leavers, &mut rep); }
            if let Some(g) = g_cfg.filter(|_| want(&only, "google")) { google::Google::new(&http, g).leave(&email, &cfg.leavers, &mut rep); }
            if mac_on && want(&only, "mac") { mac::Mac::new(&runner).leave(&user, &cfg.leavers, &mut rep); }
            print_report(&rep);
            if !dry_run { write_log("leave", &email, &rep).context("writing the log")?; }
            if rep.failed() > 0 { std::process::exit(1); }
        }
        Cmd::Init | Cmd::Log { .. } => unreachable!(),
    }
    Ok(())
}

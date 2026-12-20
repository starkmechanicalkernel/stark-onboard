//! Configuration, people, roles and the report of what happened.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Config {
    pub organisation: String,
    pub domain: String,
    #[serde(default)]
    pub microsoft: Option<MicrosoftCfg>,
    #[serde(default)]
    pub google: Option<GoogleCfg>,
    #[serde(default)]
    pub mac: Option<MacCfg>,
    #[serde(default)]
    pub roles: BTreeMap<String, Role>,
    #[serde(default)]
    pub leavers: Leavers,
}

#[derive(Deserialize, Debug, Clone)]
pub struct MicrosoftCfg {
    #[serde(default = "yes")]
    pub enabled: bool,
    pub tenant_id: String,
    pub client_id: String,
    /// Name of the environment variable that holds the client secret (never put the secret in this file).
    pub client_secret_env: String,
    /// Two-letter country code; needed before a licence can be assigned.
    #[serde(default = "no_country")]
    pub usage_location: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct GoogleCfg {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Service account key file (JSON) with domain-wide delegation.
    pub service_account_file: String,
    /// A Workspace admin the service account acts as.
    pub admin_email: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct MacCfg {
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Role {
    #[serde(default)]
    pub microsoft_licenses: Vec<String>,
    #[serde(default)]
    pub microsoft_groups: Vec<String>,
    #[serde(default)]
    pub google_org_unit: Option<String>,
    #[serde(default)]
    pub google_groups: Vec<String>,
    #[serde(default)]
    pub mac_admin: bool,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Leavers {
    #[serde(default = "yes")]
    pub microsoft_remove_licenses: bool,
    #[serde(default)]
    pub google_org_unit: Option<String>,
    /// What happens to the Mac account: "disable", "delete-keep-home" or "delete".
    #[serde(default = "disable")]
    pub mac_action: String,
}

impl Default for Leavers {
    fn default() -> Self {
        Leavers { microsoft_remove_licenses: true, google_org_unit: None, mac_action: "disable".into() }
    }
}

fn yes() -> bool { true }
fn no_country() -> String { "NO".into() }
fn disable() -> String { "disable".into() }

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {} (create one with `stark-onboard init`)", path.display()))?;
        let cfg: Config = toml::from_str(&text).with_context(|| format!("{} is not valid", path.display()))?;
        if !["disable", "delete-keep-home", "delete"].contains(&cfg.leavers.mac_action.as_str()) {
            bail!("leavers.mac_action must be disable, delete-keep-home or delete");
        }
        Ok(cfg)
    }
    pub fn role(&self, name: &str) -> Result<&Role> {
        self.roles.get(name).with_context(|| format!("no role '{name}' in the config (roles: {})", self.roles.keys().cloned().collect::<Vec<_>>().join(", ")))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Person {
    pub first: String,
    pub last: String,
    pub email: String,
    /// Short account name on Macs (default: the part of the email before @).
    pub username: String,
}

impl Person {
    pub fn full_name(&self) -> String {
        format!("{} {}", self.first, self.last).trim().to_string()
    }
}

/// Mac short names: lower-case letters, digits, `.`, `_` and `-`, starting with a letter.
pub fn mac_username(raw: &str) -> String {
    let s: String = raw.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c)).collect();
    s.trim_start_matches(|c: char| !c.is_ascii_alphabetic()).chars().take(31).collect()
}

pub fn valid_email(e: &str) -> bool {
    let mut parts = e.split('@');
    matches!((parts.next(), parts.next(), parts.next()), (Some(l), Some(d), None) if !l.is_empty() && d.contains('.') && !e.contains(char::is_whitespace))
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Done,
    Skipped,
    Planned,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub service: &'static str,
    pub action: String,
    pub outcome: Outcome,
    pub detail: String,
}

/// What happened, plus secrets to show exactly once (never written to the log).
#[derive(Default)]
pub struct Report {
    pub steps: Vec<Step>,
    pub secrets: Vec<(String, String)>,
    pub dry_run: bool,
}

impl Report {
    pub fn add(&mut self, service: &'static str, action: impl Into<String>, outcome: Outcome, detail: impl Into<String>) {
        self.steps.push(Step { service, action: action.into(), outcome, detail: detail.into() });
    }
    /// Records a planned step in a dry run, or runs it and records the result.
    pub fn act(&mut self, service: &'static str, action: impl Into<String>, f: impl FnOnce() -> Result<String>) -> bool {
        let action = action.into();
        if self.dry_run {
            self.add(service, action, Outcome::Planned, "dry run");
            return true;
        }
        match f() {
            Ok(detail) => { self.add(service, action, Outcome::Done, detail); true }
            Err(e) => { self.add(service, action, Outcome::Failed, format!("{e:#}")); false }
        }
    }
    pub fn failed(&self) -> usize {
        self.steps.iter().filter(|s| s.outcome == Outcome::Failed).count()
    }
}

/// Random temporary password that meets Microsoft and Google complexity rules.
pub fn temp_password() -> String {
    use rand::{seq::SliceRandom, Rng};
    const LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!#%+=?@";
    let mut rng = rand::rngs::OsRng;
    let all: Vec<u8> = [LOWER, UPPER, DIGIT, SYM].concat();
    let mut pw: Vec<u8> = vec![
        LOWER[rng.gen_range(0..LOWER.len())],
        UPPER[rng.gen_range(0..UPPER.len())],
        DIGIT[rng.gen_range(0..DIGIT.len())],
        SYM[rng.gen_range(0..SYM.len())],
    ];
    while pw.len() < 16 {
        pw.push(all[rng.gen_range(0..all.len())]);
    }
    pw.shuffle(&mut rng);
    String::from_utf8(pw).expect("ascii")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_passwords() {
        assert_eq!(mac_username("Ada.Lovelace"), "ada.lovelace");
        assert_eq!(mac_username("9ola nord"), "olanord");
        assert!(valid_email("ada@example.com"));
        assert!(!valid_email("ada@example"));
        assert!(!valid_email("a b@x.com"));
        let p = temp_password();
        assert_eq!(p.len(), 16);
        assert!(p.chars().any(|c| c.is_ascii_uppercase()) && p.chars().any(|c| c.is_ascii_lowercase()) && p.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn config_parses() {
        let cfg: Config = toml::from_str(crate::EXAMPLE_CONFIG).unwrap();
        assert_eq!(cfg.role("staff").unwrap().google_groups, vec!["staff@example.com"]);
        assert!(cfg.role("nope").is_err());
        assert_eq!(cfg.leavers.mac_action, "disable");
    }
}

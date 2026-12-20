//! Local accounts on the Mac this runs on, with Apple's own tools (sysadminctl, pwpolicy, dscl).
//! Needs to run with sudo. For many Macs, run it on each one or push it through your MDM.

use crate::model::*;
use anyhow::{bail, Result};
use std::process::Command;

const S: &str = "Mac";

/// Runs a command and returns its output, or an error with its message.
pub trait Runner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String>;
}

pub struct RealRunner;

impl Runner for RealRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(program).args(args).output()?;
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if !out.status.success() {
            bail!("{program} failed: {}", text.trim());
        }
        Ok(text)
    }
}

pub struct Mac<'a> {
    run: &'a dyn Runner,
}

impl<'a> Mac<'a> {
    pub fn new(run: &'a dyn Runner) -> Self {
        Mac { run }
    }

    fn exists(&self, user: &str) -> bool {
        self.run.run("dscl", &[".", "-read", &format!("/Users/{user}"), "UniqueID"]).is_ok()
    }

    fn is_root(&self) -> bool {
        self.run.run("id", &["-u"]).map(|o| o.trim() == "0").unwrap_or(false)
    }

    /// The person running the tool and whoever is logged in at the screen are never removed.
    fn protected(&self, user: &str) -> bool {
        let mut me: Vec<String> = ["SUDO_USER", "USER"].iter().filter_map(|k| std::env::var(k).ok()).collect();
        if let Ok(console) = self.run.run("stat", &["-f", "%Su", "/dev/console"]) {
            me.push(console.trim().to_string());
        }
        user == "root" || me.iter().any(|m| m == user)
    }

    pub fn check(&self) -> Result<String> {
        if !cfg!(target_os = "macos") {
            bail!("the Mac connector only works on macOS");
        }
        if self.is_root() { Ok("running with admin rights (sudo)".into()) } else { bail!("run stark-onboard with sudo to manage Mac accounts") }
    }

    pub fn join(&self, p: &Person, role: &Role, rep: &mut Report) {
        let user = p.username.clone();
        if user.is_empty() {
            return rep.add(S, "create account", Outcome::Failed, "no valid Mac username");
        }
        if self.exists(&user) {
            return rep.add(S, format!("create account {user}"), Outcome::Skipped, "the account already exists on this Mac");
        }
        if !rep.dry_run && !self.is_root() {
            return rep.add(S, format!("create account {user}"), Outcome::Failed, "needs sudo");
        }
        let password = temp_password();
        let full = p.full_name();
        let kind = if role.mac_admin { "admin" } else { "standard" };
        let ok = rep.act(S, format!("create {kind} account {user}"), || {
            let mut args = vec!["-addUser", user.as_str(), "-fullName", full.as_str(), "-password", password.as_str()];
            if role.mac_admin {
                args.push("-admin");
            }
            self.run.run("sysadminctl", &args)?;
            Ok(format!("{kind} account created"))
        });
        if !ok {
            return;
        }
        rep.act(S, "require a new password at first login", || {
            self.run.run("pwpolicy", &["-u", &user, "-setpolicy", "newPasswordRequired=1"])?;
            Ok("password must be changed at first login".into())
        });
        if !rep.dry_run {
            rep.secrets.push((format!("Mac password for {user}"), password));
        }
    }

    pub fn leave(&self, username: &str, leavers: &Leavers, rep: &mut Report) {
        if !self.exists(username) {
            return rep.add(S, format!("find account {username}"), Outcome::Skipped, "no such account on this Mac");
        }
        if self.protected(username) {
            return rep.add(S, format!("remove account {username}"), Outcome::Failed, "refusing: this is the account running stark-onboard or logged in on this Mac");
        }
        if !rep.dry_run && !self.is_root() {
            return rep.add(S, format!("remove account {username}"), Outcome::Failed, "needs sudo");
        }
        match leavers.mac_action.as_str() {
            "delete" => rep.act(S, format!("delete account {username} and its files"), || {
                self.run.run("sysadminctl", &["-deleteUser", username])?;
                Ok("account and home folder deleted".into())
            }),
            "delete-keep-home" => rep.act(S, format!("delete account {username}, keep files"), || {
                self.run.run("sysadminctl", &["-deleteUser", username, "-keepHome"])?;
                Ok("account deleted; home folder kept in /Users/Deleted Users".into())
            }),
            _ => rep.act(S, format!("disable account {username}"), || {
                self.run.run("pwpolicy", &["-u", username, "-disableuser"])?;
                Ok("account disabled; files kept".into())
            }),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeRunner {
        root: bool,
        existing: Vec<&'static str>,
        calls: RefCell<Vec<String>>,
    }
    impl Runner for FakeRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String> {
            self.calls.borrow_mut().push(format!("{program} {}", args.join(" ")));
            match program {
                "id" => Ok(if self.root { "0\n".into() } else { "501\n".into() }),
                "stat" => Ok("someone-else\n".into()),
                "dscl" => if self.existing.iter().any(|u| args[2].ends_with(u)) { Ok("UniqueID: 502".into()) } else { bail!("not found") },
                _ => Ok(String::new()),
            }
        }
    }

    fn ada() -> Person {
        Person { first: "Ada".into(), last: "Lovelace".into(), email: "ada@example.com".into(), username: "ada".into() }
    }

    #[test]
    fn join_creates_standard_account_and_forces_new_password() {
        let r = FakeRunner { root: true, existing: vec![], calls: RefCell::new(vec![]) };
        let mut rep = Report::default();
        Mac::new(&r).join(&ada(), &Role::default(), &mut rep);
        assert_eq!(rep.failed(), 0, "{:?}", rep.steps);
        let calls = r.calls.borrow();
        assert!(calls.iter().any(|c| c.starts_with("sysadminctl -addUser ada -fullName Ada Lovelace -password ") && !c.contains("-admin")));
        assert!(calls.iter().any(|c| c == "pwpolicy -u ada -setpolicy newPasswordRequired=1"));
        assert_eq!(rep.secrets.len(), 1);
    }

    #[test]
    fn needs_root_and_skips_existing() {
        let r = FakeRunner { root: false, existing: vec![], calls: RefCell::new(vec![]) };
        let mut rep = Report::default();
        Mac::new(&r).join(&ada(), &Role::default(), &mut rep);
        assert_eq!(rep.failed(), 1);
        let r = FakeRunner { root: true, existing: vec!["ada"], calls: RefCell::new(vec![]) };
        let mut rep = Report::default();
        Mac::new(&r).join(&ada(), &Role::default(), &mut rep);
        assert_eq!(rep.steps[0].outcome, Outcome::Skipped);
    }

    #[test]
    fn never_removes_the_logged_in_user() {
        let r = FakeRunner { root: true, existing: vec!["someone-else"], calls: RefCell::new(vec![]) };
        let mut rep = Report::default();
        Mac::new(&r).leave("someone-else", &Leavers::default(), &mut rep);
        assert_eq!(rep.failed(), 1);
        assert!(!r.calls.borrow().iter().any(|c| c.starts_with("pwpolicy") || c.starts_with("sysadminctl")));
    }

    #[test]
    fn leave_actions() {
        for (action, expect) in [("disable", "pwpolicy -u ada -disableuser"), ("delete-keep-home", "sysadminctl -deleteUser ada -keepHome"), ("delete", "sysadminctl -deleteUser ada")] {
            let r = FakeRunner { root: true, existing: vec!["ada"], calls: RefCell::new(vec![]) };
            let mut rep = Report::default();
            Mac::new(&r).leave("ada", &Leavers { mac_action: action.into(), ..Default::default() }, &mut rep);
            assert!(r.calls.borrow().iter().any(|c| c == expect), "{action}: {:?}", r.calls.borrow());
        }
    }
}

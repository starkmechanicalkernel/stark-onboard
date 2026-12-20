//! Microsoft 365 / Entra ID through Microsoft Graph (app-only, client credentials).
//! Needs an app registration with the application permissions User.ReadWrite.All,
//! Group.ReadWrite.All and Organization.Read.All (admin consent granted).

use crate::http::{Http, Req};
use crate::model::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

const GRAPH: &str = "https://graph.microsoft.com/v1.0";
const S: &str = "Microsoft 365";

pub struct Microsoft<'a> {
    http: &'a dyn Http,
    cfg: MicrosoftCfg,
    token: Option<String>,
    login_base: String,
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

impl<'a> Microsoft<'a> {
    pub fn new(http: &'a dyn Http, cfg: MicrosoftCfg) -> Self {
        Microsoft { http, cfg, token: None, login_base: "https://login.microsoftonline.com".into() }
    }

    fn token(&mut self) -> Result<String> {
        if let Some(t) = &self.token {
            return Ok(t.clone());
        }
        let secret = std::env::var(&self.cfg.client_secret_env)
            .with_context(|| format!("set the client secret in the environment variable {}", self.cfg.client_secret_env))?;
        let r = self.http.send(Req::new("POST", format!("{}/{}/oauth2/v2.0/token", self.login_base, self.cfg.tenant_id)).form(vec![
            ("grant_type", "client_credentials".into()),
            ("client_id", self.cfg.client_id.clone()),
            ("client_secret", secret),
            ("scope", "https://graph.microsoft.com/.default".into()),
        ]))?;
        if !r.ok() {
            bail!("sign-in to Microsoft failed: {}", r.error_text());
        }
        let t = r.json()["access_token"].as_str().context("no access token in the answer")?.to_string();
        self.token = Some(t.clone());
        Ok(t)
    }

    fn call(&mut self, method: &'static str, path: &str, body: Option<Value>) -> Result<Value> {
        let t = self.token()?;
        let mut req = Req::new(method, format!("{GRAPH}{path}")).auth(&t);
        if let Some(b) = body {
            req = req.json(b);
        }
        let r = self.http.send(req)?;
        if !r.ok() {
            bail!("{}", r.error_text());
        }
        Ok(r.json())
    }

    fn find_user(&mut self, upn: &str) -> Result<Option<Value>> {
        let t = self.token()?;
        let r = self.http.send(Req::get(format!("{GRAPH}/users/{}?$select=id,displayName,accountEnabled,userPrincipalName", enc(upn))).auth(&t))?;
        match r.status {
            200 => Ok(Some(r.json())),
            404 => Ok(None),
            _ => bail!("{}", r.error_text()),
        }
    }

    /// Licence names like "SPB" (Business Premium) or "O365_BUSINESS_PREMIUM" → SKU ids. GUIDs pass through.
    fn sku_ids(&mut self, wanted: &[String]) -> Result<Vec<String>> {
        if wanted.iter().all(|w| w.len() == 36 && w.matches('-').count() == 4) {
            return Ok(wanted.to_vec());
        }
        let skus = self.call("GET", "/subscribedSkus?$select=skuId,skuPartNumber", None)?;
        wanted
            .iter()
            .map(|w| {
                if w.len() == 36 && w.matches('-').count() == 4 {
                    return Ok(w.clone());
                }
                skus["value"].as_array().into_iter().flatten()
                    .find(|s| s["skuPartNumber"].as_str().map(|p| p.eq_ignore_ascii_case(w)).unwrap_or(false))
                    .and_then(|s| s["skuId"].as_str().map(String::from))
                    .with_context(|| format!("the tenant has no licence called {w}"))
            })
            .collect()
    }

    /// Group object id, or a group's email address → its id.
    fn group_id(&mut self, g: &str) -> Result<String> {
        if !g.contains('@') {
            return Ok(g.to_string());
        }
        let v = self.call("GET", &format!("/groups?$filter=mail%20eq%20'{}'&$select=id", enc(g)), None)?;
        v["value"][0]["id"].as_str().map(String::from).with_context(|| format!("no group with the address {g}"))
    }

    pub fn check(&mut self) -> Result<String> {
        self.token()?;
        let skus = self.call("GET", "/subscribedSkus?$select=skuPartNumber,consumedUnits,prepaidUnits", None)?;
        let list: Vec<String> = skus["value"].as_array().into_iter().flatten()
            .map(|s| format!("{} ({}/{} used)", s["skuPartNumber"].as_str().unwrap_or("?"), s["consumedUnits"], s["prepaidUnits"]["enabled"]))
            .collect();
        Ok(format!("signed in to tenant {}. Licences: {}", self.cfg.tenant_id, if list.is_empty() { "none".into() } else { list.join(", ") }))
    }

    pub fn join(&mut self, p: &Person, role: &Role, rep: &mut Report) {
        let existing = match self.find_user(&p.email) {
            Ok(u) => u,
            Err(e) => return rep.add(S, "look up account", Outcome::Failed, format!("{e:#}")),
        };
        let user_id = match existing {
            Some(u) => {
                rep.add(S, format!("create {}", p.email), Outcome::Skipped, "the account already exists");
                u["id"].as_str().unwrap_or_default().to_string()
            }
            None => {
                let password = temp_password();
                let mail_nick: String = p.email.split('@').next().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c)).collect();
                let body = json!({
                    "accountEnabled": true,
                    "displayName": p.full_name(),
                    "givenName": p.first,
                    "surname": p.last,
                    "mailNickname": mail_nick,
                    "userPrincipalName": p.email,
                    "usageLocation": self.cfg.usage_location,
                    "passwordProfile": { "forceChangePasswordNextSignIn": true, "password": password },
                });
                let mut id = String::new();
                let ok = rep.act(S, format!("create {}", p.email), || {
                    let v = self.call("POST", "/users", Some(body))?;
                    id = v["id"].as_str().unwrap_or_default().to_string();
                    Ok("account created; the password must be changed at first sign-in".into())
                });
                if !ok {
                    return;
                }
                rep.secrets.push((format!("Microsoft 365 password for {}", p.email), password));
                id
            }
        };
        if !role.microsoft_licenses.is_empty() {
            let wanted = role.microsoft_licenses.clone();
            rep.act(S, format!("assign licence {}", wanted.join(", ")), || {
                let ids = self.sku_ids(&wanted)?;
                let adds: Vec<Value> = ids.iter().map(|i| json!({ "skuId": i, "disabledPlans": [] })).collect();
                self.call("POST", &format!("/users/{}/assignLicense", enc(&user_id_or(&user_id, &p.email))), Some(json!({ "addLicenses": adds, "removeLicenses": [] })))?;
                Ok("licence assigned".into())
            });
        }
        for g in role.microsoft_groups.clone() {
            rep.act(S, format!("add to group {g}"), || {
                let gid = self.group_id(&g)?;
                let uid = if user_id.is_empty() { self.find_user(&p.email)?.and_then(|u| u["id"].as_str().map(String::from)).context("account not found")? } else { user_id.clone() };
                let r = self.http.send(Req::new("POST", format!("{GRAPH}/groups/{gid}/members/$ref")).auth(&self.token()?).json(json!({ "@odata.id": format!("{GRAPH}/directoryObjects/{uid}") })))?;
                if r.ok() { Ok("added".into()) } else if r.body.contains("already exist") { Ok("already a member".into()) } else { bail!("{}", r.error_text()) }
            });
        }
    }

    pub fn leave(&mut self, email: &str, leavers: &Leavers, rep: &mut Report) {
        let user = match self.find_user(email) {
            Ok(Some(u)) => u,
            Ok(None) => return rep.add(S, format!("find {email}"), Outcome::Skipped, "no such account"),
            Err(e) => return rep.add(S, format!("find {email}"), Outcome::Failed, format!("{e:#}")),
        };
        let id = user["id"].as_str().unwrap_or_default().to_string();
        rep.act(S, "block sign-in", || { self.call("PATCH", &format!("/users/{id}"), Some(json!({ "accountEnabled": false })))?; Ok("sign-in blocked".into()) });
        rep.act(S, "sign out everywhere", || { self.call("POST", &format!("/users/{id}/revokeSignInSessions"), None)?; Ok("all sessions and refresh tokens revoked".into()) });
        rep.act(S, "remove from groups", || {
            let groups = self.call("GET", &format!("/users/{id}/memberOf/microsoft.graph.group?$select=id,displayName,groupTypes"), None)?;
            let mut removed = Vec::new();
            let mut skipped = Vec::new();
            for g in groups["value"].as_array().into_iter().flatten() {
                let name = g["displayName"].as_str().unwrap_or("?").to_string();
                if g["groupTypes"].as_array().map(|t| t.iter().any(|x| x == "DynamicMembership")).unwrap_or(false) {
                    skipped.push(format!("{name} (dynamic)"));
                    continue;
                }
                let gid = g["id"].as_str().unwrap_or_default();
                let r = self.http.send(Req::new("DELETE", format!("{GRAPH}/groups/{gid}/members/{id}/$ref")).auth(&self.token()?))?;
                if r.ok() { removed.push(name) } else { skipped.push(format!("{name} ({})", r.status)) }
            }
            Ok(format!("removed from {} group(s){}", removed.len(), if skipped.is_empty() { String::new() } else { format!("; not removed: {}", skipped.join(", ")) }))
        });
        if leavers.microsoft_remove_licenses {
            rep.act(S, "remove licences", || {
                let lic = self.call("GET", &format!("/users/{id}/licenseDetails?$select=skuId"), None)?;
                let ids: Vec<Value> = lic["value"].as_array().into_iter().flatten().filter_map(|l| l["skuId"].as_str().map(|s| json!(s))).collect();
                if ids.is_empty() {
                    return Ok("had no licences".into());
                }
                self.call("POST", &format!("/users/{id}/assignLicense"), Some(json!({ "addLicenses": [], "removeLicenses": ids })))?;
                Ok(format!("{} licence(s) freed", ids.len()))
            });
        }
    }
}

fn user_id_or(id: &str, upn: &str) -> String {
    if id.is_empty() { upn.to_string() } else { id.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::FakeHttp;

    fn cfg() -> MicrosoftCfg {
        std::env::set_var("TEST_MS_SECRET", "s3cret");
        MicrosoftCfg { enabled: true, tenant_id: "tenant".into(), client_id: "client".into(), client_secret_env: "TEST_MS_SECRET".into(), usage_location: "NO".into() }
    }
    fn ada() -> Person {
        Person { first: "Ada".into(), last: "Lovelace".into(), email: "ada@example.com".into(), username: "ada".into() }
    }

    #[test]
    fn join_creates_licenses_and_groups() {
        let http = FakeHttp::new(vec![
            ("POST", "/oauth2/v2.0/token", 200, r#"{"access_token":"T"}"#),
            ("GET", "/users/ada@example.com", 404, "{}"),
            ("POST", "/v1.0/users", 201, r#"{"id":"u1"}"#),
            ("GET", "/subscribedSkus", 200, r#"{"value":[{"skuId":"11111111-2222-3333-4444-555555555555","skuPartNumber":"SPB"}]}"#),
            ("POST", "/assignLicense", 200, "{}"),
            ("GET", "/groups?$filter", 200, r#"{"value":[{"id":"g1"}]}"#),
            ("POST", "/groups/g1/members/$ref", 204, ""),
        ]);
        let mut ms = Microsoft::new(&http, cfg());
        let mut rep = Report::default();
        let role = Role { microsoft_licenses: vec!["SPB".into()], microsoft_groups: vec!["staff@example.com".into()], ..Default::default() };
        ms.join(&ada(), &role, &mut rep);
        assert_eq!(rep.failed(), 0, "{:?}", rep.steps);
        assert_eq!(rep.secrets.len(), 1);
        let calls = http.calls();
        assert!(calls.iter().any(|c| c.ends_with("/users/u1/assignLicense")), "{calls:?}");
        let created = http.log.borrow().iter().find(|r| r.method == "POST" && r.url.ends_with("/v1.0/users")).cloned().unwrap();
        let body = created.json.unwrap();
        assert_eq!(body["passwordProfile"]["forceChangePasswordNextSignIn"], true);
        assert_eq!(body["mailNickname"], "ada");
        assert_eq!(http.log.borrow().iter().filter(|r| r.url.contains("token")).count(), 1, "token is reused");
    }

    #[test]
    fn leave_blocks_revokes_and_cleans_up() {
        let http = FakeHttp::new(vec![
            ("POST", "/oauth2/v2.0/token", 200, r#"{"access_token":"T"}"#),
            ("GET", "/users/ada@example.com", 200, r#"{"id":"u1"}"#),
            ("PATCH", "/users/u1", 204, ""),
            ("POST", "/users/u1/revokeSignInSessions", 200, "{}"),
            ("GET", "/memberOf", 200, r#"{"value":[{"id":"g1","displayName":"Staff","groupTypes":[]},{"id":"g2","displayName":"All","groupTypes":["DynamicMembership"]}]}"#),
            ("DELETE", "/groups/g1/members/u1/$ref", 204, ""),
            ("GET", "/licenseDetails", 200, r#"{"value":[{"skuId":"x"}]}"#),
            ("POST", "/users/u1/assignLicense", 200, "{}"),
        ]);
        let mut ms = Microsoft::new(&http, cfg());
        let mut rep = Report::default();
        ms.leave("ada@example.com", &Leavers::default(), &mut rep);
        assert_eq!(rep.failed(), 0, "{:?}", rep.steps);
        let calls = http.calls();
        assert!(calls.iter().any(|c| c == "PATCH https://graph.microsoft.com/v1.0/users/u1"));
        assert!(!calls.iter().any(|c| c.contains("/groups/g2/members")), "dynamic groups are left alone");
        assert!(rep.steps.iter().any(|s| s.detail.contains("All (dynamic)")));
    }

    #[test]
    fn dry_run_changes_nothing() {
        let http = FakeHttp::new(vec![("POST", "/oauth2/v2.0/token", 200, r#"{"access_token":"T"}"#), ("GET", "/users/ada@example.com", 200, r#"{"id":"u1"}"#)]);
        let mut ms = Microsoft::new(&http, cfg());
        let mut rep = Report { dry_run: true, ..Default::default() };
        ms.leave("ada@example.com", &Leavers::default(), &mut rep);
        assert!(http.calls().iter().all(|c| c.starts_with("GET") || c.contains("token")), "{:?}", http.calls());
        assert!(rep.steps.iter().all(|s| s.outcome == Outcome::Planned));
    }
}

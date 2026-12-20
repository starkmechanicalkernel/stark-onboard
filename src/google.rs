//! Google Workspace through the Admin SDK Directory API.
//! Needs a service account with domain-wide delegation for the scopes
//! admin.directory.user and admin.directory.group, acting as a Workspace admin.

use crate::http::{Http, Req};
use crate::model::*;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const API: &str = "https://admin.googleapis.com/admin/directory/v1";
const SCOPES: &str = "https://www.googleapis.com/auth/admin.directory.user https://www.googleapis.com/auth/admin.directory.group";
const S: &str = "Google Workspace";

#[derive(Deserialize)]
struct ServiceAccount {
    client_email: String,
    private_key: String,
    #[serde(default = "default_token_uri")]
    token_uri: String,
}
fn default_token_uri() -> String { "https://oauth2.googleapis.com/token".into() }

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

pub struct Google<'a> {
    http: &'a dyn Http,
    cfg: GoogleCfg,
    token: Option<String>,
    key_json: Option<String>,
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

impl<'a> Google<'a> {
    pub fn new(http: &'a dyn Http, cfg: GoogleCfg) -> Self {
        Google { http, cfg, token: None, key_json: None }
    }

    #[cfg(test)]
    pub fn with_key(mut self, key_json: &str) -> Self {
        self.key_json = Some(key_json.to_string());
        self
    }

    fn token(&mut self) -> Result<String> {
        if let Some(t) = &self.token {
            return Ok(t.clone());
        }
        let text = match &self.key_json {
            Some(k) => k.clone(),
            None => std::fs::read_to_string(&self.cfg.service_account_file).with_context(|| format!("reading {}", self.cfg.service_account_file))?,
        };
        let sa: ServiceAccount = serde_json::from_str(&text).context("the service account file is not a Google key file")?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let claims = Claims { iss: &sa.client_email, sub: &self.cfg.admin_email, scope: SCOPES, aud: &sa.token_uri, iat: now, exp: now + 3600 };
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(sa.private_key.as_bytes()).context("the private key in the service account file is not valid")?;
        let jwt = jsonwebtoken::encode(&jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256), &claims, &key)?;
        let r = self.http.send(Req::new("POST", sa.token_uri.clone()).form(vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer".into()),
            ("assertion", jwt),
        ]))?;
        if !r.ok() {
            bail!("sign-in to Google failed: {} (check domain-wide delegation and the admin address)", r.error_text());
        }
        let t = r.json()["access_token"].as_str().context("no access token in the answer")?.to_string();
        self.token = Some(t.clone());
        Ok(t)
    }

    fn call(&mut self, method: &'static str, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
        let t = self.token()?;
        let mut req = Req::new(method, format!("{API}{path}")).auth(&t);
        if let Some(b) = body {
            req = req.json(b);
        }
        let r = self.http.send(req)?;
        Ok((r.status, if r.ok() { r.json() } else { json!({ "error_text": r.error_text() }) }))
    }

    fn must(&mut self, method: &'static str, path: &str, body: Option<Value>) -> Result<Value> {
        let (status, v) = self.call(method, path, body)?;
        if !(200..300).contains(&status) {
            bail!("{}", v["error_text"].as_str().unwrap_or("request failed"));
        }
        Ok(v)
    }

    pub fn check(&mut self) -> Result<String> {
        let me = self.must("GET", &format!("/users/{}?fields=primaryEmail,isAdmin", enc(&self.cfg.admin_email.clone())), None)?;
        Ok(format!("signed in as {} (admin: {})", me["primaryEmail"].as_str().unwrap_or("?"), me["isAdmin"]))
    }

    pub fn join(&mut self, p: &Person, role: &Role, rep: &mut Report) {
        let exists = match self.call("GET", &format!("/users/{}?fields=id", enc(&p.email)), None) {
            Ok((200, _)) => true,
            Ok((404, _)) => false,
            Ok((_, v)) => return rep.add(S, "look up account", Outcome::Failed, v["error_text"].as_str().unwrap_or("").to_string()),
            Err(e) => return rep.add(S, "look up account", Outcome::Failed, format!("{e:#}")),
        };
        if exists {
            rep.add(S, format!("create {}", p.email), Outcome::Skipped, "the account already exists");
        } else {
            let password = temp_password();
            let mut body = json!({
                "primaryEmail": p.email,
                "name": { "givenName": p.first, "familyName": p.last },
                "password": password,
                "changePasswordAtNextLogin": true,
            });
            if let Some(ou) = &role.google_org_unit {
                body["orgUnitPath"] = json!(ou);
            }
            let ok = rep.act(S, format!("create {}", p.email), || {
                self.must("POST", "/users", Some(body))?;
                Ok("account created; the password must be changed at first sign-in".into())
            });
            if !ok {
                return;
            }
            rep.secrets.push((format!("Google password for {}", p.email), password));
        }
        for g in role.google_groups.clone() {
            rep.act(S, format!("add to group {g}"), || {
                let (status, v) = self.call("POST", &format!("/groups/{}/members", enc(&g)), Some(json!({ "email": p.email, "role": "MEMBER" })))?;
                match status {
                    200..=299 => Ok("added".into()),
                    409 => Ok("already a member".into()),
                    _ => bail!("{}", v["error_text"].as_str().unwrap_or("")),
                }
            });
        }
    }

    pub fn leave(&mut self, email: &str, leavers: &Leavers, rep: &mut Report) {
        match self.call("GET", &format!("/users/{}?fields=id", enc(email)), None) {
            Ok((200, _)) => {}
            Ok((404, _)) => return rep.add(S, format!("find {email}"), Outcome::Skipped, "no such account"),
            Ok((_, v)) => return rep.add(S, format!("find {email}"), Outcome::Failed, v["error_text"].as_str().unwrap_or("").to_string()),
            Err(e) => return rep.add(S, format!("find {email}"), Outcome::Failed, format!("{e:#}")),
        }
        let mut body = json!({ "suspended": true });
        if let Some(ou) = &leavers.google_org_unit {
            body["orgUnitPath"] = json!(ou);
        }
        let moved = leavers.google_org_unit.clone().map(|o| format!(", moved to {o}")).unwrap_or_default();
        rep.act(S, "suspend account", || { self.must("PATCH", &format!("/users/{}", enc(email)), Some(body))?; Ok(format!("suspended{moved}")) });
        rep.act(S, "sign out everywhere", || { self.must("POST", &format!("/users/{}/signOut", enc(email)), None)?; Ok("signed out of all devices and browsers".into()) });
        rep.act(S, "remove from groups", || {
            let groups = self.must("GET", &format!("/groups?userKey={}&maxResults=200", enc(email)), None)?;
            let mut n = 0;
            let mut failed = Vec::new();
            for g in groups["groups"].as_array().into_iter().flatten() {
                let key = g["email"].as_str().unwrap_or_default().to_string();
                match self.call("DELETE", &format!("/groups/{}/members/{}", enc(&key), enc(email)), None) {
                    Ok((200..=299, _)) => n += 1,
                    _ => failed.push(key),
                }
            }
            Ok(format!("removed from {n} group(s){}", if failed.is_empty() { String::new() } else { format!("; failed: {}", failed.join(", ")) }))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::fake::FakeHttp;

    /// A throwaway RSA key made fresh for each test run (no key is stored in the repository).
    fn test_key() -> String {
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        let key = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("key");
        key.to_pkcs8_pem(LineEnding::LF).expect("pem").to_string()
    }

    fn google<'a>(http: &'a FakeHttp) -> Google<'a> {
        let key_json = json!({ "client_email": "bot@proj.iam.gserviceaccount.com", "private_key": test_key(), "token_uri": "https://oauth2.googleapis.com/token" }).to_string();
        Google::new(http, GoogleCfg { enabled: true, service_account_file: String::new(), admin_email: "admin@example.com".into() }).with_key(&key_json)
    }

    #[test]
    fn join_and_leave() {
        let http = FakeHttp::new(vec![
            ("POST", "oauth2.googleapis.com/token", 200, r#"{"access_token":"G"}"#),
            ("GET", "/users/ada@example.com", 404, "{}"),
            ("POST", "/directory/v1/users", 200, r#"{"id":"1"}"#),
            ("POST", "/groups/staff@example.com/members", 409, r#"{"error":{"message":"Member already exists."}}"#),
        ]);
        let mut g = google(&http);
        let mut rep = Report::default();
        let p = Person { first: "Ada".into(), last: "Lovelace".into(), email: "ada@example.com".into(), username: "ada".into() };
        let role = Role { google_org_unit: Some("/Staff".into()), google_groups: vec!["staff@example.com".into()], ..Default::default() };
        g.join(&p, &role, &mut rep);
        assert_eq!(rep.failed(), 0, "{:?}", rep.steps);
        assert!(rep.steps.iter().any(|s| s.detail == "already a member"));
        let token_req = http.log.borrow()[0].clone();
        assert_eq!(token_req.form.unwrap()[0].1, "urn:ietf:params:oauth:grant-type:jwt-bearer");
        let create = http.log.borrow().iter().find(|r| r.method == "POST" && r.url.ends_with("/users")).cloned().unwrap();
        assert_eq!(create.json.unwrap()["orgUnitPath"], "/Staff");

        let http = FakeHttp::new(vec![
            ("POST", "oauth2.googleapis.com/token", 200, r#"{"access_token":"G"}"#),
            ("GET", "/users/ada@example.com", 200, r#"{"id":"1"}"#),
            ("PATCH", "/users/ada@example.com", 200, "{}"),
            ("POST", "/signOut", 204, ""),
            ("GET", "/groups?userKey", 200, r#"{"groups":[{"email":"staff@example.com"}]}"#),
            ("DELETE", "/groups/staff@example.com/members/ada@example.com", 204, ""),
        ]);
        let mut g = google(&http);
        let mut rep = Report::default();
        g.leave("ada@example.com", &Leavers { google_org_unit: Some("/Leavers".into()), ..Default::default() }, &mut rep);
        assert_eq!(rep.failed(), 0, "{:?}", rep.steps);
        assert!(rep.steps.iter().any(|s| s.detail.contains("removed from 1 group")));
    }
}

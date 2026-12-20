//! A tiny HTTP layer, so connectors can be tested with a fake instead of real services.

use anyhow::Result;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Req {
    pub method: &'static str,
    pub url: String,
    pub bearer: Option<String>,
    pub json: Option<Value>,
    pub form: Option<Vec<(String, String)>>,
}

impl Req {
    pub fn get(url: impl Into<String>) -> Req {
        Req { method: "GET", url: url.into(), bearer: None, json: None, form: None }
    }
    pub fn new(method: &'static str, url: impl Into<String>) -> Req {
        Req { method, url: url.into(), bearer: None, json: None, form: None }
    }
    pub fn auth(mut self, token: &str) -> Req {
        self.bearer = Some(token.to_string());
        self
    }
    pub fn json(mut self, v: Value) -> Req {
        self.json = Some(v);
        self
    }
    pub fn form(mut self, f: Vec<(&str, String)>) -> Req {
        self.form = Some(f.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        self
    }
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub body: String,
}

impl Resp {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
    /// The service's own error message, for reports.
    pub fn error_text(&self) -> String {
        let j = self.json();
        let msg = j["error"]["message"].as_str().or_else(|| j["error_description"].as_str()).or_else(|| j["error"].as_str());
        format!("HTTP {}: {}", self.status, msg.map(String::from).unwrap_or_else(|| self.body.chars().take(200).collect()))
    }
}

pub trait Http {
    fn send(&self, req: Req) -> Result<Resp>;
}

pub struct RealHttp {
    agent: ureq::Agent,
}

impl RealHttp {
    pub fn new() -> RealHttp {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(30)))
            .user_agent(concat!("stark-onboard/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        RealHttp { agent }
    }
}

impl Http for RealHttp {
    fn send(&self, req: Req) -> Result<Resp> {
        let auth = req.bearer.as_ref().map(|t| format!("Bearer {t}"));
        let mut resp = match (req.method, &req.json, &req.form) {
            ("GET", _, _) => {
                let mut r = self.agent.get(&req.url);
                if let Some(a) = &auth { r = r.header("Authorization", a); }
                r.call()?
            }
            ("DELETE", _, _) => {
                let mut r = self.agent.delete(&req.url);
                if let Some(a) = &auth { r = r.header("Authorization", a); }
                r.call()?
            }
            (m, json, form) => {
                let mut r = match m {
                    "POST" => self.agent.post(&req.url),
                    "PATCH" => self.agent.patch(&req.url),
                    "PUT" => self.agent.put(&req.url),
                    other => anyhow::bail!("unsupported method {other}"),
                };
                if let Some(a) = &auth { r = r.header("Authorization", a); }
                if let Some(f) = form {
                    let pairs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                    r.send_form(pairs)?
                } else if let Some(j) = json {
                    r.send_json(j)?
                } else {
                    r.header("Content-Length", "0").send_empty()?
                }
            }
        };
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        Ok(Resp { status, body })
    }
}

#[cfg(test)]
pub mod fake {
    //! Records requests and answers them from a script of (method, url-substring) → response.
    use super::*;
    use std::cell::RefCell;

    pub struct FakeHttp {
        pub routes: Vec<(&'static str, &'static str, u16, String)>,
        pub log: RefCell<Vec<Req>>,
    }

    impl FakeHttp {
        pub fn new(routes: Vec<(&'static str, &'static str, u16, &str)>) -> FakeHttp {
            FakeHttp { routes: routes.into_iter().map(|(m, u, s, b)| (m, u, s, b.to_string())).collect(), log: RefCell::new(vec![]) }
        }
        pub fn calls(&self) -> Vec<String> {
            self.log.borrow().iter().map(|r| format!("{} {}", r.method, r.url)).collect()
        }
    }

    impl Http for FakeHttp {
        fn send(&self, req: Req) -> Result<Resp> {
            let found = self.routes.iter().find(|(m, u, _, _)| *m == req.method && req.url.contains(u));
            self.log.borrow_mut().push(req);
            Ok(match found {
                Some((_, _, s, b)) => Resp { status: *s, body: b.clone() },
                None => Resp { status: 404, body: "{}".into() },
            })
        }
    }
}

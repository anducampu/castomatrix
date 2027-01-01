//! Records in a zone at Cloudflare, by its API (version 4, developers.cloudflare.com/api).

use cmx_core::config::RelayUrl;
use cmx_dns::Name;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::DnsError;
use crate::http_client::{Authorities, fetch};

pub(super) const API: &str = "https://api.cloudflare.com/client/v4";

pub(super) struct Cloudflare {
    /// Where the API is: [`API`], elsewhere in tests.
    pub(super) api: String,
    /// `Bearer …`. Never logged.
    pub(super) authorization: String,
    pub(super) zone_id: Option<String>,
    pub(super) authorities: Authorities,
}

/// What every answer is in.
#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<Problem>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Problem {
    code: u32,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct Zone {
    id: String,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    content: String,
}

/// "An identical record already exists."
const THERE_ALREADY: u32 = 81_058;

impl Cloudflare {
    async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<T, DnsError> {
        let failed = |why: String| DnsError::Provider(format!("Cloudflare: {why}"));
        let url: RelayUrl = format!("{}{path}", self.api)
            .parse()
            .map_err(|_| failed("not a usable address".into()))?;
        let answer = fetch(&url, method, &self.authorization, body, &self.authorities);
        let (status, text) = answer.await.map_err(|e| failed(e.to_string()))?;
        let Ok(envelope) = serde_json::from_slice::<Envelope<T>>(&text) else {
            return Err(failed(format!("answered {status}, not as its API does")));
        };
        if let (true, Some(result)) = (envelope.success, envelope.result) {
            return Ok(result);
        }
        if envelope.errors.iter().any(|e| e.code == THERE_ALREADY) {
            return Err(DnsError::ThereAlready);
        }
        let why: Vec<_> = envelope
            .errors
            .iter()
            .map(|e| format!("{} ({})", e.message, e.code))
            .collect();
        let hint = match status {
            401 | 403 => {
                "; the token needs the permissions DNS Edit and, without zone_id, Zone Read for this zone"
            }
            _ => "",
        };
        // Their words, in our log.
        let why = cmx_meta::sanitize(&why.join(", "));
        let why: String = why.chars().take(300).collect();
        Err(DnsError::Rejected(format!(
            "Cloudflare: answered {status}: {why}{hint}"
        )))
    }

    async fn zone(&self, zone: &Name) -> Result<String, DnsError> {
        if let Some(id) = &self.zone_id {
            return Ok(id.clone());
        }
        let found: Vec<Zone> = self
            .call("GET", &format!("/zones?name={zone}"), None)
            .await?;
        let id = found
            .into_iter()
            .next()
            .map(|z| z.id)
            .filter(|id| is_id(id));
        id.ok_or_else(|| {
            let why = "Cloudflare: this token sees no zone";
            DnsError::Rejected(format!(
                "{why} {zone}; it needs the permission Zone Read for it"
            ))
        })
    }

    pub(super) async fn add(&self, zone: &Name, name: &Name, text: &str) -> Result<(), DnsError> {
        let zone = self.zone(zone).await?;
        let record = json!({
            "type": "TXT",
            "name": name.to_string(),
            "content": format!("\"{text}\""),
            "ttl": super::LIFETIME,
            "comment": "Castomatrix: proves to the certificate authority that the name is ours",
        })
        .to_string();
        let path = format!("/zones/{zone}/dns_records");
        let made = self.call::<Record>("POST", &path, Some(&record));
        match made.await {
            Ok(_) | Err(DnsError::ThereAlready) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Only the record with exactly this text.
    pub(super) async fn remove(
        &self,
        zone: &Name,
        name: &Name,
        text: &str,
    ) -> Result<(), DnsError> {
        let zone = self.zone(zone).await?;
        let path = format!("/zones/{zone}/dns_records");
        let list = format!("{path}?type=TXT&name={name}&per_page=100");
        for r in self.call::<Vec<Record>>("GET", &list, None).await? {
            if r.content.trim_matches('"') == text && is_id(&r.id) {
                let one = format!("{path}/{}", r.id);
                self.call::<serde_json::Value>("DELETE", &one, None).await?;
            }
        }
        Ok(())
    }
}

/// It becomes a part of an address.
fn is_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

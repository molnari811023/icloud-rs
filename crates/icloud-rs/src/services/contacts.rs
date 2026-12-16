//! Contacts service (`/co/startup`, `/co/contacts`, `/co/mecard`).

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub id: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub company_name: Option<String>,
    pub phones: Vec<String>,
    pub emails: Vec<String>,
}

pub struct ContactsService<'a> {
    http: &'a IcloudHttp,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> ContactsService<'a> {
    pub fn new(http: &'a IcloudHttp, service_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            http,
            service_root: service_root.trim_end_matches('/').to_string(),
            params,
        }
    }

    pub async fn list(&self) -> Result<Vec<Contact>> {
        let mut startup_params = self.params.clone();
        startup_params.push(("locale".into(), "en_US".into()));
        startup_params.push(("order".into(), "last,first".into()));
        startup_params.push(("includePhoneNumbers".into(), "true".into()));
        startup_params.push(("includePhotos".into(), "true".into()));

        let q1: Vec<(&str, &str)> = startup_params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let startup_url = format!("{}/co/startup", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &startup_url, &q1, None, None, None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let startup: Value = serde_json::from_str(&text)?;
        let pref_token = startup
            .get("prefToken")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let sync_token = startup
            .get("syncToken")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut next_params = startup_params;
        next_params.push(("prefToken".into(), pref_token));
        next_params.push(("syncToken".into(), sync_token));
        next_params.push(("limit".into(), "0".into()));
        next_params.push(("offset".into(), "0".into()));
        let q2: Vec<(&str, &str)> = next_params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let next_url = format!("{}/co/contacts", self.service_root);
        let resp2 = self
            .http
            .send(Method::GET, &next_url, &q2, None, None, None)
            .await?;
        let status2 = resp2.status().as_u16();
        let text2 = resp2.text().await?;
        if status2 >= 400 {
            return Err(IcloudError::Api {
                status: status2,
                message: text2,
            });
        }
        let body: Value = serde_json::from_str(&text2)?;
        Ok(parse_contacts(&body))
    }

    pub async fn me(&self) -> Result<Option<Contact>> {
        let mut params = self.params.clone();
        params.push(("locale".into(), "en_US".into()));
        params.push(("order".into(), "last,first".into()));
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = format!("{}/co/mecard", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &url, &q, None, None, None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        Ok(parse_contacts(&body).into_iter().next())
    }
}

fn format_labeled_field(entry: &Value) -> Option<String> {
    let val = entry.get("field").and_then(Value::as_str).unwrap_or("").trim();
    if val.is_empty() {
        return None;
    }
    let label = entry
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match label {
        Some(lbl) => Some(format!("{val} ({lbl})")),
        None => Some(val.to_string()),
    }
}

pub fn parse_contacts(val: &Value) -> Vec<Contact> {
    let mut out = Vec::new();
    let Some(arr) = val.get("contacts").and_then(Value::as_array) else {
        return out;
    };
    for c in arr {
        let phones = c
            .get("phones")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(format_labeled_field).collect())
            .unwrap_or_default();
        let emails = c
            .get("emailAddresses")
            .or_else(|| c.get("emails"))
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(format_labeled_field).collect())
            .unwrap_or_default();
        out.push(Contact {
            id: c
                .get("contactId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            first_name: c
                .get("firstName")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            last_name: c
                .get("lastName")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            company_name: c
                .get("companyName")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            phones,
            emails,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_email_addresses_and_null_fields() {
        let sample = json!({
            "contacts": [{
                "contactId": "c1",
                "firstName": "Ada",
                "lastName": "Lovelace",
                "phones": [
                    { "field": "+361234567", "label": "MOBILE" },
                    { "field": null, "label": "HOME" }
                ],
                "emailAddresses": [
                    { "field": "ada@example.com", "label": "WORK" }
                ]
            }]
        });
        let contacts = parse_contacts(&sample);
        assert_eq!(contacts.len(), 1);
        assert_eq!(contacts[0].phones, vec!["+361234567 (MOBILE)"]);
        assert_eq!(contacts[0].emails, vec!["ada@example.com (WORK)"]);
    }
}

//! Apple iCloud authentication: SRP-6a, session validation, accountLogin, HSA2 2FA, and logout.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::debug_log::sanitize_error_body;
use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::hsa2_bridge::{
    Hsa2BootContext, TrustedDeviceBridge, extract_boot_context, parse_boot_args_html,
};
use crate::http::{CLIENT_BUILD_NUMBER, CLIENT_MASTERING_NUMBER, IcloudHttp, OAUTH_CLIENT_ID};
use crate::srp::{SrpClient, SrpProtocol, derive_srp_password};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthStatus {
    pub authenticated: bool,
    pub trusted_session: bool,
    pub requires_2fa: bool,
    pub dsid: Option<String>,
    pub full_name: Option<String>,
    pub apple_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPhone {
    pub id: Value,
    pub number_with_dial_code: Option<String>,
    pub push_mode: Option<String>,
    pub non_fteu: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteLogoutStatus {
    Succeeded,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutOutcome {
    pub remote_status: RemoteLogoutStatus,
    pub remote_confirmed: bool,
    pub local_cleared: bool,
    pub remote_error: Option<String>,
}

pub enum LoginOutcome {
    Authenticated(Value),
    TwoFactorRequired {
        delivery: String,
        trusted_phones: Vec<TrustedPhone>,
        bridge: Option<TrustedDeviceBridge>,
    },
}

pub async fn probe_session(http: &IcloudHttp) -> AuthStatus {
    if http.session_field("session_token").is_none() || !http.has_webauth_cookie() {
        return AuthStatus {
            authenticated: false,
            trusted_session: false,
            requires_2fa: false,
            dsid: None,
            full_name: None,
            apple_id: None,
        };
    }

    match validate_token(http).await {
        Ok(data) => {
            let trusted = data
                .get("hsaTrustedBrowser")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let challenge = data
                .get("hsaChallengeRequired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let ds = data.get("dsInfo");
            AuthStatus {
                authenticated: true,
                trusted_session: trusted,
                requires_2fa: challenge || !trusted,
                dsid: ds
                    .and_then(|d| d.get("dsid"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                full_name: ds
                    .and_then(|d| d.get("fullName"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                apple_id: ds
                    .and_then(|d| d.get("appleId"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }
        }
        Err(e) => {
            dlog!("auth", "probe_session validate failed: {e}");
            AuthStatus {
                authenticated: false,
                trusted_session: false,
                requires_2fa: false,
                dsid: None,
                full_name: None,
                apple_id: None,
            }
        }
    }
}

pub async fn validate_token(http: &IcloudHttp) -> Result<Value> {
    if !http.has_webauth_cookie() {
        return Err(IcloudError::AuthRequired(
            "missing X-APPLE-WEBAUTH-TOKEN cookie".into(),
        ));
    }
    let url = format!("{}/validate", http.setup_endpoint);
    let resp = http
        .send(Method::POST, &url, &[], None, None, Some("null".into()))
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if status == 421 || status == 401 || status == 403 {
        return Err(IcloudError::AuthRequired(format!(
            "session expired (HTTP {status})"
        )));
    }
    if status >= 400 {
        return Err(IcloudError::Api {
            status,
            message: sanitize_error_body(&text),
        });
    }
    Ok(serde_json::from_str(&text)?)
}

pub async fn account_login_with_token(http: &IcloudHttp, require_trust: bool) -> Result<Value> {
    let session_token = http.session_field("session_token").ok_or_else(|| {
        IcloudError::AuthRequired("no session_token available for accountLogin".into())
    })?;
    let account_country = http.session_field("account_country");
    let trust_token = http.session_field("trust_token").unwrap_or_default();

    let payload = json!({
        "accountCountryCode": account_country,
        "dsWebAuthToken": session_token,
        "extended_login": true,
        "trustToken": trust_token,
    });
    let url = format!("{}/accountLogin", http.setup_endpoint);
    let resp = http
        .send(Method::POST, &url, &[], None, Some(&payload), None)
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if status >= 400 {
        return Err(IcloudError::Api {
            status,
            message: sanitize_error_body(&text),
        });
    }
    let data: Value = serde_json::from_str(&text)?;
    if data
        .get("termsUpdateNeeded")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(IcloudError::AcceptTermsRequired);
    }
    let trusted = data
        .get("hsaTrustedBrowser")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if require_trust && !trusted {
        return Err(IcloudError::TwoFactorRequired {
            delivery: "trusted_device".into(),
        });
    }
    Ok(data)
}

pub async fn authenticate(
    http: &IcloudHttp,
    apple_id: &str,
    password: Option<&str>,
    force_refresh: bool,
) -> Result<LoginOutcome> {
    let canonical_id = apple_id.trim().to_lowercase();

    if !force_refresh && http.session_field("session_token").is_some() {
        if let Ok(data) = validate_token(http).await {
            let trusted = data
                .get("hsaTrustedBrowser")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if trusted {
                return Ok(LoginOutcome::Authenticated(data));
            }
        }
        if let Ok(data) = account_login_with_token(http, true).await {
            return Ok(LoginOutcome::Authenticated(data));
        }
    }

    let password = password.ok_or_else(|| {
        IcloudError::AuthRequired("password required to start fresh SRP login".into())
    })?;

    let client_id = http.client_id();
    let authorize_url = format!("{}/authorize/signin", http.auth_endpoint);
    let query = [
        ("frame_id", client_id.as_str()),
        ("skVersion", "7"),
        ("iframeid", client_id.as_str()),
        ("client_id", OAUTH_CLIENT_ID),
        ("response_type", "code"),
        ("redirect_uri", http.home_endpoint.as_str()),
        ("response_mode", "web_message"),
        ("state", client_id.as_str()),
        ("authVersion", "latest"),
    ];
    let init_headers = http.build_auth_headers(&[])?;
    let resp = http
        .send(Method::GET, &authorize_url, &query, Some(init_headers), None, None)
        .await?;
    let authz_status = resp.status().as_u16();
    if authz_status >= 400 {
        let body = resp.text().await.unwrap_or_default();
        return Err(IcloudError::FailedLogin {
            message: format!(
                "authorize/signin failed (HTTP {authz_status}): {}",
                sanitize_error_body(&body)
            ),
            code: Some(authz_status as i64),
        });
    }

    let srp = SrpClient::new(&canonical_id)?;
    let a_b64 = B64.encode(srp.public_a_bytes());
    let init_payload = json!({
        "a": a_b64,
        "accountName": canonical_id,
        "protocols": ["s2k", "s2k_fo"],
    });
    let srp_init_url = format!("{}/signin/init", http.auth_endpoint);
    let headers = http.build_auth_headers(&[])?;
    let resp = http
        .send(Method::POST, &srp_init_url, &[], Some(headers), Some(&init_payload), None)
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if status >= 400 {
        return Err(IcloudError::FailedLogin {
            message: format!(
                "signin/init rejected (HTTP {status}): {}",
                sanitize_error_body(&text)
            ),
            code: Some(status as i64),
        });
    }
    let init_body: Value = serde_json::from_str(&text)?;
    let salt_b64 = init_body
        .get("salt")
        .and_then(Value::as_str)
        .ok_or_else(|| IcloudError::Srp("missing 'salt' in signin/init response".into()))?;
    let b_b64 = init_body
        .get("b")
        .and_then(Value::as_str)
        .ok_or_else(|| IcloudError::Srp("missing 'b' in signin/init response".into()))?;
    let c_val = init_body
        .get("c")
        .cloned()
        .ok_or_else(|| IcloudError::Srp("missing 'c' in signin/init response".into()))?;
    let iterations = init_body
        .get("iteration")
        .and_then(Value::as_u64)
        .ok_or_else(|| IcloudError::Srp("missing 'iteration' in signin/init response".into()))?
        as u32;
    let proto_str = init_body
        .get("protocol")
        .and_then(Value::as_str)
        .ok_or_else(|| IcloudError::Srp("missing 'protocol' in signin/init response".into()))?;
    let protocol = SrpProtocol::parse(proto_str)?;

    let salt = B64
        .decode(salt_b64)
        .map_err(|e| IcloudError::Srp(format!("invalid base64 salt: {e}")))?;
    let b_bytes = B64
        .decode(b_b64)
        .map_err(|e| IcloudError::Srp(format!("invalid base64 B: {e}")))?;

    let derived_pw = derive_srp_password(password, &salt, iterations, 32, protocol)?;
    let proof = srp.process_challenge(&salt, &b_bytes, &derived_pw)?;

    let trust_tokens: Vec<String> = http
        .session_field("trust_token")
        .into_iter()
        .collect();
    let complete_payload = json!({
        "accountName": canonical_id,
        "c": c_val,
        "m1": B64.encode(&proof.m1),
        "m2": B64.encode(&proof.m2),
        "rememberMe": true,
        "trustTokens": trust_tokens,
    });
    let complete_url = format!("{}/signin/complete", http.auth_endpoint);
    let headers = http.build_auth_headers(&[])?;
    let resp = http
        .send(
            Method::POST,
            &complete_url,
            &[("isRememberMeEnabled", "true")],
            Some(headers),
            Some(&complete_payload),
            None,
        )
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;

    if status == 409 {
        let (boot_ctx, phones) = fetch_mfa_options(http).await;
        let bridge = if let Some(ref ctx) = boot_ctx
            && ctx.is_bridge_eligible()
        {
            match TrustedDeviceBridge::start(http, ctx).await {
                Ok(b) => Some(b),
                Err(e) => {
                    dlog!("bridge", "Trusted-device bridge start failed: {e}");
                    None
                }
            }
        } else {
            None
        };
        let delivery = if bridge.is_some() {
            "trusted_device_push".into()
        } else {
            "trusted_device".into()
        };
        return Ok(LoginOutcome::TwoFactorRequired {
            delivery,
            trusted_phones: phones,
            bridge,
        });
    }
    if status == 403 || status == 401 {
        if text.contains("-20209") {
            return Err(IcloudError::AccountLocked(sanitize_error_body(&text)));
        }
        return Err(IcloudError::FailedLogin {
            message: format!(
                "invalid email/password (HTTP {status}): {}",
                sanitize_error_body(&text)
            ),
            code: Some(status as i64),
        });
    }
    if status >= 400 {
        return Err(IcloudError::Api {
            status,
            message: sanitize_error_body(&text),
        });
    }

    match account_login_with_token(http, true).await {
        Ok(data) => Ok(LoginOutcome::Authenticated(data)),
        Err(IcloudError::TwoFactorRequired { delivery }) => {
            let (boot_ctx, phones) = fetch_mfa_options(http).await;
            let bridge = if let Some(ref ctx) = boot_ctx
                && ctx.is_bridge_eligible()
            {
                TrustedDeviceBridge::start(http, ctx).await.ok()
            } else {
                None
            };
            Ok(LoginOutcome::TwoFactorRequired {
                delivery: if bridge.is_some() {
                    "trusted_device_push".into()
                } else {
                    delivery
                },
                trusted_phones: phones,
                bridge,
            })
        }
        Err(e) => Err(e),
    }
}

pub async fn fetch_mfa_options(http: &IcloudHttp) -> (Option<Hsa2BootContext>, Vec<TrustedPhone>) {
    let mut boot_ctx = None;
    if let Ok(headers) = http.build_auth_headers(&[("Accept", "text/html")])
        && let Ok(resp) = http
            .send(Method::GET, &http.auth_endpoint, &[], Some(headers), None, None)
            .await
        && let Ok(text) = resp.text().await
    {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            boot_ctx = extract_boot_context(&val);
        } else {
            boot_ctx = parse_boot_args_html(&text);
        }
    }
    let phones = fetch_mfa_trusted_phones(http).await.unwrap_or_default();
    (boot_ctx, phones)
}

pub async fn fetch_mfa_trusted_phones(http: &IcloudHttp) -> Result<Vec<TrustedPhone>> {
    let headers = http.build_auth_headers(&[("Accept", "application/json")])?;
    let resp = http
        .send(Method::GET, &http.auth_endpoint, &[], Some(headers), None, None)
        .await?;
    let text = resp.text().await?;
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return Ok(Vec::new());
    };

    let mut phones = Vec::new();
    let mut push_phone = |item: &Value| {
        let Some(id) = item.get("id") else { return };
        if phones.iter().any(|p: &TrustedPhone| p.id == *id) {
            return;
        }
        phones.push(TrustedPhone {
            id: id.clone(),
            number_with_dial_code: item
                .get("numberWithDialCode")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            push_mode: item
                .get("pushMode")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            non_fteu: item.get("nonFTEU").and_then(Value::as_bool),
        });
    };

    if let Some(single) = val.get("trustedPhoneNumber") {
        push_phone(single);
    }
    if let Some(arr) = val.get("trustedPhoneNumbers").and_then(Value::as_array) {
        for item in arr {
            push_phone(item);
        }
    }
    if let Some(pnv) = val.get("phoneNumberVerification") {
        if let Some(single) = pnv.get("trustedPhoneNumber") {
            push_phone(single);
        }
        if let Some(arr) = pnv.get("trustedPhoneNumbers").and_then(Value::as_array) {
            for item in arr {
                push_phone(item);
            }
        }
    }
    Ok(phones)
}

pub async fn request_sms_2fa_code(http: &IcloudHttp, phone: &TrustedPhone) -> Result<()> {
    let mut phone_obj = json!({ "id": phone.id });
    if let Some(non_fteu) = phone.non_fteu {
        phone_obj["nonFTEU"] = json!(non_fteu);
    }
    let payload = json!({
        "phoneNumber": phone_obj,
        "mode": "sms",
    });
    let url = format!("{}/verify/phone", http.auth_endpoint);
    let headers = http.build_auth_headers(&[("Accept", "application/json")])?;
    let resp = http
        .send(Method::PUT, &url, &[], Some(headers), Some(&payload), None)
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    if status == 409 {
        let parsed = serde_json::from_str::<Value>(&text).ok();
        let has_service_errors = parsed
            .as_ref()
            .and_then(|v| v.get("serviceErrors"))
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        let has_error_flag = parsed
            .as_ref()
            .and_then(|v| v.get("hasError"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let looks_sent = parsed.as_ref().is_some_and(|v| {
            v.get("phoneNumberVerification").is_some()
                || v.get("trustedPhoneNumber").is_some()
                || v.get("securityCode").is_some()
        });
        if has_service_errors || has_error_flag || !looks_sent {
            return Err(IcloudError::Api {
                status,
                message: format!("SMS 2FA request rejected: {}", sanitize_error_body(&text)),
            });
        }
        return Ok(());
    }
    if status >= 400 {
        return Err(IcloudError::Api {
            status,
            message: sanitize_error_body(&text),
        });
    }
    Ok(())
}

pub async fn verify_trusted_device_code(http: &IcloudHttp, code: &str) -> Result<Value> {
    let payload = json!({ "securityCode": { "code": code.trim() } });
    let url = format!("{}/verify/trusteddevice/securitycode", http.auth_endpoint);
    let headers = http.build_auth_headers(&[("Accept", "application/json")])?;
    let resp = http
        .send(Method::POST, &url, &[], Some(headers), Some(&payload), None)
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;

    if status == 409 {
        let valid = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("securityCode")?.get("valid")?.as_bool())
            .unwrap_or(false);
        if !valid {
            return Err(IcloudError::FailedLogin {
                message: format!("invalid 2FA code (HTTP 409): {}", sanitize_error_body(&text)),
                code: Some(409),
            });
        }
    } else if status >= 400 {
        return Err(IcloudError::FailedLogin {
            message: format!(
                "2FA verification failed (HTTP {status}): {}",
                sanitize_error_body(&text)
            ),
            code: Some(status as i64),
        });
    }

    trust_session(http).await
}

pub async fn verify_sms_code(http: &IcloudHttp, phone: &TrustedPhone, code: &str) -> Result<Value> {
    let mut phone_obj = json!({ "id": phone.id });
    if let Some(non_fteu) = phone.non_fteu {
        phone_obj["nonFTEU"] = json!(non_fteu);
    }
    let payload = json!({
        "phoneNumber": phone_obj,
        "securityCode": { "code": code.trim() },
        "mode": phone.push_mode.as_deref().unwrap_or("sms"),
    });
    let url = format!("{}/verify/phone/securitycode", http.auth_endpoint);
    let headers = http.build_auth_headers(&[("Accept", "application/json, plain/text")])?;
    let resp = http
        .send(Method::POST, &url, &[], Some(headers), Some(&payload), None)
        .await?;
    let status = resp.status().as_u16();
    let has_repair = resp.headers().contains_key("X-Apple-Repair-Session-Token");
    let text = resp.text().await?;

    if status == 409 {
        let valid = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.get("securityCode")?.get("valid")?.as_bool())
            .unwrap_or(false);
        if !valid {
            return Err(IcloudError::FailedLogin {
                message: format!(
                    "invalid SMS 2FA code (HTTP 409): {}",
                    sanitize_error_body(&text)
                ),
                code: Some(409),
            });
        }
    } else if status == 412 && has_repair {
        dlog!("auth", "SMS code accepted with 412 repair session");
    } else if status >= 400 {
        return Err(IcloudError::FailedLogin {
            message: format!(
                "SMS 2FA verification failed (HTTP {status}): {}",
                sanitize_error_body(&text)
            ),
            code: Some(status as i64),
        });
    }

    trust_session(http).await
}

pub async fn trust_session(http: &IcloudHttp) -> Result<Value> {
    let url = format!("{}/2sv/trust", http.auth_endpoint);
    let headers = http.build_auth_headers(&[])?;
    let resp = http
        .send(Method::GET, &url, &[], Some(headers), None, None)
        .await?;
    let status = resp.status().as_u16();
    if status >= 400 {
        let text = resp.text().await.unwrap_or_default();
        return Err(IcloudError::Api {
            status,
            message: format!("2sv/trust failed: {}", sanitize_error_body(&text)),
        });
    }
    account_login_with_token(http, true).await
}

pub async fn logout(
    http: &IcloudHttp,
    dsid: Option<&str>,
    keep_trusted: bool,
    all_sessions: bool,
) -> Result<LogoutOutcome> {
    let mut remote_status = RemoteLogoutStatus::Skipped;
    let mut remote_confirmed = false;
    let mut remote_error: Option<String> = None;

    if let Some(dsid) = dsid
        && http.has_webauth_cookie()
    {
        let client_id = http.client_id();
        let query = [
            ("clientBuildNumber", CLIENT_BUILD_NUMBER),
            ("clientMasteringNumber", CLIENT_MASTERING_NUMBER),
            ("clientId", client_id.as_str()),
            ("dsid", dsid),
        ];
        let payload = json!({
            "trustBrowser": keep_trusted,
            "allBrowsers": all_sessions,
        })
        .to_string();
        let url = format!("{}/logout", http.setup_endpoint);
        match http
            .send(Method::POST, &url, &query, None, None, Some(payload))
            .await
        {
            Ok(resp) => {
                let status = resp.status().as_u16();
                match resp.json::<Value>().await {
                    Ok(val) => {
                        let ok = val.get("success").and_then(Value::as_bool).unwrap_or(false);
                        if status < 400 && ok {
                            remote_status = RemoteLogoutStatus::Succeeded;
                            remote_confirmed = true;
                        } else {
                            remote_status = RemoteLogoutStatus::Failed;
                            remote_error = Some(format!(
                                "remote logout not confirmed (HTTP {status})"
                            ));
                        }
                    }
                    Err(e) => {
                        remote_status = RemoteLogoutStatus::Failed;
                        remote_error = Some(format!("failed to parse logout response: {e}"));
                    }
                }
            }
            Err(e) => {
                remote_status = RemoteLogoutStatus::Failed;
                remote_error = Some(format!("remote logout request failed: {e}"));
            }
        }
    }

    http.clear_persistence()?;
    Ok(LogoutOutcome {
        remote_status,
        remote_confirmed,
        local_cleared: true,
        remote_error,
    })
}

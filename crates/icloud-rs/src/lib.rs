//! Modular native Rust client for Apple iCloud webservices.

pub mod auth;
pub mod cloudkit;
pub mod debug_log;
pub mod error;
pub mod hsa2_bridge;
pub mod hsa2_bridge_prover;
pub mod http;
pub mod services;
pub mod session;
pub mod srp;

use std::path::PathBuf;

use serde_json::Value;

use crate::auth::{AuthStatus, LoginOutcome, LogoutOutcome, TrustedPhone};
use crate::cloudkit::CloudKitClient;
use crate::error::{IcloudError, Result};
use crate::http::{CLIENT_BUILD_NUMBER, CLIENT_MASTERING_NUMBER, IcloudHttp};
use crate::services::account::AccountService;
use crate::services::calendar::CalendarService;
use crate::services::contacts::ContactsService;
use crate::services::devices::DevicesService;
use crate::services::doctor::{DoctorReport, build_doctor_report};
use crate::services::drive::DriveService;
use crate::services::hidemyemail::HideMyEmailService;
use crate::services::invites::InvitesService;
use crate::services::mail::MailService;
use crate::services::notes::NotesService;
use crate::services::photos::PhotosService;
use crate::services::reminders::RemindersService;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub apple_id: String,
    pub session_dir: Option<PathBuf>,
    pub china_mainland: bool,
}

impl ClientConfig {
    pub fn new(apple_id: impl Into<String>) -> Self {
        Self {
            apple_id: apple_id.into(),
            session_dir: None,
            china_mainland: std::env::var("ICLOUD_CHINA").as_deref() == Ok("1"),
        }
    }

    pub fn with_session_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.session_dir = dir;
        self
    }

    pub fn with_china_mainland(mut self, china: bool) -> Self {
        self.china_mainland = china;
        self
    }
}

pub struct IcloudClient {
    apple_id: String,
    http: IcloudHttp,
    account_data: Option<Value>,
}

impl IcloudClient {
    pub fn new(config: ClientConfig) -> Result<Self> {
        let apple_id = config.apple_id.trim().to_lowercase();
        let http = IcloudHttp::new(
            &apple_id,
            config.china_mainland,
            config.session_dir.as_deref(),
        )?;
        Ok(Self {
            apple_id,
            http,
            account_data: None,
        })
    }

    pub fn apple_id(&self) -> &str {
        &self.apple_id
    }

    pub fn http(&self) -> &IcloudHttp {
        &self.http
    }

    pub fn account_data(&self) -> Option<&Value> {
        self.account_data.as_ref()
    }

    pub async fn auth_status(&mut self) -> AuthStatus {
        let status = auth::probe_session(&self.http).await;
        if status.authenticated
            && let Ok(data) = auth::validate_token(&self.http).await
        {
            self.account_data = Some(data);
        }
        status
    }

    pub async fn authenticate(
        &mut self,
        password: Option<&str>,
        force_refresh: bool,
    ) -> Result<LoginOutcome> {
        let outcome = auth::authenticate(&self.http, &self.apple_id, password, force_refresh).await?;
        if let LoginOutcome::Authenticated(ref data) = outcome {
            self.account_data = Some(data.clone());
        }
        Ok(outcome)
    }

    pub async fn ensure_authenticated(&mut self) -> Result<()> {
        if self.account_data.is_some() {
            return Ok(());
        }
        let pw = session::get_keyring_password(&self.apple_id).ok().flatten();
        match self.authenticate(pw.as_deref(), false).await? {
            LoginOutcome::Authenticated(_) => Ok(()),
            LoginOutcome::TwoFactorRequired { delivery, .. } => {
                Err(IcloudError::TwoFactorRequired { delivery })
            }
        }
    }

    pub async fn request_sms_2fa(&self, phone: &TrustedPhone) -> Result<()> {
        auth::request_sms_2fa_code(&self.http, phone).await
    }

    pub async fn verify_trusted_device_2fa(&mut self, code: &str) -> Result<()> {
        let data = auth::verify_trusted_device_code(&self.http, code).await?;
        self.account_data = Some(data);
        Ok(())
    }

    pub async fn verify_bridge_2fa(
        &mut self,
        bridge: &mut hsa2_bridge::TrustedDeviceBridge,
        code: &str,
    ) -> Result<()> {
        if bridge.uses_legacy_verifier {
            return self.verify_trusted_device_2fa(code).await;
        }
        let ok = bridge.validate_code(&self.http, code).await?;
        if !ok {
            return Err(IcloudError::FailedLogin {
                message: "2FA bridge code rejected; please request a new code".into(),
                code: Some(412),
            });
        }
        let data = auth::trust_session(&self.http).await?;
        self.account_data = Some(data);
        Ok(())
    }

    pub async fn verify_sms_2fa(&mut self, phone: &TrustedPhone, code: &str) -> Result<()> {
        let data = auth::verify_sms_code(&self.http, phone, code).await?;
        self.account_data = Some(data);
        Ok(())
    }

    pub async fn logout(&mut self, keep_trusted: bool, all_sessions: bool) -> Result<LogoutOutcome> {
        let dsid = self.dsid().map(ToOwned::to_owned);
        let outcome = auth::logout(&self.http, dsid.as_deref(), keep_trusted, all_sessions).await?;
        self.account_data = None;
        Ok(outcome)
    }

    pub fn dsid(&self) -> Option<&str> {
        self.account_data
            .as_ref()?
            .get("dsInfo")?
            .get("dsid")?
            .as_str()
    }

    pub fn webservice_url(&self, key: &str) -> Result<String> {
        let data = self
            .account_data
            .as_ref()
            .ok_or_else(|| IcloudError::AuthRequired("not authenticated".into()))?;
        let url = data
            .get("webservices")
            .and_then(|ws| ws.get(key))
            .and_then(|entry| entry.get("url"))
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::ServiceNotAvailable(key.to_string()))?;
        Ok(url.to_string())
    }

    pub fn base_params(&self) -> Vec<(String, String)> {
        let mut params = vec![
            ("clientBuildNumber".into(), CLIENT_BUILD_NUMBER.into()),
            (
                "clientMasteringNumber".into(),
                CLIENT_MASTERING_NUMBER.into(),
            ),
            ("clientId".into(), self.http.client_id()),
        ];
        if let Some(dsid) = self.dsid() {
            params.push(("dsid".into(), dsid.to_string()));
        }
        params
    }

    pub async fn doctor(&mut self) -> DoctorReport {
        let auth = self.auth_status().await;
        build_doctor_report(&self.http, auth, self.account_data.as_ref())
    }

    pub fn account(&self) -> Result<AccountService<'_>> {
        let url = self.webservice_url("account")?;
        Ok(AccountService::new(&self.http, &url, self.base_params()))
    }

    pub fn devices(&self) -> Result<DevicesService<'_>> {
        let url = self.webservice_url("findme")?;
        Ok(DevicesService::new(
            &self.http,
            &self.apple_id,
            &url,
            self.base_params(),
        ))
    }

    pub fn contacts(&self) -> Result<ContactsService<'_>> {
        let url = self.webservice_url("contacts")?;
        Ok(ContactsService::new(&self.http, &url, self.base_params()))
    }

    pub fn calendar(&self) -> Result<CalendarService<'_>> {
        let url = self.webservice_url("calendar")?;
        Ok(CalendarService::new(&self.http, &url, self.base_params()))
    }

    pub fn hidemyemail(&self) -> Result<HideMyEmailService<'_>> {
        let url = self.webservice_url("premiummailsettings")?;
        Ok(HideMyEmailService::new(&self.http, &url, self.base_params()))
    }

    pub fn drive(&self) -> Result<DriveService<'_>> {
        let drivews = self.webservice_url("drivews")?;
        let docws = self.webservice_url("docws")?;
        Ok(DriveService::new(&self.http, &drivews, &docws, self.base_params()))
    }

    pub fn photos(&self) -> Result<PhotosService<'_>> {
        let ck = self.webservice_url("ckdatabasews")?;
        let upload = self.webservice_url("photosupload").ok();
        Ok(PhotosService::new(&self.http, &ck, upload, self.base_params()))
    }

    pub fn reminders(&self) -> Result<RemindersService<'_>> {
        let ck = self.webservice_url("ckdatabasews")?;
        Ok(RemindersService::new(&self.http, &ck, self.base_params()))
    }

    pub fn notes(&self) -> Result<NotesService<'_>> {
        let ck = self.webservice_url("ckdatabasews")?;
        Ok(NotesService::new(&self.http, &ck, self.base_params()))
    }

    pub fn mail(&self) -> Result<MailService<'_>> {
        let url = self.webservice_url("mccgateway")?;
        Ok(MailService::new(
            &self.http,
            &self.apple_id,
            &url,
            self.base_params(),
        ))
    }

    pub fn invites(&self) -> Result<InvitesService<'_>> {
        let ck = self.webservice_url("ckdatabasews")?;
        Ok(InvitesService::new(&self.http, &ck, self.base_params()))
    }

    pub fn cloudkit(&self) -> Result<CloudKitClient<'_>> {
        let url = self.webservice_url("ckdatabasews")?;
        Ok(CloudKitClient::new(&self.http, &url, self.base_params()))
    }
}

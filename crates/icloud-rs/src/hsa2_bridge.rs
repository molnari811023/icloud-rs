//! Apple HSA2 trusted-device push 2FA bridge (WebSocket + binary protobuf + SPAKE2+).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use futures_util::{SinkExt, StreamExt};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use rand::RngCore;
use reqwest::Method;
use serde_json::{Value, json};
use sha1::{Digest as Sha1Digest, Sha1};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::hsa2_bridge_prover::TrustedDeviceBridgeProver;
use crate::http::{IcloudHttp, SAFARI_USER_AGENT};

const BRIDGE_TIMEOUT: Duration = Duration::from_secs(30);
const NEW_CONNECTION_EXPIRATION_SECONDS: u64 = 86_400;
const BRIDGE_SIGNATURE_PREFIX: &[u8] = &[0x01, 0x03];

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Debug, Clone)]
pub struct Hsa2BootContext {
    pub auth_initial_route: String,
    pub has_trusted_devices: bool,
    pub source_app_id: Option<String>,
    pub websocket_host: String,
    pub apns_topic: String,
}

impl Hsa2BootContext {
    pub fn is_bridge_eligible(&self) -> bool {
        self.auth_initial_route == "auth/bridge/step"
            && self.has_trusted_devices
            && !self.websocket_host.is_empty()
            && !self.apns_topic.is_empty()
    }
}

pub fn parse_boot_args_html(html: &str) -> Option<Hsa2BootContext> {
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        rest = &rest[start..];
        let Some(tag_end) = rest.find('>') else {
            break;
        };
        let open_tag = &rest[..tag_end];
        let after_tag = &rest[tag_end + 1..];
        let Some(close_idx) = after_tag.find("</script>") else {
            break;
        };
        let inner = after_tag[..close_idx].trim();
        if tag_has_class(open_tag, "boot_args")
            && let Ok(val) = serde_json::from_str::<Value>(inner)
        {
            return extract_boot_context(&val);
        }
        rest = &after_tag[close_idx + 9..];
    }
    None
}

pub fn extract_boot_context(val: &Value) -> Option<Hsa2BootContext> {
    let direct = val.get("direct").unwrap_or(val);
    let route = direct
        .get("authInitialRoute")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let has_trusted = direct
        .get("hasTrustedDevices")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let two_sv = direct.get("twoSV").unwrap_or(direct);
    let source_app_id = two_sv
        .get("sourceAppId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let bridge_data = two_sv.get("bridgeInitiateData").unwrap_or(two_sv);

    let apns_topic = bridge_data
        .get("apnsTopic")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let websocket_host = bridge_data
        .get("webSocketUrl")
        .and_then(Value::as_str)
        .map(extract_hostname)
        .filter(|h| !h.is_empty())
        .or_else(|| {
            bridge_data
                .get("apnsEnvironment")
                .and_then(Value::as_str)
                .map(|env| {
                    if env.eq_ignore_ascii_case("sandbox") {
                        "websocket.sandbox.push.apple.com".to_string()
                    } else {
                        "websocket.push.apple.com".to_string()
                    }
                })
        })
        .unwrap_or_default();

    if apns_topic.is_empty() && route.is_empty() {
        return None;
    }

    Some(Hsa2BootContext {
        auth_initial_route: route,
        has_trusted_devices: has_trusted,
        source_app_id,
        websocket_host,
        apns_topic,
    })
}

fn tag_has_class(open_tag: &str, needle: &str) -> bool {
    for quote in ['"', '\''] {
        let pattern = format!("class={quote}");
        if let Some(pos) = open_tag.find(&pattern) {
            let val = &open_tag[pos + pattern.len()..];
            if let Some(end) = val.find(quote) {
                return val[..end].split_whitespace().any(|c| c == needle);
            }
        }
    }
    false
}

fn extract_hostname(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://")
        && let Ok(u) = url::Url::parse(trimmed)
        && let Some(host) = u.host_str()
    {
        return host.to_string();
    }
    trimmed
        .trim_start_matches("wss://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

pub struct TrustedDeviceBridge {
    ws: WsStream,
    apns_topic: String,
    source_app_id: Option<String>,
    ptkn: String,
    session_uuid: String,
    salt: Option<Vec<u8>>,
    idmsdata: Option<String>,
    akdata: Option<Value>,
    pub uses_legacy_verifier: bool,
}

impl TrustedDeviceBridge {
    pub async fn start(http: &IcloudHttp, boot: &Hsa2BootContext) -> Result<Self> {
        dlog!(
            "bridge",
            "Starting HSA2 bridge host={} topic={}",
            boot.websocket_host,
            boot.apns_topic
        );
        let (mut ws, ptkn) = connect_and_handshake(http, &boot.websocket_host).await?;
        dlog!("bridge", "WS handshake OK (ptkn_len={})", ptkn.len());

        let sub_msg = encode_web_filter_message(&boot.apns_topic);
        ws.send(Message::Binary(sub_msg.into()))
            .await
            .map_err(|e| IcloudError::Other(format!("bridge WS subscribe send failed: {e}")))?;

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let initial_uuid = format!("{}-{now_secs}", uuid::Uuid::new_v4());
        let step0_body = json!({
            "sessionUUID": initial_uuid,
            "ptkn": ptkn,
        });
        post_bridge(
            http,
            "/bridge/step/0",
            boot.source_app_id.as_deref(),
            &step0_body,
        )
        .await?;
        dlog!("bridge", "POST /bridge/step/0 sent; waiting for initial push...");

        let push = wait_for_topic_push(&mut ws, &boot.apns_topic).await?;
        dlog!("bridge", "Initial bridge push received");

        if let Some(ec) = push.get("ec").and_then(Value::as_i64)
            && ec != 0
        {
            return Err(IcloudError::Other(format!(
                "bridge initial push returned error code ec={ec}"
            )));
        }

        let session_uuid = push
            .get("sessionUUID")
            .or_else(|| push.get("flowid"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(initial_uuid);

        let txnid = push.get("txnid").and_then(Value::as_str).unwrap_or("");
        let uses_legacy_verifier = txnid.ends_with("_W");
        let salt = push
            .get("salt")
            .and_then(Value::as_str)
            .and_then(|s| B64.decode(s).ok());
        let idmsdata = push
            .get("idmsdata")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let akdata = push.get("akdata").cloned();

        Ok(Self {
            ws,
            apns_topic: boot.apns_topic.clone(),
            source_app_id: boot.source_app_id.clone(),
            ptkn,
            session_uuid,
            salt,
            idmsdata,
            akdata,
            uses_legacy_verifier,
        })
    }

    pub async fn validate_code(&mut self, http: &IcloudHttp, code: &str) -> Result<bool> {
        let salt = self
            .salt
            .as_deref()
            .ok_or_else(|| IcloudError::Other("bridge challenge missing salt".into()))?;
        let mut prover = TrustedDeviceBridgeProver::new(code.trim(), salt)?;

        let step2_body = build_step_body(
            &self.session_uuid,
            &self.ptkn,
            2,
            &B64.encode(prover.message1()),
            self.idmsdata.as_deref(),
            self.akdata.as_ref(),
        );
        post_bridge(
            http,
            "/bridge/step/2",
            self.source_app_id.as_deref(),
            &step2_body,
        )
        .await?;

        let push2 = wait_for_topic_push(&mut self.ws, &self.apns_topic).await?;
        if let Some(ec) = push2.get("ec").and_then(Value::as_i64)
            && ec != 0
        {
            return Ok(false);
        }
        self.update_metadata(&push2);

        let data_b64 = push2
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("bridge step 2 push missing data".into()))?;
        let data_utf8 = String::from_utf8(
            B64.decode(data_b64)
                .map_err(|e| IcloudError::Other(format!("step 2 data b64: {e}")))?,
        )
        .map_err(|e| IcloudError::Other(format!("step 2 data utf8: {e}")))?;

        let (server_msg1_b64, server_msg2_b64) = data_utf8
            .split_once('_')
            .ok_or_else(|| IcloudError::Other("step 2 data missing '_' separator".into()))?;
        let share_v = B64
            .decode(server_msg1_b64)
            .map_err(|e| IcloudError::Other(format!("share_v b64: {e}")))?;
        let server_confirm = B64
            .decode(server_msg2_b64)
            .map_err(|e| IcloudError::Other(format!("server_confirm b64: {e}")))?;

        let client_confirm = prover.process_message1(&share_v)?;
        if !prover.verify_server_confirm(&server_confirm)? {
            return Ok(false);
        }

        let step4_body = build_step_body(
            &self.session_uuid,
            &self.ptkn,
            4,
            &B64.encode(&client_confirm),
            self.idmsdata.as_deref(),
            self.akdata.as_ref(),
        );
        post_bridge(
            http,
            "/bridge/step/4",
            self.source_app_id.as_deref(),
            &step4_body,
        )
        .await?;

        let push4 = wait_for_topic_push(&mut self.ws, &self.apns_topic).await?;
        if let Some(ec) = push4.get("ec").and_then(Value::as_i64)
            && ec != 0
        {
            return Ok(false);
        }
        self.update_metadata(&push4);

        let enc_b64 = push4
            .get("encryptedCode")
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("bridge step 4 push missing encryptedCode".into()))?;
        let enc_raw = B64
            .decode(enc_b64)
            .map_err(|e| IcloudError::Other(format!("encryptedCode b64: {e}")))?;
        let derived_code = prover.decrypt_code(&enc_raw)?;

        let validate_body = json!({
            "sessionUUID": self.session_uuid,
            "code": derived_code,
        });
        let val_status = post_bridge_status(
            http,
            "/bridge/code/validate",
            self.source_app_id.as_deref(),
            &validate_body,
        )
        .await?;

        if val_status == 412 {
            return Ok(false);
        }
        if !matches!(val_status, 200 | 204 | 409) {
            return Err(IcloudError::Api {
                status: val_status,
                message: "bridge code validate rejected".into(),
            });
        }

        let next_step_str = push4
            .get("nextStep")
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => "4".to_string(),
            })
            .unwrap_or_else(|| "4".to_string());
        let completion_step: u64 = if next_step_str == "6" { 6 } else { 4 };
        let done_body = build_step_body(
            &self.session_uuid,
            &self.ptkn,
            completion_step,
            "ZG9uZQ==",
            self.idmsdata.as_deref(),
            self.akdata.as_ref(),
        );
        let done_path = format!("/bridge/step/{completion_step}");
        let _ = post_bridge(
            http,
            &done_path,
            self.source_app_id.as_deref(),
            &done_body,
        )
        .await;

        let _ = self.ws.close(None).await;
        Ok(true)
    }

    fn update_metadata(&mut self, push: &Value) {
        if let Some(s) = push.get("idmsdata").and_then(Value::as_str) {
            self.idmsdata = Some(s.to_string());
        }
        if let Some(ak) = push.get("akdata") {
            self.akdata = Some(ak.clone());
        }
    }
}

fn build_step_body(
    session_uuid: &str,
    ptkn: &str,
    next_step: u64,
    data_b64: &str,
    idmsdata: Option<&str>,
    akdata: Option<&Value>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("sessionUUID".into(), json!(session_uuid));
    map.insert("data".into(), json!(data_b64));
    map.insert("ptkn".into(), json!(ptkn));
    map.insert("nextStep".into(), json!(next_step));
    if let Some(idms) = idmsdata {
        map.insert("idmsdata".into(), json!(idms));
    }
    if let Some(ak) = akdata {
        match ak {
            Value::Null => {}
            Value::String(s) => {
                map.insert("akdata".into(), json!(s));
            }
            other => {
                map.insert("akdata".into(), json!(other.to_string()));
            }
        }
    }
    Value::Object(map)
}

async fn post_bridge(
    http: &IcloudHttp,
    path: &str,
    source_app_id: Option<&str>,
    body: &Value,
) -> Result<()> {
    let status = post_bridge_status(http, path, source_app_id, body).await?;
    if !matches!(status, 200 | 204 | 409) {
        return Err(IcloudError::Api {
            status,
            message: format!("bridge POST {path} failed (HTTP {status})"),
        });
    }
    Ok(())
}

async fn post_bridge_status(
    http: &IcloudHttp,
    path: &str,
    source_app_id: Option<&str>,
    body: &Value,
) -> Result<u16> {
    let url = format!("{}{}", http.auth_endpoint, path);
    let mut overrides = vec![("Accept", "application/json")];
    if let Some(app_id) = source_app_id {
        overrides.push(("X-Apple-App-Id", app_id));
    }
    let headers = http.build_auth_headers(&overrides)?;
    let resp = http
        .send(Method::POST, &url, &[], Some(headers), Some(body), None)
        .await?;
    Ok(resp.status().as_u16())
}

async fn connect_and_handshake(http: &IcloudHttp, host: &str) -> Result<(WsStream, String)> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    match connect_once(http, host, now_ms).await? {
        HandshakeResult::Ok(ws, ptkn) => Ok((ws, ptkn)),
        HandshakeResult::RetryWithServerTime(server_secs) => {
            match connect_once(http, host, server_secs * 1000).await? {
                HandshakeResult::Ok(ws, ptkn) => Ok((ws, ptkn)),
                HandshakeResult::RetryWithServerTime(_) => Err(IcloudError::Other(
                    "bridge WS rejected nonce twice".into(),
                )),
            }
        }
    }
}

enum HandshakeResult {
    Ok(WsStream, String),
    RetryWithServerTime(u64),
}

async fn connect_once(
    http: &IcloudHttp,
    host: &str,
    timestamp_ms: u64,
) -> Result<HandshakeResult> {
    let mut key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let signing_key = SigningKey::from_bytes((&key_bytes).into())
        .map_err(|e| IcloudError::Other(format!("P-256 keygen: {e}")))?;
    let pub_key = signing_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();

    let mut nonce = Vec::with_capacity(17);
    nonce.push(0x00);
    nonce.extend_from_slice(&timestamp_ms.to_be_bytes());
    let mut rand8 = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand8);
    nonce.extend_from_slice(&rand8);

    let sig: DerSignature = signing_key.sign(&nonce);
    let mut wrapped_sig = Vec::with_capacity(2 + sig.as_bytes().len());
    wrapped_sig.extend_from_slice(BRIDGE_SIGNATURE_PREFIX);
    wrapped_sig.extend_from_slice(sig.as_bytes());

    let conn_msg = encode_connection_message(&pub_key, &nonce, &wrapped_sig);
    let ws_url = format!("wss://{host}/v2/{}", hex::encode(&conn_msg));

    let mut req = ws_url
        .into_client_request()
        .map_err(|e| IcloudError::Other(format!("WS request build: {e}")))?;
    req.headers_mut().insert(
        "Origin",
        http::HeaderValue::from_str(&http.idmsa_endpoint)
            .map_err(|e| IcloudError::Other(e.to_string()))?,
    );
    req.headers_mut().insert(
        "User-Agent",
        http::HeaderValue::from_static(SAFARI_USER_AGENT),
    );

    let (mut ws, _) = tokio::time::timeout(BRIDGE_TIMEOUT, connect_async(req))
        .await
        .map_err(|_| IcloudError::Other("bridge WS connect timeout".into()))?
        .map_err(|e| IcloudError::Other(format!("bridge WS connect failed: {e}")))?;

    let deadline = tokio::time::Instant::now() + BRIDGE_TIMEOUT;
    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next())
            .await
            .map_err(|_| IcloudError::Other("bridge WS handshake timeout".into()))?
            .ok_or_else(|| IcloudError::Other("bridge WS closed during handshake".into()))?
            .map_err(|e| IcloudError::Other(format!("bridge WS read error: {e}")))?;

        let Message::Binary(data) = frame else {
            continue;
        };
        if let Some((ptkn_b64, status, server_ts)) = decode_connection_response(&data) {
            if status == 2
                && let Some(ts) = server_ts
            {
                let _ = ws.close(None).await;
                return Ok(HandshakeResult::RetryWithServerTime(ts));
            }
            if status != 0 {
                return Err(IcloudError::Other(format!(
                    "bridge ConnectionResponse status={status}"
                )));
            }
            let raw_token = B64
                .decode(ptkn_b64.trim())
                .map_err(|e| IcloudError::Other(format!("invalid ptkn base64: {e}")))?;
            return Ok(HandshakeResult::Ok(ws, hex::encode(raw_token)));
        }
    }
}

async fn wait_for_topic_push(ws: &mut WsStream, expected_topic: &str) -> Result<Value> {
    let expected_sha1_hex = hex::encode(Sha1::digest(expected_topic.as_bytes()));
    let deadline = tokio::time::Instant::now() + BRIDGE_TIMEOUT;

    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next())
            .await
            .map_err(|_| IcloudError::Other("timed out waiting for bridge push".into()))?
            .ok_or_else(|| IcloudError::Other("bridge WS closed while waiting for push".into()))?
            .map_err(|e| IcloudError::Other(format!("bridge WS read error: {e}")))?;

        match frame {
            Message::Binary(data) => {
                if let Some((topic, msg_id, payload)) = decode_push_message(&data) {
                    let ack = encode_ack_message(&topic, msg_id);
                    let _ = ws.send(Message::Binary(ack.into())).await;

                    let topic_matches = hex::encode(&topic).eq_ignore_ascii_case(&expected_sha1_hex)
                        || std::str::from_utf8(&topic).ok() == Some(expected_topic);
                    if !topic_matches {
                        continue;
                    }
                    if let Some(val) = parse_push_json(&payload) {
                        return Ok(val);
                    }
                }
            }
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Message::Close(_) => {
                return Err(IcloudError::Other("bridge WS closed by server".into()));
            }
            _ => {}
        }
    }
}

fn parse_push_json(payload: &[u8]) -> Option<Value> {
    if let Ok(v) = serde_json::from_slice::<Value>(payload)
        && v.is_object()
    {
        return Some(v);
    }
    let text = String::from_utf8_lossy(payload);
    let start = text.find('{')?;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (idx, ch) in text[start..].char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if in_str {
            match ch {
                '\\' => escape = true,
                '"' => in_str = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let slice = &text[start..=start + idx];
                    if let Ok(v) = serde_json::from_str::<Value>(slice)
                        && v.is_object()
                    {
                        return Some(v);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn write_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn write_tag_varint(buf: &mut Vec<u8>, field: u32, v: u64) {
    write_varint(buf, ((field as u64) << 3) | 0);
    write_varint(buf, v);
}

fn write_tag_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    write_varint(buf, ((field as u64) << 3) | 2);
    write_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn iter_pb_fields(data: &[u8]) -> Vec<(u32, u8, &[u8], u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(tag) = read_varint(data, &mut pos) else {
            break;
        };
        let field = (tag >> 3) as u32;
        let wire = (tag & 0x07) as u8;
        match wire {
            0 => {
                let Some(v) = read_varint(data, &mut pos) else {
                    break;
                };
                out.push((field, wire, &[][..], v));
            }
            2 => {
                let Some(len) = read_varint(data, &mut pos) else {
                    break;
                };
                let len = len as usize;
                if pos + len > data.len() {
                    break;
                }
                let slice = &data[pos..pos + len];
                pos += len;
                out.push((field, wire, slice, 0));
            }
            1 => {
                if pos + 8 > data.len() {
                    break;
                }
                pos += 8;
            }
            5 => {
                if pos + 4 > data.len() {
                    break;
                }
                pos += 4;
            }
            _ => break,
        }
    }
    out
}

fn encode_connection_message(pub_key: &[u8], nonce: &[u8], wrapped_sig: &[u8]) -> Vec<u8> {
    let mut exp = Vec::new();
    write_tag_varint(&mut exp, 1, NEW_CONNECTION_EXPIRATION_SECONDS);

    let mut inner = Vec::new();
    write_tag_bytes(&mut inner, 1, pub_key);
    write_tag_bytes(&mut inner, 2, nonce);
    write_tag_bytes(&mut inner, 3, wrapped_sig);
    write_tag_bytes(&mut inner, 5, &exp);

    let mut outer = Vec::new();
    write_tag_bytes(&mut outer, 1, &inner);
    outer
}

fn encode_web_filter_message(topic: &str) -> Vec<u8> {
    let mut inner = Vec::new();
    write_tag_bytes(&mut inner, 1, topic.as_bytes());
    let mut outer = Vec::new();
    write_tag_bytes(&mut outer, 3, &inner);
    outer
}

fn encode_ack_message(topic: &[u8], msg_id: u64) -> Vec<u8> {
    let mut inner = Vec::new();
    write_tag_bytes(&mut inner, 1, topic);
    write_tag_varint(&mut inner, 2, msg_id);
    let mut outer = Vec::new();
    write_tag_bytes(&mut outer, 2, &inner);
    outer
}

fn decode_connection_response(data: &[u8]) -> Option<(String, u64, Option<u64>)> {
    for (field, wire, bytes, _) in iter_pb_fields(data) {
        if field == 1 && wire == 2 {
            let mut ptkn = String::new();
            let mut status = 0u64;
            let mut server_ts = None;
            for (f, w, b, v) in iter_pb_fields(bytes) {
                match (f, w) {
                    (1, 2) => ptkn = String::from_utf8_lossy(b).to_string(),
                    (2, 0) => status = v,
                    (3, 0) => server_ts = Some(v),
                    _ => {}
                }
            }
            return Some((ptkn, status, server_ts));
        }
    }
    None
}

fn decode_push_message(data: &[u8]) -> Option<(Vec<u8>, u64, Vec<u8>)> {
    for (field, wire, bytes, _) in iter_pb_fields(data) {
        if field == 2 && wire == 2 {
            let mut topic = Vec::new();
            let mut msg_id = 0u64;
            let mut payload = Vec::new();
            for (f, w, b, v) in iter_pb_fields(bytes) {
                match (f, w) {
                    (1, 2) => topic = b.to_vec(),
                    (2, 0) => msg_id = v,
                    (4, 2) => payload = b.to_vec(),
                    _ => {}
                }
            }
            return Some((topic, msg_id, payload));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_boot_args_from_html() {
        let html = r#"
            <html><body>
            <script type="application/json" class="foo boot_args bar">
            {
                "direct": {
                    "authInitialRoute": "auth/bridge/step",
                    "hasTrustedDevices": true,
                    "twoSV": {
                        "sourceAppId": "142",
                        "bridgeInitiateData": {
                            "webSocketUrl": "https://websocket.push.apple.com/v2",
                            "apnsTopic": "com.apple.idms.bridge"
                        }
                    }
                }
            }
            </script>
            </body></html>
        "#;
        let ctx = parse_boot_args_html(html).unwrap();
        assert!(ctx.is_bridge_eligible());
        assert_eq!(ctx.websocket_host, "websocket.push.apple.com");
        assert_eq!(ctx.apns_topic, "com.apple.idms.bridge");
        assert_eq!(ctx.source_app_id.as_deref(), Some("142"));
    }

    #[test]
    fn roundtrips_ack_and_push_protobuf() {
        let mut inner = Vec::new();
        write_tag_bytes(&mut inner, 1, b"topic-bytes");
        write_tag_varint(&mut inner, 2, 42);
        write_tag_bytes(&mut inner, 4, br#"{"sessionUUID":"abc","nextStep":2}"#);
        let mut outer = Vec::new();
        write_tag_bytes(&mut outer, 2, &inner);

        let (topic, id, payload) = decode_push_message(&outer).unwrap();
        assert_eq!(topic, b"topic-bytes");
        assert_eq!(id, 42);
        let json = parse_push_json(&payload).unwrap();
        assert_eq!(json["sessionUUID"], "abc");
    }
}

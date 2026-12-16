//! Pure-Rust SPAKE2+ (P-256) prover for Apple's HSA2 trusted-device 2FA bridge.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::{Field, Group};
use p256::{EncodedPoint, ProjectivePoint, Scalar, U256};
use rand::RngCore;
use scrypt::{Params as ScryptParams, scrypt};
use sha2::{Digest, Sha256};

use crate::error::{IcloudError, Result};

const SPAKE2_M_HEX: &str = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
const SPAKE2_N_HEX: &str = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";

type HmacSha256 = Hmac<Sha256>;

pub struct TrustedDeviceBridgeProver {
    m_point: ProjectivePoint,
    n_point: ProjectivePoint,
    w0_raw_min: Vec<u8>,
    w0: Scalar,
    w1: Scalar,
    x_scalar: Scalar,
    share_p: Vec<u8>,
    confirm_server: Option<Vec<u8>>,
    verifier_key: Option<[u8; 32]>,
}

impl TrustedDeviceBridgeProver {
    pub fn new(code: &str, salt: &[u8]) -> Result<Self> {
        let mut x_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut x_bytes);
        Self::with_ephemeral(code, salt, &x_bytes)
    }

    pub fn with_ephemeral(code: &str, salt: &[u8], x_bytes: &[u8; 32]) -> Result<Self> {
        let m_point = decode_point(&hex::decode(SPAKE2_M_HEX).map_err(err_msg)?)?;
        let n_point = decode_point(&hex::decode(SPAKE2_N_HEX).map_err(err_msg)?)?;

        let params = ScryptParams::new(14, 8, 1, 64)
            .map_err(|e| IcloudError::Other(format!("scrypt params: {e}")))?;
        let mut derived = [0u8; 64];
        scrypt(code.as_bytes(), salt, &params, &mut derived)
            .map_err(|e| IcloudError::Other(format!("scrypt failed: {e}")))?;

        let w0_raw_min = minimal_be(&derived[0..32]);
        let w0 = scalar_from_be_mod_n(&derived[0..32]);
        let w1 = scalar_from_be_mod_n(&derived[32..64]);

        let mut x_scalar = scalar_from_be_mod_n(x_bytes);
        if bool::from(x_scalar.is_zero()) {
            x_scalar = Scalar::ONE;
        }

        let x_point = (ProjectivePoint::GENERATOR * x_scalar) + (m_point * w0);
        let share_p = encode_uncompressed(&x_point);

        Ok(Self {
            m_point,
            n_point,
            w0_raw_min,
            w0,
            w1,
            x_scalar,
            share_p,
            confirm_server: None,
            verifier_key: None,
        })
    }

    pub fn message1(&self) -> &[u8] {
        &self.share_p
    }

    pub fn process_message1(&mut self, share_v: &[u8]) -> Result<Vec<u8>> {
        let y_point = decode_point(share_v)?;
        let y_uncompressed = encode_uncompressed(&y_point);

        let t_point = y_point - (self.n_point * self.w0);
        let z_point = t_point * self.x_scalar;
        let v_point = t_point * self.w1;

        let m_bytes = encode_uncompressed(&self.m_point);
        let n_bytes = encode_uncompressed(&self.n_point);
        let z_bytes = encode_uncompressed(&z_point);
        let v_bytes = encode_uncompressed(&v_point);

        let mut transcript = Vec::with_capacity(512);
        for part in [
            b"SPAKE2Web".as_slice(),
            b"com.apple.security.webprover".as_slice(),
            b"com.apple.security.webverifier".as_slice(),
            m_bytes.as_slice(),
            n_bytes.as_slice(),
            self.share_p.as_slice(),
            y_uncompressed.as_slice(),
            z_bytes.as_slice(),
            v_bytes.as_slice(),
            self.w0_raw_min.as_slice(),
        ] {
            transcript.extend_from_slice(&(part.len() as u64).to_le_bytes());
            transcript.extend_from_slice(part);
        }

        let digest = Sha256::digest(&transcript);
        let zero_salt = [0u8; 32];

        let hk = Hkdf::<Sha256>::new(Some(&zero_salt), &digest);
        let mut confirm_keys = [0u8; 64];
        hk.expand(b"ConfirmationKeys", &mut confirm_keys)
            .map_err(|e| IcloudError::Other(format!("HKDF ConfirmationKeys: {e}")))?;
        let confirm_client = &confirm_keys[0..32];
        let confirm_server = confirm_keys[32..64].to_vec();

        let mut shared_key = [0u8; 32];
        hk.expand(b"SharedKey", &mut shared_key)
            .map_err(|e| IcloudError::Other(format!("HKDF SharedKey: {e}")))?;

        let hk_shared = Hkdf::<Sha256>::new(Some(&zero_salt), &shared_key);
        let mut verifier_key = [0u8; 32];
        hk_shared
            .expand(b"webVerifier", &mut verifier_key)
            .map_err(|e| IcloudError::Other(format!("HKDF webVerifier: {e}")))?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(confirm_client)
            .map_err(|e| IcloudError::Other(format!("HMAC init: {e}")))?;
        mac.update(share_v);
        let client_confirm = mac.finalize().into_bytes().to_vec();

        self.confirm_server = Some(confirm_server);
        self.verifier_key = Some(verifier_key);
        Ok(client_confirm)
    }

    pub fn verify_server_confirm(&self, server_confirm: &[u8]) -> Result<bool> {
        let key = self
            .confirm_server
            .as_deref()
            .ok_or_else(|| IcloudError::Other("process_message1 not called".into()))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
            .map_err(|e| IcloudError::Other(format!("HMAC init: {e}")))?;
        mac.update(&self.share_p);
        Ok(mac.verify_slice(server_confirm).is_ok())
    }

    pub fn decrypt_code(&self, raw: &[u8]) -> Result<String> {
        let key = self
            .verifier_key
            .ok_or_else(|| IcloudError::Other("verifier_key not derived".into()))?;
        if raw.len() < 1 + 12 + 16 {
            return Err(IcloudError::Other("encryptedCode payload too short".into()));
        }
        let version = raw[0];
        if version != 0x00 {
            return Err(IcloudError::Other(format!(
                "unsupported encryptedCode version 0x{version:02x}"
            )));
        }
        let nonce = Nonce::from_slice(&raw[1..13]);
        let tag = Tag::from_slice(&raw[13..29]);
        let mut buf = raw[29..].to_vec();

        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|e| IcloudError::Other(format!("AES-256-GCM init: {e}")))?;
        cipher
            .decrypt_in_place_detached(nonce, &[version], &mut buf, tag)
            .map_err(|_| IcloudError::Other("AES-256-GCM decrypt failed for encryptedCode".into()))?;

        String::from_utf8(buf)
            .map_err(|e| IcloudError::Other(format!("decrypted code is not UTF-8: {e}")))
    }
}

fn scalar_from_be_mod_n(bytes: &[u8]) -> Scalar {
    let mut arr = [0u8; 32];
    let len = bytes.len().min(32);
    arr[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
    let uint = U256::from_be_slice(&arr);
    <Scalar as Reduce<U256>>::reduce(uint)
}

fn minimal_be(bytes: &[u8]) -> Vec<u8> {
    let first_nz = bytes.iter().position(|&b| b != 0);
    match first_nz {
        Some(idx) => bytes[idx..].to_vec(),
        None => vec![0u8],
    }
}

fn decode_point(bytes: &[u8]) -> Result<ProjectivePoint> {
    let ep = EncodedPoint::from_bytes(bytes)
        .map_err(|e| IcloudError::Other(format!("invalid SEC1 P-256 point: {e}")))?;
    let opt = ProjectivePoint::from_encoded_point(&ep);
    let pt = Option::<ProjectivePoint>::from(opt)
        .ok_or_else(|| IcloudError::Other("P-256 point not on curve".into()))?;
    if bool::from(pt.is_identity()) {
        return Err(IcloudError::Other("P-256 point is identity".into()));
    }
    Ok(pt)
}

fn encode_uncompressed(point: &ProjectivePoint) -> Vec<u8> {
    point.to_affine().to_encoded_point(false).as_bytes().to_vec()
}

fn err_msg(e: impl std::fmt::Display) -> IcloudError {
    IcloudError::Other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prover_generates_valid_65_byte_uncompressed_point() {
        let salt = [0x12u8; 16];
        let x = [0x34u8; 32];
        let prover = TrustedDeviceBridgeProver::with_ephemeral("123456", &salt, &x).unwrap();
        assert_eq!(prover.message1().len(), 65);
        assert_eq!(prover.message1()[0], 0x04);
        assert!(decode_point(prover.message1()).is_ok());
    }
}

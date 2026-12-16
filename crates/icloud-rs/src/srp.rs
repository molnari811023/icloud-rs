//! Pure-Rust Apple SRP-6a implementation (RFC 5054 2048-bit, SHA-256, `no_username_in_x`,
//! `s2k` and `s2k_fo` PBKDF2 password derivation).

use hmac::Hmac;
use num_bigint::BigUint;
use pbkdf2::pbkdf2;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::{IcloudError, Result};

/// RFC 5054 Appendix A 2048-bit prime modulus N (big-endian hex).
const RFC5054_N_2048_HEX: &str = "\
AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050\
A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50\
E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B8\
55F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773B\
CA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748\
544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6\
AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6\
94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

const RFC5054_G_2048: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrpProtocol {
    S2k,
    S2kFo,
}

impl SrpProtocol {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "s2k" => Ok(Self::S2k),
            "s2k_fo" => Ok(Self::S2kFo),
            other => Err(IcloudError::Srp(format!(
                "unsupported SRP password protocol '{other}'"
            ))),
        }
    }
}

/// Derive Apple's SRP password bytes via SHA-256 + PBKDF2-HMAC-SHA256.
pub fn derive_srp_password(
    password: &str,
    salt: &[u8],
    iterations: u32,
    key_len: usize,
    protocol: SrpProtocol,
) -> Result<Vec<u8>> {
    let pw_hash = Sha256::digest(password.as_bytes());
    let pw_input: Vec<u8> = match protocol {
        SrpProtocol::S2k => pw_hash.to_vec(),
        SrpProtocol::S2kFo => hex::encode(pw_hash).into_bytes(),
    };
    let mut out = vec![0u8; key_len];
    pbkdf2::<Hmac<Sha256>>(&pw_input, salt, iterations, &mut out)
        .map_err(|e| IcloudError::Srp(format!("PBKDF2 derivation failed: {e}")))?;
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct SrpProof {
    pub m1: Vec<u8>,
    pub m2: Vec<u8>,
    pub session_key: Vec<u8>,
}

pub struct SrpClient {
    username: String,
    n: BigUint,
    n_len: usize,
    g: BigUint,
    k: BigUint,
    a_priv: BigUint,
    a_pub: BigUint,
}

impl SrpClient {
    pub fn new(username: &str) -> Result<Self> {
        let mut a_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut a_bytes);
        Self::with_private_key(username, &a_bytes)
    }

    pub fn with_private_key(username: &str, a_bytes: &[u8]) -> Result<Self> {
        let n_bytes = hex::decode(RFC5054_N_2048_HEX)
            .map_err(|e| IcloudError::Srp(format!("invalid N constant: {e}")))?;
        let n_len = n_bytes.len();
        let n = BigUint::from_bytes_be(&n_bytes);
        let g = BigUint::from(RFC5054_G_2048);

        let mut k_hasher = Sha256::new();
        k_hasher.update(&n_bytes);
        k_hasher.update(pad_be(&g, n_len));
        let k = BigUint::from_bytes_be(&k_hasher.finalize());

        let a_priv = BigUint::from_bytes_be(a_bytes);
        let a_pub = g.modpow(&a_priv, &n);

        Ok(Self {
            username: username.to_string(),
            n,
            n_len,
            g,
            k,
            a_priv,
            a_pub,
        })
    }

    pub fn public_a_bytes(&self) -> Vec<u8> {
        self.a_pub.to_bytes_be()
    }

    pub fn process_challenge(
        &self,
        salt: &[u8],
        b_pub_bytes: &[u8],
        derived_password: &[u8],
    ) -> Result<SrpProof> {
        let b_pub = BigUint::from_bytes_be(b_pub_bytes);
        if (&b_pub % &self.n) == BigUint::from(0u8) {
            return Err(IcloudError::Srp("server B mod N == 0".into()));
        }

        let mut u_hasher = Sha256::new();
        u_hasher.update(pad_be(&self.a_pub, self.n_len));
        u_hasher.update(pad_be(&b_pub, self.n_len));
        let u = BigUint::from_bytes_be(&u_hasher.finalize());
        if u == BigUint::from(0u8) {
            return Err(IcloudError::Srp("scrambling parameter u == 0".into()));
        }

        let mut inner = Sha256::new();
        inner.update(b":");
        inner.update(derived_password);
        let inner_digest = inner.finalize();

        let mut x_hasher = Sha256::new();
        x_hasher.update(salt);
        x_hasher.update(inner_digest);
        let x = BigUint::from_bytes_be(&x_hasher.finalize());

        let v = self.g.modpow(&x, &self.n);
        let kv = (&self.k * &v) % &self.n;
        let b_mod = &b_pub % &self.n;
        let base = if b_mod >= kv {
            &b_mod - &kv
        } else {
            &self.n + &b_mod - &kv
        };
        let exp = &self.a_priv + (&u * &x);
        let s = base.modpow(&exp, &self.n);

        let session_key = Sha256::digest(s.to_bytes_be()).to_vec();

        let h_n = Sha256::digest(self.n.to_bytes_be());
        let h_g = Sha256::digest(pad_be(&self.g, self.n_len));
        let mut hn_xor_g = [0u8; 32];
        for i in 0..32 {
            hn_xor_g[i] = h_n[i] ^ h_g[i];
        }

        let h_user = Sha256::digest(self.username.as_bytes());
        let a_be = self.a_pub.to_bytes_be();
        let b_be = b_pub.to_bytes_be();

        let mut m1_hasher = Sha256::new();
        m1_hasher.update(hn_xor_g);
        m1_hasher.update(h_user);
        m1_hasher.update(salt);
        m1_hasher.update(&a_be);
        m1_hasher.update(&b_be);
        m1_hasher.update(&session_key);
        let m1 = m1_hasher.finalize().to_vec();

        let mut m2_hasher = Sha256::new();
        m2_hasher.update(&a_be);
        m2_hasher.update(&m1);
        m2_hasher.update(&session_key);
        let m2 = m2_hasher.finalize().to_vec();

        Ok(SrpProof {
            m1,
            m2,
            session_key,
        })
    }
}

fn pad_be(n: &BigUint, width: usize) -> Vec<u8> {
    let raw = n.to_bytes_be();
    if raw.len() >= width {
        return raw;
    }
    let mut padded = vec![0u8; width - raw.len()];
    padded.extend_from_slice(&raw);
    padded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srp_s2k_and_s2k_fo_derivation() {
        let salt = b"0123456789abcdef";
        let k1 = derive_srp_password("secret", salt, 1000, 32, SrpProtocol::S2k).unwrap();
        let k2 = derive_srp_password("secret", salt, 1000, 32, SrpProtocol::S2kFo).unwrap();
        assert_eq!(k1.len(), 32);
        assert_eq!(k2.len(), 32);
        assert_ne!(k1, k2);
    }

    #[test]
    fn srp_proof_matches_python_pysrp_vector() {
        let a_priv = [0x42u8; 32];
        let b_pub = [0x11u8; 256];
        let salt = [0xAAu8; 16];
        let pw = derive_srp_password("hunter2", &salt, 1000, 32, SrpProtocol::S2k).unwrap();

        let client = SrpClient::with_private_key("user@example.com", &a_priv).unwrap();
        let proof = client.process_challenge(&salt, &b_pub, &pw).unwrap();

        assert_eq!(
            hex::encode(&proof.m1),
            "9aaf5f981b05c35b40c39919da340befbb8f182a307e7ccd6181f4e70e4ad86a"
        );
        assert_eq!(
            hex::encode(&proof.m2),
            "d265f852380996b1cfd3e60de8781bbde9ce7cbc3de73a321cbadf7da7199312"
        );
        assert_eq!(
            hex::encode(&proof.session_key),
            "17fd4df52f8c0eb621fac6fe887c6c8ba8eb23fa8303e01f2a4611c5698af603"
        );
    }
}

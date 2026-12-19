//! 与 Bark 客户端的 AESCryptoModel 对齐。密文以标准 Base64 编码，IV 是客户端直接使用的文本。
use aes_gcm::{
    AesGcm, KeyInit,
    aead::{Aead, consts::U12},
    aes::{
        Aes128, Aes192, Aes256,
        cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7},
    },
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Algorithm {
    Aes128,
    Aes192,
    Aes256,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Mode {
    Gcm,
    Cbc,
    Ecb,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encryption {
    pub algorithm: Algorithm,
    pub mode: Mode,
    #[serde(default)]
    pub encryption_key: String,
}

impl Drop for Encryption {
    fn drop(&mut self) {
        self.encryption_key.zeroize();
    }
}

const FAILURE: &str = "通知加密失败，已停止发送";

impl Encryption {
    pub(super) fn validate(&mut self, previous: Option<&Self>) -> Result<(), &'static str> {
        if self.encryption_key.is_empty()
            && let Some(old) = previous.filter(|e| e.algorithm == self.algorithm && e.mode == self.mode)
        {
            self.encryption_key.clone_from(&old.encryption_key);
        }
        let bytes = match self.algorithm {
            Algorithm::Aes128 => 16,
            Algorithm::Aes192 => 24,
            Algorithm::Aes256 => 32,
        };
        if self.encryption_key.len() != bytes || !self.encryption_key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("请按算法填写 16、24 或 32 位可见 ASCII 加密密钥，不能包含空格");
        }
        Ok(())
    }

    /// 每次发送（包括重试）都独立生成，禁止从表单或持久化设置复用 IV。
    pub(super) fn seal(&self, plaintext: &[u8]) -> Result<(String, Option<String>), &'static str> {
        let random_bytes = match self.mode {
            Mode::Gcm => 9,
            Mode::Cbc => 12,
            Mode::Ecb => 0,
        };
        let mut random = [0u8; 12];
        let iv = if random_bytes == 0 {
            None
        } else {
            getrandom::fill(&mut random[..random_bytes]).map_err(|_| FAILURE)?;
            Some(URL_SAFE_NO_PAD.encode(&random[..random_bytes]))
        };
        let data = self.encrypt(plaintext, iv.as_deref().unwrap_or_default().as_bytes())?;
        Ok((STANDARD.encode(data), iv))
    }

    fn encrypt(&self, plaintext: &[u8], iv: &[u8]) -> Result<Vec<u8>, &'static str> {
        let key = self.encryption_key.as_bytes();
        // 模式决定填充，GCM 使用 12 字节 nonce，认证标签紧随密文。ECB 仅供旧设备兼容。
        macro_rules! encrypt_with {
            ($aes:ty) => {
                match self.mode {
                    Mode::Gcm => {
                        let nonce: [u8; 12] = iv.try_into().map_err(|_| FAILURE)?;
                        AesGcm::<$aes, U12>::new_from_slice(key)
                            .map_err(|_| FAILURE)?
                            .encrypt(&nonce.into(), plaintext)
                            .map_err(|_| FAILURE)
                    }
                    Mode::Cbc => Ok(cbc::Encryptor::<$aes>::new_from_slices(key, iv)
                        .map_err(|_| FAILURE)?
                        .encrypt_padded_vec::<Pkcs7>(plaintext)),
                    Mode::Ecb => Ok(ecb::Encryptor::<$aes>::new_from_slice(key)
                        .map_err(|_| FAILURE)?
                        .encrypt_padded_vec::<Pkcs7>(plaintext)),
                }
            };
        }
        match self.algorithm {
            Algorithm::Aes128 => encrypt_with!(Aes128),
            Algorithm::Aes192 => encrypt_with!(Aes192),
            Algorithm::Aes256 => encrypt_with!(Aes256),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bark::Config;
    use serde_json::{Value, json};

    #[test]
    fn official_bark_cbc_vector() {
        let e = Encryption { algorithm: Algorithm::Aes128, mode: Mode::Cbc, encryption_key: "1234567890123456".into() };
        let msg = br#"{"body": "test", "sound": "birdsong"}"#;
        let data = e.encrypt(msg, b"1234567890123456").unwrap();
        assert_eq!(STANDARD.encode(data), "+aPt5cwN9GbTLLSFri60l3h1X00u/9j1FENfWiTxhNHVLGU+XoJ15JJG5W/d/yf0");
    }

    #[test]
    fn compare_node_crypto_vectors() {
        // 使用 Node.js createCipheriv 独立生成，GCM 的 getAuthTag() 追加在末尾。
        let msg = r#"{"body":"通知测试","group":"Ferrite"}"#;
        for (algorithm, len, expected) in [
            (
                Algorithm::Aes128,
                16,
                [
                    "8BuB3gJcvveq4OH1WYebiMKrDlnz2RTj0yIX8uavCRuTst0yacwW+rQyP9oJ+Odn35y9UUy+MFw7",
                    "T/fmUbwFek+fELwtJmVdTsgdy2pBUPrO+st1fWFj6T+682bv6kC//OwRZ7Up6RTe",
                    "GzVbIbah0h7I2fziOEWLozYTWu8pXdbLnPFmVf+43NCh/Uwx1dQiclpBgSXAd4Mg",
                ],
            ),
            (
                Algorithm::Aes192,
                24,
                [
                    "Eu9Mw5S+KzdC0396YIN/QtT/3WaZuG+Rfrpsq6cuXmQZgie74ykKgjK+0IyIbtqz8L/Q1kMCcJCB",
                    "Hg/3gEnt50zIO/dmo9ObMBVczm/hDSg3WUFxN/vlYjjMntTXSxyhJ6EdUvDClvlL",
                    "365tIf1ZQ4HuUGgTO+Ro+sX708lrfPGngl09u1RFKxJz2mPxBmbYpHnC8oL9U/gj",
                ],
            ),
            (
                Algorithm::Aes256,
                32,
                [
                    "9NmMvO7mlJJIHO5LTfazAPef00F+1L5kp2FD6T77RJxB9hdUUsmZe2VvF4dXA3SILC+iuR0J+QEv",
                    "mpGQ5OxlPumdftLmc7tYnkOvOQ+h939v2Q2jPp87AL2uVXxdlgamw3vDRqWA6z6q",
                    "6exugi/ZlOPc80wIRXGL6Wy76oBOhmW1drSrvDtmpN9IKxh8Zd6lfZUNPETV3hgX",
                ],
            ),
        ] {
            for ((mode, iv), out) in [(Mode::Gcm, "123456789012"), (Mode::Cbc, "1234567890123456"), (Mode::Ecb, "")]
                .into_iter()
                .zip(expected)
            {
                let e =
                    Encryption { algorithm, mode, encryption_key: "abcdefghijklmnopqrstuvwxyz123456"[..len].into() };
                assert_eq!(STANDARD.encode(e.encrypt(msg.as_bytes(), iv.as_bytes()).unwrap()), out);
                let (_, actual) = e.seal(msg.as_bytes()).unwrap();
                assert_eq!(actual.as_deref().map(str::len), (!iv.is_empty()).then_some(iv.len()));
            }
        }
    }

    const KEY: &str = "abcdefghijklmnop";
    fn sample() -> Config {
        let mut c: Config = serde_json::from_value(json!({"enabled":true,"devices":[
            {"name":"手机","server":"https://example.test","device_key":"fixture","events":["wan"],
              "encryption":{"algorithm":"AES128","mode":"GCM","encryption_key":KEY}},
            {"name":"平板","server":"https://example.test","device_key":"tablet","events":["wan"]}
        ]}))
        .unwrap();
        c.validate(&Config::default()).unwrap();
        c
    }
    #[test]
    fn bind_to_recipient_and_options() {
        let c = sample();
        let restored = Config::load(&c.to_toml().unwrap()).unwrap();
        let mut edited = restored.public();
        let public = serde_json::to_string(&edited).unwrap();
        assert!(!public.contains(KEY) && !public.contains("fixture") && public.contains("AES128"));
        edited.devices.reverse();
        edited.validate(&c).unwrap();
        assert_eq!(edited.devices[1].encryption.as_ref().unwrap().encryption_key, KEY);
        for i in 0..9 {
            let mut next = c.public();
            let d = &mut next.devices[0];
            let e = d.encryption.as_mut().unwrap();
            match i {
                0 => d.device_key = "replacement".into(),
                1 => e.mode = Mode::Cbc,
                2 => e.algorithm = Algorithm::Aes256,
                3 => e.encryption_key = "too-short".into(),
                4 => e.encryption_key = "加密加密加密".into(),
                5 => e.encryption_key = "123456789012345 ".into(),
                6 => {
                    d.device_key = KEY.into();
                    e.encryption_key = KEY.into()
                }
                7 => {
                    d.server = "https://other.test".into();
                    d.device_key = "fixture".into()
                }
                _ => {
                    d.name = "新的".into();
                    d.device_key = "fixture".into()
                }
            }
            assert!(next.validate(&c).is_err(), "{i}");
        }
        let mut bad = c.clone();
        bad.devices[0].encryption.as_mut().unwrap().encryption_key.clear();
        assert!(Config::load(&bad.to_toml().unwrap()).is_none());
        assert!(bad.devices[0].request("测试", "绝不明文发送", None).is_err());
        assert!(Config::load(&c.to_toml().unwrap().replace("GCM", "other")).is_none());
    }
    #[test]
    fn encrypt_only_opted_in_devices_and_fields() {
        let mut c = sample();
        let request = |d: &crate::bark::Device| {
            let (url, b) = d.request("地址更新", "第一行\n\"第二行\"", Some("198.51.100.1")).unwrap();
            assert_eq!(url, "https://example.test/push");
            serde_json::from_str::<Value>(&b).unwrap()
        };
        let plain = request(&c.devices[1]);
        assert!(plain["ciphertext"].is_null() && !plain["body"].is_null());
        let d = &mut c.devices[0];
        let x = request(d);
        let y = request(d);
        assert_ne!(x["iv"], y["iv"]);
        assert_ne!(x["ciphertext"], y["ciphertext"]);
        for enabled in [false, true] {
            d.show_addresses = enabled;
            let msg = request(d);
            assert_eq!(msg.as_object().unwrap().len(), 3);
            assert_eq!(msg["device_key"], "fixture");
            let iv: [u8; 12] = msg["iv"].as_str().unwrap().as_bytes().try_into().unwrap();
            let mut raw = STANDARD.decode(msg["ciphertext"].as_str().unwrap()).unwrap();
            let gcm = aes_gcm::Aes128Gcm::new_from_slice(KEY.as_bytes()).unwrap();
            let inner: Value = serde_json::from_slice(&gcm.decrypt(&iv.into(), raw.as_slice()).unwrap()).unwrap();
            assert_eq!(inner["title"], "Ferrite · 地址更新");
            assert_eq!(inner["group"], "Ferrite");
            assert!(inner.get("device_key").is_none());
            assert_eq!(inner["body"].as_str().unwrap().contains("198.51.100.1"), enabled);
            raw[0] ^= 1;
            assert!(gcm.decrypt(&iv.into(), raw.as_slice()).is_err());
        }
    }
}

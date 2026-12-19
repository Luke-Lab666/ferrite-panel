//! Bark 通知配置。设备密钥仅写入私有 TOML 和 HTTPS POST 请求体。
mod encryption;
pub use encryption::{Algorithm, Encryption, Mode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use url::Url;
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Wan,
    Ipv4,
    Ipv6,
    Ddns,
    Rollback,
    Login,
    Passkey,
    Agent,
    Tailscale,
    Resources,
    Quota,
    Certificate,
    Docker,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub devices: Vec<Device>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub device_key: String,
    pub events: BTreeSet<Event>,
    #[serde(default)]
    pub show_addresses: bool,
    // 未开启时保留原有序列化结果，避免升级后使旧队列的设备指纹失效。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<Encryption>,
}

impl Config {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(self)
    }

    pub fn load(text: &str) -> Option<Self> {
        let mut cfg: Self = toml::from_str(text).ok()?;
        cfg.validate(&Self::default()).ok()?;
        Some(cfg)
    }

    /// 只按名称和完整服务器地址同时匹配。切换服务器必须重新输入密钥。
    pub fn validate(&mut self, old: &Self) -> Result<(), &'static str> {
        if self.devices.len() > 8 || (self.enabled && self.devices.is_empty()) {
            return Err("最多添加 8 台设备，启用时至少需要一台");
        }
        let mut names = BTreeSet::new();
        let mut targets = BTreeSet::new();
        for d in &mut self.devices {
            d.name = d.name.trim().to_string();
            if d.name.is_empty()
                || d.name.chars().count() > 32
                || d.name.chars().any(char::is_control)
                || !names.insert(d.name.clone())
            {
                return Err("设备名称须为 1～32 个字符且不能重复");
            }
            let raw = d.server.trim();
            let url = Url::parse(raw).map_err(|_| "服务器地址无效")?;
            if raw.len() > 512
                || raw.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\')
                || url.scheme() != "https"
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
                || url.port() == Some(0)
            {
                return Err("请仅填写 HTTPS 服务器地址，可含端口，不能包含路径、密钥或参数");
            }
            d.server = url.origin().ascii_serialization();
            let previous = old.devices.iter().find(|o| o.name == d.name && o.server == d.server);
            if d.device_key.is_empty()
                && let Some(prev) = previous
            {
                d.device_key.clone_from(&prev.device_key);
            }
            if !(1..=256).contains(&d.device_key.len())
                || !d.device_key.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            {
                return Err("请填写有效的设备密钥，改名或更换服务器后需重新填写");
            }
            if let Some(encryption) = &mut d.encryption {
                let same_device = previous.filter(|o| o.device_key == d.device_key);
                encryption.validate(same_device.and_then(|o| o.encryption.as_ref()))?;
                if encryption.encryption_key == d.device_key {
                    return Err("推送加密密钥不能与设备 Key 相同");
                }
            }
            if !targets.insert((d.server.clone(), d.device_key.clone())) {
                return Err("同一服务器上的设备密钥不能重复");
            }
        }
        Ok(())
    }

    pub fn public(&self) -> Self {
        let mut copy = self.clone();
        for d in &mut copy.devices {
            d.device_key.zeroize();
            if let Some(encryption) = &mut d.encryption {
                encryption.encryption_key.zeroize();
            }
        }
        copy
    }
}

impl Device {
    /// 只接收程序生成的摘要；详细地址单独传入，按设备决定是否附上。
    pub fn request(
        &self,
        title: &str,
        summary: &str,
        addresses: Option<&str>,
    ) -> Result<(String, String), &'static str> {
        let body = match addresses.filter(|_| self.show_addresses) {
            Some(detail) => format!("{summary}\n{detail}"),
            None => summary.to_owned(),
        };
        let mut data = serde_json::json!({
            "title": format!("Ferrite · {title}"), "body": body, "group": "Ferrite"
        });
        if let Some(encryption) = &self.encryption {
            let (ciphertext, iv) = encryption.seal(data.to_string().as_bytes())?;
            data = serde_json::json!({"ciphertext":ciphertext});
            if let Some(iv) = iv {
                data["iv"] = iv.into();
            }
        }
        data["device_key"] = self.device_key.clone().into();
        Ok((format!("{}/push", self.server), data.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Config {
        serde_json::from_value(serde_json::json!({"enabled":true,"devices":[{
            "name":"手机","server":"https://api.day.app","device_key":"fake-test-key","events":["wan","ipv6"]
        }]}))
        .unwrap()
    }

    #[test]
    fn private_round_trip_and_redaction() {
        let cfg: Config = toml::from_str(&toml::to_string(&sample()).unwrap()).unwrap();
        assert!(!serde_json::to_string(&cfg.public()).unwrap().contains("fake-test-key"));
        let (url, body) = cfg.devices[0].request("地址变化", "已更新", Some("198.51.100.2")).unwrap();
        assert_eq!(url, "https://api.day.app/push");
        assert!(!body.contains("198.51"));
        assert!(body.contains("fake-test-key"));
        assert!(!ferrite_proto::logs::redact(&body, &[]).contains("fake-test-key"));
        let mut d = cfg.devices[0].clone();
        d.show_addresses = true;
        assert!(d.request("地址变化", "已更新", Some("198.51.100.2")).unwrap().1.contains("198.51"));
    }

    #[test]
    fn key_is_bound_to_target() {
        let old = sample();
        let mut cfg = old.public();
        cfg.validate(&old).unwrap();
        assert_eq!(cfg.devices[0].device_key, "fake-test-key");
        let mut cfg = old.public();
        cfg.devices[0].server = "https://other.test:8443".into();
        assert!(cfg.validate(&old).is_err());
        cfg.devices[0].device_key = "replace".into();
        cfg.validate(&old).unwrap();
        cfg.devices.push(cfg.devices[0].clone());
        cfg.devices[1].name = "另一台".into();
        assert!(cfg.validate(&old).is_err());
    }

    #[test]
    fn reject_unsafe_servers() {
        for raw in [
            "http://host",
            "https://user@host",
            "https://host/key",
            "https://host?x",
            "https://host#x",
            "https://ho\nst",
        ] {
            let mut cfg = sample();
            cfg.devices[0].server = raw.into();
            assert!(cfg.validate(&Config::default()).is_err(), "{raw}");
        }
        assert!(Config::default().validate(&sample()).is_ok());
    }
}

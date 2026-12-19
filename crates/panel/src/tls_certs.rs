//! 证书：本地 CA 的生成、用它签网站证书、读出证书信息。纯计算，不碰文件。
//!
//! 本地 CA 加了名称约束（Name Constraints）：只能给面板域名（及其子域名）和私有网段的 IP 签证书。
//! 就算 CA 私钥泄露，也签不出能冒充别的网站的证书。

use std::net::IpAddr;

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, NameConstraints, SanType,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// 本地 CA 的有效期
pub const CA_DAYS: i64 = 3650;
/// 网站证书的有效期：苹果对“用户自己信任的 CA”签的证书要求不超过 825 天，这里取 397 天，到期前自动续签
pub const LEAF_DAYS: i64 = 397;
/// 剩多少天时续签
pub const RENEW_BEFORE_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pem {
    pub cert: String,
    pub key: String,
}

/// 私有网段：CA 只能给这些 IP 签证书
fn private_ranges() -> Vec<GeneralSubtree> {
    [("10.0.0.0", 8), ("172.16.0.0", 12), ("192.168.0.0", 16), ("100.64.0.0", 10), ("fc00::", 7)]
        .into_iter()
        .map(|(a, p)| GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(a.parse().expect("常量"), p)))
        .collect()
}

/// 这个 IP 能不能写进网站证书（必须落在 CA 名称约束允许的私有网段里，否则浏览器会拒绝整张证书）
pub fn ip_allowed(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10 || (o[0] == 172 && (16..32).contains(&o[1])) || (o[0] == 192 && o[1] == 168) || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn err(e: rcgen::Error) -> String {
    format!("生成证书失败：{e}")
}

/// 生成本地 CA（ECDSA P-256），只能给 `domain` 及其子域名、私有网段 IP 签证书
pub fn new_local_ca(domain: &str) -> Result<Pem, String> {
    let key = KeyPair::generate().map_err(err)?;
    let mut p = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Ferrite");
    dn.push(DnType::CommonName, format!("Ferrite 本地 CA（{domain}）"));
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let mut permitted = vec![GeneralSubtree::DnsName(domain.to_string())];
    permitted.extend(private_ranges());
    p.name_constraints = Some(NameConstraints { permitted_subtrees: permitted, excluded_subtrees: vec![] });
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(CA_DAYS);
    p.serial_number = Some(random_serial());
    let cert = p.self_signed(&key).map_err(err)?;
    Ok(Pem { cert: cert.pem(), key: key.serialize_pem() })
}

fn random_serial() -> rcgen::SerialNumber {
    let mut b = crate::auth::random_bytes::<16>();
    b[0] &= 0x7f; // 序列号必须是正数
    rcgen::SerialNumber::from_slice(&b)
}

/// 用本地 CA 签网站证书：域名 + 路由器在局域网里的 IP（用 IP 访问也不弹警告）
pub fn issue_leaf(ca: &Pem, domain: &str, ips: &[IpAddr]) -> Result<Pem, String> {
    let ca_key = KeyPair::from_pem(&ca.key).map_err(err)?;
    let issuer = Issuer::from_ca_cert_pem(&ca.cert, ca_key).map_err(err)?;
    let key = KeyPair::generate().map_err(err)?;
    let mut p = CertificateParams::new(vec![domain.to_string()]).map_err(err)?;
    p.subject_alt_names.extend(ips.iter().map(|ip| SanType::IpAddress(*ip)));
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, domain);
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.use_authority_key_identifier_extension = true;
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::hours(1);
    p.not_after = now + Duration::days(LEAF_DAYS);
    p.serial_number = Some(random_serial());
    let cert = p.signed_by(&key, &issuer).map_err(err)?;
    Ok(Pem { cert: cert.pem(), key: key.serialize_pem() })
}

/// 证书里看得到的信息（给状态页和续签判断用）
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    /// Unix 秒
    pub not_before: i64,
    pub not_after: i64,
    /// 证书里的域名和 IP
    pub names: Vec<String>,
    /// 整张证书的 SHA-256 指纹（大写十六进制，冒号分隔；装 CA 时可以对照）
    pub sha256: String,
    pub is_ca: bool,
}

impl CertInfo {
    pub fn days_left(&self, now_secs: i64) -> i64 {
        (self.not_after - now_secs).div_euclid(86_400)
    }

    pub fn needs_renewal(&self, now_secs: i64) -> bool {
        self.days_left(now_secs) < RENEW_BEFORE_DAYS
    }
}

/// 读 PEM 里的第一张证书
pub fn cert_info(pem: &str) -> Result<CertInfo, String> {
    cert_info_der(&first_der(pem)?)
}

/// 复用现有 X.509 解析，处理代理实际提供的叶证书。
pub(crate) fn cert_info_der(der: &[u8]) -> Result<CertInfo, String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).map_err(|e| format!("证书解析失败：{e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push((*d).to_string()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*b) {
                        names.push(IpAddr::from(a).to_string());
                    } else if let Ok(a) = <[u8; 16]>::try_from(*b) {
                        names.push(IpAddr::from(a).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let fp = Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    Ok(CertInfo {
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        not_before: c.validity().not_before.timestamp(),
        not_after: c.validity().not_after.timestamp(),
        names,
        sha256: fp,
        is_ca: c.is_ca(),
    })
}

/// PEM 里第一段 CERTIFICATE 的 DER
pub fn first_der(pem: &str) -> Result<Vec<u8>, String> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(|e| format!("不是 PEM 证书：{e}"))?;
    if p.label != "CERTIFICATE" {
        return Err("不是 PEM 证书".into());
    }
    Ok(p.contents)
}

/// 网站证书的私钥和证书是不是一对（防止文件被换掉一半）
pub fn key_matches(cert_pem: &str, key_pem: &str) -> bool {
    let (Ok(der), Ok(key)) = (first_der(cert_pem), KeyPair::from_pem(key_pem)) else { return false };
    x509_parser::parse_x509_certificate(&der).is_ok_and(|(_, c)| c.public_key().subject_public_key.data.as_ref() == rcgen::PublicKeyData::der_bytes(&key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips() -> Vec<IpAddr> {
        vec!["192.168.50.1".parse().unwrap(), "fd12:3456:789a:1::1".parse().unwrap()]
    }

    #[test]
    fn local_ca_signs_a_leaf_for_the_domain_and_lan_ips() {
        let ca = new_local_ca("ferrite.lan").unwrap();
        let ci = cert_info(&ca.cert).unwrap();
        assert!(ci.is_ca && ci.subject.contains("Ferrite"), "{ci:?}");
        assert!(ci.days_left(OffsetDateTime::now_utc().unix_timestamp()) > 3600);
        let leaf = issue_leaf(&ca, "ferrite.lan", &ips()).unwrap();
        let li = cert_info(&leaf.cert).unwrap();
        assert!(!li.is_ca);
        assert_eq!(li.names, vec!["ferrite.lan", "192.168.50.1", "fd12:3456:789a:1::1"]);
        assert_eq!(li.issuer, ci.subject);
        let now = OffsetDateTime::now_utc().unix_timestamp();
        assert!((LEAF_DAYS - 2..=LEAF_DAYS).contains(&li.days_left(now)), "{}", li.days_left(now));
        assert!(!li.needs_renewal(now));
        assert!(li.needs_renewal(li.not_after - 10 * 86_400));
        assert!(key_matches(&leaf.cert, &leaf.key));
        assert!(!key_matches(&leaf.cert, &ca.key));
        assert!(leaf.key.contains("PRIVATE KEY") && !leaf.cert.contains("PRIVATE KEY"));
    }

    /// 用 rustls 的证书校验器（和浏览器同样的规则）验证：信任这个 CA 后网站证书有效；
    /// CA 的名称约束让它签出的别的域名证书无效
    #[test]
    fn leaf_verifies_and_name_constraints_hold() {
        use rustls::{
            RootCertStore,
            client::{WebPkiServerVerifier, danger::ServerCertVerifier},
            pki_types::{CertificateDer, ServerName, UnixTime},
        };
        let ca = new_local_ca("ferrite.lan").unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(first_der(&ca.cert).unwrap())).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let v = WebPkiServerVerifier::builder_with_provider(std::sync::Arc::new(roots), provider).build().unwrap();
        let check = |leaf: &Pem, name: &str| {
            let der = CertificateDer::from(first_der(&leaf.cert).unwrap());
            v.verify_server_cert(&der, &[], &ServerName::try_from(name.to_string()).unwrap(), &[], UnixTime::now()).is_ok()
        };
        let leaf = issue_leaf(&ca, "ferrite.lan", &ips()).unwrap();
        assert!(check(&leaf, "ferrite.lan"));
        assert!(check(&leaf, "192.168.50.1"));
        assert!(!check(&leaf, "example.com"), "证书里没有的名字");
        // 就算拿 CA 私钥签别的域名，名称约束也让它无效
        let evil = issue_leaf(&ca, "www.example.com", &[]).unwrap();
        assert!(!check(&evil, "www.example.com"), "CA 只能给 ferrite.lan 签证书");
        let evil_ip = issue_leaf(&ca, "ferrite.lan", &["8.8.8.8".parse().unwrap()]).unwrap();
        assert!(!check(&evil_ip, "8.8.8.8"), "CA 只能给私有网段签证书");
        // 别的 CA 签的不认
        let other = new_local_ca("ferrite.lan").unwrap();
        assert!(!check(&issue_leaf(&other, "ferrite.lan", &[]).unwrap(), "ferrite.lan"));
    }

    #[test]
    fn rejects_garbage() {
        assert!(cert_info("not a pem").is_err());
        assert!(cert_info("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").is_err());
    }
}

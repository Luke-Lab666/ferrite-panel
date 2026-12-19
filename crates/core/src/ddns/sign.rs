//! 服务商接口签名：阿里云 RPC（HMAC-SHA1）、腾讯云 API 3.0（TC3-HMAC-SHA256）。
//! 只做计算，不发请求；测试用两家官方文档里的示例数据对照。

use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// RFC 3986 百分号编码：只保留 `A-Z a-z 0-9 - _ . ~`，其余按 UTF-8 字节编码（大写十六进制）。
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac256(key: &[u8], msg: &str) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC 接受任意长度的密钥");
    m.update(msg.as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// 阿里云 RPC 签名用的规范化查询串：参数按名字排序，名和值分别编码，`=` 连、`&` 拼。
pub fn aliyun_canonical_query(params: &[(String, String)]) -> String {
    let mut p: Vec<&(String, String)> = params.iter().collect();
    p.sort_by(|a, b| a.0.cmp(&b.0));
    p.iter().map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v))).collect::<Vec<_>>().join("&")
}

/// 阿里云 RPC 签名：`Base64(HMAC-SHA1(secret + "&", "GET&%2F&" + 编码(规范化查询串)))`。
pub fn aliyun_signature(method: &str, params: &[(String, String)], secret: &str) -> String {
    let to_sign = format!("{method}&{}&{}", percent_encode("/"), percent_encode(&aliyun_canonical_query(params)));
    let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(format!("{secret}&").as_bytes()).expect("HMAC 接受任意长度的密钥");
    m.update(to_sign.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(m.finalize().into_bytes())
}

/// 腾讯云 TC3-HMAC-SHA256 的 Authorization 头（POST JSON，签名头 content-type;host）。
/// `timestamp` 为秒；日期按 UTC 取。
pub fn tc3_authorization(secret_id: &str, secret_key: &str, service: &str, host: &str, timestamp: i64, payload: &str) -> String {
    let date = utc_date(timestamp);
    let canonical = format!(
        "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\n\ncontent-type;host\n{}",
        sha256_hex(payload.as_bytes())
    );
    let scope = format!("{date}/{service}/tc3_request");
    let to_sign = format!("TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));
    let k_date = hmac256(format!("TC3{secret_key}").as_bytes(), &date);
    let k_service = hmac256(&k_date, service);
    let k_signing = hmac256(&k_service, "tc3_request");
    let signature = hex(&hmac256(&k_signing, &to_sign));
    format!("TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders=content-type;host, Signature={signature}")
}

/// Unix 秒 → UTC 日期 `YYYY-MM-DD`
pub fn utc_date(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86_400));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Unix 秒 → ISO 8601 UTC `YYYY-MM-DDThh:mm:ssZ`（阿里云的 Timestamp 参数）
pub fn utc_iso8601(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86_400));
    let s = ts.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// 天数 → 公历年月日（Howard Hinnant 的算法）
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(k: &str, v: &str) -> (String, String) {
        (k.into(), v.into())
    }

    /// 阿里云官方文档“签名机制”里的示例：testid / testsecret → OLeaidS1JvxuMvnyHOwuJ+uX5qY=
    #[test]
    fn aliyun_matches_official_example() {
        let params = vec![
            p("Timestamp", "2016-02-23T12:46:24Z"),
            p("Format", "XML"),
            p("AccessKeyId", "testid"),
            p("Action", "DescribeRegions"),
            p("SignatureMethod", "HMAC-SHA1"),
            p("SignatureNonce", "3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf"),
            p("Version", "2014-05-26"),
            p("SignatureVersion", "1.0"),
        ];
        assert_eq!(aliyun_signature("GET", &params, "testsecret"), "OLeaidS1JvxuMvnyHOwuJ+uX5qY=");
    }

    /// 腾讯云官方文档“签名方法 v3”的中间结果：规范请求的哈希、待签字符串（密钥在文档里打了码，只能对到这一步）
    #[test]
    fn tc3_matches_official_intermediate_values() {
        let payload = r#"{"Limit": 1, "Filters": [{"Values": ["unnamed"], "Name": "instance-name"}]}"#;
        assert_eq!(sha256_hex(payload.as_bytes()), "99d58dfbc6745f6747f36bfca17dee5e6881dc0428a0a36f96199342bc5b4907");
        let canonical = format!(
            "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:cvm.tencentcloudapi.com\n\ncontent-type;host\n{}",
            sha256_hex(payload.as_bytes())
        );
        assert_eq!(sha256_hex(canonical.as_bytes()), "2815843035062fffda5fd6f2a44ea8a34818b0dc46f024b8b3786976a3adda7a");
        assert_eq!(utc_date(1551113065), "2019-02-25");
        let a = tc3_authorization("AKIDEXAMPLE", "k", "cvm", "cvm.tencentcloudapi.com", 1551113065, payload);
        assert!(a.starts_with("TC3-HMAC-SHA256 Credential=AKIDEXAMPLE/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host, Signature="));
        assert_eq!(a.rsplit('=').next().unwrap().len(), 64);
    }

    /// HMAC-SHA256 本身用 RFC 4231 测试向量 2 对照
    #[test]
    fn hmac_sha256_rfc4231() {
        assert_eq!(
            hex(&hmac256(b"Jefe", "what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn encoding_and_dates() {
        assert_eq!(percent_encode("a b*~/中"), "a%20b%2A~%2F%E4%B8%AD");
        assert_eq!(utc_iso8601(1_456_231_584), "2016-02-23T12:46:24Z");
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
    }
}

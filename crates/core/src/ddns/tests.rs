use super::provider::*;
use super::*;
use crate::wan::IssueLevel;

fn entry(name: &str, provider: Provider) -> Entry {
    Entry {
        name: name.into(),
        enabled: true,
        zone: "example.com".into(),
        host: "home".into(),
        ipv4: true,
        ipv6: false,
        v4_source: AddrSource::Wan,
        v6_source: AddrSource::External,
        device: String::new(),
        provider,
    }
}

fn cfg(entries: Vec<Entry>) -> DdnsConfig {
    DdnsConfig { entries, ..Default::default() }
}

fn errors(c: &DdnsConfig) -> Vec<String> {
    validate(c).into_iter().filter(|i| i.level == IssueLevel::Error).map(|i| i.message).collect()
}

fn custom(url: &str) -> Provider {
    Provider::Custom(CustomProvider {
        url: url.into(),
        method: HttpMethod::Get,
        body: String::new(),
        success_keyword: String::new(),
        secret: "s3cr3t".into(),
        allow_http: false,
    })
}

#[test]
fn valid_config_roundtrips_through_toml() {
    let c = cfg(vec![
        entry("cf", Provider::Cloudflare { token: "tok_123".into() }),
        Entry { host: "@".into(), ..entry("ali", Provider::Aliyun { key_id: "LTAIabc".into(), secret: "sec".into() }) },
        Entry { host: "*.lab".into(), ipv6: true, ..entry("tc", Provider::Dnspod { key_id: "AKIDx".into(), secret: "k".into() }) },
        Entry { zone: String::new(), host: "myhome".into(), ..entry("duck", Provider::Duckdns { token: "uuid-1".into() }) },
        Entry { host: "nas".into(), ..entry("cu", custom("https://dyn.example.net/u?h={domain}&ip={ip}&k={secret}")) },
    ]);
    assert!(errors(&c).is_empty(), "{:?}", errors(&c));
    assert_eq!(DdnsConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
    assert_eq!(c.entries[1].fqdn(), "example.com");
    assert_eq!(c.entries[3].fqdn(), "myhome.duckdns.org");
    assert_eq!(c.secrets().len(), 5);
}

#[test]
fn rejects_bad_input() {
    let bad = |e: Entry| !errors(&cfg(vec![e])).is_empty();
    let cf = || entry("cf", Provider::Cloudflare { token: "tok".into() });
    assert!(bad(Entry { zone: "example.com\nport=1".into(), ..cf() }));
    assert!(bad(Entry { zone: "Example.COM".into(), ..cf() }));
    assert!(bad(Entry { zone: "com".into(), ..cf() }));
    assert!(bad(Entry { host: "a b".into(), ..cf() }));
    assert!(bad(Entry { host: "-x".into(), ..cf() }));
    assert!(bad(Entry { ipv4: false, ..cf() }));
    assert!(bad(Entry { name: "".into(), ..cf() }));
    assert!(bad(entry("cf", Provider::Cloudflare { token: "has space".into() })));
    assert!(bad(entry("ali", Provider::Aliyun { key_id: "id;rm".into(), secret: "s".into() })));
    assert!(bad(entry("cu", custom("ftp://x/{ip}"))));
    assert!(bad(entry("cu", custom("http://x/{ip}"))));
    assert!(bad(entry("cu", custom("https://x/{ip}/{password}"))));
    assert!(bad(entry("cu", custom("https://x/{ip}\r\nHost: evil"))));
    // 两条更新同一个域名
    assert!(!errors(&cfg(vec![cf(), Entry { name: "cf2".into(), ..cf() }])).is_empty());
    // 名称重复
    assert!(!errors(&cfg(vec![cf(), Entry { host: "x".into(), ..cf() }])).is_empty());
    let mut c = cfg(vec![]);
    c.interval_min = 0;
    c.v4_query = vec!["http://plain.example".into()];
    assert_eq!(errors(&c).len(), 2);
}

#[test]
fn json_body_braces_are_literal_but_unknown_placeholders_rejected() {
    let post = |body: &str| {
        let mut p = custom("https://dyn.example.net/nic");
        if let Provider::Custom(c) = &mut p {
            c.method = HttpMethod::Post;
            c.body = body.into();
        }
        entry("cu", p)
    };
    let json = r#"{"host":"{domain}","ip":"{ip}","key":"{secret}","opts":{"ttl":60}}"#;
    assert!(errors(&cfg(vec![post(json)])).is_empty(), "{:?}", errors(&cfg(vec![post(json)])));
    let Provider::Custom(c) = &post(json).provider else { unreachable!() };
    let v = TemplateVars { ip: "198.19.0.1".into(), domain: "home.example.com".into(), secret: "k".into(), ..Default::default() };
    assert_eq!(fill_template(&c.body, &v, Escape::Raw), r#"{"host":"home.example.com","ip":"198.19.0.1","key":"k","opts":{"ttl":60}}"#);
    // 笔误的占位符仍然拒绝
    assert!(!errors(&cfg(vec![post(r#"{"ip":"{ip4}"}"#)])).is_empty());
    assert!(!errors(&cfg(vec![entry("cu", custom("https://x/u?ip={IP}"))])).is_empty());
}

#[test]
fn http_needs_opt_in_and_warns() {
    let mut p = CustomProvider {
        url: "http://dyn.example.net/?ip={ip}".into(),
        method: HttpMethod::Get,
        body: String::new(),
        success_keyword: String::new(),
        secret: String::new(),
        allow_http: true,
    };
    let issues = validate(&cfg(vec![entry("cu", Provider::Custom(p.clone()))]));
    assert!(issues.iter().all(|i| i.level == IssueLevel::Warning) && issues.iter().any(|i| i.message.contains("明文")), "{issues:?}");
    p.allow_http = false;
    assert!(!errors(&cfg(vec![entry("cu", Provider::Custom(p))])).is_empty());
}

#[test]
fn secrets_kept_when_left_blank_and_hidden_on_output() {
    let old = Provider::Aliyun { key_id: "id".into(), secret: "old-secret".into() };
    let mut new = Provider::Aliyun { key_id: "id".into(), secret: String::new() };
    new.keep_secrets_from(&old);
    assert_eq!(new, Provider::Aliyun { key_id: "id".into(), secret: "old-secret".into() });
    // 换了密钥 ID：旧密钥不配给新 ID
    let mut changed_id = Provider::Aliyun { key_id: "id2".into(), secret: String::new() };
    changed_id.keep_secrets_from(&old);
    assert_eq!(changed_id, Provider::Aliyun { key_id: "id2".into(), secret: String::new() });
    // 换了服务商：不沿用
    let mut other = Provider::Cloudflare { token: String::new() };
    other.keep_secrets_from(&old);
    assert_eq!(other, Provider::Cloudflare { token: String::new() });
    assert_eq!(new.without_secrets(), Provider::Aliyun { key_id: "id".into(), secret: String::new() });
}

#[test]
fn custom_secret_not_carried_to_another_site() {
    let custom = |url: &str, secret: &str| {
        Provider::Custom(CustomProvider {
            url: url.into(),
            method: HttpMethod::Get,
            body: String::new(),
            success_keyword: String::new(),
            secret: secret.into(),
            allow_http: false,
        })
    };
    let old = custom("https://dyn.example.com/u?k={secret}", "s3cret");
    // 同一站点、只改路径和参数：沿用
    let mut same = custom("https://dyn.example.com/v2/u?ip={ip}&k={secret}", "");
    same.keep_secrets_from(&old);
    assert_eq!(same, custom("https://dyn.example.com/v2/u?ip={ip}&k={secret}", "s3cret"));
    // 换主机、换端口、换协议：都不沿用
    for url in ["https://evil.example.net/u?k={secret}", "https://dyn.example.com:8443/u?k={secret}", "http://dyn.example.com/u?k={secret}"] {
        let mut p = custom(url, "");
        p.keep_secrets_from(&old);
        assert_eq!(p, custom(url, ""), "{url}");
    }
}

// ───────────── 请求构造与解析 ─────────────

fn ep() -> Endpoints {
    Endpoints::default()
}

#[test]
fn cloudflare_flow() {
    let r = cf_record_req(&ep(), "TOK", "z1", Family::V6, "*.home.example.com");
    assert_eq!(r.url, "https://api.cloudflare.com/client/v4/zones/z1/dns_records?type=AAAA&name=%2A.home.example.com");
    assert!(r.headers.contains(&("Authorization".into(), "Bearer TOK".into())));
    assert_eq!(cf_parse_zone(200, r#"{"success":true,"result":[{"id":"z1"}]}"#, "example.com").unwrap(), "z1");
    assert_eq!(cf_parse_zone(200, r#"{"success":true,"result":[]}"#, "example.com").unwrap_err().kind, ErrKind::NotFound);
    let rec = cf_parse_record(200, r#"{"success":true,"result":[{"id":"r9","content":"1.2.3.4"}]}"#, "x").unwrap().unwrap();
    assert_eq!((rec.id.as_str(), rec.value.as_str()), ("r9", "1.2.3.4"));
    assert_eq!(cf_parse_record(200, r#"{"success":true,"result":[]}"#, "x").unwrap(), None);
    let two = r#"{"success":true,"result":[{"id":"a","content":"1.1.1.1"},{"id":"b","content":"2.2.2.2"}]}"#;
    assert!(cf_parse_record(200, two, "x").unwrap_err().message.contains("2 条"));
    let e = cf_parse_update(403, r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#).unwrap_err();
    assert_eq!(e.kind, ErrKind::Auth);
    assert_eq!(cf_parse_update(500, "<html>oops</html>").unwrap_err().kind, ErrKind::Other);
    let u = cf_update_req(&ep(), "TOK", "z1", "r9", "5.6.7.8");
    assert_eq!((u.method, u.body.as_deref()), ("PATCH", Some(r#"{"content":"5.6.7.8"}"#)));
}

#[test]
fn aliyun_flow() {
    let r = ali_query_req(&ep(), "LTAIid", "sec", "example.com", "@", Family::V4, 1_456_231_584, "n1");
    assert!(r.url.starts_with("https://alidns.aliyuncs.com/?Action=DescribeSubDomainRecords&"), "{}", r.url);
    assert!(r.url.contains("SubDomain=%40.example.com") && r.url.contains("Timestamp=2016-02-23T12%3A46%3A24Z"), "{}", r.url);
    assert!(r.url.contains("&Signature=") && !r.url.contains("sec&"), "{}", r.url);
    // 签名与查询串里其他参数一致：用同样的参数再算一次
    let body = r#"{"TotalCount":1,"DomainRecords":{"Record":[{"RecordId":"88","RR":"@","Type":"A","Value":"1.2.3.4","Line":"default"}]}}"#;
    let rec = ali_parse_records(200, body, "example.com").unwrap().unwrap();
    assert_eq!((rec.id.as_str(), rec.value.as_str()), ("88", "1.2.3.4"));
    assert_eq!(ali_parse_records(200, r#"{"TotalCount":0,"DomainRecords":{"Record":[]}}"#, "x").unwrap(), None);
    let lines = r#"{"DomainRecords":{"Record":[{"RecordId":"1","Value":"1.1.1.1","Line":"telecom"},{"RecordId":"2","Value":"2.2.2.2","Line":"default"}]}}"#;
    assert_eq!(ali_parse_records(200, lines, "x").unwrap().unwrap().id, "2");
    let e = ali_parse_update(404, r#"{"Code":"InvalidAccessKeyId.NotFound","Message":"Specified access key is not found."}"#).unwrap_err();
    assert_eq!(e.kind, ErrKind::Auth);
    assert_eq!(ali_parse_update(400, r#"{"Code":"Throttling.User","Message":"x"}"#).unwrap_err().kind, ErrKind::RateLimited);
    assert!(ali_parse_update(400, r#"{"Code":"DomainRecordDuplicate","Message":"x"}"#).is_ok());
    // 线路和 TTL 原样带回，不会被阿里云改成 default / 600
    let tel = r#"{"DomainRecords":{"Record":[{"RecordId":"88","Value":"240e::9","Line":"telecom","TTL":60}]}}"#;
    let rec = ali_parse_records(200, tel, "x").unwrap().unwrap();
    assert_eq!((rec.ttl, rec.line.as_ref().map(|l| l.0.as_str())), (Some(60), Some("telecom")));
    let u = ali_update_req(&ep(), "id", "sec", "home", Family::V6, &rec, "240e::1", 0, "n2");
    assert!(u.url.contains("Action=UpdateDomainRecord") && u.url.contains("Value=240e%3A%3A1") && u.url.contains("Type=AAAA"));
    assert!(u.url.contains("RecordId=88") && u.url.contains("Line=telecom") && u.url.contains("TTL=60"));
}

#[test]
fn dnspod_flow() {
    let r = tc_query_req(&ep(), "AKIDx", "key", "example.com", "home", Family::V4, 1_700_000_000);
    assert_eq!(r.method, "POST");
    let h = |k: &str| r.headers.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone()).unwrap();
    assert_eq!(h("X-TC-Action"), "DescribeRecordList");
    // Host 头由 HTTP 客户端按网址生成；签名用的主机名要和它一致（非默认端口带端口）
    assert!(r.headers.iter().all(|(k, _)| k != "Host"));
    let body = r.body.clone().unwrap();
    assert_eq!(h("Authorization"), super::sign::tc3_authorization("AKIDx", "key", "dnspod", "dnspod.tencentcloudapi.com", 1_700_000_000, &body));
    let lab = Endpoints { dnspod: "https://198.51.100.80:8443/tc".into(), ..ep() };
    let r2 = tc_query_req(&lab, "AKIDx", "key", "example.com", "home", Family::V4, 1_700_000_000);
    assert_eq!(r2.url, "https://198.51.100.80:8443/tc/");
    let auth2 = r2.headers.iter().find(|(a, _)| a == "Authorization").unwrap().1.clone();
    assert_eq!(auth2, super::sign::tc3_authorization("AKIDx", "key", "dnspod", "198.51.100.80:8443", 1_700_000_000, r2.body.as_deref().unwrap()));
    assert!(h("Authorization").starts_with("TC3-HMAC-SHA256 Credential=AKIDx/2023-11-14/dnspod/tc3_request"));
    assert!(!h("Authorization").contains("key"));
    let ok = r#"{"Response":{"RecordList":[{"RecordId":123,"Value":"1.2.3.4","Line":"默认","LineId":"0","Type":"A","TTL":120,"Status":"DISABLE"}],"RequestId":"r"}}"#;
    let rec = tc_parse_records(200, ok, "x").unwrap().unwrap();
    assert_eq!((rec.id.as_str(), rec.value.as_str()), ("123", "1.2.3.4"));
    let none = r#"{"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord","Message":"记录列表为空。"},"RequestId":"r"}}"#;
    assert_eq!(tc_parse_records(200, none, "x").unwrap(), None);
    let auth = r#"{"Response":{"Error":{"Code":"AuthFailure.SignatureFailure","Message":"签名错误"},"RequestId":"r"}}"#;
    assert_eq!(tc_parse_update(200, auth).unwrap_err().kind, ErrKind::Auth);
    // 本机时间不准不算密钥错：按普通失败重试，不会停下
    let expire = r#"{"Response":{"Error":{"Code":"AuthFailure.SignatureExpire","Message":"签名过期"},"RequestId":"r"}}"#;
    assert_eq!(tc_parse_update(200, expire).unwrap_err().kind, ErrKind::Other);
    let u = tc_update_req(&ep(), "AKIDx", "key", "example.com", "home", Family::V4, &rec, "5.6.7.8", 1_700_000_000);
    let body: serde_json::Value = serde_json::from_str(u.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["RecordId"], 123);
    assert_eq!(body["RecordLine"], "默认");
    assert_eq!(body["Value"], "5.6.7.8");
    // TTL 和状态原样带回（不然会被改成 600、重新启用）
    assert_eq!((body["TTL"].as_u64(), body["Status"].as_str()), (Some(120), Some("DISABLE")));
}

#[test]
fn duckdns_and_custom() {
    let r = duck_req(&ep(), "myhome", "tok-1", Some("1.2.3.4"), Some("240e::1"));
    assert_eq!(r.url, "https://www.duckdns.org/update?domains=myhome&token=tok-1&verbose=true&ip=1.2.3.4&ipv6=240e%3A%3A1");
    assert!(duck_parse(200, "OK\n1.2.3.4\n240e::1\nUPDATED").is_ok());
    assert_eq!(duck_parse(200, "KO").unwrap_err().kind, ErrKind::Auth);

    let c = CustomProvider {
        url: "https://dyn.example.net/nic/update?hostname={domain}&myip={ip}&k={secret}".into(),
        method: HttpMethod::Post,
        body: r#"{"ip":"{ip}","v6":"{ipv6}"}"#.into(),
        success_keyword: "good".into(),
        secret: "a&b=c".into(),
        allow_http: false,
    };
    let v = TemplateVars { ip: "1.2.3.4".into(), ipv4: "1.2.3.4".into(), ipv6: "240e::1".into(), domain: "h.example.com".into(), secret: c.secret.clone() };
    let r = custom_req(&c, &v);
    assert_eq!(r.url, "https://dyn.example.net/nic/update?hostname=h.example.com&myip=1.2.3.4&k=a%26b%3Dc");
    assert_eq!(r.body.as_deref(), Some(r#"{"ip":"1.2.3.4","v6":"240e::1"}"#));
    assert!(r.headers.contains(&("Content-Type".into(), "application/json".into())));
    assert!(custom_parse(200, "good 1.2.3.4", "good").is_ok());
    assert!(custom_parse(200, "badauth", "good").is_err());
    assert_eq!(custom_parse(401, "", "").unwrap_err().kind, ErrKind::Auth);
    assert_eq!(url_host_only(&r.url), "dyn.example.net");
}

#[test]
fn secrets_include_url_and_json_encoded_forms() {
    let mut p = custom("https://dyn.example.net/u?k={secret}");
    if let Provider::Custom(c) = &mut p {
        c.secret = "ab+c/d=\"x".into();
    }
    let c = cfg(vec![entry("cu", p.clone())]);
    let s = c.secrets();
    assert!(s.contains(&"ab+c/d=\"x".to_string()) && s.contains(&"ab%2Bc%2Fd%3D%22x".to_string()) && s.contains(&"ab+c/d=\\\"x".to_string()));
    // 服务商报错页回显了编码后的请求网址：也能打码
    let Provider::Custom(cp) = &p else { unreachable!() };
    let req = custom_req(cp, &TemplateVars { secret: cp.secret.clone(), ..TemplateVars::sample() });
    let e = custom_parse(404, &format!("Not Found: {}", req.url), "").unwrap_err();
    let shown = ferrite_proto::logs::redact(&e.message, &s);
    assert!(!shown.contains("ab%2Bc") && shown.contains("******"), "{shown}");
    // 长正文被截断时，截在末尾的半截密钥也会打码
    let long = format!("{}{}", "x".repeat(190), "ab%2Bc%2Fd%3D%22x");
    let e = custom_parse(500, &long, "").unwrap_err();
    let shown = ferrite_proto::logs::redact(&e.message, &s);
    assert!(!shown.contains("ab%2Bc"), "{shown}");
}

#[test]
fn custom_without_domain_keyed_by_url() {
    let a = Entry { zone: String::new(), host: String::new(), ..entry("a", custom("https://dyn.example.net/u?h=a&k={secret}")) };
    let b = Entry { zone: String::new(), host: String::new(), ..entry("b", custom("https://dyn.example.net/u?h=b&k={secret}")) };
    assert_ne!(a.target_key(), b.target_key());
    assert!(!a.target_key().contains("dyn.example.net"));
    // 两条不同地址、都没填域名的自定义 URL 可以同时启用
    let c = cfg(vec![a.clone(), b]);
    assert!(errors(&c).iter().all(|m| !m.contains("同一个域名")), "{:?}", errors(&c));
    // 同一个地址还是算重复
    let c = cfg(vec![a.clone(), Entry { name: "a2".into(), ..a }]);
    assert!(errors(&c).iter().any(|m| m.contains("同一个域名")));
}

#[test]
fn provider_messages_strip_control_characters() {
    let e = custom_parse(200, "TOKEN\n\u{1b}[31mFAKE LOG LINE\u{1b}[0m\r\nok", "NEVER").unwrap_err();
    assert!(!e.message.chars().any(char::is_control), "{:?}", e.message);
    assert!(e.message.contains("FAKE LOG LINE"));
}

#[test]
fn only_public_destinations() {
    use std::net::IpAddr;
    for bad in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
        assert!(!addr::is_public_destination(bad.parse::<IpAddr>().unwrap()), "{bad}");
    }
    for good in ["1.1.1.1", "2606:4700::1111", "::ffff:1.1.1.1"] {
        assert!(addr::is_public_destination(good.parse::<IpAddr>().unwrap()), "{good}");
    }
}

#[test]
fn literal_secrets_in_custom_url_are_rejected_masked_and_redacted() {
    let with = |url: &str| match custom(url) {
        Provider::Custom(c) => c,
        _ => unreachable!(),
    };
    // 名字像密钥、值是字面量的参数和 user:pass@ 都算；占位符、普通参数不算
    let c = with("https://u:Pa55word@dyn.example.net/u?h={domain}&apiKey=AbC123&ip={ip}&k={secret}&sign=&mode=1#f");
    assert_eq!(c.embedded_secrets(), vec!["Pa55word".to_string(), "AbC123".to_string()]);
    let mut m = c.clone();
    m.mask_embedded();
    assert_eq!(m.url, "https://u:******@dyn.example.net/u?h={domain}&apiKey=******&ip={ip}&k={secret}&sign=&mode=1#f");
    assert!(m.embedded_secrets().is_empty(), "掩码本身不当作秘密");
    assert!(with("https://dyn.example.net/u?h={domain}&ip={ip}&k={secret}").embedded_secrets().is_empty());
    assert!(with("https://user@dyn.example.net/u?token={secret}&ip={ip}").embedded_secrets().is_empty());

    // 保存时拒绝，打码后的原样回传也拒绝
    for url in [c.url.as_str(), m.url.as_str(), "https://dyn.example.net/u?ip={ip}&TOKEN=abc"] {
        let e = errors(&cfg(vec![entry("cu", custom(url))]));
        assert!(e.iter().any(|m| m.contains("「密钥」栏")), "{url}: {e:?}");
    }
    // 已有的旧配置里的字面量密钥也进脱敏清单
    let old = cfg(vec![entry("cu", Provider::Custom(c))]);
    let s = old.secrets();
    assert!(s.contains(&"Pa55word".to_string()) && s.contains(&"AbC123".to_string()), "{s:?}");
}

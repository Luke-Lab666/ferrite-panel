//! agent 私有登记表保存完整容器 ID、镜像 ID 和卷标记。名称相同不代表允许接管。
use crate::{
    AgentConfig,
    docker_engine::{Engine, OFF, text},
    executor::{read_if_exists, write_or_remove},
    routing_ops,
    wan_ops::{fail, pass, skipped},
};
use ferrite_proto::{AgentRequest, AgentResponse, Check, docker::*};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, TcpListener},
    path::Path,
    time::Duration,
};
pub type Result<T> = std::result::Result<T, String>;
const FILE: &str = "agent-docker.json";
const BAD: &str = "应用登记记录异常，已停止操作";
const STALE: &str = "应用、主网或资源已变化，请刷新后重新预览";
const FOREIGN: &str = "对象由外部管理或身份不符，拒绝接管";
const OWNER: &str = "io.ferrite.service";
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    docker_change: Plan,
    previous: Option<Config>,
    networks_before: Vec<String>,
}
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub config: Config,
    pub previous: Option<Config>,
    pub ids: BTreeMap<String, String>,
    pub networks: BTreeMap<String, String>,
    pub volumes: BTreeMap<String, String>,
    pub images: BTreeMap<String, String>,
    epoch: u64,
}
fn full(n: &str) -> String {
    format!("ferrite-{n}")
}
fn hash(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}
impl Record {
    pub fn volume_matches(&self, n: &str, v: &Value) -> bool {
        self.volumes.get(n).is_some_and(|k| v["Labels"]["io.ferrite.volume"] == *k)
            && v["Name"] == n
            && v["Driver"] == "local"
            && v["Options"].as_object().is_none_or(|o| o.is_empty())
            && v["Mountpoint"] == format!("/var/lib/docker/volumes/{n}/_data")
    }
    async fn save(&mut self, cfg: &AgentConfig) -> Result<()> {
        self.epoch = self.epoch.wrapping_add(1);
        let data = serde_json::to_string(self).map_err(|_| BAD)?;
        write_or_remove(&cfg.state_dir.join(FILE), Some(&data), 0o600).await.map_err(|_| BAD.into())
    }
}
async fn record(cfg: &AgentConfig) -> Result<Record> {
    if cfg.fake.is_some() == (cfg.root == Path::new("/")) || (cfg.fake.is_none() && !cfg!(target_os = "linux")) {
        return Err(OFF.into());
    }
    let Some(s) = read_if_exists(&cfg.state_dir.join(FILE)).await.map_err(|_| BAD)? else {
        return Ok(Record::default());
    };
    let r: Record = serde_json::from_str(&s).map_err(|_| BAD)?;
    r.config.validate()?;
    if let Some(c) = &r.previous {
        c.validate()?
    }
    if r.ids.values().chain(r.networks.values()).chain(r.volumes.values()).chain(r.images.values()).any(|s| !id(s)) {
        return Err(BAD.into());
    }
    Ok(r)
}
pub async fn protects_lan(cfg: &AgentConfig) -> bool {
    record(cfg).await.map(|r| r.config.services.values().any(|a| a.port > 0)).unwrap_or(true)
}
async fn inventory(cfg: &AgentConfig, r: &Record) -> Result<(Status, Option<Engine>)> {
    let mut s = Status {
        config: r.config.clone(),
        previous: r.previous.clone(),
        epoch: r.epoch,
        simulated: cfg.fake.is_some(),
        ..Default::default()
    };
    if cfg.fake.is_some() {
        if !cfg.fake_flag("fake-docker") {
            return Ok((s, None));
        }
        s.version = Some("模拟 26".into());
        for (k, a) in &r.config.services {
            s.containers.push(Container {
                id: r.ids.get(k).cloned().unwrap_or_default(),
                name: full(k),
                image: a.image.clone(),
                state: if a.running { "running" } else { "exited" }.into(),
                managed: true,
                unhealthy: cfg.fake_flag("fake-docker-unhealthy"),
            })
        }
        for (tag, d) in &r.images {
            s.images.push(Image {
                tag: tag.clone(),
                digest: d.clone(),
                bytes: 10485760,
                owned: true,
                used: r
                    .config
                    .services
                    .values()
                    .chain(r.previous.iter().flat_map(|c| c.services.values()))
                    .any(|a| a.digest == *d),
            })
        }
        for n in r.networks.keys() {
            s.networks.push(Resource { name: n.clone(), managed: true })
        }
        for n in r.volumes.keys() {
            s.volumes.push(Resource { name: n.clone(), managed: true })
        }
        s.lan = Some(Ipv4Addr::new(192, 168, 50, 1));
        return Ok((s, None));
    }
    let e = match Engine::connect().await {
        Ok(e) => e,
        Err(m) if m == OFF => return Ok((s, None)),
        Err(m) => return Err(m),
    };
    e.inventory(r, &mut s).await?;
    s.lan =
        routing_ops::lan(cfg).await.ok().and_then(|v| v.split('/').next()?.parse().ok()).filter(Ipv4Addr::is_private);
    Ok((s, Some(e)))
}
async fn load(cfg: &AgentConfig) -> Result<(Record, Status, Option<Engine>)> {
    let r = record(cfg).await?;
    let (s, e) = inventory(cfg, &r).await?;
    if s.version.is_none() {
        return Err(OFF.into());
    }
    Ok((r, s, e))
}
pub async fn request(cfg: &AgentConfig, q: AgentRequest) -> Result<AgentResponse> {
    match q {
        AgentRequest::ReadDocker => {
            let (s, _) = inventory(cfg, &record(cfg).await?).await?;
            Ok(AgentResponse::Docker { state: Box::new(s) })
        }
        AgentRequest::DockerSample { container } if id(&container) => {
            // 只采样 Ferrite 登记的容器；外部容器的日志和用量不经面板展示
            let (_, s, e) = load(cfg).await?;
            if !s.containers.iter().any(|c| c.id == container && c.managed) {
                return Err(STALE.into());
            }
            let sample = match e {
                Some(e) => e.sample(&container).await?,
                None => Sample { logs: vec!["模拟 · stdout · ready".into()], ..Default::default() },
            };
            Ok(AgentResponse::DockerSample { sample: Box::new(sample) })
        }
        AgentRequest::DockerAction { task } if task.valid() => {
            Ok(AgentResponse::DockerResult { summary: action(cfg, task).await? })
        }
        _ => Err("无效的应用操作".into()),
    }
}
async fn action(cfg: &AgentConfig, task: Action) -> Result<String> {
    let (mut r, s, e) = load(cfg).await?;
    match task {
        Action::Pull { tag } => {
            let tag = tag.strip_prefix("library/").unwrap_or(&tag).to_owned();
            if r.images.len() >= 64 && !r.images.contains_key(&tag) {
                return Err("已达到 64 个受管标签上限".into());
            }
            if s.images.iter().any(|i| i.tag == tag && !i.owned)
                || s.containers.iter().any(|c| !c.managed && c.image == tag)
            {
                return Err(FOREIGN.into());
            }
            let digest = if let Some(e) = e {
                crate::docker_volume::space(0)?;
                e.pull(&tag).await?
            } else {
                hash(&tag)
            };
            r.images.insert(tag, digest);
        }
        Action::RemoveImage { tag, digest } => {
            if !s.images.iter().any(|i| i.owned && i.tag == tag && i.digest == digest && !i.used) {
                return Err("仅可移除本面板拉取且未被容器或回退版本使用的标签".into());
            }
            if let Some(e) = e {
                e.delete(&format!("/images/{tag}?force=false&noprune=true")).await?
            }
            r.images.remove(&tag);
        }
        Action::Restart { container } => {
            let key = r.ids.iter().find(|(_, cid)| **cid == container).map(|(k, _)| k).ok_or(FOREIGN)?;
            if !r.config.services.get(key).is_some_and(|a| a.running)
                || !s.containers.iter().any(|c| c.id == container && c.managed && c.state == "running")
            {
                return Err(FOREIGN.into());
            }
            if let Some(e) = e {
                observed(&e, &container, key).await?;
                e.post(&format!("/containers/{container}/restart?t=5"), Value::Null).await?;
                tokio::time::sleep(Duration::from_secs(1)).await;
                if observed(&e, &container, key).await?["State"]["Running"] != true {
                    return Err("容器重启后未运行，请查看日志".into());
                }
            }
        }
        Action::Terminal { container, command } => {
            if !s.containers.iter().any(|c| c.id == container && c.managed && c.state == "running") {
                return Err(FOREIGN.into());
            }
            return if let Some(e) = e {
                e.terminal(&container, &command).await
            } else {
                Ok("模拟诊断完成".into())
            };
        }
        Action::RemoveNetwork { name } => {
            let key = full(&name);
            if !s.networks.iter().any(|n| n.name == key && n.managed)
                || r.config.services.values().any(|a| a.network == name)
            {
                return Err(FOREIGN.into());
            }
            if let Some(e) = e {
                e.delete(&format!("/networks/{}", r.networks[&key])).await?
            }
            r.networks.remove(&key);
        }
        Action::CopyVolume { source, destination } => {
            let from = full(&source);
            let to = full(&destination);
            if !s.volumes.iter().any(|v| v.name == from && v.managed)
                || s.volumes.iter().any(|v| v.name == to)
                || r.volumes.contains_key(&to)
                || r.config.services.values().any(|a| a.volume == source && a.running)
            {
                return Err("请停用源卷对应的应用，并选择未使用的新卷名".into());
            }
            if let Some(e) = &e {
                crate::docker_volume::offline(e, &r, &from).await?
            }
            let marker = create_volume(e.as_ref(), &r, &to).await?;
            if let Some(e) = &e {
                crate::docker_volume::offline(e, &r, &from).await?;
                crate::docker_volume::copy(&from, &to).await?;
            }
            r.volumes.insert(to, marker);
        }
    }
    r.save(cfg).await?;
    Ok("操作完成".into())
}
async fn create_volume(e: Option<&Engine>, r: &Record, n: &str) -> Result<String> {
    if r.volumes.len() >= 32 {
        return Err("最多登记 32 个数据卷".into());
    }
    let marker = hash(&format!("{}:{}:{n}", r.epoch, crate::state::now_ms()));
    if let Some(e) = e {
        let v =
            e.post("/volumes/create", json!({"Name":n,"Driver":"local","Labels":{"io.ferrite.volume":marker}})).await?;
        if v["Labels"]["io.ferrite.volume"] != marker
            || v["Driver"] != "local"
            || v["Name"] != n
            || v["Mountpoint"] != format!("/var/lib/docker/volumes/{n}/_data")
        {
            return Err(FOREIGN.into());
        }
    }
    Ok(marker)
}
async fn ensure_resources(cfg: &AgentConfig, r: &mut Record, e: Option<&Engine>, a: &App) -> Result<()> {
    let n = full(&a.network);
    if a.network != "none" && !r.networks.contains_key(&n) {
        if r.networks.len() >= 16 {
            return Err("请先清理空闲的受管网络".into());
        }
        let net = if let Some(e) = e {
            let v = e
                .post(
                    "/networks/create",
                    json!({"Name":n,"Driver":"bridge","CheckDuplicate":true,"Labels":{"io.ferrite.network":n}}),
                )
                .await?;
            let net = text(&v["Id"]);
            if !id(net) {
                return Err(FOREIGN.into());
            }
            net.to_string()
        } else {
            hash(&n)
        };
        r.networks.insert(n, net);
        r.save(cfg).await?;
    }
    let v = full(&a.volume);
    if !a.volume.is_empty() && !r.volumes.contains_key(&v) {
        let marker = create_volume(e, r, &v).await?;
        r.volumes.insert(v, marker);
        r.save(cfg).await?;
    }
    Ok(())
}
fn check_owned(s: &Status, r: &Record, p: &Plan) -> Result<()> {
    if s.config != p.before || r.epoch != p.epoch || s.lan != p.lan {
        return Err(STALE.into());
    }
    // 分步提交登记记录时，每个中间配置都必须能独立读取，逆序退回同理。
    let mut intermediate = p.before.clone();
    for k in p.changes() {
        if let Some(after) = p.after.services.get(&k) {
            intermediate.services.insert(k.clone(), after.clone());
        } else {
            intermediate.services.remove(&k);
        }
        intermediate.validate().map_err(|_| "资源交接存在冲突，请先单独释放原服务资源")?;
        let old = p.before.services.get(&k);
        let existing = s.containers.iter().find(|c| c.name == full(&k));
        if old.is_some() != existing.is_some()
            || existing.is_some_and(|c| !c.managed)
            || r.ids.contains_key(&k) != old.is_some()
        {
            return Err(FOREIGN.into());
        }
        let Some(a) = p.after.services.get(&k) else { continue };
        if !s.images.iter().any(|i| {
            i.digest == a.digest
                && (i.tag == a.image
                    || r.previous
                        .as_ref()
                        .and_then(|c| c.services.get(&k))
                        .is_some_and(|b| b.digest == a.digest && b.image == a.image)
                    || old.is_some_and(|b| b.digest == a.digest && b.image == a.image))
        }) {
            return Err("请先拉取所需镜像，或刷新后重新选择本地版本".into());
        }
        for (key, objects, owned) in [(&a.volume, &s.volumes, &r.volumes), (&a.network, &s.networks, &r.networks)] {
            let n = full(key);
            if let Some(v) = objects.iter().find(|v| v.name == n) {
                if !v.managed {
                    return Err(FOREIGN.into());
                }
            } else if owned.contains_key(&n) {
                return Err(STALE.into());
            }
        }
        if a.running && a.port > 0 && !s.simulated && !old.is_some_and(|b| b.running && b.port == a.port) {
            TcpListener::bind((s.lan.ok_or(STALE)?, a.port)).map_err(|_| "主网端口已被占用")?;
        }
    }
    Ok(())
}
async fn check(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    p.validate()?;
    let (r, s, e) = load(cfg).await?;
    check_owned(&s, &r, p)?;
    if let Some(e) = e {
        for k in p.changes() {
            if let Some(a) = p.after.services.get(&k) {
                let v = e.get(&format!("/images/sha256:{}/json", a.digest)).await?;
                if v["Config"]["Volumes"].as_object().is_some_and(|m| m.keys().any(|key| key != &a.mount)) {
                    return Err("镜像声明了未绑定的匿名卷，请选择匹配的数据目录".into());
                }
                if !a.volume.is_empty() && r.volumes.contains_key(&full(&a.volume)) {
                    crate::docker_volume::exclusive(&e, &full(&a.volume), r.ids.get(&k)).await?;
                }
            }
        }
        if p.changes().iter().any(|k| p.after.services.get(k).is_some_and(|a| a.running)) {
            crate::docker_volume::space(0)?;
        }
        compose(p).await?;
    }
    Ok(())
}
// Compose 仅校验从白名单字段重建的项目。用户 YAML 从不交给宿主机 Compose 读取或插值。
async fn compose(p: &Plan) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    if p.after.services.is_empty() {
        return Ok(());
    }
    let mut doc = json!({"services":{},"networks":{},"volumes":{}});
    for (n, a) in &p.after.services {
        let mut service = json!({"image":a.image,"environment":a.environment,"mem_limit":format!("{}m",a.memory),"cpus":a.cpu as f64/100.0,"cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],"pids_limit":128,"restart":if a.restart{"unless-stopped"}else{"no"}});
        if a.hardened {
            service["read_only"] = json!(true);
            service["user"] = json!(HARDENED_USER);
            service["tmpfs"] = json!([format!("/tmp:{TMPFS_TMP}"), format!("/run:{TMPFS_RUN}")]);
        }
        if a.network == "none" {
            service["network_mode"] = json!("none")
        } else {
            service["networks"] = json!([a.network]);
            doc["networks"][&a.network] = json!({"driver":"bridge"});
        }
        if !a.volume.is_empty() {
            service["volumes"] = json!([format!("{}:{}", a.volume, a.mount)]);
            doc["volumes"][&a.volume] = json!({})
        }
        if a.port != 0 {
            service["ports"] = json!([format!("{}:{}:{}", p.lan.ok_or(STALE)?, a.port, a.target)])
        }
        doc["services"][n] = service;
    }
    let err = "请核对 Docker Compose v2 安装和项目配置";
    let mut cmd = tokio::process::Command::new("/usr/bin/docker");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/bin")
        .env("HOME", "/nonexistent")
        .current_dir("/")
        .args([
            "compose",
            "--env-file",
            "/dev/null",
            "-p",
            "ferrite",
            "-f",
            "-",
            "config",
            "--quiet",
            "--no-interpolate",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|_| err)?;
    let ok = tokio::time::timeout(Duration::from_secs(8), async {
        child.stdin.take().ok_or_else(|| std::io::Error::other(err))?.write_all(doc.to_string().as_bytes()).await?;
        child.wait().await
    })
    .await
    .map_err(|_| err)?
    .map_err(|_| err)?;
    if !ok.success() {
        return Err(err.into());
    }
    Ok(())
}
pub async fn preflight(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    match check(cfg, p).await {
        Err(m) => vec![fail("应用预检", m)],
        Ok(()) => {
            let mut v = vec![pass(
                "应用身份与资源",
                "已检查镜像、容器、网络、独占卷和端口。仅保留命名卷中的数据，回退不撤销卷内写入。",
            )];
            if cfg.fake.is_some() {
                v.push(skipped("模拟环境", "未调用 Docker 和 Compose"))
            } else if !p.after.services.is_empty() {
                v.push(pass("Compose", "受限项目已通过本机 Compose 校验"))
            }
            v
        }
    }
}
pub async fn capture(cfg: &AgentConfig, p: &Plan) -> std::io::Result<Snapshot> {
    let r = record(cfg).await.map_err(std::io::Error::other)?;
    Ok(Snapshot { docker_change: p.clone(), previous: r.previous, networks_before: r.networks.into_keys().collect() })
}
/// 加固运行的用户和内存盘参数
const HARDENED_USER: &str = "65534:65534";
const TMPFS_TMP: &str = "rw,nosuid,nodev,size=64m";
const TMPFS_RUN: &str = "rw,nosuid,nodev,size=16m";
fn spec(k: &str, a: &App, lan: Option<Ipv4Addr>) -> Result<Value> {
    let mut host = json!({"NetworkMode":if a.network=="none"{"none".to_string()}else{full(&a.network)},
        "Memory":a.memory as u64*1048576,"MemorySwap":a.memory as u64*1048576,"NanoCpus":a.cpu as u64*10000000,
        "PidsLimit":128,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges:true"],
        "LogConfig":{"Type":"json-file","Config":{"max-size":"5m","max-file":"2"}},
        "RestartPolicy":{"Name":if a.restart{"unless-stopped"}else{"no"}}});
    let mut v = json!({"Image":format!("sha256:{}",a.digest),"Labels":{(OWNER):k},"Env":a.environment.iter().map(|(k,v)|format!("{k}={v}")).collect::<Vec<_>>()});
    if a.port > 0 {
        let target = format!("{}/tcp", a.target);
        host["PortBindings"] = json!({(target.clone()):[{"HostIp":lan.ok_or(STALE)?,"HostPort":a.port.to_string()}]});
        v["ExposedPorts"] = json!({(target):{}});
    }
    if !a.volume.is_empty() {
        host["Mounts"] = json!([{"Type":"volume","Source":full(&a.volume),"Target":a.mount}])
    }
    if a.hardened {
        host["ReadonlyRootfs"] = json!(true);
        host["Tmpfs"] = json!({"/tmp": TMPFS_TMP, "/run": TMPFS_RUN});
        v["User"] = json!(HARDENED_USER);
    }
    v["HostConfig"] = host;
    Ok(v)
}
async fn observed(e: &Engine, cid: &str, k: &str) -> Result<Value> {
    let v = e.get(&format!("/containers/{cid}/json")).await?;
    if v["Id"] != cid
        || v["Name"] != format!("/{}", full(k))
        || v["Config"]["Labels"][OWNER] != k
        || v["HostConfig"]["Privileged"] != false
    {
        return Err(FOREIGN.into());
    }
    Ok(v)
}
async fn reconcile(cfg: &AgentConfig, p: &Plan, undo: bool, previous: Option<Config>) -> Result<()> {
    let (mut r, s, e) = load(cfg).await?;
    let e = e.as_ref();
    let goal = if undo { &p.before } else { &p.after };
    if !undo {
        check_owned(&s, &r, p)?
    }
    if goal.services.values().any(|a| a.port > 0) && s.lan != p.lan {
        return Err(STALE.into());
    }
    let mut keys = p.changes();
    if undo {
        keys.reverse();
    }
    for k in keys {
        let want = goal.services.get(&k);
        let old = r.config.services.get(&k).cloned();
        let existing = s.containers.iter().find(|c| c.name == full(&k));
        if existing.is_some_and(|c| !c.managed) {
            return Err(FOREIGN.into());
        }
        let keep = old.as_ref().zip(want).is_some_and(|(b, a)| {
            let mut c = b.clone();
            c.running = a.running;
            c == *a
        }) && existing.is_some();
        if !keep {
            if let (Some(e), Some(c)) = (e, existing) {
                let meta = observed(e, &c.id, &k).await?;
                if meta["State"]["Running"] == true {
                    e.post(&format!("/containers/{}/stop?t=5", c.id), Value::Null).await?;
                }
                e.delete(&format!("/containers/{}?force=false&v=false", c.id)).await?;
            }
            r.ids.remove(&k);
            r.config.services.remove(&k);
            r.save(cfg).await?;
        }
        let Some(a) = want else { continue };
        if !keep {
            ensure_resources(cfg, &mut r, e, a).await?;
            let cid = if let Some(e) = e {
                if !a.volume.is_empty() {
                    let n = full(&a.volume);
                    if !r.volume_matches(&n, &e.get(&format!("/volumes/{n}")).await?) {
                        return Err(FOREIGN.into());
                    }
                    crate::docker_volume::exclusive(e, &n, None).await?;
                }
                if a.network != "none" {
                    let n = full(&a.network);
                    let net = e.get(&format!("/networks/{n}")).await?;
                    if net["Id"] != r.networks[&n] || net["Labels"]["io.ferrite.network"] != n {
                        return Err(FOREIGN.into());
                    }
                }
                let v = e.post(&format!("/containers/create?name={}", full(&k)), spec(&k, a, s.lan)?).await?;
                let cid = text(&v["Id"]);
                if !id(cid) {
                    return Err(FOREIGN.into());
                }
                cid.to_owned()
            } else {
                hash(&format!("{k}-{}", r.epoch))
            };
            r.ids.insert(k.clone(), cid);
            r.config.services.insert(k.clone(), a.clone());
            r.save(cfg).await?;
        }
        if let Some(e) = e {
            let cid = r.ids.get(&k).ok_or(FOREIGN)?;
            let v = observed(e, cid, &k).await?;
            if v["State"]["Running"] != a.running {
                let op = if a.running { "start" } else { "stop?t=5" };
                e.post(&format!("/containers/{cid}/{op}"), Value::Null).await?;
            }
        }
        r.config.services.insert(k, a.clone());
        r.save(cfg).await?;
    }
    r.config = goal.clone();
    r.previous = previous;
    r.save(cfg).await
}
pub async fn activate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    check(cfg, p).await?;
    reconcile(cfg, p, false, Some(p.before.clone())).await
}
async fn healthy(cfg: &AgentConfig, p: &Plan, undo: bool) -> Result<()> {
    let expected = if undo { &p.before } else { &p.after };
    let (r, s, e) = load(cfg).await?;
    if r.config != *expected || (!undo && cfg.fake_flag("fake-docker-health-fail")) {
        return Err(STALE.into());
    }
    for k in p.changes() {
        let c = s.containers.iter().find(|c| c.name == full(&k));
        let Some(a) = expected.services.get(&k) else {
            if c.is_some() {
                return Err(STALE.into());
            }
            continue;
        };
        let c = c
            .filter(|c| {
                c.managed
                    && !c.unhealthy
                    && (if a.running { c.state == "running" } else { matches!(c.state.as_str(), "exited" | "created") })
            })
            .ok_or("应用状态异常")?;
        if let Some(e) = &e {
            let v = observed(e, &c.id, &k).await?;
            if a.running && a.port > 0 {
                let address = s.lan.filter(|ip| Some(*ip) == p.lan).ok_or(STALE)?;
                let binding = &v["NetworkSettings"]["Ports"][format!("{}/tcp", a.target)];
                if binding.as_array().is_none_or(|arr| arr.len() != 1)
                    || binding[0]["HostIp"] != address.to_string()
                    || text(&binding[0]["HostPort"]).parse::<u16>().ok() != Some(a.port)
                {
                    return Err("实际端口映射不符合预期".into());
                }
                tokio::time::timeout(Duration::from_millis(500), tokio::net::TcpStream::connect((address, a.port)))
                    .await
                    .map_err(|_| "应用端口无响应")?
                    .map_err(|_| "应用端口尚未就绪")?;
            }
            if v["Image"] != format!("sha256:{}", a.digest)
                || v["State"]["Running"] != a.running
                || (a.running && v["State"]["Health"]["Status"].as_str().is_some_and(|h| h != "healthy"))
            {
                return Err("镜像或健康检查不符合预期".into());
            }
        }
    }
    Ok(())
}
pub async fn health(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    for _ in 0..if cfg.fake.is_none() { 15 } else { 1 } {
        if cfg.fake.is_none() {
            tokio::time::sleep(Duration::from_secs(1)).await
        }
        if healthy(cfg, p, false).await.is_ok() {
            return vec![pass("应用状态", "已核对容器身份、镜像和运行状态")];
        }
    }
    vec![fail("应用状态", "启动或健康检查未通过")]
}
pub async fn rollback(cfg: &AgentConfig, s: &Snapshot) -> (bool, Vec<String>) {
    let p = &s.docker_change;
    let result = async {
        p.validate()?;
        reconcile(cfg, p, true, s.previous.clone()).await?;
        let (mut r, status, e) = load(cfg).await?;
        for key in p.changes() {
            let Some(a) = p.after.services.get(&key) else { continue };
            let n = full(&a.network);
            if a.network == "none" || s.networks_before.contains(&n) || !r.networks.contains_key(&n) {
                continue;
            }
            if !status.networks.iter().any(|v| v.name == n && v.managed) {
                return Err(FOREIGN.into());
            }
            if let Some(e) = &e {
                e.delete(&format!("/networks/{}", r.networks[&n])).await?;
            }
            r.networks.remove(&n);
            r.save(cfg).await?;
        }
        for _ in 0..if cfg.fake.is_some() { 1 } else { 12 } {
            if healthy(cfg, p, true).await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Err("退回后未通过健康检查".to_owned())
    }
    .await;
    match result {
        Ok(()) => (true, vec![]),
        Err(m) => (false, vec![m]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_config;
    fn app() -> App {
        App {
            image: "lab:1".into(),
            digest: "a".repeat(64),
            running: true,
            revision: 0,
            network: "demo".into(),
            port: 18080,
            target: 8080,
            volume: "data".into(),
            mount: "/data".into(),
            memory: 256,
            cpu: 25,
            restart: false,
            environment: BTreeMap::new(),
            hardened: false,
        }
    }
    #[test]
    fn restricted_engine_body() {
        let a = app();
        assert!(spec("demo", &a, None).is_err());
        let body = spec("demo", &a, Some(Ipv4Addr::new(192, 168, 50, 1))).unwrap();
        let h = &body["HostConfig"];
        assert_eq!(h["Mounts"][0]["Type"], "volume");
        assert_eq!(h["CapDrop"], json!(["ALL"]));
        assert_eq!(h["SecurityOpt"][0], "no-new-privileges:true");
        assert_eq!(h["PortBindings"]["8080/tcp"][0]["HostIp"], "192.168.50.1");
        assert_eq!(h["NanoCpus"], 250000000);
        assert_eq!(h["PidsLimit"], 128);
        assert!(h.get("Privileged").is_none() && h.get("Binds").is_none() && body.get("Cmd").is_none());
        // 默认沿用镜像用户；加固后只读根文件系统、nobody 运行
        assert!(h.get("ReadonlyRootfs").is_none() && body.get("User").is_none());
        let hard = spec("demo", &App { hardened: true, ..a }, Some(Ipv4Addr::new(192, 168, 50, 1))).unwrap();
        assert_eq!(hard["HostConfig"]["ReadonlyRootfs"], true);
        assert_eq!(hard["User"], HARDENED_USER);
        assert!(hard["HostConfig"]["Tmpfs"]["/tmp"].as_str().unwrap().contains("nosuid"));
    }
    #[tokio::test]
    async fn protects_ids_and_preserves_volume_on_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path());
        std::fs::write(tmp.path().join("fake-docker"), "").unwrap();
        action(&cfg, Action::Pull { tag: "lab:1".into() }).await.unwrap();
        let (r, s, _) = load(&cfg).await.unwrap();
        let mut a = app();
        a.digest = s.images[0].digest.clone();
        let p = Plan {
            before: r.config,
            after: Config { services: BTreeMap::from([("demo".into(), a)]) },
            lan: s.lan,
            epoch: r.epoch,
        };
        let snapshot = capture(&cfg, &p).await.unwrap();
        activate(&cfg, &p).await.unwrap();
        assert!(protects_lan(&cfg).await);
        assert!(action(&cfg, Action::Restart { container: "a".repeat(64) }).await.is_err());
        let (r, s, _) = load(&cfg).await.unwrap();
        action(&cfg, Action::Restart { container: s.containers[0].id.clone() }).await.unwrap();
        assert!(
            action(&cfg, Action::RemoveImage { tag: "lab:1".into(), digest: r.images["lab:1"].clone() }).await.is_err()
        );
        assert!(rollback(&cfg, &snapshot).await.0);
        let (_, s, _) = load(&cfg).await.unwrap();
        assert_eq!(s.volumes.len(), 1);
        assert!(s.networks.is_empty() && s.containers.is_empty());
        assert!(!protects_lan(&cfg).await);
    }
}

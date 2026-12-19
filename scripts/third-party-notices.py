#!/usr/bin/env python3
"""从已安装的锁定依赖离线生成第三方声明和原始 MPL 源码，不在路由器执行。"""
import argparse
import hashlib
import html
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# 这两个版本的发布包中未附许可文件，按清单的双许可选用 Apache-2.0。
APACHE_FALLBACK = {("asn1-rs-impl", "0.2.0"), ("kbkdf", "0.1.0-rc.1")}
NOTICES = re.compile(r"^(?:licen[sc]e|unlicense|notice|copying|copyright)(?:notice)?(?:[._-].*)?$", re.I)


def require(valid, message):
    if not valid:
        raise ValueError(message)


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, encoding="utf-8").strip()


def read(path):
    require(path.is_file() and not path.is_symlink(), f"缺少普通文件 {path.name}")
    text = path.read_text(encoding="utf-8").strip()
    require(text and "\0" not in text, f"声明文件为空或格式异常 {path.name}")
    return text


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rust_packages(target):
    # 同时限定 metadata 和 tree 的目标平台，避免离线打包时解析其他目标的缓存。
    meta = json.loads(run("cargo", "metadata", "--locked", "--offline", "--format-version", "1",
                          "--filter-platform", target))
    tree = run("cargo", "tree", "--locked", "--offline", "--target", target, "--prefix", "none",
               "--edges", "normal,build", "--format", "{p}", "-p", "ferrite-agent", "-p", "ferrite-panel")
    used = set(re.findall(r"^([A-Za-z0-9_-]+) v([^\s]+)", tree, re.M))
    require({"ferrite-agent", "ferrite-panel"} <= {n for n, _ in used}, "Cargo 依赖图缺少程序入口")
    pending = set(used)
    packages = []
    for pkg in meta["packages"]:
        key = pkg["name"], pkg["version"]
        if key not in used:
            continue
        require(key in pending, f"重复包名和版本 {key}")
        pending.remove(key)
        if pkg["id"] in meta["workspace_members"]:
            continue
        require(pkg["source"] == REGISTRY and pkg["license"], f"需要核对 Rust 依赖来源或许可 {key}")
        packages.append(pkg)
    require(not pending and packages, "Cargo 依赖图与元数据不一致")
    return sorted(packages, key=lambda p: (p["name"], p["version"]))


def web_packages(modules):
    locked = json.loads(read(ROOT / "web/package-lock.json"))["packages"]
    project = json.loads(read(ROOT / "web/package.json"))
    require(project["dependencies"] == locked[""]["dependencies"], "前端清单与锁文件不一致")
    # 应用依赖递归收集。另含 Svelte 浏览器运行时、CSS、Vite 生成的加载器及相关声明。
    pending = set(project["dependencies"]) | {"svelte", "clsx", "esm-env", "devalue", "tailwindcss", "vite"}
    items = {}
    while pending:
        name = min(pending)
        pending.remove(name)
        if name in items:
            continue
        require(re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", name) and ".." not in name, "前端包名异常")
        path = modules / name
        entry = locked["node_modules/" + name]
        manifest = json.loads(read(path / "package.json"))
        require(manifest["name"] == name and entry["version"] == manifest["version"]
                and entry["license"] == manifest["license"], f"前端依赖与锁文件不一致 {name}")
        items[name] = manifest
        if name not in {"svelte", "vite", "tailwindcss"}:
            for dep in manifest.get("dependencies", {}):
                require(f"node_modules/{name}/node_modules/{dep}" not in locked, f"请核对嵌套版本 {name} / {dep}")
                pending.add(dep)
    return [items[k] for k in sorted(items)]


def files(folder, recurse):
    candidates = folder.rglob("*") if recurse else folder.iterdir()
    return sorted(f for f in candidates if NOTICES.fullmatch(f.name) and f.is_file())


def locked_hashes():
    # macOS 自带 Python 3.9 没有 tomllib，仅提取 Cargo.lock 生成的简单字符串字段。
    hashes = {}
    for row in read(ROOT / "Cargo.lock").split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(name|version|source|checksum) = "([^"]+)"$', row, re.M))
        if fields.get("source") == REGISTRY:
            hashes[fields["name"], fields["version"]] = fields["checksum"]
    return hashes


def source_bytes(crate_dir, name, version, expected):
    archive = f"{name}-{version}.crate"
    # registry/src/<索引>/<包> 与 registry/cache/<索引>/<包>.crate。
    path = crate_dir.parents[2] / "cache" / crate_dir.parent.name / archive
    require(path.is_file() and not path.is_symlink(), f"缺少锁定的原始源码包 {archive}")
    raw = path.read_bytes()
    require(digest(raw) == expected, f"源码包摘要不匹配 {archive}")
    # 不能把改过的本地源码与未经修改的上游归档一起分发。
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as packed:
        seen = set()
        for entry in packed:
            file = Path(entry.name)
            require(entry.isfile() and file.parts[0] == crate_dir.name and ".." not in file.parts,
                    f"源码包中的路径异常 {archive}")
            rel = file.relative_to(crate_dir.name)
            disk = crate_dir / rel
            require(rel not in seen and disk.is_file() and not disk.is_symlink()
                    and packed.extractfile(entry).read() == disk.read_bytes(), f"解包的源码有变更 {archive}")
            seen.add(rel)
        actual = {f.relative_to(crate_dir) for f in crate_dir.rglob("*") if f.is_file()}
        require(actual - {Path(".cargo-ok")} == seen, f"解包的源码目录含未记录文件 {archive}")
    return archive, raw


def generate(target, modules, destination):
    require(destination.name == "THIRD_PARTY_NOTICES.txt", "请使用固定文件名 THIRD_PARTY_NOTICES.txt")
    directory = destination.parent
    archive = directory / "MPL-SOURCES.tar"
    require(not destination.exists() and not archive.exists(), "请使用空的输出目录，已有声明或源码包")
    directory.mkdir(parents=True, exist_ok=True)
    packages = rust_packages(target)
    web = web_packages(modules)
    hashes = locked_hashes()
    rustdoc = Path(run("rustc", "--print", "sysroot")) / "share/doc/rust"
    texts, sources = {}, {}
    lines = [
        "Ferrite 第三方声明 / Third-party notices", f"目标平台 {target}", run("rustc", "--version"),
        "下列清单含 Rust 普通及构建依赖、Web 应用依赖及运行时辅助代码。部分组件仅在构建时使用。",
        "各组件依上游许可分发，声明正文按内容去重。方括号中的编号指向文末原文。",
        "MPL-2.0 组件的原始源码请见随包 MPL-SOURCES.tar。各 .crate 为未修改的 gzip 压缩 tar 包。",
        "The unmodified source for the MPL-2.0 components is included in MPL-SOURCES.tar.",
        "The source remains available under MPL-2.0. Each .crate is a gzip-compressed tar archive.",
    ]

    def attach(filename, text):
        index = texts.setdefault(text, len(texts) + 1)
        lines.append(f"  [{index}] {filename}")

    def notices(folder, found):
        for f in found:
            attach(f.relative_to(folder).as_posix(), read(f))

    mpl = read(modules / "lightningcss/LICENSE")
    require("Mozilla Public License Version 2.0" in mpl and "Exhibit B" in mpl, "缺少 MPL-2.0 许可原文")
    lines.extend(["", "## Rust 依赖"])
    for pkg in packages:
        name, version = pkg["name"], pkg["version"]
        license_id = pkg["license"]
        folder = Path(pkg["manifest_path"]).parent
        expected = hashes[name, version]
        lines.extend(["", f"{name} {version}  {license_id}",
                      f"  https://crates.io/api/v1/crates/{name}/{version}/download",
                      f"  SHA-256 {expected}"])
        found = files(folder, True)
        notices(folder, found)
        if license_id == "MPL-2.0":
            file, data = source_bytes(folder, name, version, expected)
            sources[file] = data
            lines.append(f"  MPL-SOURCES.tar / {file}")
            attach("MPL-2.0", mpl)
        elif (name, version) in APACHE_FALLBACK and "Apache-2.0" in license_id:
            attach("Apache-2.0", read(rustdoc / "licenses/Apache-2.0.txt"))
        else:
            require(found and "MPL" not in license_id, f"需补充上游许可或源码 {name} {version}")
        if name == "libsqlite3-sys":
            lines.append("  内置 SQLite 引擎遵循公有领域声明 https://sqlite.org/copyright.html")

    lines.extend(["", "## 浏览器资源和构建辅助代码"])
    for entry in web:
        name, version, license_id = entry["name"], entry["version"], entry["license"]
        lines.extend(["", f"{name} {version}  {license_id}", f"  https://www.npmjs.com/package/{name}/v/{version}"])
        found = files(modules / name, False)
        require(found, f"缺少前端许可 {name}")
        notices(modules / name, found)
        if name == "echarts":
            attach("licenses/LICENSE-d3", read(modules / name / "licenses/LICENSE-d3"))

    lines.extend(["", "## 原版与设计参考 / Original project", "liuzhuohua/drouter  https://github.com/liuzhuohua/drouter"])
    attach("drouter LICENSE", read(ROOT / "docs/licenses/drouter-MIT.txt"))
    lines.extend(["", "## 既有许可 / Earlier license", "此前以 MIT 提供的 Ferrite 内容保留原许可。本版自有新增内容见 LICENSE。"])
    attach("Ferrite legacy MIT", read(ROOT / "docs/licenses/Ferrite-legacy-MIT.txt"))
    lines.extend(["", "## Rust 标准库", "https://www.rust-lang.org/policies/licenses"])
    rust = read(rustdoc / "COPYRIGHT-library.html")
    attach("Rust Standard Library", html.unescape(re.sub(r"<[^>]+>", "", rust)))
    lines.extend(["", "## 许可和声明正文"])
    for body, number in texts.items():
        lines.extend(["", f"===== [{number}] =====", body])
    result = "\n".join(lines) + "\n"
    require(str(ROOT) not in result and str(Path.home()) + "/" not in result, "声明意外包含本地路径")
    require(sources, "未找到预期的 MPL 依赖，请复核锁文件与分发策略")
    with tarfile.open(archive, "x", format=tarfile.USTAR_FORMAT) as tar:
        for file, data in sorted(sources.items()):
            info = tarfile.TarInfo(file)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    with destination.open("x", encoding="utf-8") as out:
        out.write(result)
    print(f"第三方声明已生成，Rust {len(packages)} 项，Web {len(web)} 项，MPL 源码包 {len(sources)} 份")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    node_modules = Path(os.environ.get("FERRITE_NODE_MODULES", ROOT / "web/node_modules"))
    generate(args.target, node_modules, args.output)

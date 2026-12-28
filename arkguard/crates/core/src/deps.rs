use crate::changes::ChangeSet;
#[cfg(feature = "disk")]
use crate::changes::{ChangeKind, Content, ItemStatus};
use crate::findings::{CheckRun, CheckStatus, Finding};
use crate::paths::SafePath;
#[cfg(feature = "disk")]
use crate::paths::WorkspaceRoot;
use crate::secrets::Severity;
#[cfg(feature = "disk")]
use crate::text::{Decoded, decode};
#[cfg(feature = "disk")]
use crate::workspace::read_file_bounded;
use serde::Serialize;
#[cfg(feature = "disk")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "disk")]
use std::path::{Path, PathBuf};

pub const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(feature = "disk")]
const MAX_CACHE_ENTRIES: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ecosystem {
    Cargo,
    Npm,
    Pypi,
    Go,
}

impl Ecosystem {
    pub fn id(self) -> &'static str {
        match self {
            Ecosystem::Cargo => "cargo",
            Ecosystem::Npm => "npm",
            Ecosystem::Pypi => "pypi",
            Ecosystem::Go => "go",
        }
    }

    pub fn parse(id: &str) -> Option<Ecosystem> {
        match id {
            "cargo" => Some(Ecosystem::Cargo),
            "npm" => Some(Ecosystem::Npm),
            "pypi" => Some(Ecosystem::Pypi),
            "go" => Some(Ecosystem::Go),
            _ => None,
        }
    }

    pub fn normalize(self, name: &str) -> String {
        let name = name.trim();
        match self {
            Ecosystem::Cargo => name.to_ascii_lowercase().replace('_', "-"),
            Ecosystem::Npm => name.to_ascii_lowercase(),
            Ecosystem::Pypi => {
                let mut out = String::with_capacity(name.len());
                let mut sep = false;
                for c in name.chars() {
                    if matches!(c, '-' | '_' | '.') {
                        sep = true;
                    } else {
                        if sep && !out.is_empty() {
                            out.push('-');
                        }
                        sep = false;
                        out.push(c.to_ascii_lowercase());
                    }
                }
                out
            }
            Ecosystem::Go => name.to_owned(),
        }
    }

    #[cfg(feature = "disk")]
    fn lockfiles(self) -> &'static [&'static str] {
        match self {
            Ecosystem::Cargo => &["Cargo.lock"],
            Ecosystem::Npm => &["package-lock.json", "npm-shrinkwrap.json"],
            Ecosystem::Pypi => &["poetry.lock", "uv.lock", "Pipfile.lock"],
            Ecosystem::Go => &["go.sum"],
        }
    }
}

#[cfg(feature = "disk")]
fn manifest_ecosystem(path: &SafePath) -> Option<Ecosystem> {
    let name = path.file_name().to_ascii_lowercase();
    match name.as_str() {
        "cargo.toml" => Some(Ecosystem::Cargo),
        "package.json" => Some(Ecosystem::Npm),
        "pyproject.toml" => Some(Ecosystem::Pypi),
        "go.mod" => Some(Ecosystem::Go),
        _ if name.starts_with("requirements") && name.ends_with(".txt") => Some(Ecosystem::Pypi),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Source {
    Registry,
    AltRegistry { target: String },
    Git { url: String },
    Path { path: String },
    Url { url: String },
    Alias { target: String },
}

impl Source {
    fn label(&self) -> String {
        match self {
            Source::Registry => "the default registry".to_owned(),
            Source::AltRegistry { target } => format!("another registry/destination ({target})"),
            Source::Git { url } => format!("git ({url})"),
            Source::Path { path } => format!("a local path ({path})"),
            Source::Url { url } => format!("a file from a URL ({url})"),
            Source::Alias { target } => format!("an alias of {target}"),
        }
    }
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dep {
    name: String,
    version: String,
    source: Source,
}

#[cfg(feature = "disk")]
#[derive(Debug, Default)]
struct Manifest {
    deps: BTreeMap<String, Dep>,
    sources: BTreeSet<String>,
}

#[cfg(feature = "disk")]
impl Manifest {
    fn add(&mut self, eco: Ecosystem, name: &str, version: &str, source: Source) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        self.deps.insert(
            eco.normalize(name),
            Dep {
                name: name.to_owned(),
                version: version.trim().to_owned(),
                source,
            },
        );
    }
}

#[cfg(feature = "disk")]
fn parse_manifest(eco: Ecosystem, path: &SafePath, text: &str) -> Result<Manifest, String> {
    let name = path.file_name().to_ascii_lowercase();
    match eco {
        Ecosystem::Cargo => parse_cargo(text),
        Ecosystem::Npm => parse_package_json(text),
        Ecosystem::Pypi if name == "pyproject.toml" => parse_pyproject(text),
        Ecosystem::Pypi => parse_requirements(text),
        Ecosystem::Go => Ok(parse_go_mod(text)),
    }
}

#[cfg(feature = "disk")]
fn toml_error(e: &toml::de::Error) -> String {
    format!("cannot read TOML: {}", e.message().trim())
}

#[cfg(feature = "disk")]
fn parse_cargo(text: &str) -> Result<Manifest, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| toml_error(&e))?;
    let mut m = Manifest::default();
    let mut sections: Vec<&toml::Table> = Vec::new();
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(toml::Value::Table(t)) = table.get(key) {
            sections.push(t);
        }
    }
    if let Some(toml::Value::Table(targets)) = table.get("target") {
        for target in targets.values() {
            if let toml::Value::Table(t) = target {
                for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(toml::Value::Table(d)) = t.get(key) {
                        sections.push(d);
                    }
                }
            }
        }
    }
    if let Some(toml::Value::Table(ws)) = table.get("workspace")
        && let Some(toml::Value::Table(d)) = ws.get("dependencies")
    {
        sections.push(d);
    }
    for section in sections {
        for (key, value) in section {
            match value {
                toml::Value::String(version) => {
                    m.add(Ecosystem::Cargo, key, version, Source::Registry);
                }
                toml::Value::Table(spec) => {
                    let s = |k: &str| match spec.get(k) {
                        Some(toml::Value::String(v)) => Some(v.clone()),
                        _ => None,
                    };
                    let name = s("package").unwrap_or_else(|| key.clone());
                    let mut version = s("version").unwrap_or_default();
                    let source = if let Some(url) = s("git") {
                        let pin = ["rev", "tag", "branch"]
                            .iter()
                            .find_map(|k| s(k).map(|v| format!("{k}={v}")));
                        if let Some(pin) = pin {
                            version = pin;
                        }
                        Source::Git { url }
                    } else if let Some(path) = s("path") {
                        Source::Path { path }
                    } else if let Some(target) = s("registry").or_else(|| s("registry-index")) {
                        Source::AltRegistry { target }
                    } else {
                        if matches!(spec.get("workspace"), Some(toml::Value::Boolean(true))) {
                            version = "workspace".to_owned();
                        }
                        Source::Registry
                    };
                    m.add(Ecosystem::Cargo, &name, &version, source);
                }
                _ => return Err(format!("dependency {key} must be a string or a table")),
            }
        }
    }
    if let Some(toml::Value::Table(patch)) = table.get("patch") {
        for registry in patch.keys() {
            m.sources.insert(format!("[patch.{registry}]"));
        }
    }
    if let Some(toml::Value::Table(replace)) = table.get("replace")
        && !replace.is_empty()
    {
        m.sources.insert("[replace]".to_owned());
    }
    Ok(m)
}

#[cfg(feature = "disk")]
fn npm_source(spec: &str) -> Source {
    let s = spec.trim();
    let lower = s.to_ascii_lowercase();
    if let Some(target) = s.strip_prefix("npm:") {
        return Source::Alias {
            target: target.to_owned(),
        };
    }
    for prefix in ["file:", "link:", "portal:", "workspace:"] {
        if lower.starts_with(prefix) {
            return Source::Path { path: s.to_owned() };
        }
    }
    for prefix in [
        "git+",
        "git://",
        "git@",
        "github:",
        "gitlab:",
        "bitbucket:",
        "gist:",
    ] {
        if lower.starts_with(prefix) {
            return Source::Git { url: s.to_owned() };
        }
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Source::Url { url: s.to_owned() };
    }
    if !s.starts_with('@')
        && let Some((user, repo)) = s.split_once('/')
        && !user.is_empty()
        && !repo.is_empty()
        && !s.contains(char::is_whitespace)
    {
        return Source::Git { url: s.to_owned() };
    }
    Source::Registry
}

#[cfg(feature = "disk")]
fn parse_package_json(text: &str) -> Result<Manifest, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("cannot read JSON: {e}"))?;
    let serde_json::Value::Object(root) = value else {
        return Err("package.json must be an object".to_owned());
    };
    let mut m = Manifest::default();
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        match root.get(section) {
            None => {}
            Some(serde_json::Value::Object(deps)) => {
                for (name, spec) in deps {
                    let serde_json::Value::String(spec) = spec else {
                        return Err(format!("{section}.{name} must be a string"));
                    };
                    m.add(Ecosystem::Npm, name, spec, npm_source(spec));
                }
            }
            Some(_) => return Err(format!("{section} must be an object")),
        }
    }
    Ok(m)
}

#[cfg(feature = "disk")]
fn pep508_name(s: &str) -> Option<&str> {
    let end = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .map_or(s.len(), |(i, _)| i);
    let name = &s[..end];
    let first = name.chars().next()?;
    first.is_ascii_alphanumeric().then_some(name)
}

#[cfg(feature = "disk")]
fn parse_requirement(line: &str) -> Option<(String, String, Source)> {
    let line = line.split(';').next().unwrap_or(line).trim();
    if line.is_empty() {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    let is_url = [
        "git+", "hg+", "svn+", "bzr+", "http://", "https://", "file:",
    ]
    .iter()
    .any(|p| lower.starts_with(p));
    if is_url {
        let source = if lower.starts_with("http") || lower.starts_with("file:") {
            Source::Url {
                url: line.to_owned(),
            }
        } else {
            Source::Git {
                url: line.to_owned(),
            }
        };
        let name = line
            .split_once("#egg=")
            .map(|(_, egg)| egg.split('&').next().unwrap_or(egg).to_owned())
            .or_else(|| {
                let file = line.rsplit('/').next().unwrap_or(line);
                pep508_name(file).map(|n| n.split('-').next().unwrap_or(n).to_owned())
            })
            .unwrap_or_else(|| line.to_owned());
        return Some((name, String::new(), source));
    }
    let name = pep508_name(line)?;
    let mut rest = line[name.len()..].trim_start();
    if rest.starts_with('[') {
        rest = rest.split_once(']').map_or("", |(_, r)| r).trim_start();
    }
    if let Some(url) = rest.strip_prefix('@') {
        let url = url.trim().to_owned();
        let source = if url.to_ascii_lowercase().starts_with("git+") {
            Source::Git { url }
        } else {
            Source::Url { url }
        };
        return Some((name.to_owned(), String::new(), source));
    }
    let version = rest.split_whitespace().collect::<Vec<_>>().join(" ");
    Some((name.to_owned(), version, Source::Registry))
}

#[cfg(feature = "disk")]
fn parse_requirements(text: &str) -> Result<Manifest, String> {
    let mut m = Manifest::default();
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for raw in joined.lines() {
        let line = match raw.find(" #").or_else(|| raw.find("\t#")) {
            Some(i) => &raw[..i],
            None => raw,
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('-') {
            let (opt, value) = match line.split_once(['=', ' ']) {
                Some((o, v)) => (o.trim(), v.trim()),
                None => (line, ""),
            };
            match opt {
                "-i" | "--index-url" | "--extra-index-url" | "-f" | "--find-links"
                | "--trusted-host" => {
                    m.sources.insert(format!("{opt} {value}"));
                }
                "-e" | "--editable" => {
                    let lower = value.to_ascii_lowercase();
                    let source = if ["git+", "hg+", "svn+", "bzr+"]
                        .iter()
                        .any(|p| lower.starts_with(p))
                    {
                        Source::Git {
                            url: value.to_owned(),
                        }
                    } else {
                        Source::Path {
                            path: value.to_owned(),
                        }
                    };
                    let name = value
                        .split_once("#egg=")
                        .map_or(value, |(_, egg)| egg)
                        .to_owned();
                    m.add(Ecosystem::Pypi, &name, "", source);
                }
                _ => {}
            }
            continue;
        }
        let line = line.split(" --").next().unwrap_or(line);
        match parse_requirement(line) {
            Some((name, version, source)) => m.add(Ecosystem::Pypi, &name, &version, source),
            None => return Err(format!("cannot read requirement: {line:?}")),
        }
    }
    Ok(m)
}

#[cfg(feature = "disk")]
fn parse_pyproject(text: &str) -> Result<Manifest, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| toml_error(&e))?;
    let mut m = Manifest::default();
    let add_list = |m: &mut Manifest, value: Option<&toml::Value>, what: &str| {
        let Some(value) = value else {
            return Ok(());
        };
        let toml::Value::Array(items) = value else {
            return Err(format!("{what} must be a list"));
        };
        for item in items {
            match item {
                toml::Value::String(req) => match parse_requirement(req) {
                    Some((name, version, source)) => {
                        m.add(Ecosystem::Pypi, &name, &version, source);
                    }
                    None => return Err(format!("{what}: cannot read {req:?}")),
                },
                toml::Value::Table(_) => {}
                _ => return Err(format!("{what} must be strings")),
            }
        }
        Ok(())
    };
    if let Some(toml::Value::Table(project)) = table.get("project") {
        add_list(&mut m, project.get("dependencies"), "project.dependencies")?;
        if let Some(toml::Value::Table(optional)) = project.get("optional-dependencies") {
            for (group, list) in optional {
                add_list(
                    &mut m,
                    Some(list),
                    &format!("project.optional-dependencies.{group}"),
                )?;
            }
        }
    }
    if let Some(toml::Value::Table(build)) = table.get("build-system") {
        add_list(&mut m, build.get("requires"), "build-system.requires")?;
    }
    if let Some(toml::Value::Table(groups)) = table.get("dependency-groups") {
        for (group, list) in groups {
            add_list(&mut m, Some(list), &format!("dependency-groups.{group}"))?;
        }
    }
    let tool = match table.get("tool") {
        Some(toml::Value::Table(t)) => Some(t),
        _ => None,
    };
    if let Some(toml::Value::Table(poetry)) = tool.and_then(|t| t.get("poetry")) {
        let mut sections: Vec<&toml::Table> = Vec::new();
        for key in ["dependencies", "dev-dependencies"] {
            if let Some(toml::Value::Table(d)) = poetry.get(key) {
                sections.push(d);
            }
        }
        if let Some(toml::Value::Table(groups)) = poetry.get("group") {
            for group in groups.values() {
                if let toml::Value::Table(g) = group
                    && let Some(toml::Value::Table(d)) = g.get("dependencies")
                {
                    sections.push(d);
                }
            }
        }
        for section in sections {
            for (name, spec) in section {
                if name.eq_ignore_ascii_case("python") {
                    continue;
                }
                let (version, source) = match spec {
                    toml::Value::String(v) => (v.clone(), Source::Registry),
                    toml::Value::Table(t) => {
                        let s = |k: &str| match t.get(k) {
                            Some(toml::Value::String(v)) => Some(v.clone()),
                            _ => None,
                        };
                        let source = if let Some(url) = s("git") {
                            Source::Git { url }
                        } else if let Some(path) = s("path") {
                            Source::Path { path }
                        } else if let Some(url) = s("url") {
                            Source::Url { url }
                        } else if let Some(target) = s("source") {
                            Source::AltRegistry { target }
                        } else {
                            Source::Registry
                        };
                        (s("version").unwrap_or_default(), source)
                    }
                    toml::Value::Array(_) => {
                        ("(multiple constraints)".to_owned(), Source::Registry)
                    }
                    _ => return Err(format!("tool.poetry: {name} is malformed")),
                };
                m.add(Ecosystem::Pypi, name, &version, source);
            }
        }
        if let Some(toml::Value::Array(sources)) = poetry.get("source") {
            for s in sources {
                if let toml::Value::Table(t) = s
                    && let Some(toml::Value::String(url)) = t.get("url")
                {
                    m.sources.insert(format!("tool.poetry.source {url}"));
                }
            }
        }
    }
    if let Some(toml::Value::Table(uv)) = tool.and_then(|t| t.get("uv")) {
        for key in ["index", "index-url", "extra-index-url"] {
            if uv.contains_key(key) {
                m.sources.insert(format!("tool.uv.{key}"));
            }
        }
    }
    Ok(m)
}

#[cfg(feature = "disk")]
fn parse_go_mod(text: &str) -> Manifest {
    let mut m = Manifest::default();
    let mut block: Option<&str> = None;
    let mut replaces: Vec<(String, String)> = Vec::new();
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            block = None;
            continue;
        }
        let (directive, rest) = match block {
            Some(d) => (d, line),
            None => {
                let (d, r) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
                let r = r.trim();
                if r == "(" {
                    block = Some(match d {
                        "require" => "require",
                        "replace" => "replace",
                        _ => "other",
                    });
                    continue;
                }
                (d, r)
            }
        };
        match directive {
            "require" => {
                let mut parts = rest.split_whitespace();
                if let (Some(module), Some(version)) = (parts.next(), parts.next()) {
                    m.add(Ecosystem::Go, module, version, Source::Registry);
                }
            }
            "replace" => {
                if let Some((old, new)) = rest.split_once("=>") {
                    let old = old.split_whitespace().next().unwrap_or("").to_owned();
                    replaces.push((old, new.trim().to_owned()));
                }
            }
            _ => {}
        }
    }
    for (old, new) in replaces {
        m.sources.insert(format!("replace {old} => {new}"));
        let key = Ecosystem::Go.normalize(&old);
        if let Some(dep) = m.deps.get_mut(&key) {
            let target = new.split_whitespace().next().unwrap_or(&new).to_owned();
            dep.source = if target.starts_with('.') || target.starts_with('/') {
                Source::Path { path: target }
            } else {
                Source::AltRegistry { target }
            };
        }
    }
    m
}

#[cfg(feature = "disk")]
fn parse_lockfile(eco: Ecosystem, file_name: &str, text: &str) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".lock") && lower != "pipfile.lock" {
        let table: toml::Table = toml::from_str(text).map_err(|e| toml_error(&e))?;
        if let Some(toml::Value::Array(packages)) = table.get("package") {
            for p in packages {
                if let toml::Value::Table(p) = p
                    && let Some(toml::Value::String(name)) = p.get("name")
                {
                    names.insert(eco.normalize(name));
                }
            }
        }
    } else if lower == "go.sum" {
        for line in text.lines() {
            if let Some(module) = line.split_whitespace().next() {
                names.insert(module.to_owned());
            }
        }
    } else {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("cannot read JSON: {e}"))?;
        if lower == "pipfile.lock" {
            for section in ["default", "develop"] {
                if let Some(serde_json::Value::Object(deps)) = value.get(section) {
                    names.extend(deps.keys().map(|n| eco.normalize(n)));
                }
            }
        } else {
            if let Some(serde_json::Value::Object(packages)) = value.get("packages") {
                for key in packages.keys() {
                    if let Some((_, name)) = key.rsplit_once("node_modules/") {
                        names.insert(eco.normalize(name));
                    }
                }
            }
            let mut stack = vec![&value];
            while let Some(node) = stack.pop() {
                if let Some(serde_json::Value::Object(deps)) = node.get("dependencies") {
                    for (name, child) in deps {
                        names.insert(eco.normalize(name));
                        stack.push(child);
                    }
                }
            }
        }
    }
    Ok(names)
}

#[cfg(feature = "disk")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheDirs {
    pub cargo: Option<PathBuf>,
    pub go: Option<PathBuf>,
}

#[cfg(feature = "disk")]
impl CacheDirs {
    pub fn from_env() -> CacheDirs {
        let home = if cfg!(unix) {
            arkguard_winsec::profile_folder().ok()
        } else {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let Some(home) = home else {
            return CacheDirs::default();
        };
        CacheDirs {
            cargo: Some(home.join(".cargo").join("registry").join("cache")),
            go: Some(
                home.join("go")
                    .join("pkg")
                    .join("mod")
                    .join("cache")
                    .join("download"),
            ),
        }
    }
}

#[cfg(feature = "disk")]
fn cargo_cache_names(dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(registries) = std::fs::read_dir(dir) else {
        return names;
    };
    for registry in registries.flatten() {
        let Ok(files) = std::fs::read_dir(registry.path()) else {
            continue;
        };
        for file in files.flatten().take(MAX_CACHE_ENTRIES) {
            let file_name = file.file_name();
            let Some(stem) = file_name.to_str().and_then(|n| n.strip_suffix(".crate")) else {
                continue;
            };
            let split = stem
                .char_indices()
                .rev()
                .find(|(i, c)| *c == '-' && stem[i + 1..].starts_with(|d: char| d.is_ascii_digit()))
                .map(|(i, _)| i);
            if let Some(i) = split {
                names.insert(Ecosystem::Cargo.normalize(&stem[..i]));
            }
        }
    }
    names
}

#[cfg(feature = "disk")]
fn go_cache_has(dir: &Path, module: &str) -> bool {
    let safe = !module.is_empty()
        && module
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && module
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~' | '/'));
    if !safe {
        return false;
    }
    let mut path = dir.to_path_buf();
    for seg in module.split('/') {
        let escaped: String = seg
            .chars()
            .flat_map(|c| {
                if c.is_ascii_uppercase() {
                    vec!['!', c.to_ascii_lowercase()]
                } else {
                    vec![c]
                }
            })
            .collect();
        path.push(escaped);
    }
    path.join("@v").is_dir()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Verification {
    Lockfile { path: SafePath },
    Allowlist,
    Cache,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "change", rename_all = "kebab-case")]
pub enum DepChangeKind {
    Added,
    VersionChanged { from: String, to: String },
    SourceChanged { from: Source },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DepChange {
    pub manifest: SafePath,
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub source: Source,
    pub kind: DepChangeKind,
    pub verified_by: Option<Verification>,
    pub similar_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DepsReport {
    pub change_set_id: String,
    pub changes: Vec<DepChange>,
    pub new_sources: Vec<(SafePath, String)>,
    pub unreadable: Vec<(SafePath, String)>,
    pub lockfiles: Vec<SafePath>,
    pub notes: Vec<String>,
}

pub const MAX_COMPARED_NAME_CHARS: usize = 256;

fn bounded_edit_distance(a: &str, b: &str, limit: usize) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let over = limit.saturating_add(1);
    if a.len().abs_diff(b.len()) > limit {
        return over;
    }
    let mut before: Vec<usize> = vec![0; b.len() + 1];
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur: Vec<usize> = vec![0; b.len() + 1];
    for (j, cell) in prev.iter_mut().enumerate() {
        if j > limit {
            *cell = over;
        }
    }
    for i in 1..=a.len() {
        let lo = i.saturating_sub(limit).max(1);
        let hi = i.saturating_add(limit).min(b.len());
        cur[lo - 1] = if lo == 1 { i } else { over };
        let mut row_min = cur[lo - 1];
        for j in lo..=hi {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = prev[j]
                .saturating_add(1)
                .min(cur[j - 1].saturating_add(1))
                .min(prev[j - 1].saturating_add(cost));
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(before[j - 2].saturating_add(1));
            }
            cur[j] = v.min(over);
            row_min = row_min.min(cur[j]);
        }
        if hi < b.len() {
            cur[hi + 1] = over;
        }
        if row_min > limit {
            return over;
        }
        std::mem::swap(&mut before, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()].min(over)
}

fn visual_fold(name: &str) -> String {
    let base: String = name
        .to_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.' | '@' | '/'))
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' => 'l',
            other => other,
        })
        .collect();
    base.replace("rn", "m").replace("vv", "w")
}

pub fn similar_name<'a>(new: &str, existing: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let len = new.chars().count();
    if len > MAX_COMPARED_NAME_CHARS {
        return None;
    }
    let fold = visual_fold(new);
    let mut hits: Vec<&str> = existing
        .into_iter()
        .filter(|old| *old != new)
        .filter(|old| {
            let old_len = old.chars().count();
            if old_len > MAX_COMPARED_NAME_CHARS {
                return false;
            }
            if visual_fold(old) == fold {
                return true;
            }
            if len < 4 || old_len < 4 {
                return false;
            }
            let limit = if len.max(old_len) >= 9 { 2 } else { 1 };
            bounded_edit_distance(new, old, limit) <= limit
        })
        .collect();
    hits.sort_unstable();
    hits.first().map(|s| (*s).to_owned())
}

#[cfg(feature = "disk")]
fn content_text(content: &Content) -> Option<&str> {
    content.text()
}

#[cfg(feature = "disk")]
fn parent_dirs(path: &SafePath) -> Vec<String> {
    let mut dirs = Vec::new();
    let mut current = path.as_str();
    while let Some((dir, _)) = current.rsplit_once('/') {
        dirs.push(dir.to_owned());
        current = dir;
    }
    dirs.push(String::new());
    dirs
}

#[cfg(feature = "disk")]
pub fn analyze(
    root: Option<&WorkspaceRoot>,
    changes: &ChangeSet,
    allow: &BTreeSet<String>,
    caches: &CacheDirs,
) -> DepsReport {
    let mut report = DepsReport {
        change_set_id: changes.id.clone(),
        changes: Vec::new(),
        new_sources: Vec::new(),
        unreadable: Vec::new(),
        lockfiles: Vec::new(),
        notes: Vec::new(),
    };
    let by_path: BTreeMap<&str, &crate::changes::ChangeItem> =
        changes.items.iter().map(|i| (i.path.as_str(), i)).collect();
    let mut cargo_cache: Option<BTreeSet<String>> = None;
    let mut lock_cache: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();

    for item in &changes.items {
        let Some(eco) = manifest_ecosystem(&item.path) else {
            continue;
        };
        if matches!(item.status, ItemStatus::Invalid { .. }) || item.change == ChangeKind::Deleted {
            continue;
        }
        let after = match content_text(&item.new).map(|t| parse_manifest(eco, &item.path, t)) {
            Some(Ok(m)) => m,
            Some(Err(e)) => {
                report.unreadable.push((item.path.clone(), e));
                continue;
            }
            None => {
                report.unreadable.push((
                    item.path.clone(),
                    "not a text file or content unreadable".to_owned(),
                ));
                continue;
            }
        };
        let before = match &item.old {
            Content::Absent => Manifest::default(),
            other => match content_text(other).map(|t| parse_manifest(eco, &item.path, t)) {
                Some(Ok(m)) => m,
                _ => {
                    report.notes.push(format!(
                        "{}: cannot read the old manifest — every dependency is treated as new",
                        item.path
                    ));
                    Manifest::default()
                }
            },
        };

        let mut locked: BTreeMap<String, SafePath> = BTreeMap::new();
        for dir in parent_dirs(&item.path) {
            for lock_name in eco.lockfiles() {
                let rel = if dir.is_empty() {
                    (*lock_name).to_owned()
                } else {
                    format!("{dir}/{lock_name}")
                };
                let Ok(lock_path) = SafePath::parse(&rel) else {
                    continue;
                };
                let names = lock_cache
                    .entry(rel.clone())
                    .or_insert_with(|| {
                        read_lockfile(root, &by_path, &lock_path, eco, &mut report.notes)
                    })
                    .clone();
                if let Some(names) = names {
                    if !report.lockfiles.contains(&lock_path) {
                        report.lockfiles.push(lock_path.clone());
                    }
                    for n in names {
                        locked.entry(n).or_insert_with(|| lock_path.clone());
                    }
                }
            }
        }

        for source in &after.sources {
            if !before.sources.contains(source) {
                report.new_sources.push((item.path.clone(), source.clone()));
            }
        }
        let existing: Vec<&str> = before
            .deps
            .keys()
            .map(String::as_str)
            .chain(locked.keys().map(String::as_str))
            .collect();
        for (key, dep) in &after.deps {
            let kind = match before.deps.get(key) {
                None => DepChangeKind::Added,
                Some(old) if old.source != dep.source => DepChangeKind::SourceChanged {
                    from: old.source.clone(),
                },
                Some(old) if old.version != dep.version => DepChangeKind::VersionChanged {
                    from: old.version.clone(),
                    to: dep.version.clone(),
                },
                Some(_) => continue,
            };
            let mut verified_by = None;
            let mut similar_to = None;
            if kind == DepChangeKind::Added && dep.source == Source::Registry {
                let allow_key = format!("{}:{key}", eco.id());
                verified_by = if let Some(lock) = locked.get(key) {
                    Some(Verification::Lockfile { path: lock.clone() })
                } else if allow.contains(&allow_key) {
                    Some(Verification::Allowlist)
                } else {
                    let cached = match (eco, &caches.cargo, &caches.go) {
                        (Ecosystem::Cargo, Some(dir), _) => cargo_cache
                            .get_or_insert_with(|| cargo_cache_names(dir))
                            .contains(key),
                        (Ecosystem::Go, _, Some(dir)) => go_cache_has(dir, &dep.name),
                        _ => false,
                    };
                    cached.then_some(Verification::Cache)
                };
                if !matches!(
                    verified_by,
                    Some(Verification::Lockfile { .. } | Verification::Allowlist)
                ) {
                    similar_to = similar_name(key, existing.iter().copied());
                    if key.chars().count() > MAX_COMPARED_NAME_CHARS {
                        let short: String = key.chars().take(40).collect();
                        report.notes.push(format!(
                            "the dependency name {short}… is longer than {MAX_COMPARED_NAME_CHARS} characters — it was not compared with existing names for look-alikes; check it yourself"
                        ));
                    }
                }
            }
            report.changes.push(DepChange {
                manifest: item.path.clone(),
                ecosystem: eco,
                name: dep.name.clone(),
                version: dep.version.clone(),
                source: dep.source.clone(),
                kind,
                verified_by,
                similar_to,
            });
        }
    }
    report.notes.sort();
    report.notes.dedup();
    report
}

#[cfg(feature = "disk")]
fn read_lockfile(
    root: Option<&WorkspaceRoot>,
    by_path: &BTreeMap<&str, &crate::changes::ChangeItem>,
    path: &SafePath,
    eco: Ecosystem,
    notes: &mut Vec<String>,
) -> Option<BTreeSet<String>> {
    let text = if let Some(item) = by_path.get(path.as_str()) {
        match &item.old {
            Content::Absent => return None,
            Content::Text(t) => t.clone(),
            _ => {
                notes.push(format!(
                    "{path}: cannot read the old lockfile — not used for confirmation"
                ));
                return None;
            }
        }
    } else {
        let root = root?;
        match std::fs::symlink_metadata(path.to_fs_path(root)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            _ => {}
        }
        match read_file_bounded(root, path, MAX_LOCKFILE_BYTES) {
            Ok(bytes) => match decode(&bytes) {
                Decoded::Text { text, .. } => text,
                _ => {
                    notes.push(format!(
                        "{path}: the lockfile is not UTF-8/UTF-16 text — not used for confirmation"
                    ));
                    return None;
                }
            },
            Err(e) => {
                notes.push(format!(
                    "{path}: cannot read the lockfile ({e:?}) — not used for confirmation"
                ));
                return None;
            }
        }
    };
    match parse_lockfile(eco, path.file_name(), &text) {
        Ok(names) => Some(names),
        Err(e) => {
            notes.push(format!("{path}: {e} — not used for confirmation"));
            None
        }
    }
}

fn verification_label(v: &Verification) -> String {
    match v {
        Verification::Lockfile { path } => format!("in the old lockfile {path}"),
        Verification::Allowlist => "in the policy allowlist".to_owned(),
        Verification::Cache => "downloaded before into this machine's cache".to_owned(),
    }
}

impl DepsReport {
    pub fn run(&self, changes: &ChangeSet) -> CheckRun {
        if self.change_set_id != changes.id {
            return CheckRun {
                check: "deps".to_owned(),
                rules_version: None,
                status: CheckStatus::Failed {
                    error: "the dependency analysis belongs to another change set".to_owned(),
                },
                findings: Vec::new(),
            };
        }
        let mut findings = Vec::new();
        let mut push = |rule: &str,
                        severity: Severity,
                        path: &SafePath,
                        message: String,
                        event: Option<&str>| {
            findings.push(Finding {
                check: "deps".to_owned(),
                rule_id: rule.to_owned(),
                severity,
                path: Some(path.clone()),
                line: None,
                message,
                evidence: None,
                event: event.map(str::to_owned),
            });
        };
        for (path, why) in &self.unreadable {
            push(
                "manifest-unreadable",
                Severity::High,
                path,
                format!(
                    "cannot read the manifest ({why}) — dependencies cannot be checked; fix the file's format first"
                ),
                Some("parse-failed"),
            );
        }
        for (path, source) in &self.new_sources {
            push(
                "dependency-source",
                Severity::High,
                path,
                format!(
                    "new package destination/source added: {source} — check it is trustworthy (dependency confusion risk)"
                ),
                Some("unverified-dependency"),
            );
        }
        for c in &self.changes {
            let id = format!("{}:{}", c.ecosystem.id(), c.name);
            match &c.kind {
                DepChangeKind::Added if c.similar_to.is_some() => push(
                    "typosquat-suspect",
                    Severity::Critical,
                    &c.manifest,
                    format!(
                        "new dependency {id} has a name close to {}, which the project uses — it may be a fake name (typosquat); check the spelling before installing",
                        c.similar_to.as_deref().unwrap_or_default()
                    ),
                    Some("typosquat-suspect"),
                ),
                DepChangeKind::Added if c.source != Source::Registry => push(
                    "dependency-source",
                    Severity::High,
                    &c.manifest,
                    format!(
                        "new dependency {id} comes from {} — not through the default registry; check its origin before use",
                        c.source.label()
                    ),
                    Some("unverified-dependency"),
                ),
                DepChangeKind::Added => match &c.verified_by {
                    Some(v) => push(
                        "new-dependency",
                        Severity::Medium,
                        &c.manifest,
                        format!(
                            "new dependency {id} {} ({}) — check it is really needed",
                            c.version,
                            verification_label(v)
                        ),
                        None,
                    ),
                    None => push(
                        "unverified-dependency",
                        Severity::High,
                        &c.manifest,
                        format!(
                            "new dependency {id} cannot be confirmed to exist (not in the old lockfile, allowlist, or cargo/go cache · npm/pip caches not supported yet) — check the name with the registry yourself, then add it to the policy allowlist"
                        ),
                        Some("unverified-dependency"),
                    ),
                },
                DepChangeKind::SourceChanged { from } => push(
                    "dependency-source",
                    Severity::High,
                    &c.manifest,
                    format!(
                        "{id} changed its source from {} to {} — check it is intended and trustworthy",
                        from.label(),
                        c.source.label()
                    ),
                    Some("unverified-dependency"),
                ),
                DepChangeKind::VersionChanged { from, to } => push(
                    "version-changed",
                    Severity::Medium,
                    &c.manifest,
                    format!(
                        "{id} changed version {from} → {to} — check the changelog and vulnerability notices of the new version"
                    ),
                    None,
                ),
            }
        }
        for note in &self.notes {
            findings.push(Finding {
                check: "deps".to_owned(),
                rule_id: "deps-note".to_owned(),
                severity: Severity::Low,
                path: None,
                line: None,
                message: note.clone(),
                evidence: None,
                event: None,
            });
        }
        CheckRun::completed("deps", None, findings)
    }
}

#[cfg(feature = "disk")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::{ChangeItem, ChangeSource, Line};

    fn sp(p: &str) -> SafePath {
        SafePath::parse(p).unwrap()
    }

    fn item(path: &str, old: Option<&str>, new: &str) -> ChangeItem {
        ChangeItem {
            path: sp(path),
            change: if old.is_some() {
                ChangeKind::Modified
            } else {
                ChangeKind::Added
            },
            status: ItemStatus::Extracted,
            lines_added: 1,
            lines_removed: 0,
            old: old.map_or(Content::Absent, |t| Content::Text(t.to_owned())),
            new: Content::Text(new.to_owned()),
            added: vec![Line {
                number: 1,
                text: String::new(),
            }],
            removed: Vec::new(),
        }
    }

    fn set(items: Vec<ChangeItem>) -> ChangeSet {
        ChangeSet {
            id: "deps-test".into(),
            source: ChangeSource::Patch {
                sha256: String::new(),
            },
            items,
            invalid_sections: Vec::new(),
            notes: Vec::new(),
            incomplete: false,
        }
    }

    fn rules(report: &DepsReport, cs: &ChangeSet) -> Vec<String> {
        report
            .run(cs)
            .findings
            .iter()
            .map(|f| f.rule_id.clone())
            .collect()
    }

    fn none() -> (BTreeSet<String>, CacheDirs) {
        (BTreeSet::new(), CacheDirs::default())
    }

    #[test]
    fn dep_1_each_manifest_kind_is_parsed() {
        let cargo = parse_cargo(
            "[dependencies]\nserde = \"1\"\nfoo = { package = \"bar\", version = \"2\" }\ng = { git = \"https://x.example/g\", rev = \"abc\" }\n[target.'cfg(windows)'.dependencies]\nwin = \"0.1\"\n[workspace.dependencies]\nws = { path = \"../ws\" }\n",
        )
        .unwrap();
        let keys: Vec<&str> = cargo.deps.keys().map(String::as_str).collect();
        assert_eq!(keys, ["bar", "g", "serde", "win", "ws"]);
        assert!(matches!(cargo.deps["g"].source, Source::Git { .. }));
        assert!(matches!(cargo.deps["ws"].source, Source::Path { .. }));

        let npm = parse_package_json(
            r#"{"dependencies":{"a":"^1","b":"npm:evil@1","c":"github:u/r","d":"file:../d","e":"u/r#main","f":"https://x.example/f.tgz"}}"#,
        )
        .unwrap();
        assert_eq!(npm.deps["a"].source, Source::Registry);
        assert!(matches!(npm.deps["b"].source, Source::Alias { .. }));
        assert!(matches!(npm.deps["c"].source, Source::Git { .. }));
        assert!(matches!(npm.deps["d"].source, Source::Path { .. }));
        assert!(matches!(npm.deps["e"].source, Source::Git { .. }));
        assert!(matches!(npm.deps["f"].source, Source::Url { .. }));

        let req = parse_requirements(
            "# comment\nrequests==2.31 ; python_version>'3'\nDjango_Rest.framework[extra]>=3 # note\n-e git+https://x.example/p.git#egg=pkg\n--extra-index-url https://pypi.example/simple\nflask @ https://x.example/flask.whl\nnumpy --hash=sha256:abc\n",
        )
        .unwrap();
        let keys: Vec<&str> = req.deps.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["django-rest-framework", "flask", "numpy", "pkg", "requests"]
        );
        assert_eq!(req.deps["requests"].version, "==2.31");
        assert_eq!(req.sources.len(), 1);

        let py = parse_pyproject(
            "[project]\ndependencies = [\"httpx>=0.27\"]\n[project.optional-dependencies]\ndev = [\"pytest\"]\n[build-system]\nrequires = [\"hatchling\"]\n[tool.poetry.dependencies]\npython = \"^3.11\"\nrich = { git = \"https://x.example/rich\" }\n",
        )
        .unwrap();
        let keys: Vec<&str> = py.deps.keys().map(String::as_str).collect();
        assert_eq!(keys, ["hatchling", "httpx", "pytest", "rich"]);

        let go = parse_go_mod(
            "module x\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\nrequire (\n\tgolang.org/x/text v0.14.0 // indirect\n)\nreplace github.com/pkg/errors => ../errors\n",
        );
        assert_eq!(go.deps.len(), 2);
        assert!(matches!(
            go.deps["github.com/pkg/errors"].source,
            Source::Path { .. }
        ));
        assert_eq!(go.sources.len(), 1);
    }

    #[test]
    fn tst_2_broken_manifests_are_reported_not_skipped() {
        assert!(parse_cargo("[dependencies\n").is_err());
        assert!(parse_package_json("{\"dependencies\": [1]}").is_err());
        assert!(parse_package_json("{\"dependencies\": {\"a\": 1}}").is_err());
        assert!(parse_requirements("??? not a requirement\n").is_err());
        let cs = set(vec![item("package.json", Some("{}"), "{ broken")]);
        let (allow, caches) = none();
        let report = analyze(None, &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["manifest-unreadable"]);
    }

    #[test]
    fn dep_1_new_dependency_needs_verification() {
        let cs = set(vec![item(
            "package.json",
            Some(r#"{"dependencies":{"express":"^4"}}"#),
            r#"{"dependencies":{"express":"^4","leftpad-utils":"^1"}}"#,
        )]);
        let (allow, caches) = none();
        let report = analyze(None, &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["unverified-dependency"]);
        let allow: BTreeSet<String> = ["npm:leftpad-utils".to_owned()].into();
        let report = analyze(None, &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["new-dependency"]);
        assert_eq!(report.changes[0].verified_by, Some(Verification::Allowlist));
    }

    #[test]
    fn dep_1_lockfile_before_the_change_verifies_and_changed_lockfile_uses_old_content() {
        let manifest = item(
            "package.json",
            Some(r#"{"dependencies":{}}"#),
            r#"{"dependencies":{"lodash":"^4"}}"#,
        );
        let lock_old = r#"{"packages":{"":{},"node_modules/lodash":{"version":"4.17.21"}}}"#;
        let cs = set(vec![
            manifest.clone(),
            item("package-lock.json", Some(lock_old), lock_old),
        ]);
        let (allow, caches) = none();
        let report = analyze(None, &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["new-dependency"]);
        let cs = set(vec![
            manifest,
            item("package-lock.json", Some(r#"{"packages":{}}"#), lock_old),
        ]);
        let report = analyze(None, &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["unverified-dependency"]);
    }

    #[test]
    fn dep_1_lockfile_on_disk_is_read_from_parent_folders() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("Cargo.lock"),
            "version = 3\n[[package]]\nname = \"serde_json\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        let root = WorkspaceRoot::open(tmp.path()).unwrap();
        let cs = set(vec![item(
            "crates/x/Cargo.toml",
            Some("[dependencies]\n"),
            "[dependencies]\nserde-json = \"1\"\n",
        )]);
        let (allow, caches) = none();
        let report = analyze(Some(&root), &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["new-dependency"]);
        assert_eq!(report.lockfiles, [sp("Cargo.lock")]);
    }

    #[test]
    fn dep_1_local_cargo_and_go_caches_verify() {
        let tmp = tempfile::tempdir().unwrap();
        let cargo = tmp.path().join("cargo");
        std::fs::create_dir_all(cargo.join("index.crates.io-x")).unwrap();
        std::fs::write(
            cargo
                .join("index.crates.io-x")
                .join("tokio-util-0.7.1.crate"),
            b"",
        )
        .unwrap();
        let go = tmp.path().join("go");
        std::fs::create_dir_all(
            go.join("github.com")
                .join("!burnt!sushi")
                .join("toml")
                .join("@v"),
        )
        .unwrap();
        let caches = CacheDirs {
            cargo: Some(cargo),
            go: Some(go),
        };
        let cs = set(vec![
            item(
                "Cargo.toml",
                Some("[dependencies]\n"),
                "[dependencies]\ntokio_util = \"0.7\"\n",
            ),
            item(
                "go.mod",
                Some("module x\n"),
                "module x\nrequire github.com/BurntSushi/toml v1.3.2\n",
            ),
        ]);
        let report = analyze(None, &cs, &BTreeSet::new(), &caches);
        assert_eq!(rules(&report, &cs), ["new-dependency", "new-dependency"]);
        assert!(
            report
                .changes
                .iter()
                .all(|c| c.verified_by == Some(Verification::Cache))
        );
        assert!(!go_cache_has(Path::new("."), "../../etc"));
    }

    #[test]
    fn dep_1_typosquats_are_caught_and_real_neighbours_are_not() {
        let existing = ["express", "requests", "lodash", "@types/node"];
        for (new, expect) in [
            ("expres", Some("express")),
            ("reqeusts", Some("requests")),
            ("1odash", Some("lodash")),
            ("@typess/node", Some("@types/node")),
            ("types-node", Some("@types/node")),
            ("react", None),
            ("express-session", None),
            ("ws", None),
        ] {
            assert_eq!(
                similar_name(new, existing.iter().copied()).as_deref(),
                expect,
                "{new}"
            );
        }
        let cs = set(vec![item(
            "package.json",
            Some(r#"{"dependencies":{"express":"^4"}}"#),
            r#"{"dependencies":{"express":"^4","expres":"^4"}}"#,
        )]);
        let (allow, caches) = none();
        let report = analyze(None, &cs, &allow, &caches);
        assert_eq!(rules(&report, &cs), ["typosquat-suspect"]);
    }

    #[test]
    fn dep_1_source_and_version_changes() {
        let cs = set(vec![
            item(
                "package.json",
                Some(r#"{"dependencies":{"a":"^1","b":"^1"}}"#),
                r#"{"dependencies":{"a":"github:evil/a","b":"^2","c":"git+https://x.example/c.git"}}"#,
            ),
            item(
                "requirements.txt",
                Some("requests==2\n"),
                "--index-url https://pypi.example/simple\nrequests==2\n",
            ),
        ]);
        let (allow, caches) = none();
        let report = analyze(None, &cs, &allow, &caches);
        let mut got = rules(&report, &cs);
        got.sort();
        assert_eq!(
            got,
            [
                "dependency-source",
                "dependency-source",
                "dependency-source",
                "version-changed"
            ]
        );
    }

    #[test]
    fn dep_1_removed_or_unchanged_dependencies_are_quiet() {
        let cs = set(vec![item(
            "package.json",
            Some(r#"{"dependencies":{"a":"^1","b":"^1"}}"#),
            r#"{"name":"x","dependencies":{"a":"^1"}}"#,
        )]);
        let (allow, caches) = none();
        let report = analyze(None, &cs, &allow, &caches);
        assert!(rules(&report, &cs).is_empty());
    }

    #[test]
    fn dev_2_report_for_another_change_set_fails_closed() {
        let cs = set(Vec::new());
        let (allow, caches) = none();
        let mut report = analyze(None, &cs, &allow, &caches);
        report.change_set_id = "other".into();
        assert!(matches!(report.run(&cs).status, CheckStatus::Failed { .. }));
    }

    #[test]
    fn names_are_normalized_like_the_registries() {
        assert_eq!(
            Ecosystem::Pypi.normalize("Django_Rest..Framework"),
            "django-rest-framework"
        );
        assert_eq!(Ecosystem::Cargo.normalize("Serde_JSON"), "serde-json");
        assert_eq!(Ecosystem::Npm.normalize("@Scope/Pkg"), "@scope/pkg");
        assert_eq!(Ecosystem::Go.normalize("github.com/A/b"), "github.com/A/b");
        assert_eq!(bounded_edit_distance("abcd", "acbd", usize::MAX), 1);
        assert_eq!(bounded_edit_distance("kitten", "sitting", usize::MAX), 3);
    }

    #[test]
    fn dep_1_huge_names_are_not_compared_and_stay_fast() {
        let huge_a = "a".repeat(100_000);
        let huge_b = format!("{}b", "a".repeat(99_999));
        let started = std::time::Instant::now();
        assert_eq!(similar_name(&huge_a, [huge_b.as_str(), "serde"]), None);
        assert_eq!(similar_name("serde", [huge_a.as_str(), "serde"]), None);
        assert_eq!(bounded_edit_distance(&huge_a, &huge_b, 2), 1);
        assert_eq!(bounded_edit_distance(&huge_a, "a", 2), 3);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(similar_name("serdee", ["serde"]).as_deref(), Some("serde"));
        assert_eq!(bounded_edit_distance("kitten", "sitting", 2), 3);
        assert_eq!(bounded_edit_distance("abcd", "acbd", 1), 1);
    }
}

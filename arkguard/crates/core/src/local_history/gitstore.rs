use crate::fsutil::write_atomic;
use crate::ops::{ErrorKind, OpError};
use miniz_oxide::deflate::compress_to_vec_zlib;
use miniz_oxide::inflate::decompress_to_vec_zlib_with_limit;
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const BRANCH: &str = "refs/heads/history";
const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_TREE_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 500_000;
const LEVEL: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub id: String,
    pub tree: String,
    pub parent: Option<String>,
    pub secs: u64,
    pub message: String,
}

pub struct Store {
    pub dir: PathBuf,
}

fn storage(path: &Path, e: impl std::fmt::Display) -> OpError {
    OpError::new(ErrorKind::Storage, format!("{}: {e}", path.display()))
}

fn damaged(what: &str) -> OpError {
    OpError::new(
        ErrorKind::Storage,
        format!("the local history is damaged ({what}) — nothing was changed"),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn blob_id(bytes: &[u8]) -> String {
    let mut data = format!("blob {}\0", bytes.len()).into_bytes();
    data.extend_from_slice(bytes);
    hex(&Sha1::digest(&data))
}

pub fn is_id(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn raw_id(id: &str) -> Option<[u8; 20]> {
    if !is_id(id) {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&id[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

enum Node {
    File(String),
    Dir(BTreeMap<String, Node>),
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Store, OpError> {
        for sub in [dir.join("objects"), dir.join("refs").join("heads")] {
            std::fs::create_dir_all(&sub).map_err(|e| storage(&sub, e))?;
        }
        for (name, text) in [
            ("HEAD", format!("ref: {BRANCH}\n")),
            (
                "config",
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = true\n"
                    .to_owned(),
            ),
        ] {
            let path = dir.join(name);
            if !path.is_file() {
                write_atomic(&path, text.as_bytes()).map_err(|e| storage(&path, e))?;
            }
        }
        Ok(Store { dir })
    }

    fn object_path(&self, id: &str) -> PathBuf {
        self.dir.join("objects").join(&id[..2]).join(&id[2..])
    }

    pub fn put(&self, kind: &str, body: &[u8]) -> Result<String, OpError> {
        let mut data = format!("{kind} {}\0", body.len()).into_bytes();
        data.extend_from_slice(body);
        let id = hex(&Sha1::digest(&data));
        let path = self.object_path(&id);
        if path.is_file() {
            return Ok(id);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| storage(parent, e))?;
        }
        write_atomic(&path, &compress_to_vec_zlib(&data, LEVEL)).map_err(|e| storage(&path, e))?;
        Ok(id)
    }

    pub fn get(&self, id: &str, kind: &str) -> Result<Vec<u8>, OpError> {
        if !is_id(id) {
            return Err(damaged("a bad object name"));
        }
        let path = self.object_path(id);
        let packed = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(damaged(&format!("object {id} is missing")));
            }
            Err(e) => return Err(storage(&path, e)),
        };
        let data = decompress_to_vec_zlib_with_limit(&packed, MAX_OBJECT_BYTES)
            .map_err(|_| damaged(&format!("object {id} cannot be unpacked")))?;
        if hex(&Sha1::digest(&data)) != id {
            return Err(damaged(&format!("object {id} does not match its name")));
        }
        let nul = data
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| damaged(&format!("object {id} has no header")))?;
        let header = std::str::from_utf8(&data[..nul])
            .map_err(|_| damaged(&format!("object {id} has a bad header")))?;
        let body = &data[nul + 1..];
        if header != format!("{kind} {}", body.len()) {
            return Err(damaged(&format!("object {id} is not a {kind}")));
        }
        Ok(body.to_vec())
    }

    pub fn head(&self) -> Result<Option<String>, OpError> {
        let path = self.dir.join(BRANCH);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let id = text.trim();
                if is_id(id) {
                    Ok(Some(id.to_owned()))
                } else {
                    Err(damaged("the latest point cannot be read"))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(storage(&path, e)),
        }
    }

    pub fn set_head(&self, id: &str) -> Result<(), OpError> {
        let path = self.dir.join(BRANCH);
        write_atomic(&path, format!("{id}\n").as_bytes()).map_err(|e| storage(&path, e))
    }

    pub fn write_tree(&self, files: &[(String, String)]) -> Result<String, OpError> {
        let mut root = BTreeMap::new();
        for (path, blob) in files {
            let parts: Vec<&str> = path.split('/').collect();
            if parts
                .iter()
                .any(|p| p.is_empty() || *p == "." || *p == "..")
            {
                return Err(OpError::new(
                    ErrorKind::Refused,
                    format!("{path} is not a safe path inside the project"),
                ));
            }
            insert(&mut root, &parts, blob)?;
        }
        self.write_dir(&root)
    }

    fn write_dir(&self, dir: &BTreeMap<String, Node>) -> Result<String, OpError> {
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (name, node) in dir {
            let (mode, id, key) = match node {
                Node::File(blob) => ("100644", blob.clone(), name.as_bytes().to_vec()),
                Node::Dir(sub) => {
                    let mut key = name.as_bytes().to_vec();
                    key.push(b'/');
                    ("40000", self.write_dir(sub)?, key)
                }
            };
            let raw = raw_id(&id).ok_or_else(|| damaged("a bad object name"))?;
            let mut entry = format!("{mode} {name}\0").into_bytes();
            entry.extend_from_slice(&raw);
            entries.push((key, entry));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let body: Vec<u8> = entries.into_iter().flat_map(|(_, e)| e).collect();
        self.put("tree", &body)
    }

    pub fn commit(
        &self,
        tree: &str,
        parent: Option<&str>,
        secs: u64,
        message: &str,
    ) -> Result<String, OpError> {
        let who = format!("ArkadianGuard <arkguard@localhost> {secs} +0000");
        let mut body = format!("tree {tree}\n");
        if let Some(p) = parent {
            body.push_str(&format!("parent {p}\n"));
        }
        body.push_str(&format!("author {who}\ncommitter {who}\n\n{message}"));
        self.put("commit", body.as_bytes())
    }

    pub fn read_commit(&self, id: &str) -> Result<Commit, OpError> {
        let body = self.get(id, "commit")?;
        let text = String::from_utf8(body).map_err(|_| damaged("a point is not text"))?;
        let (head, message) = text
            .split_once("\n\n")
            .ok_or_else(|| damaged("a point has no message"))?;
        let mut tree = None;
        let mut parent = None;
        let mut secs = None;
        for line in head.lines() {
            if let Some(t) = line.strip_prefix("tree ") {
                tree = Some(t.to_owned());
            } else if let Some(p) = line.strip_prefix("parent ") {
                parent = Some(p.to_owned());
            } else if let Some(c) = line.strip_prefix("committer ") {
                secs = c.rsplit(' ').nth(1).and_then(|s| s.parse::<u64>().ok());
            }
        }
        let tree = tree
            .filter(|t| is_id(t))
            .ok_or_else(|| damaged("a point has no file list"))?;
        if parent.as_deref().is_some_and(|p| !is_id(p)) {
            return Err(damaged("a point has a bad earlier point"));
        }
        Ok(Commit {
            id: id.to_owned(),
            tree,
            parent,
            secs: secs.ok_or_else(|| damaged("a point has no time"))?,
            message: message.to_owned(),
        })
    }

    pub fn commits(&self, max: usize) -> Result<Vec<Commit>, OpError> {
        let mut out = Vec::new();
        let mut next = self.head()?;
        while let Some(id) = next {
            if out.len() >= max {
                break;
            }
            let c = self.read_commit(&id)?;
            next = c.parent.clone();
            out.push(c);
        }
        Ok(out)
    }

    pub fn files(&self, tree: &str) -> Result<BTreeMap<String, String>, OpError> {
        let mut out = BTreeMap::new();
        self.walk(tree, "", 0, &mut 0, &mut out)?;
        Ok(out)
    }

    fn walk(
        &self,
        tree: &str,
        prefix: &str,
        depth: usize,
        seen: &mut usize,
        out: &mut BTreeMap<String, String>,
    ) -> Result<(), OpError> {
        if depth > MAX_TREE_DEPTH {
            return Err(damaged("folders nested too deep"));
        }
        let body = self.get(tree, "tree")?;
        let mut rest = body.as_slice();
        while !rest.is_empty() {
            let nul = rest
                .iter()
                .position(|b| *b == 0)
                .ok_or_else(|| damaged("a bad file list"))?;
            if rest.len() < nul + 21 {
                return Err(damaged("a bad file list"));
            }
            let meta = std::str::from_utf8(&rest[..nul]).map_err(|_| damaged("a bad file name"))?;
            let id = hex(&rest[nul + 1..nul + 21]);
            rest = &rest[nul + 21..];
            *seen += 1;
            if *seen > MAX_ENTRIES {
                return Err(damaged("too many entries"));
            }
            let (mode, name) = meta
                .split_once(' ')
                .ok_or_else(|| damaged("a bad file list"))?;
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains(['/', '\\', ':'])
                || name.chars().any(char::is_control)
            {
                return Err(damaged("a bad file name"));
            }
            let path = format!("{prefix}{name}");
            match mode {
                "40000" => self.walk(&id, &format!("{path}/"), depth + 1, seen, out)?,
                "100644" | "100755" => {
                    out.insert(path, id);
                }
                _ => return Err(damaged("an entry that is not a file or folder")),
            }
        }
        Ok(())
    }
}

fn insert(dir: &mut BTreeMap<String, Node>, parts: &[&str], blob: &str) -> Result<(), OpError> {
    let clash = || {
        OpError::new(
            ErrorKind::Internal,
            "a path is both a file and a folder".to_owned(),
        )
    };
    match parts {
        [] => Err(clash()),
        [name] => {
            if dir.contains_key(*name) {
                return Err(clash());
            }
            dir.insert((*name).to_owned(), Node::File(blob.to_owned()));
            Ok(())
        }
        [name, rest @ ..] => {
            let node = dir
                .entry((*name).to_owned())
                .or_insert_with(|| Node::Dir(BTreeMap::new()));
            match node {
                Node::Dir(sub) => insert(sub, rest, blob),
                Node::File(_) => Err(clash()),
            }
        }
    }
}

use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub struct SourceFile {
    pub path: PathBuf,
    pub name: String,
    pub bytes: Zeroizing<Vec<u8>>,
    identity: (u64, u64, i64, i64),
}

fn identity(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec())
}

impl SourceFile {
    pub fn read(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path).context("Cannot inspect attachment")?;
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "Attachments must be regular files, not folders or symlinks"
        );
        let path = path.canonicalize()?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("Attachment name must be UTF-8")?
            .to_owned();
        ensure!(
            !name.chars().any(char::is_control),
            "Attachment name contains control characters"
        );
        let bytes = Zeroizing::new(fs::read(&path).context("Cannot read attachment")?);
        let result = Self {
            path,
            name,
            bytes,
            identity: identity(&meta),
        };
        ensure!(
            result.unchanged(),
            "Attachment changed while reading; try again"
        );
        Ok(result)
    }

    pub fn unchanged(&self) -> bool {
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        meta.is_file()
            && !meta.file_type().is_symlink()
            && identity(&meta) == self.identity
            && fs::read(&self.path)
                .map(|v| Zeroizing::new(v).as_slice() == self.bytes.as_slice())
                .unwrap_or(false)
    }
}

fn expand(path: &str) -> Result<PathBuf> {
    if let Some(rest) = path.strip_prefix("~/") {
        Ok(crate::config::home()?.join(rest))
    } else {
        Ok(PathBuf::from(path))
    }
}

pub fn parse_attachments(raw: &str) -> Result<Vec<SourceFile>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let literal = expand(raw)?;
    let paths = if literal.exists() {
        vec![literal]
    } else {
        let words = shlex::split(raw)
            .context("Invalid file quoting; drag the files into Terminal again")?;
        words
            .iter()
            .map(|s| expand(s))
            .collect::<Result<Vec<_>>>()?
    };
    ensure!(
        !paths.is_empty(),
        "Enter file paths, or press Enter to skip"
    );
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    let mut names = HashSet::new();
    for path in paths {
        let file = SourceFile::read(&path)?;
        if !seen.insert(file.path.clone()) {
            continue;
        }
        ensure!(
            names.insert(file.name.clone()),
            "Two attachments have the same filename; rename one before importing"
        );
        files.push(file);
    }
    Ok(files)
}

pub fn add_attachments(files: &mut Vec<SourceFile>, raw: &str) -> Result<()> {
    let mut batch = parse_attachments(raw)?;
    batch.retain(|file| !files.iter().any(|existing| existing.path == file.path));
    ensure!(
        batch
            .iter()
            .all(|file| files.iter().all(|existing| existing.name != file.name)),
        "Two attachments have the same filename. Rename one before importing"
    );
    files.extend(batch);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachments_can_be_skipped_and_require_paths() -> Result<()> {
        assert!(parse_attachments("")?.is_empty());
        assert!(parse_attachments("'/definitely/missing").is_err());
        assert!(parse_attachments("/definitely/missing").is_err());
        Ok(())
    }

    #[test]
    fn accepts_dragged_multiple_files_and_detects_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let a = dir.path().join("a space.json");
        let b = dir.path().join("Юникод.env");
        fs::write(&a, b"{not parsed}")?;
        fs::write(&b, b"RAW=synthetic")?;
        let value = format!(
            "{} {}",
            shlex::try_quote(a.to_str().unwrap())?,
            shlex::try_quote(b.to_str().unwrap())?
        );
        let files = parse_attachments(&value)?;
        assert_eq!(files.len(), 2);
        assert!(files[0].unchanged());
        fs::write(&a, b"new bytes")?;
        assert!(!files[0].unchanged());
        assert!(parse_attachments(&format!("{} /definitely/missing", b.display())).is_err());
        Ok(())
    }

    #[test]
    fn rejects_directories_symlinks_and_duplicate_names() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let sub = dir.path().join("sub");
        fs::create_dir(&sub)?;
        let a = dir.path().join("same");
        let b = sub.join("same");
        fs::write(&a, "one")?;
        fs::write(&b, "two")?;
        assert!(SourceFile::read(&sub).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&a, &link)?;
        assert!(SourceFile::read(&link).is_err());
        assert!(parse_attachments(&format!("{} {}", a.display(), b.display())).is_err());
        let mut files = Vec::new();
        add_attachments(&mut files, a.to_str().unwrap())?;
        add_attachments(&mut files, a.to_str().unwrap())?;
        assert!(add_attachments(&mut files, b.to_str().unwrap()).is_err());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].bytes.as_slice(), b"one");
        Ok(())
    }
}

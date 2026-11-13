use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub enum Payload {
    Text(Zeroizing<String>),
    Files(Vec<SourceFile>),
}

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

fn looks_like_path(value: &str) -> bool {
    ["/", "./", "../", "~/", ".env"]
        .iter()
        .any(|prefix| value.starts_with(prefix))
}

pub fn parse(raw: Zeroizing<String>) -> Result<Payload> {
    ensure!(!raw.is_empty(), "Input cannot be empty");
    if let Some(text) = raw.strip_prefix("text:") {
        ensure!(!text.is_empty(), "Input cannot be empty");
        return Ok(Payload::Text(Zeroizing::new(text.to_owned())));
    }
    let trimmed = raw.trim();
    let literal = expand(trimmed)?;
    let paths = if literal.exists() {
        vec![literal]
    } else if let Some(words) = shlex::split(trimmed) {
        let paths = words
            .iter()
            .map(|s| expand(s))
            .collect::<Result<Vec<_>>>()?;
        let file_input =
            paths.iter().any(|p| p.exists()) || words.iter().any(|s| looks_like_path(s));
        if !file_input {
            return Ok(Payload::Text(raw));
        }
        paths
    } else {
        if looks_like_path(trimmed.trim_start_matches(['\'', '"'])) {
            bail!("Invalid file quoting; drag the files into Terminal again");
        }
        return Ok(Payload::Text(raw));
    };
    ensure!(!paths.is_empty(), "Input cannot be empty");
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
    Ok(Payload::Files(files))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_arbitrary_text_and_multiline_json_as_protected_text() -> Result<()> {
        for text in [
            "synthetic token",
            "{\n\"token\": \"synthetic\"\n}",
            "text:/not/a/file",
        ] {
            let Payload::Text(result) = parse(Zeroizing::new(text.to_owned()))? else {
                panic!("Expected text")
            };
            assert_eq!(result.as_str(), text.strip_prefix("text:").unwrap_or(text));
        }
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
        let Payload::Files(files) = parse(Zeroizing::new(value))? else {
            panic!("Expected files")
        };
        assert_eq!(files.len(), 2);
        assert!(files[0].unchanged());
        fs::write(&a, b"new bytes")?;
        assert!(!files[0].unchanged());
        assert!(
            parse(Zeroizing::new(format!(
                "{} /definitely/missing",
                b.display()
            )))
            .is_err()
        );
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
        assert!(parse(Zeroizing::new(format!("{} {}", a.display(), b.display()))).is_err());
        Ok(())
    }
}

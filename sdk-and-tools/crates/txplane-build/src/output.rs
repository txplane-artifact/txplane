//! Stage a set of generated files on the destination filesystem before publishing.
//!
//! Each replacement is a rename of a complete file. Ordinary publication errors
//! restore the previous files, including removed obsolete outputs. Callers must
//! serialize writers/readers of a multi-file set: this is not a crash-atomic
//! filesystem transaction. If rollback itself fails, backups are retained and
//! their location is included in the error.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_STAGE: AtomicU64 = AtomicU64::new(0);

pub struct OutputTransaction {
    destination: PathBuf,
    stage: PathBuf,
    retain: bool,
}

fn relative_file(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "output name must be a relative file path",
        ));
    }
    Ok(())
}

fn ordinary_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !meta.permissions().readonly() => Ok(true),
        Ok(_) => Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("output must be a writable regular file: {}", path.display()),
        )),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

impl OutputTransaction {
    pub fn new(destination: &Path) -> io::Result<Self> {
        let destination = if destination.as_os_str().is_empty() {
            Path::new(".")
        } else {
            destination
        };
        fs::create_dir_all(destination)?;
        for _ in 0..64 {
            let stage = destination.join(format!(
                ".txplane-output-{}-{}",
                std::process::id(),
                NEXT_STAGE.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&stage) {
                Ok(()) => {
                    return Ok(Self {
                        destination: destination.to_owned(),
                        stage,
                        retain: false,
                    });
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "cannot allocate output staging directory",
        ))
    }

    /// Create a private staged file. Drop/flush its writer before publishing.
    pub fn create(&self, name: &Path) -> io::Result<File> {
        relative_file(name)?;
        let path = self.stage.join("new").join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        File::options().write(true).create_new(true).open(path)
    }

    /// Publish exactly these names. A name without a staged file removes an old
    /// owned file; no directory or unrelated file is ever removed.
    pub fn publish(self, names: &[PathBuf]) -> io::Result<()> {
        self.publish_inner(names, |_| Ok(()))
    }

    fn publish_inner(
        mut self,
        names: &[PathBuf],
        mut before: impl FnMut(usize) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut unique = BTreeSet::new();
        let mut prepared = Vec::new();
        // Validate and back up the entire set before changing any destination.
        for name in names {
            relative_file(name)?;
            if !unique.insert(name) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "duplicate output name",
                ));
            }
            let target = self.destination.join(name);
            let staged = self.stage.join("new").join(name);
            let backup = self.stage.join("old").join(name);
            // Never follow a nested output directory symlink to unrelated inputs.
            let mut parent = self.destination.clone();
            for component in name.parent().unwrap().components() {
                parent.push(component);
                match fs::symlink_metadata(&parent) {
                    Ok(meta) if meta.is_dir() => {}
                    Ok(_) => {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            format!("output parent must be a directory: {}", parent.display()),
                        ));
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => fs::create_dir(&parent)?,
                    Err(error) => return Err(error),
                }
            }
            let existed = ordinary_file(&target)?;
            let replacement = ordinary_file(&staged)?;
            if replacement {
                File::open(&staged)?.sync_all()?;
            }
            if existed {
                fs::create_dir_all(backup.parent().unwrap())?;
                // A link keeps large artifacts out of memory and avoids a second
                // full write. Filesystems without hard links use a disk copy.
                if fs::hard_link(&target, &backup).is_err() {
                    fs::copy(&target, &backup)?;
                }
            }
            prepared.push((target, staged, backup, existed, replacement));
        }
        let mut completed = 0;
        let result = (|| {
            for (index, (target, staged, _, existed, replacement)) in prepared.iter().enumerate() {
                before(index)?;
                if *replacement {
                    fs::rename(staged, target)?;
                } else if *existed {
                    fs::remove_file(target)?;
                }
                completed += 1;
            }
            Ok(())
        })();
        if let Err(error) = result {
            let mut rollback_error = None;
            for (target, _, backup, existed, replacement) in prepared[..completed].iter().rev() {
                let restored = if *existed {
                    fs::rename(backup, target)
                } else if *replacement {
                    fs::remove_file(target)
                } else {
                    Ok(())
                };
                if let Err(restore_error) = restored {
                    rollback_error = Some(restore_error);
                }
            }
            if let Some(restore_error) = rollback_error {
                self.retain = true;
                return Err(io::Error::other(format!(
                    "publish failed: {error}; rollback failed: {restore_error}; backups retained at {}",
                    self.stage.display()
                )));
            }
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for OutputTransaction {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_dir_all(&self.stage);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn publication_error_rolls_back_replacements_deletions_and_new_files() {
        let root = std::env::temp_dir().join(format!(
            "output-rollback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("replace"), b"old").unwrap();
        fs::write(root.join("obsolete"), b"obsolete").unwrap();
        fs::write(root.join("unrelated"), b"keep").unwrap();
        let transaction = OutputTransaction::new(&root).unwrap();
        transaction
            .create(Path::new("replace"))
            .unwrap()
            .write_all(b"new")
            .unwrap();
        transaction
            .create(Path::new("added"))
            .unwrap()
            .write_all(b"added")
            .unwrap();
        let names = ["replace", "obsolete", "added", "last"].map(PathBuf::from);
        let result = transaction.publish_inner(&names, |index| {
            if index == 3 {
                Err(io::Error::other("injected publish failure"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(fs::read(root.join("replace")).unwrap(), b"old");
        assert_eq!(fs::read(root.join("obsolete")).unwrap(), b"obsolete");
        assert!(!root.join("added").exists());
        assert_eq!(fs::read(root.join("unrelated")).unwrap(), b"keep");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 3);
        fs::remove_dir_all(root).unwrap();
    }
}

//! Shared output policy for offline artifact reports. Inputs are never outputs.
//!
//! Callers enumerate references from the parsed manifest before verification.
//! An unreadable/undecodable manifest must not trigger a write: its referenced
//! inputs cannot be protected reliably. Consumers must always check exit status.

use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;

pub(crate) type Input = (PathBuf, &'static str);

pub(crate) struct ReportOutput {
    path: PathBuf,
    inputs: Vec<Input>,
}

/// Resolve existing ancestors, including symlinks, even for a missing input.
/// Do not collapse `symlink/..` lexically: it means the resolved target's parent.
fn resolved_path(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            _ => {
                resolved.push(component);
                match fs::symlink_metadata(&resolved) {
                    Ok(_) => resolved = resolved.canonicalize()?,
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
    Ok(resolved)
}

impl ReportOutput {
    pub(crate) fn new(path: &Path, inputs: Vec<Input>) -> Result<Self> {
        let output = Self {
            path: path.to_owned(),
            inputs,
        };
        output.check()?;
        Ok(output)
    }

    fn check(&self) -> Result<()> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "report output must not be a symlink: {}",
                    self.path.display()
                );
                ensure!(meta.is_file(), "report output must be a regular file");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    ensure!(meta.nlink() == 1, "report output must not be a hard link");
                }
                ensure!(!meta.permissions().readonly(), "report output is read-only");
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let target = resolved_path(&self.path).context("resolve report output")?;
        for (input, label) in &self.inputs {
            ensure!(
                target != resolved_path(input).with_context(|| format!("resolve {label}"))?,
                "report cannot overwrite {label}: {}",
                input.display()
            );
        }
        Ok(())
    }

    pub(crate) fn write(&self, report: &impl Serialize) -> Result<()> {
        // Serialize before touching disk; stage in the destination filesystem
        // and rename, so a failed/short write never leaves truncated JSON.
        let bytes = serde_json::to_vec_pretty(report)?;
        self.check()?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent).context("create report output directory")?;
        let (mut staged, mut file) = StagedReport::create(parent)?;
        file.write_all(&bytes).context("write report")?;
        file.sync_all().context("flush report")?;
        drop(file);
        self.check()?;
        fs::rename(&staged.path, &self.path).context("publish report")?;
        staged.published = true;
        Ok(())
    }
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct StagedReport {
    path: PathBuf,
    published: bool,
}

impl StagedReport {
    fn create(parent: &Path) -> Result<(Self, File)> {
        for _ in 0..64 {
            let path = parent.join(format!(
                ".txplane-report-{}-{}.tmp",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok((
                        Self {
                            path,
                            published: false,
                        },
                        file,
                    ))
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error).context("create temporary report"),
            }
        }
        bail!("cannot allocate temporary report")
    }
}

impl Drop for StagedReport {
    fn drop(&mut self) {
        if !self.published {
            // Only remove the private file created with create_new above.
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn verify<T: Serialize>(
    output: Option<&Path>,
    inputs: Vec<Input>,
    scope: &str,
    check: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let output = output
        .map(|path| ReportOutput::new(path, inputs))
        .transpose()?;
    match check() {
        Ok(report) => {
            if let Some(output) = output {
                output.write(&report)?;
            }
            Ok(report)
        }
        Err(error) => {
            if let Some(output) = output {
                let failure = serde_json::json!({
                    "schema": 1, "scope": scope, "artifact_validation": "FAIL",
                    "chain_admission": "NOT_RUN", "chain_execution": "NOT_RUN",
                    "error": format!("{error:#}"),
                });
                if let Err(write_error) = output.write(&failure) {
                    return Err(error.context(format!(
                        "failure report not updated: {write_error:#}; do not reuse an older report"
                    )));
                }
            }
            Err(error)
        }
    }
}

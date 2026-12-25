use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Ensures a directory (and missing parents) exists, rejects symlinks on the target,
/// and enforces 0700 permissions on the target directory.
pub fn ensure_secure_dir(dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to use symlinked state directory: {}",
                dir.display()
            );
        }
        if !meta.is_dir() {
            bail!(
                "state path exists and is not a directory: {}",
                dir.display()
            );
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
        return Ok(());
    }

    // Create missing parent directories first, then the final directory atomically.
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
    }

    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(e).with_context(|| format!("failed to create directory {}", dir.display()));
        }
    }

    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("failed to stat directory {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "refusing to use non-directory or symlinked path: {}",
            dir.display()
        );
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    Ok(())
}

/// Checks an existing path (if present) is neither a symlink nor a non-regular file.
/// If it exists, enforces 0600 permissions via O_NOFOLLOW + fstat + fchmod.
pub fn ensure_regular_file_0600(path: &Path, create: bool) -> Result<()> {
    if !create && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        ensure_secure_dir(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);

    let file = opts
        .open(path)
        .with_context(|| format!("refusing to open {} securely", path.display()))?;

    verify_regular_and_chmod_0600(&file, path)?;
    Ok(())
}

/// Rejects symlink or non-regular file for an optional sidecar file (e.g. SQLite -wal / -shm).
pub fn verify_optional_regular_0600(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                bail!(
                    "refusing to use symlink or non-regular file: {}",
                    path.display()
                );
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .with_context(|| format!("refusing to open {}", path.display()))?;
            verify_regular_and_chmod_0600(&file, path)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

/// Appends raw bytes to a 0600 regular file with O_NOFOLLOW (rejects symlinks and FIFOs).
pub fn append_secure_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_secure_dir(parent)?;
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("refusing to open {} for append", path.display()))?;

    verify_regular_and_chmod_0600(&file, path)?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write to {}", path.display()))?;
    Ok(())
}

/// Reads a secret or config file safely with O_NOFOLLOW and regular-file verification.
pub fn read_regular_file_utf8(path: &Path, max_bytes: usize) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| {
            format!(
                "refusing to read {} (symlink or inaccessible)",
                path.display()
            )
        })?;

    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("refusing to read non-regular file: {}", path.display());
    }
    if meta.size() as usize > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }

    let mut buf = String::new();
    file.take((max_bytes + 1) as u64)
        .read_to_string(&mut buf)
        .with_context(|| format!("failed to read UTF-8 from {}", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

fn verify_regular_and_chmod_0600(file: &File, path: &Path) -> Result<()> {
    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("non-regular file rejected: {}", path.display());
    }
    let fd = file.as_raw_fd();
    // SAFETY: fd is a live owned file descriptor held by `file`.
    let rc = unsafe { libc::fchmod(fd, 0o600) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(err).with_context(|| format!("fchmod 0600 failed on {}", path.display()));
    }
    Ok(())
}

pub fn current_uid() -> u32 {
    // SAFETY: getuid() is always safe and cannot fail.
    unsafe { libc::getuid() }
}

pub fn default_xdg_dir(env_key: &str, home_fallback: &str) -> PathBuf {
    if let Ok(val) = std::env::var(env_key)
        && !val.trim().is_empty()
    {
        return PathBuf::from(val);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(home_fallback)
}

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

pub const MAX_CONFIG_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_CONFIG_BYTES_U64: u64 = 1024 * 1024;
pub const MAX_HISTORY_READ_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_HISTORY_READ_BYTES_U64: u64 = 16 * 1024 * 1024;
const MAX_HISTORY_READ_BYTES_I64: i64 = 16 * 1024 * 1024;

/// Ensures a state directory exists, rejects symlinks on the target,
/// and enforces 0700 permissions ONLY on the target directory itself.
///
/// # Errors
///
/// Returns an error if `dir` is a symlink or non-directory, cannot be created,
/// or `chmod 0700` fails.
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

/// Ensures parent directory of an arbitrary file path exists WITHOUT mutating
/// permissions of existing directories (e.g. `/tmp` or `$PWD`).
///
/// # Errors
///
/// Returns an error if creating missing parent directories fails.
pub fn ensure_parent_dir_exists(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create parent directory {}", parent.display()))?;
    Ok(())
}

/// Checks an existing path (if present) is neither a symlink nor a non-regular file.
/// If it exists, enforces 0600 permissions via `O_NOFOLLOW` + fstat + fchmod.
///
/// # Errors
///
/// Returns an error if opening the file safely fails, it is not a regular file,
/// or `fchmod 0600` fails.
pub fn ensure_regular_file_0600(path: &Path, create: bool) -> Result<()> {
    if !create && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    ensure_parent_dir_exists(path)?;

    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);

    let file = opts
        .open(path)
        .with_context(|| format!("refusing to open {} securely", path.display()))?;

    verify_regular_and_chmod_0600(&file, path)?;
    Ok(())
}

/// Rejects symlink or non-regular file for an optional sidecar file (e.g. SQLite -wal/-shm/-journal).
///
/// # Errors
///
/// Returns an error if the sidecar exists and is a symlink or non-regular file,
/// cannot be opened safely, or `fchmod 0600` fails.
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
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path)
                .with_context(|| format!("refusing to open {}", path.display()))?;
            verify_regular_and_chmod_0600(&file, path)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

/// Appends raw bytes to a 0600 regular file with `O_NOFOLLOW` (rejects symlinks and FIFOs).
/// Does NOT chmod existing parent directories.
///
/// # Errors
///
/// Returns an error if the target is a symlink or non-regular file, cannot be opened,
/// `fchmod 0600` fails, or writing fails.
pub fn append_secure_file(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure_parent_dir_exists(path)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("refusing to open {} for append", path.display()))?;

    verify_regular_and_chmod_0600(&file, path)?;
    file.write_all(bytes)
        .with_context(|| format!("failed to write to {}", path.display()))?;
    Ok(())
}

/// Reads a config file safely: rejects symlinks (`O_NOFOLLOW`), FIFOs/non-regular files, and enforces a byte cap.
///
/// # Errors
///
/// Returns an error if `path` is a symlink or non-regular file, exceeds `MAX_CONFIG_BYTES`,
/// or cannot be read as UTF-8.
pub fn read_config_file_utf8(path: &Path) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| {
            format!(
                "refusing to open config {} (symlink or inaccessible)",
                path.display()
            )
        })?;

    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat config {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing to read non-regular config file: {}",
            path.display()
        );
    }
    if meta.size() > MAX_CONFIG_BYTES_U64 {
        bail!(
            "config file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_CONFIG_BYTES
        );
    }

    let mut buf = String::new();
    file.take(MAX_CONFIG_BYTES_U64.saturating_add(1))
        .read_to_string(&mut buf)
        .with_context(|| format!("failed to read UTF-8 config {}", path.display()))?;
    if buf.len() > MAX_CONFIG_BYTES {
        bail!(
            "config file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_CONFIG_BYTES
        );
    }
    Ok(buf)
}

/// Reads a secret file safely with `O_NOFOLLOW`, regular-file verification,
/// strict 0600-or-tighter permissions check (`mode & 0o077 == 0`), and byte limit.
///
/// # Errors
///
/// Returns an error if `path` is a symlink or non-regular file, has permissive permissions,
/// exceeds `max_bytes`, or cannot be read as UTF-8.
pub fn read_secret_file_utf8(path: &Path, max_bytes: usize) -> Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| {
            format!(
                "refusing to read secret file {} (symlink or inaccessible)",
                path.display()
            )
        })?;

    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing to read non-regular secret file: {}",
            path.display()
        );
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "refusing to read secret file {} with permissive mode {:04o} (run `chmod 0600`)",
            path.display(),
            mode
        );
    }
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.size() > max_bytes_u64 {
        bail!(
            "secret file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }

    let mut buf = String::new();
    file.take(max_bytes_u64.saturating_add(1))
        .read_to_string(&mut buf)
        .with_context(|| format!("failed to read UTF-8 from {}", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "secret file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

/// Reads the last `limit` lines from a regular non-symlink history file, bounded to `MAX_HISTORY_READ_BYTES`
/// from the end of the file to prevent OOM and FIFO hangs.
///
/// # Errors
///
/// Returns an error if `path` is a symlink or non-regular file, or cannot be seeked or read.
pub fn read_secure_tail_lines(path: &Path, limit: usize) -> Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| {
            format!(
                "refusing to open history file {} (symlink or inaccessible)",
                path.display()
            )
        })?;

    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!(
            "refusing to read non-regular history file: {}",
            path.display()
        );
    }

    let file_len = meta.size();
    let partial_start = file_len > MAX_HISTORY_READ_BYTES_U64;
    if partial_start {
        file.seek(SeekFrom::End(-MAX_HISTORY_READ_BYTES_I64))
            .with_context(|| format!("failed to seek {}", path.display()))?;
    }

    let mut raw = Vec::new();
    file.take(MAX_HISTORY_READ_BYTES_U64)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut text = String::from_utf8_lossy(&raw).into_owned();
    if partial_start && let Some(nl) = text.find('\n') {
        text.drain(..=nl);
    }
    let lines: Vec<String> = text.lines().map(String::from).collect();
    let start = lines.len().saturating_sub(limit);
    Ok(lines.into_iter().skip(start).collect())
}

fn verify_regular_and_chmod_0600(file: &File, path: &Path) -> Result<()> {
    let meta = file
        .metadata()
        .with_context(|| format!("failed to fstat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("non-regular file rejected: {}", path.display());
    }
    let fd = file.as_raw_fd();
    #[expect(
        unsafe_code,
        reason = "fchmod operates on the live owned file descriptor held by `file`"
    )]
    // SAFETY: fd is a live owned file descriptor held by `file`.
    let rc = unsafe { libc::fchmod(fd, 0o600) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(err).with_context(|| format!("fchmod 0600 failed on {}", path.display()));
    }
    Ok(())
}

#[must_use]
pub fn current_uid() -> u32 {
    #[expect(unsafe_code, reason = "libc::getuid has no safe std wrapper")]
    // SAFETY: getuid() is always safe and cannot fail.
    unsafe {
        libc::getuid()
    }
}

#[must_use]
pub fn default_xdg_dir(env_key: &str, home_fallback: &str) -> PathBuf {
    if let Ok(val) = std::env::var(env_key)
        && !val.trim().is_empty()
    {
        return PathBuf::from(val);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(home_fallback)
}

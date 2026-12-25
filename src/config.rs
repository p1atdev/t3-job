use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::fs_sec::{current_uid, default_xdg_dir, read_config_file_utf8};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    pub parallel: u32,
    #[serde(default)]
    pub gpu_lock: bool,
    #[serde(default = "default_true")]
    pub hide_cuda: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub group: Option<String>,
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_group_name")]
    pub default_group: String,
    #[serde(default)]
    pub pueue_bin: Option<String>,
    #[serde(default)]
    pub gpu_lock_path: Option<PathBuf>,
    #[serde(default = "default_groups")]
    pub groups: BTreeMap<String, GroupConfig>,
    #[serde(default)]
    pub default_env: BTreeMap<String, String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

fn default_group_name() -> String {
    "cpu-light".to_string()
}

pub fn default_groups() -> BTreeMap<String, GroupConfig> {
    let mut map = BTreeMap::new();
    map.insert(
        "gpu".to_string(),
        GroupConfig {
            parallel: 1,
            gpu_lock: true,
            hide_cuda: false,
        },
    );
    map.insert(
        "cpu-heavy".to_string(),
        GroupConfig {
            parallel: 1,
            gpu_lock: false,
            hide_cuda: true,
        },
    );
    map.insert(
        "cpu-light".to_string(),
        GroupConfig {
            parallel: 2,
            gpu_lock: false,
            hide_cuda: true,
        },
    );
    map.insert(
        "default".to_string(),
        GroupConfig {
            parallel: 1,
            gpu_lock: false,
            hide_cuda: true,
        },
    );
    map
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_group: default_group_name(),
            pueue_bin: None,
            gpu_lock_path: None,
            groups: default_groups(),
            default_env: BTreeMap::new(),
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub db_path: PathBuf,
    pub history_path: PathBuf,
    pub history_path_overridden: bool,
}

impl RuntimePaths {
    pub fn resolve(config_override: Option<&Path>, state_dir_override: Option<&Path>) -> Self {
        let config_path = if let Some(p) = config_override {
            p.to_path_buf()
        } else if let Ok(p) = std::env::var("T3_JOB_CONFIG")
            && !p.trim().is_empty()
        {
            PathBuf::from(p)
        } else {
            default_xdg_dir("XDG_CONFIG_HOME", ".config")
                .join("t3-job")
                .join("config.toml")
        };

        let state_dir = if let Some(p) = state_dir_override {
            p.to_path_buf()
        } else if let Ok(p) = std::env::var("T3_JOB_STATE_DIR")
            && !p.trim().is_empty()
        {
            PathBuf::from(p)
        } else {
            default_xdg_dir("XDG_STATE_HOME", ".local/state").join("t3-job")
        };

        let db_path = state_dir.join("state.sqlite3");
        let (history_path, history_path_overridden) = if let Ok(p) =
            std::env::var("T3_JOB_HISTORY_FILE")
            && !p.trim().is_empty()
        {
            (PathBuf::from(p), true)
        } else if let Ok(p) = std::env::var("RACING_JOB_HISTORY_FILE")
            && !p.trim().is_empty()
        {
            (PathBuf::from(p), true)
        } else {
            (state_dir.join("history.jsonl"), false)
        };

        Self {
            config_path,
            state_dir,
            db_path,
            history_path,
            history_path_overridden,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to inspect config {}", path.display()));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("refusing to load symlinked config file: {}", path.display());
                }
            }
        }
        let raw = read_config_file_utf8(path)?;
        let cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.groups.is_empty() {
            bail!("config must define at least one group");
        }
        if !self.groups.contains_key(&self.default_group) {
            bail!(
                "default_group '{}' is not defined in [groups]",
                self.default_group
            );
        }
        for (name, group) in &self.groups {
            validate_group_name(name)?;
            if group.parallel == 0 {
                bail!("group '{name}' must have parallel >= 1");
            }
        }
        for (key, val) in &self.default_env {
            validate_env_key(key)?;
            reject_control_chars(&format!("default_env.{key}"), val)?;
        }
        for (pname, profile) in &self.profiles {
            if let Some(g) = &profile.group
                && !self.groups.contains_key(g)
            {
                bail!("profile '{pname}' references unknown group '{g}'");
            }
            for (key, val) in &profile.env {
                validate_env_key(key)?;
                reject_control_chars(&format!("profiles.{pname}.env.{key}"), val)?;
            }
        }
        Ok(())
    }

    pub fn effective_pueue_bin(&self) -> String {
        if let Ok(bin) = std::env::var("PUEUE_BIN")
            && !bin.trim().is_empty()
        {
            return bin;
        }
        if let Some(bin) = &self.pueue_bin
            && !bin.trim().is_empty()
        {
            return bin.clone();
        }
        "pueue".to_string()
    }

    pub fn effective_gpu_lock_path(&self) -> PathBuf {
        if let Ok(lock) = std::env::var("T3_JOB_GPU_LOCK")
            && !lock.trim().is_empty()
        {
            return PathBuf::from(lock);
        }
        if let Ok(lock) = std::env::var("RACING_GPU_LOCK")
            && !lock.trim().is_empty()
        {
            return PathBuf::from(lock);
        }
        if let Some(lock) = &self.gpu_lock_path {
            return lock.clone();
        }
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| format!("/run/user/{}", current_uid()));
        PathBuf::from(runtime_dir).join("t3-job-gpu.lock")
    }

    pub fn group(&self, name: &str) -> Result<&GroupConfig> {
        self.groups.get(name).ok_or_else(|| {
            let allowed: Vec<&str> = self.groups.keys().map(|s| s.as_str()).collect();
            anyhow::anyhow!(
                "unsupported group '{name}' (allowed: {})",
                allowed.join(", ")
            )
        })
    }
}

/// Group name must start with an ASCII letter or digit and contain only `[A-Za-z0-9_-]`.
pub fn validate_group_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("invalid group name '{name}'");
    };
    if name.len() > 64
        || !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("invalid group name '{name}'");
    }
    Ok(())
}

pub fn validate_env_key(key: &str) -> Result<()> {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        bail!("environment variable name cannot be empty");
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!("invalid environment variable name '{key}'");
    }
    Ok(())
}

/// Rejects any Unicode/ASCII control character (C0 including NUL/LF/CR/TAB/ESC, DEL, and C1).
pub fn reject_control_chars(field: &str, val: &str) -> Result<()> {
    if val.chars().any(char::is_control) {
        bail!("{field} must not contain control characters");
    }
    Ok(())
}

pub fn parse_env_assignment(raw: &str) -> Result<(String, String)> {
    let Some((k, v)) = raw.split_once('=') else {
        bail!("invalid --env '{raw}' (expected KEY=VALUE)");
    };
    validate_env_key(k)?;
    reject_control_chars(&format!("--env '{k}'"), v)?;
    Ok((k.to_string(), v.to_string()))
}

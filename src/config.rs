use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::fs_sec::{current_uid, default_xdg_dir};

#[derive(Debug, Clone, Serialize, Deserialize)]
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
pub struct ProfileConfig {
    pub group: Option<String>,
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        let history_path = if let Ok(p) = std::env::var("T3_JOB_HISTORY_FILE")
            && !p.trim().is_empty()
        {
            PathBuf::from(p)
        } else {
            state_dir.join("history.jsonl")
        };

        Self {
            config_path,
            state_dir,
            db_path,
            history_path,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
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
        for key in self.default_env.keys() {
            validate_env_key(key)?;
        }
        for (pname, profile) in &self.profiles {
            if let Some(g) = &profile.group
                && !self.groups.contains_key(g)
            {
                bail!("profile '{pname}' references unknown group '{g}'");
            }
            for key in profile.env.keys() {
                validate_env_key(key)?;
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

pub fn validate_group_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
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

pub fn parse_env_assignment(raw: &str) -> Result<(String, String)> {
    if raw.contains('\0') {
        bail!("environment assignment must not contain NUL bytes");
    }
    let Some((k, v)) = raw.split_once('=') else {
        bail!("invalid --env '{raw}' (expected KEY=VALUE)");
    };
    validate_env_key(k)?;
    Ok((k.to_string(), v.to_string()))
}

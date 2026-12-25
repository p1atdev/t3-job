pub mod cli;
pub mod config;
pub mod fs_sec;
pub mod mcp;
pub mod pueue;
pub mod security;
pub mod store;
pub mod watcher;
pub mod webhook;

use std::path::Path;

use anyhow::Result;

use crate::config::{Config, RuntimePaths};
use crate::pueue::PueueClient;
use crate::store::StateStore;
use crate::webhook::WebhookClient;

pub struct AppContext {
    pub paths: RuntimePaths,
    pub config: Config,
    pub pueue: PueueClient,
    pub webhook: WebhookClient,
}

impl AppContext {
    pub fn load(config_override: Option<&Path>, state_dir_override: Option<&Path>) -> Result<Self> {
        let paths = RuntimePaths::resolve(config_override, state_dir_override);
        let config = Config::load(&paths.config_path)?;
        let pueue = PueueClient::new(config.effective_pueue_bin());
        let webhook = WebhookClient::new();
        Ok(Self {
            paths,
            config,
            pueue,
            webhook,
        })
    }

    pub fn open_store(&self) -> Result<StateStore> {
        StateStore::open(&self.paths)
    }
}

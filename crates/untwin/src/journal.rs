use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::backend::{Failure, Resource, ResourceKind, Result};

const DEFAULT_DIR: &str = "/var/lib/untwin";

#[derive(Clone)]
pub struct StateDir {
    path: PathBuf,
}

impl StateDir {
    pub fn configured(path: Option<PathBuf>) -> Self {
        let path = path
            .or_else(|| std::env::var_os("UNTWIN_STATE_DIR").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DIR));
        Self {
            path: std::path::absolute(&path).unwrap_or(path),
        }
    }

    fn open(&self, create: bool) -> io::Result<File> {
        if create && !self.path.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.path)?;
            if let Some(parent) = self.path.parent() {
                File::open(if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                })?
                .sync_all()?;
            }
        }
        let metadata = fs::symlink_metadata(&self.path)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o777 != 0o700
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "state directory must be owned by the current user and have mode 0700",
            ));
        }
        File::open(&self.path)
    }

    pub fn recovery(&self, run: &str) -> String {
        let command = format!("untwin clean --run {run}");
        if self.path == Path::new(DEFAULT_DIR) {
            command
        } else {
            format!(
                "{command} --state-dir '{}'",
                self.path.to_string_lossy().replace('\'', "'\\''")
            )
        }
    }

    fn path(&self, run: &str) -> PathBuf {
        self.path.join(format!("{run}.json"))
    }

    pub fn lock(&self, name: &str) -> Result<File> {
        self.open(true).map_err(state_error)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(self.path.join(format!("{name}.lock")))
            .map_err(state_error)?;
        file.try_lock().map_err(|error| {
            Failure::new(
                3,
                "Cannot lock untwin state",
                error.to_string(),
                "untwin clean",
            )
        })?;
        Ok(file)
    }

    pub fn save(&self, journal: &Journal) -> Result<()> {
        let dir = self.open(true).map_err(state_error)?;
        let temp = self
            .path
            .join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
        let result = (|| {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            serde_json::to_writer(&file, journal)?;
            file.sync_all()?;
            fs::rename(&temp, self.path(&journal.run_id))?;
            dir.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result.map_err(state_error)
    }

    pub fn read(&self, run: &str) -> Result<Option<Journal>> {
        let result = (|| {
            self.open(false)?;
            let path = self.path(run);
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.is_file() || metadata.mode() & 0o777 != 0o600 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "journal must have mode 0600",
                ));
            }
            let journal: Journal = serde_json::from_reader(File::open(path)?)?;
            if journal.run_id != run
                || !valid_id(&journal.nonce)
                || journal
                    .api_address
                    .as_ref()
                    .is_some_and(|address| address.parse::<virtax::Api>().is_err())
            {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "journal identity is invalid",
                ));
            }
            Ok(journal)
        })();
        match result {
            Ok(journal) => Ok(Some(journal)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(state_error(error)),
        }
    }

    pub fn list(&self) -> Result<Vec<String>> {
        match self.open(false) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(state_error(error)),
        }
        let mut runs = Vec::new();
        for entry in fs::read_dir(&self.path).map_err(state_error)? {
            let name = entry.map_err(state_error)?.file_name();
            if let Some(run) = name
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .filter(|run| valid_id(run))
            {
                runs.push(run.to_owned());
            }
        }
        runs.sort_unstable();
        Ok(runs)
    }

    pub fn remove(&self, journal: &Journal) -> Result<()> {
        let dir = self.open(false).map_err(state_error)?;
        fs::remove_file(self.path(&journal.run_id)).map_err(state_error)?;
        if let Err(error) = dir.sync_all() {
            let _ = self.save(journal);
            return Err(state_error(error));
        }
        Ok(())
    }

    pub fn drop_run_lock(&self, run: &str) {
        // Run IDs are single-use. A later recovery checks for its journal under
        // the lock before changing anything.
        let _ = fs::remove_file(self.path.join(format!("run-{run}.lock")));
    }
}

pub fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn state_error(error: io::Error) -> Failure {
    Failure::new(
        3,
        "Cannot access untwin state",
        error.to_string(),
        "untwin clean",
    )
}

#[derive(Deserialize, Serialize)]
pub struct Journal {
    pub run_id: String,
    pub nonce: String,
    pub point: String,
    pub api_address: Option<String>,
    pub start_time: u64,
    #[serde(
        default,
        rename = "create_unknown",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub legacy_create_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_create: Option<PendingCreate>,
    pub resources: BTreeSet<Resource>,
}

#[derive(Deserialize, Serialize)]
pub struct PendingCreate {
    pub kind: ResourceKind,
    pub name: String,
}

impl Journal {
    pub fn check_api(&self, current: &str) -> Result<()> {
        if self.api_address.as_deref() == Some(current) {
            return Ok(());
        }
        Err(Failure::args(format!(
            "journal API address {} differs from the current API address {current}",
            self.api_address.as_deref().unwrap_or("(unrecorded)"),
        )))
    }

    pub fn new(point: &str, api_address: &str) -> Self {
        Self {
            run_id: uuid::Uuid::new_v4().simple().to_string(),
            nonce: uuid::Uuid::new_v4().simple().to_string(),
            point: point.into(),
            api_address: Some(api_address.into()),
            start_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            legacy_create_unknown: false,
            pending_create: None,
            resources: BTreeSet::new(),
        }
    }
}

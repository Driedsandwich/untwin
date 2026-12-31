use std::{fs::File, io::Write, time::Duration};

use serde::Serialize;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::{
    backend::{
        API_CALL, CreateIdentity, Failure, LABEL, Machine, NONCE_LABEL, Phase, Point, READY,
        Resource, ResourceKind as Kind, ResourceState, Result, Virtax, check_cancel, deadline,
        interruptible, validate_point, wait,
    },
    journal::{Journal, PendingCreate, StateDir},
    sdk::validate_machine,
};

#[derive(Default, Serialize)]
pub struct Cleanup {
    pub run_id: String,
    pub verified: bool,
    pub removed: Vec<Resource>,
    pub remaining: Vec<Remaining>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unanswered_create: Option<UnansweredCreate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub forgotten: Vec<ForgottenCreate>,
    #[serde(skip)]
    pub recovery: String,
    #[serde(skip)]
    state_error: Option<Failure>,
}

#[derive(Default, Serialize)]
pub struct UnansweredCreate {
    pub kind: Option<Kind>,
    pub name: Option<String>,
    pub candidates: Option<Vec<String>>,
}

#[derive(Default, Serialize)]
pub struct ForgottenCreate {
    pub kind: Option<Kind>,
    pub name: Option<String>,
}

#[derive(Serialize)]
pub struct Remaining {
    #[serde(flatten)]
    pub resource: Resource,
    pub reason: String,
}

impl Cleanup {
    pub fn failed(&self) -> bool {
        !self.run_id.is_empty() && !self.verified && self.forgotten.is_empty()
    }

    pub fn failure(&self) -> Failure {
        if let Some(error) = &self.state_error {
            let mut error = error.clone();
            error.next = self.recovery.clone();
            return error;
        }
        Failure::new(
            1,
            "Cleanup failed",
            if self.unanswered_create.is_some() {
                "the journal needs operator review for an unanswered create"
            } else {
                "some resources could not be verified"
            },
            self.recovery.clone(),
        )
    }
}

pub struct Attempt<T> {
    pub result: Result<T>,
    pub cleanup: Cleanup,
}

pub struct Fork {
    pub id: String,
    pub machine: Machine,
    pub resumed: Instant,
}

pub struct Transaction<'a, V> {
    api: &'a V,
    cancel: &'a CancellationToken,
    state: &'a StateDir,
    settle: Duration,
    pub journal: Journal,
    run_lock: Option<File>,
}

impl<'a, V: Virtax> Transaction<'a, V> {
    pub fn new(
        api: &'a V,
        cancel: &'a CancellationToken,
        state: &'a StateDir,
        settle: Duration,
        point: &str,
    ) -> Self {
        Self {
            api,
            cancel,
            state,
            settle,
            journal: Journal::new(point, api.api_address()),
            run_lock: None,
        }
    }

    fn identity(&self) -> CreateIdentity<'_> {
        CreateIdentity {
            id: &self.journal.run_id,
            nonce: &self.journal.nonce,
            name: &self.journal.pending_create.as_ref().unwrap().name,
        }
    }

    fn creating(&mut self, kind: Kind) -> Result<()> {
        check_cancel(self.cancel)?;
        let lock = self
            .run_lock
            .is_none()
            .then(|| self.state.lock(&format!("run-{}", self.journal.run_id)))
            .transpose()?;
        assert!(self.journal.pending_create.is_none());
        self.journal.pending_create = Some(PendingCreate {
            kind,
            name: format!(
                "untwin-{}-{}",
                self.journal.run_id,
                uuid::Uuid::new_v4().simple()
            ),
        });
        if let Err(error) = self.state.save(&self.journal) {
            self.journal.pending_create = None;
            return Err(error);
        }
        if let Some(lock) = lock {
            self.run_lock = Some(lock);
            let _ = writeln!(
                std::io::stderr(),
                "untwin run {} starting",
                self.journal.run_id
            );
        }
        Ok(())
    }

    fn created(&mut self, result: Result<String>) -> Result<String> {
        if result.as_ref().is_err_and(|error| error.outcome_unknown) {
            return result;
        }
        let pending = self.journal.pending_create.take().unwrap();
        if let Ok(id) = &result {
            self.journal.resources.insert(Resource {
                kind: pending.kind,
                id: id.clone(),
            });
        }
        self.state.save(&self.journal)?;
        result
    }

    pub async fn network(&mut self) -> Result<String> {
        self.creating(Kind::Network)?;
        let result = deadline(
            API_CALL,
            "Cannot create the run network",
            self.api.create_network(self.identity()),
        )
        .await;
        self.created(result)
    }

    pub async fn fork(
        &mut self,
        point: &Point,
        network: &str,
        worker: Option<&str>,
    ) -> Result<Fork> {
        let mut disks = point.disks.clone();
        for disk in &mut disks {
            self.creating(Kind::Disk)?;
            let result = deadline(
                API_CALL,
                "Cannot copy a point disk",
                self.api.copy_disk(self.identity(), &disk.id),
            )
            .await;
            disk.id = self.created(result)?;
        }
        for disk in &disks {
            interruptible(
                self.cancel,
                deadline(
                    READY,
                    "Cannot wait for a disk copy",
                    self.api.disk_ready(&disk.id),
                ),
            )
            .await?;
        }
        self.creating(Kind::Machine)?;
        let result = deadline(
            API_CALL,
            "Cannot create the fork",
            self.api
                .create_machine(self.identity(), point, &disks, network, worker),
        )
        .await;
        let id = self.created(result)?;
        let machine = interruptible(
            self.cancel,
            deadline(
                READY,
                "Cannot wait for the fork to run",
                self.api.running(&id),
            ),
        )
        .await?;
        let resumed = Instant::now();
        validate_machine(&machine)?;
        wait(self.cancel, self.settle).await?;
        Ok(Fork {
            id,
            machine,
            resumed,
        })
    }

    pub async fn pause(&self, machine: &str) -> Result<()> {
        check_cancel(self.cancel)?;
        deadline(API_CALL, "Cannot pause the fork", self.api.pause(machine)).await?;
        check_cancel(self.cancel)
    }

    pub async fn paused_source(&self, machine: &str) -> Result<Machine> {
        let source = interruptible(
            self.cancel,
            deadline(
                API_CALL,
                "Cannot read the source machine",
                self.api.machine(machine),
            ),
        )
        .await?;
        if (source.phase, source.wanted) != (Phase::Paused, Phase::Paused) {
            return Err(Failure::args(
                "the source machine must be paused with wanted phase paused. Run vx machine pause first and vx machine resume afterward",
            ));
        }
        Ok(source)
    }

    pub async fn capture_source(&mut self, machine: &str) -> Result<(Machine, Result<String>)> {
        let source = self.paused_source(machine).await?;
        self.creating(Kind::Point)?;
        Ok((source, self.capture_prepared(machine).await))
    }

    pub async fn capture(&mut self, machine: &str) -> Result<String> {
        self.creating(Kind::Point)?;
        self.capture_prepared(machine).await
    }

    async fn capture_prepared(&mut self, machine: &str) -> Result<String> {
        let result = deadline(
            API_CALL,
            "Cannot capture the source machine",
            self.api.capture(self.identity(), machine),
        )
        .await;
        self.created(result)
    }

    pub async fn point(&self, id: &str) -> Result<Point> {
        let point = interruptible(
            self.cancel,
            deadline(READY, "Cannot wait for the point", self.api.point(id)),
        )
        .await?;
        validate_point(&point)?;
        Ok(point)
    }

    pub async fn finish<T>(self, result: Result<T>) -> Attempt<T> {
        let cleanup = if self.run_lock.is_some() {
            sweep(self.api, self.state, &self.journal, false).await
        } else {
            Cleanup::default()
        };
        let result = if result.is_ok() && self.cancel.is_cancelled() {
            Err(Failure::interrupted())
        } else {
            result
        };
        Attempt { result, cleanup }
    }
}

pub async fn clean(
    api: &impl Virtax,
    state: &StateDir,
    run: &str,
    forget: bool,
) -> Result<Cleanup> {
    let _run_lock = state.lock(&format!("run-{run}"))?;
    let journal = state
        .read(run)?
        .ok_or_else(|| Failure::args("no journal matches this run ID"))?;
    journal.check_api(api.api_address())?;
    Ok(sweep(api, state, &journal, forget).await)
}

async fn sweep(api: &impl Virtax, state: &StateDir, journal: &Journal, forget: bool) -> Cleanup {
    let run = &journal.run_id;
    let mut cleanup = Cleanup {
        run_id: run.clone(),
        recovery: state.recovery(run),
        ..Cleanup::default()
    };
    if forget {
        cleanup.recovery.push_str(" --forget");
    }
    for resource in &journal.resources {
        let outcome = deadline(
            API_CALL,
            "Cannot verify cleanup of a resource",
            remove_created(api, journal, resource),
        )
        .await;
        match outcome {
            Ok(true) => cleanup.removed.push(resource.clone()),
            Ok(false) => {}
            Err(error) => cleanup.remaining.push(Remaining {
                resource: resource.clone(),
                reason: error.why,
            }),
        }
    }
    if !forget {
        cleanup.unanswered_create = if let Some(pending) = &journal.pending_create {
            let candidates = deadline(
                Duration::from_secs(5),
                "Cannot list candidates for the unanswered create",
                api.list_by_name(pending.kind, &pending.name),
            )
            .await
            .ok()
            .map(|mut ids| {
                ids.sort_unstable();
                ids.dedup();
                ids
            });
            Some(UnansweredCreate {
                kind: Some(pending.kind),
                name: Some(pending.name.clone()),
                candidates,
            })
        } else {
            journal
                .legacy_create_unknown
                .then(UnansweredCreate::default)
        };
    }
    if cleanup.remaining.is_empty() && cleanup.unanswered_create.is_none() {
        match state.remove(journal) {
            Ok(()) => {
                state.drop_run_lock(run);
                if forget {
                    if let Some(pending) = &journal.pending_create {
                        cleanup.forgotten.push(ForgottenCreate {
                            kind: Some(pending.kind),
                            name: Some(pending.name.clone()),
                        });
                    } else if journal.legacy_create_unknown {
                        cleanup.forgotten.push(ForgottenCreate::default());
                    }
                }
                cleanup.verified = cleanup.forgotten.is_empty();
            }
            Err(error) => cleanup.state_error = Some(error),
        }
    }
    cleanup
}

async fn remove_created(api: &impl Virtax, journal: &Journal, resource: &Resource) -> Result<bool> {
    let check_labels = |status: &ResourceState| {
        if status.labels.get(LABEL) == Some(&journal.run_id)
            && status.labels.get(NONCE_LABEL) == Some(&journal.nonce)
        {
            Ok(())
        } else {
            Err(Failure::measure(
                "Cannot verify cleanup of a resource",
                "the resource still exists and its labels do not match the run",
            ))
        }
    };
    if let Some(status) = api.inspect(resource).await? {
        check_labels(&status)?;
        if status.needs_stop {
            let stopped = api.stop(&resource.id).await;
            if let Some(fresh) = api.inspect(resource).await? {
                check_labels(&fresh)?;
                if fresh.needs_stop {
                    return stopped.and(Err(Failure::measure(
                        "Cannot remove the resource",
                        "the machine is still running",
                    )));
                }
            }
        }
    }
    // A GET can miss a resource on a lagging control node. This ID came
    // from our create journal, so send the remove even if GET returned NoSuch.
    let removed = api.remove(resource).await;
    if matches!(removed, Ok(false)) {
        return Ok(false);
    }
    match api.inspect(resource).await? {
        None => removed,
        Some(status) => {
            check_labels(&status)?;
            removed.and(Err(Failure::measure(
                "Cannot verify removal",
                "the resource is still present",
            )))
        }
    }
}

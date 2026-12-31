use std::net::IpAddr;

use async_trait::async_trait;
use tokio_stream::{StreamExt, iter};
use virtax::{
    Api, ApiKey, Architecture, Block, Client, DiskState, Egress, Ended, Exec, Kind, Missing, Net,
    Phase as SdkPhase, PointState, Typed, Written,
};

use crate::backend::{
    CreateIdentity, DiskSpec, Failure, GuestCommand, LABEL, Machine, NONCE_LABEL, Phase, Point,
    Program, Resource, ResourceKind, ResourceState, Result, Virtax, too_large, validate_point,
};

pub struct Sdk(Client, String);

impl Sdk {
    pub fn configured_api() -> Result<Api> {
        let value = required_env("VIRTAX_API")?;
        value.trim().parse().map_err(|_| invalid_env("VIRTAX_API"))
    }

    pub async fn connect(api: Api) -> Result<Self> {
        let address = api_address(&api);
        let key: ApiKey = required_env("VIRTAX_API_KEY")?
            .parse()
            .map_err(|_| invalid_env("VIRTAX_API_KEY"))?;
        Client::connect(&api, key)
            .await
            .map(|client| Self(client, address))
            .map_err(|error| api_error("Cannot connect to Virtax", error))
    }

    pub async fn check_api(&self) -> Result<()> {
        self.0
            .points()
            .list()
            .await
            .map(|_| ())
            .map_err(|error| api_error("Cannot check Virtax access", error))
    }
}

pub fn api_address(api: &Api) -> String {
    match api {
        Api::Own(name) => name
            .as_str()
            .parse::<IpAddr>()
            .map_or_else(|_| name.as_str().to_ascii_lowercase(), |ip| ip.to_string()),
        Api::Outside(endpoint) => format!("https://{}", endpoint.host().to_ascii_lowercase()),
    }
}

fn required_env(name: &str) -> Result<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_env(name))
}

fn invalid_env(name: &str) -> Failure {
    Failure::new(
        1,
        "Cannot connect to Virtax",
        format!("{name} must be set to a valid value"),
        "untwin doctor",
    )
}

// Use the typed Virtax reasons that return fixed sentences. Variants
// with server-provided text, and transport errors, get local descriptions.
fn api_error(what: &'static str, error: virtax::Error) -> Failure {
    use virtax::{Conflict, Error, Exhausted, Forbidden, Invalid, Transport, Unavailable, Unready};
    let why = match &error {
        Error::Invalid(Invalid::Other { .. }) => "Virtax rejected the request",
        Error::Invalid(Invalid::OverLimit { .. }) => "the request exceeds a Virtax limit",
        Error::Invalid(error) => error.reason(),
        Error::Missing(Missing::Other { .. }) => "Virtax could not find the requested resource",
        Error::Missing(error) => error.reason(),
        Error::Conflict(Conflict::Other { .. }) => "the resource is in an incompatible state",
        Error::Conflict(Conflict::NotReady { what }) => match what {
            Unready::Disk(_) => "the disk is still being made",
            Unready::Point(_) => "the point is still being made",
        },
        Error::Conflict(error) => error.reason(),
        Error::Exhausted(Exhausted::Other { .. }) => "the cluster has insufficient resources",
        Error::Exhausted(error) => error.reason(),
        Error::Forbidden(Forbidden::Other { .. }) => "Virtax denied access",
        Error::Forbidden(error) => error.reason(),
        Error::Unavailable(Unavailable::Other { .. }) => "the control API is unavailable",
        Error::Unavailable(Unavailable::OutcomeUnknown { .. }) => {
            "the operation's outcome is unknown"
        }
        Error::Unavailable(Unavailable::NotBuilt { .. }) => {
            "the control API has not implemented this operation in full"
        }
        Error::Unavailable(error) => error.reason(),
        Error::Transport(Transport::Unreachable { .. }) => "the control API cannot be reached",
        Error::Transport(_) => "the control API connection failed",
        _ => "the Virtax API operation failed",
    };
    let mut failure = Failure::measure(what, why);
    failure.guest_unreachable =
        matches!(error, Error::Unavailable(Unavailable::Unreachable { .. }));
    failure.outcome_unknown = matches!(
        error,
        Error::Unavailable(Unavailable::OutcomeUnknown { .. } | Unavailable::Other { .. })
            | Error::Transport(_)
    );
    failure
}

pub(crate) fn exec_error(what: &'static str, error: virtax::Error) -> Failure {
    let mut failure = api_error(what, error);
    if failure.guest_unreachable {
        failure.why.push_str(
            ". Guest exec may disconnect in the first few seconds after starting from a point \
             captured with an older version of Virtax. Recapture the point with the current \
             Virtax version or increase --settle before retrying.",
        );
    }
    failure
}

fn phase(value: SdkPhase) -> Phase {
    match value {
        SdkPhase::Running => Phase::Running,
        SdkPhase::Paused => Phase::Paused,
        SdkPhase::Stopped | SdkPhase::Hibernated => Phase::Stopped,
        _ => Phase::Other,
    }
}

fn machine_info(machine: virtax::Machine) -> Machine {
    Machine {
        worker: machine.on.map(String::from),
        phase: phase(machine.phase),
        wanted: phase(machine.wanted),
        from: machine.from.map(|point| point.to_string()),
        eth0: machine
            .shape
            .nets()
            .find(|net| net.name == "eth0")
            .and_then(|net| net.address.as_deref())
            .and_then(|address| address.split('/').next())
            .and_then(|address| address.parse().ok()),
        oci: machine.shape.kind == Kind::Oci && machine.needs.architecture == Architecture::X86_64,
        memory: machine.shape.memory.whole(),
    }
}

fn point_info(point: &virtax::Point) -> Point {
    let disks = point
        .disks
        .iter()
        .map(|disk| DiskSpec {
            name: disk.name.clone(),
            id: disk.disk.to_string(),
            mount_at: point
                .shape
                .blocks()
                .find(|block| block.name == disk.name)
                .and_then(|block| block.mount_at.clone()),
        })
        .collect();
    Point {
        id: point.id.to_string(),
        memory: point.shape.memory.whole(),
        oci: point.shape.kind == Kind::Oci,
        x86_64: point.needs.architecture == Architecture::X86_64,
        disks,
        nets: point.shape.nets().map(|net| net.name.clone()).collect(),
    }
}

fn arrived(arrival: virtax::Arrival, what: &'static str) -> Result<()> {
    match arrival {
        virtax::Arrival::Arrived(_) => Ok(()),
        virtax::Arrival::CalledOff { .. } => Err(Failure::measure(
            what,
            "Virtax called off the machine transition",
        )),
        virtax::Arrival::Overtaken(_) => Err(Failure::measure(
            what,
            "the requested machine phase changed during the transition",
        )),
    }
}

fn gone(error: &virtax::Error, kind: ResourceKind) -> bool {
    matches!(
        (kind, error),
        (
            ResourceKind::Machine,
            virtax::Error::Missing(Missing::NoSuchMachine { .. })
        ) | (
            ResourceKind::Point,
            virtax::Error::Missing(Missing::NoSuchPoint { .. })
        ) | (
            ResourceKind::Disk,
            virtax::Error::Missing(Missing::NoSuchDisk { .. })
        ) | (
            ResourceKind::Network,
            virtax::Error::Missing(Missing::NoSuchNetwork { .. })
        )
    )
}

fn present<T>(
    reply: std::result::Result<T, virtax::Error>,
    kind: ResourceKind,
) -> Result<Option<T>> {
    match reply {
        Ok(resource) => Ok(Some(resource)),
        Err(error) if gone(&error, kind) => Ok(None),
        Err(error) => Err(api_error("Cannot clean up the recorded resource", error)),
    }
}

#[async_trait]
impl Virtax for Sdk {
    fn api_address(&self) -> &str {
        &self.1
    }

    async fn point(&self, id: &str) -> Result<Point> {
        let handle = self.0.point(id);
        let point = handle
            .get()
            .await
            .map_err(|error| api_error("Cannot read the point", error))?;
        let info = point_info(&point);
        validate_point(&info)?;
        let point = match point.state {
            PointState::Keeping => handle
                .ready()
                .await
                .map_err(|error| api_error("Cannot wait for the point", error))?,
            _ => point,
        };
        if point.state != PointState::Ready || point.doubtful.is_some() {
            return Err(Failure::measure(
                "Cannot fork the point",
                "the point failed or its contents are in doubt",
            ));
        }
        Ok(info)
    }

    async fn machine(&self, id: &str) -> Result<Machine> {
        self.0
            .machine(id)
            .get()
            .await
            .map(machine_info)
            .map_err(|error| api_error("Cannot read the machine", error))
    }

    async fn create_network(&self, run: CreateIdentity<'_>) -> Result<String> {
        self.0
            .networks()
            .create()
            .name(run.name)
            .label(LABEL, run.id)
            .label(NONCE_LABEL, run.nonce)
            .await
            .map(|net| net.id.to_string())
            .map_err(|error| api_error("Cannot create the run network", error))
    }

    async fn copy_disk(&self, run: CreateIdentity<'_>, disk: &str) -> Result<String> {
        self.0
            .disk(disk)
            .copy()
            .name(run.name)
            .label(LABEL, run.id)
            .label(NONCE_LABEL, run.nonce)
            .await
            .map(|disk| disk.id.to_string())
            .map_err(|error| api_error("Cannot copy a point disk", error))
    }

    async fn disk_ready(&self, disk: &str) -> Result<()> {
        let disk = self
            .0
            .disk(disk)
            .ready()
            .await
            .map_err(|error| api_error("Cannot wait for a disk copy", error))?;
        if disk.state != DiskState::Ready || disk.doubtful.is_some() {
            return Err(Failure::measure(
                "Cannot use the disk copy",
                "the disk failed or its contents are in doubt",
            ));
        }
        if let Some(worker) = disk.lost {
            return Err(api_error(
                "Cannot use the disk copy",
                virtax::Error::Conflict(virtax::Conflict::DiskLost {
                    disk: disk.id,
                    worker,
                }),
            ));
        }
        Ok(())
    }

    async fn create_machine(
        &self,
        run: CreateIdentity<'_>,
        point: &Point,
        disks: &[DiskSpec],
        network: &str,
        worker: Option<&str>,
    ) -> Result<String> {
        let boot = disks
            .iter()
            .find(|disk| disk.name == "boot")
            .expect("point was validated");
        let mut create = self
            .0
            .machines()
            .create_from_point(point.id.as_str(), boot.id.as_str())
            .name(run.name)
            .label(LABEL, run.id)
            .label(NONCE_LABEL, run.nonce);
        for disk in disks.iter().filter(|disk| disk.name != "boot") {
            let mut block = Block::new(&disk.name, disk.id.as_str());
            if let Some(path) = &disk.mount_at {
                block = block.mount_at(path);
            }
            create = create.block(block);
        }
        for net in &point.nets {
            create = create.net(Net::new(net, network).egress(Egress::Nothing));
        }
        if let Some(worker) = worker {
            create = create.on(worker);
        }
        create
            .await
            .map(|machine| machine.id.to_string())
            .map_err(|error| api_error("Cannot create the fork", error))
    }

    async fn running(&self, id: &str) -> Result<Machine> {
        let mut watch = self.0.machine(id).watch();
        while let Some(machine) = watch.next().await {
            let machine =
                machine.map_err(|error| api_error("Cannot wait for the fork to start", error))?;
            if machine.phase == SdkPhase::Running {
                return Ok(machine_info(machine));
            }
            if machine.wanted != SdkPhase::Running || machine.called_off.is_some() {
                break;
            }
        }
        Err(Failure::measure(
            "The fork could not start",
            "Virtax stopped trying to start the machine",
        ))
    }

    async fn pause(&self, id: &str) -> Result<()> {
        let what = "Cannot pause the machine";
        let arrival = self
            .0
            .machine(id)
            .pause()
            .wait()
            .await
            .map_err(|error| api_error(what, error))?;
        arrived(arrival, what)
    }

    async fn capture(&self, run: CreateIdentity<'_>, id: &str) -> Result<String> {
        self.0
            .machine(id)
            .capture()
            .name(run.name)
            .label(LABEL, run.id)
            .label(NONCE_LABEL, run.nonce)
            .await
            .map(|point| point.id.to_string())
            .map_err(|error| api_error("Cannot capture the paused machine", error))
    }

    async fn upload(&self, id: &str, path: &str, executable: &'static [u8]) -> Result<()> {
        let pieces = [executable.to_vec()];
        self.0
            .machine(id)
            .fs()
            .user("0:0")
            .write(
                path,
                iter(pieces),
                Some(0o700),
                Some(virtax::Bytes::new(executable.len() as u64)),
            )
            .await
            .map(|_| ())
            .map_err(|error| api_error("Cannot install the witness on its fork", error))
    }

    async fn exec(&self, id: &str, command: GuestCommand<'_>) -> Result<Vec<u8>> {
        let (exec, request, max_output, what) = match command {
            GuestCommand::Workload(Program::Args(args)) => {
                (Exec::new(args), None, None, "The workload failed")
            }
            GuestCommand::Workload(Program::Script(script)) => (
                Exec::new(["sh", "-s"]),
                Some(script.as_bytes().to_vec()),
                None,
                "The workload failed",
            ),
            GuestCommand::Witness {
                path,
                request,
                max_output,
            } => (
                Exec::new([path]).user("0:0"),
                Some(request),
                Some(max_output),
                "The witness failed",
            ),
        };
        let typed = iter(request.into_iter().map(Typed::Chunk).chain([Typed::End]));
        let mut stream = self
            .0
            .machine(id)
            .exec(exec, typed)
            .await
            .map_err(|error| exec_error(what, error))?;
        let mut output = Vec::new();
        while let Some(event) = stream.next().await {
            match event.map_err(|error| exec_error(what, error))? {
                Written::Output(bytes) if max_output.is_some() => {
                    if output.len().saturating_add(bytes.len()) > max_output.unwrap_or_default() {
                        return Err(Failure::memory_limit());
                    }
                    output.extend(bytes);
                }
                Written::Exited(Ended::Code(0)) => return Ok(output),
                Written::Exited(Ended::Code(code)) => {
                    return Err(Failure::new(
                        1,
                        what,
                        format!("the guest command exited with status {code}"),
                        "untwin trace --help",
                    ));
                }
                Written::Exited(Ended::Signal(_)) => {
                    return Err(Failure::measure(
                        what,
                        "the guest command ended on a signal",
                    ));
                }
                Written::Taken => break,
                _ => {}
            }
        }
        Err(Failure::measure(
            what,
            "the guest command stream ended before its exit status",
        ))
    }

    async fn list_by_name(&self, kind: ResourceKind, name: &str) -> Result<Vec<String>> {
        let what = "Cannot list Virtax resources by name";
        macro_rules! matching {
            ($list:expr) => {
                $list
                    .name(name)
                    .await
                    .map_err(|error| api_error(what, error))?
                    .into_iter()
                    .filter(|item| item.name == name)
                    .map(|item| item.id.to_string())
                    .collect()
            };
        }
        Ok(match kind {
            ResourceKind::Machine => matching!(self.0.machines().list()),
            ResourceKind::Point => matching!(self.0.points().list()),
            ResourceKind::Disk => matching!(self.0.disks().list()),
            ResourceKind::Network => matching!(self.0.networks().list()),
        })
    }

    async fn inspect(&self, resource: &Resource) -> Result<Option<ResourceState>> {
        let id = resource.id.as_str();
        let kind = resource.kind;
        macro_rules! inspect {
            ($handle:expr) => {
                present($handle.get().await, kind)?.map(|item| ResourceState {
                    labels: item.labels,
                    needs_stop: false,
                })
            };
        }
        Ok(match kind {
            ResourceKind::Point => inspect!(self.0.point(id)),
            ResourceKind::Disk => inspect!(self.0.disk(id)),
            ResourceKind::Network => inspect!(self.0.network(id)),
            ResourceKind::Machine => {
                present(self.0.machine(id).get().await, kind)?.map(|machine| ResourceState {
                    needs_stop: !matches!(machine.phase, SdkPhase::Stopped | SdkPhase::Hibernated)
                        || machine.phase != machine.wanted,
                    labels: machine.labels,
                })
            }
        })
    }

    async fn stop(&self, id: &str) -> Result<()> {
        if let Some(stopped) = present(
            self.0.machine(id).stop().force().wait().await,
            ResourceKind::Machine,
        )? {
            arrived(stopped, "Cannot stop the recorded machine for cleanup")?;
        }
        Ok(())
    }

    async fn remove(&self, resource: &Resource) -> Result<bool> {
        let id = resource.id.as_str();
        let kind = resource.kind;
        Ok(match kind {
            ResourceKind::Point => present(self.0.point(id).remove().await, kind)?.is_some(),
            ResourceKind::Disk => present(self.0.disk(id).remove().await, kind)?.is_some(),
            ResourceKind::Network => present(self.0.network(id).remove().await, kind)?.is_some(),
            ResourceKind::Machine => present(self.0.machine(id).remove().await, kind)?.is_some(),
        })
    }
}

pub fn validate_machine(machine: &Machine) -> Result<()> {
    if machine.memory > u128::from(crate::backend::MAX_MEMORY) {
        return Err(too_large());
    }
    if !machine.oci {
        return Err(Failure::host(
            "Cannot measure this machine",
            "the machine is not an x86-64 OCI guest",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use virtax::{Conflict, Error, Exhausted, Invalid, Unavailable};

    #[test]
    fn api_errors_explain_known_causes_without_echoing_sdk_fields() {
        let secret = "LEAKMARK";
        let cases = [
            (
                Error::Missing(Missing::NoSuchPoint {
                    point: secret.into(),
                }),
                "point",
            ),
            (
                Error::Missing(Missing::NoSuchDisk {
                    disk: secret.into(),
                }),
                "disk",
            ),
            (
                Error::Conflict(Conflict::DiskFrozen {
                    disk: secret.into(),
                }),
                "copy it and give the copy",
            ),
            (
                Error::Conflict(Conflict::DiskNotLetGo {
                    disk: secret.into(),
                    worker: secret.into(),
                }),
                "a worker has not let the disk go yet",
            ),
            (
                Error::Conflict(Conflict::DiskInDoubt {
                    disk: secret.into(),
                }),
                "what the disk holds cannot be vouched for",
            ),
            (
                Error::Conflict(Conflict::DiskLost {
                    disk: secret.into(),
                    worker: secret.into(),
                }),
                "the disk's newest writes were on a worker whose local store lost them",
            ),
            (
                Error::Unavailable(Unavailable::Unreachable {
                    machine: secret.into(),
                }),
                "does not answer",
            ),
            (
                Error::Exhausted(Exhausted::NoSpace {
                    path: secret.as_bytes().to_vec(),
                }),
                "file system is full",
            ),
            (
                Error::Exhausted(Exhausted::NoRoom {
                    why: Some(secret.into()),
                    lacks: Vec::new(),
                }),
                "no worker has room",
            ),
            (
                Error::Unavailable(Unavailable::OutcomeUnknown { why: secret.into() }),
                "outcome is unknown",
            ),
            (
                Error::Unavailable(Unavailable::Other {
                    name: secret.into(),
                    reason: secret.into(),
                }),
                "control API is unavailable",
            ),
            (
                Error::Unavailable(Unavailable::NotBuilt {
                    what: secret.into(),
                }),
                "has not implemented",
            ),
            (
                Error::Invalid(Invalid::NoSuchUser {
                    user: secret.into(),
                }),
                "no such user",
            ),
            (
                Error::Transport(virtax::error::Transport::Unreachable {
                    api: secret.into(),
                    source: std::io::Error::other(secret).into(),
                }),
                "control API cannot be reached",
            ),
        ];
        for (error, why) in cases {
            let failure = api_error("Operation failed", error);
            assert!(!serde_json::to_string(&failure).unwrap().contains(secret));
            assert!(failure.why.contains(why), "{failure:?}");
        }
    }

    #[test]
    fn g10_unrecognized_unavailable_detail_has_unknown_outcome() {
        let error = Error::Unavailable(Unavailable::Other {
            name: "virtax.NewFailure".into(),
            reason: "a server-provided explanation".into(),
        });
        let failure = api_error("Cannot create the fork", error);
        assert!(failure.outcome_unknown);
        assert_eq!(failure.why, "the control API is unavailable");
    }

    #[test]
    fn unreachable_guest_exec_diagnostic_suggests_recapturing_or_waiting() {
        let error = Error::Unavailable(Unavailable::Unreachable {
            machine: "mch_private".into(),
        });
        let failure = exec_error("The workload failed", error);
        assert!(failure.why.contains("does not answer"), "{failure:?}");
        assert!(
            failure.why.contains(
                "Guest exec may disconnect in the first few seconds after starting from a point \
                 captured with an older version of Virtax."
            ),
            "{failure:?}"
        );
        assert!(
            failure.why.contains(
                "Recapture the point with the current Virtax version or increase --settle"
            ),
            "{failure:?}"
        );
    }
}

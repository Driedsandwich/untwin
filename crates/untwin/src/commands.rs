use std::{
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{Parser, Subcommand};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::{
    backend::{
        API_CALL, DEFAULT_MEMORY_MIB, DEFAULT_SETTLE_SECONDS, Failure, HostRead, LocalHost,
        Program, Result, check_cancel, deadline, interruptible,
    },
    journal::{StateDir, valid_id},
    page::PageArgs,
    render::{EXPLAIN_CAPTURE_LIMIT, HELP_LIMITS, Output},
    sdk::{Sdk, api_address},
    transaction::clean,
    workflow::{CompareOptions, Workflow},
};

#[derive(Parser)]
#[command(name = "untwin", version, about = "Explain why a Virtax fork stopped sharing memory", after_help = TOP_HELP)]
pub struct Cli {
    /// Write JSON to stdout. Repeated traces write one JSON document per line. The page command writes HTML.
    #[arg(long, global = true)]
    pub json: bool,
    /// Place forks on this Virtax worker. Run untwin on the same worker.
    #[arg(long, global = true, value_parser = worker)]
    pub worker: Option<String>,
    /// Journal directory. Defaults to UNTWIN_STATE_DIR or /var/lib/untwin.
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,
    /// Estimated measurement memory limit in MiB.
    #[arg(long, global = true, default_value_t = NonZeroUsize::new(DEFAULT_MEMORY_MIB).unwrap())]
    pub max_memory: NonZeroUsize,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Check the host, collector and Virtax API.
    #[command(after_help = HELP_LIMITS)]
    Doctor,
    /// Trace a command in fresh forks of a point.
    #[command(after_help = HELP_LIMITS)]
    Trace {
        #[arg(long, value_parser = point_id)]
        point: String,
        #[arg(long, default_value = "1")]
        repeat: NonZeroUsize,
        /// Seconds to wait after each fork is running.
        #[arg(long = "settle", default_value_t = DEFAULT_SETTLE_SECONDS)]
        settle_seconds: u64,
        /// Read a shell script from a file or from stdin (-).
        #[arg(long, conflicts_with = "command", value_name = "FILE|-")]
        command_file: Option<PathBuf>,
        #[arg(
            last = true,
            required_unless_present = "command_file",
            value_name = "CMD"
        )]
        command: Vec<String>,
    },
    /// Explain private pages in a paused machine. Run vx machine pause first and vx machine resume afterward.
    #[command(after_help = format!("{HELP_LIMITS}\n  {EXPLAIN_CAPTURE_LIMIT}"))]
    Explain {
        #[arg(value_parser = machine_id)]
        machine: String,
        #[arg(long, value_parser = point_id)]
        point: String,
        /// Seconds to wait after each fork is running.
        #[arg(long = "settle", default_value_t = DEFAULT_SETTLE_SECONDS)]
        settle_seconds: u64,
    },
    /// Compare guest shell commands on interleaved forks with two idle arms.
    #[command(after_help = HELP_LIMITS)]
    Compare {
        #[arg(long, value_parser = point_id)]
        point: String,
        #[arg(long, value_parser = point_id)]
        point_after: Option<String>,
        /// Read JSON with "before" and "after" shell scripts from a file or stdin (-).
        #[arg(long, conflicts_with_all = ["before", "after"], value_name = "FILE|-")]
        command_file: Option<PathBuf>,
        #[arg(long, value_name = "CMD", value_parser = nonempty, required_unless_present = "command_file")]
        before: Option<String>,
        #[arg(long, value_name = "CMD", value_parser = nonempty, required_unless_present = "command_file")]
        after: Option<String>,
        #[arg(long, default_value = "3")]
        repeat: NonZeroUsize,
        /// Seconds to wait after each fork is running.
        #[arg(long = "settle", default_value_t = DEFAULT_SETTLE_SECONDS)]
        settle_seconds: u64,
        /// Fixed duration for both idle arms, in seconds. Defaults to each command's median time so far.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        idle_seconds: Option<u64>,
    },
    /// Build a self-contained HTML page from saved measurement JSON.
    #[command(
        after_help = "This command reads local files without root or Virtax credentials and writes HTML to stdout.\n\nFor example, run\n  untwin page --before before.jsonl --after after.jsonl --compare compare.json > page.html"
    )]
    Page(PageArgs),
    /// List unfinished runs or clean one run by its recorded create IDs.
    #[command(
        after_help = "Use the run ID from untwin’s startup or cleanup diagnostic, or list IDs with untwin clean."
    )]
    Clean {
        /// Clean the run with this ID.
        #[arg(long, value_parser = run_id)]
        run: Option<String>,
        /// Close the journal after cleaning known IDs and handling any unanswered create yourself.
        #[arg(long, requires = "run")]
        forget: bool,
    },
    /// Serve MCP tools as newline-delimited JSON-RPC over stdio.
    #[command(after_help = HELP_LIMITS)]
    Mcp,
}

const TOP_HELP: &str = "Run measurements as root on the Virtax worker. Set VIRTAX_API and VIRTAX_API_KEY for the Virtax API. Start with untwin doctor. UNTWIN_STATE_DIR selects the journal directory.\n\nTo render saved traces offline without root or Virtax credentials, run\n  untwin page --before before.jsonl --after after.jsonl > page.html";

#[derive(Clone)]
pub struct Settings {
    pub worker: Option<String>,
    pub state: StateDir,
    pub memory_budget: usize,
}

impl Settings {
    pub fn new(
        worker: Option<String>,
        state_dir: Option<PathBuf>,
        max_memory: NonZeroUsize,
    ) -> Self {
        Self {
            worker,
            state: StateDir::configured(state_dir),
            memory_budget: max_memory.get().saturating_mul(1024 * 1024),
        }
    }
}

pub enum Operation {
    Doctor,
    Trace(TraceArgs),
    Explain(ExplainArgs),
    Compare(CompareArgs),
    Clean(CleanArgs),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceArgs {
    #[serde(default = "settle_default")]
    pub settle_seconds: u64,
    pub point: String,
    pub command: Vec<String>,
    #[serde(skip)]
    pub script: Option<String>,
    #[serde(default)]
    pub include_paths: bool,
    #[serde(default = "one")]
    pub repeat: NonZeroUsize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainArgs {
    #[serde(default = "settle_default")]
    pub settle_seconds: u64,
    pub machine: String,
    #[serde(default)]
    pub include_paths: bool,
    pub point: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompareArgs {
    #[serde(default = "settle_default")]
    pub settle_seconds: u64,
    pub point: String,
    pub point_after: Option<String>,
    pub before: Vec<String>,
    pub after: Vec<String>,
    #[serde(skip)]
    pub scripts: Option<Scripts>,
    #[serde(default = "three")]
    pub repeat: NonZeroUsize,
    pub idle_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanArgs {
    pub run: Option<String>,
    #[serde(skip)]
    pub forget: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scripts {
    before: String,
    after: String,
}

fn read_script(path: &Path) -> Result<String> {
    let data = if path == Path::new("-") {
        let mut data = String::new();
        io::stdin().lock().read_to_string(&mut data).map(|_| data)
    } else {
        std::fs::read_to_string(path)
    };
    data.map_err(|_| Failure::args("the command file could not be read as UTF-8"))
}

fn validate_script(script: &str) -> std::result::Result<(), &'static str> {
    nonempty(script)?;
    if script.contains('\0') {
        return Err("guest scripts cannot contain NUL");
    }
    Ok(())
}

fn one() -> NonZeroUsize {
    NonZeroUsize::MIN
}
fn three() -> NonZeroUsize {
    NonZeroUsize::new(3).unwrap()
}
fn settle_default() -> u64 {
    DEFAULT_SETTLE_SECONDS
}

impl Command {
    pub fn operation(self) -> Result<Option<Operation>> {
        Ok(Some(match self {
            Self::Doctor => Operation::Doctor,
            Self::Trace {
                point,
                repeat,
                settle_seconds,
                command,
                command_file,
            } => Operation::Trace(TraceArgs {
                point,
                repeat,
                settle_seconds,
                command,
                script: command_file.as_deref().map(read_script).transpose()?,
                include_paths: false,
            }),
            Self::Explain {
                machine,
                point,
                settle_seconds,
            } => Operation::Explain(ExplainArgs {
                machine,
                point,
                settle_seconds,
                include_paths: false,
            }),
            Self::Compare {
                point,
                point_after,
                before,
                after,
                repeat,
                settle_seconds,
                idle_seconds,
                command_file,
            } => Operation::Compare(CompareArgs {
                point,
                point_after,
                before: before.map(|cmd| vec!["sh".into(), "-c".into(), cmd]).unwrap_or_default(),
                after: after.map(|cmd| vec!["sh".into(), "-c".into(), cmd]).unwrap_or_default(),
                scripts: command_file.as_deref().map(read_script).transpose()?.map(|data| {
                    serde_json::from_str(&data).map_err(|_| Failure::args("the comparison command file must contain JSON with before and after scripts"))
                }).transpose()?,
                repeat,
                settle_seconds,
                idle_seconds,
            }),
            Self::Clean { run, forget } => Operation::Clean(CleanArgs { run, forget }),
            Self::Mcp => return Ok(None),
            Self::Page(_) => unreachable!("page is handled before measurement setup"),
        }))
    }
}

fn id(value: &str, prefix: &str) -> std::result::Result<String, &'static str> {
    if value.len() > 56
        || !value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err("an invalid Virtax ID was supplied");
    }
    Ok(value.into())
}

fn point_id(value: &str) -> std::result::Result<String, &'static str> {
    id(value, "pnt_")
}
pub(crate) fn machine_id(value: &str) -> std::result::Result<String, &'static str> {
    id(value, "mch_")
}

fn worker(value: &str) -> std::result::Result<String, &'static str> {
    id(value, "")
}

fn run_id(value: &str) -> std::result::Result<String, &'static str> {
    if valid_id(value) {
        return Ok(value.into());
    }
    Err("supply the 32-character run ID shown by untwin")
}

fn nonempty(value: &str) -> std::result::Result<String, &'static str> {
    if value.trim().is_empty() {
        Err("supply a nonempty command")
    } else {
        Ok(value.into())
    }
}

fn validate_command(args: &[String]) -> std::result::Result<(), &'static str> {
    if !args
        .first()
        .is_some_and(|program| !program.trim().is_empty())
    {
        return Err("supply a guest command with a nonempty program name");
    }
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("guest command arguments cannot contain NUL");
    }
    Ok(())
}

impl Operation {
    fn validate(&self) -> Result<()> {
        let validate = || {
            match self {
                Self::Doctor => {}
                Self::Trace(args) => {
                    point_id(&args.point)?;
                    if let Some(script) = &args.script {
                        validate_script(script)?;
                    } else {
                        validate_command(&args.command)?;
                    }
                }
                Self::Explain(args) => {
                    machine_id(&args.machine)?;
                    point_id(&args.point)?;
                }
                Self::Compare(args) => {
                    point_id(&args.point)?;
                    if let Some(point) = &args.point_after {
                        point_id(point)?;
                    }
                    if let Some(scripts) = &args.scripts {
                        validate_script(&scripts.before)?;
                        validate_script(&scripts.after)?;
                    } else {
                        validate_command(&args.before)?;
                        validate_command(&args.after)?;
                    }
                    if args.idle_seconds == Some(0) {
                        return Err("idle_seconds must be at least 1");
                    }
                }
                Self::Clean(args) => {
                    if let Some(run) = &args.run {
                        run_id(run)?;
                    }
                }
            }
            Ok(())
        };
        validate().map_err(Failure::args)
    }
}

async fn connect(cancel: &CancellationToken, api: virtax::Api) -> Result<Sdk> {
    interruptible(
        cancel,
        deadline(API_CALL, "Cannot connect to Virtax", Sdk::connect(api)),
    )
    .await
}

pub type Emit<'a> = &'a mut (dyn FnMut(Output) -> Result<()> + Send);

pub async fn execute(
    operation: Operation,
    settings: &Settings,
    cancel: &CancellationToken,
    emit: Option<Emit<'_>>,
    row_limit: Option<usize>,
) -> Output {
    let settle_seconds = match &operation {
        Operation::Trace(args) => Some(args.settle_seconds),
        Operation::Explain(args) => Some(args.settle_seconds),
        Operation::Compare(args) => Some(args.settle_seconds),
        Operation::Doctor | Operation::Clean(_) => None,
    };
    let mut output =
        execute_inner(operation, settings, cancel, settle_seconds, emit, row_limit).await;
    output.settle_seconds = settle_seconds;
    output
}

async fn execute_inner(
    operation: Operation,
    settings: &Settings,
    cancel: &CancellationToken,
    settle_seconds: Option<u64>,
    mut emit: Option<Emit<'_>>,
    row_limit: Option<usize>,
) -> Output {
    if let Err(error) = check_cancel(cancel).and_then(|()| operation.validate()) {
        return Output::fail(error);
    }
    let mut output = Output {
        row_limit,
        ..Output::default()
    };
    let mut host = LocalHost::default();
    match operation {
        Operation::Doctor => {
            let device = host.open();
            let paging = LocalHost::nested_paging();
            let collector = if device.is_ok() && paging.is_ok() {
                host.attach(std::process::id())
                    .and_then(|mut trace| trace.stop())
            } else {
                Err(Failure::host(
                    "Collector check skipped",
                    "the host device or nested paging check failed",
                ))
            };
            output.check("Virtax ABI 2 and read-only host device", device);
            output.check("KVM EPT or NPT", paging);
            output.check("KVM write-fault collector", collector);
            output.check(
                "Virtax VIRTAX_TAPS map",
                untwin_trace::check_taps()
                    .map_err(|error| Failure::host("Cannot open VIRTAX_TAPS", error.to_string())),
            );
            let api = async {
                let sdk = connect(cancel, Sdk::configured_api()?).await?;
                interruptible(
                    cancel,
                    deadline(API_CALL, "Cannot check Virtax access", sdk.check_api()),
                )
                .await
            };
            output.check("Virtax API and credentials", api.await);
            return output;
        }
        Operation::Clean(args) => {
            if let Some(run) = args.run {
                let result = async {
                    let journal = settings
                        .state
                        .read(&run)?
                        .ok_or_else(|| Failure::args("no journal matches this run ID"))?;
                    let address = Sdk::configured_api()?;
                    journal.check_api(&api_address(&address))?;
                    let api = connect(cancel, address).await?;
                    clean(&api, &settings.state, &run, args.forget).await
                }
                .await;
                match result {
                    Ok(cleanup) => output.cleaned(cleanup),
                    Err(mut error) => {
                        error.next = settings.state.recovery(&run);
                        if args.forget {
                            error.next.push_str(" --forget");
                        }
                        output.issue(error);
                    }
                }
            } else {
                match settings.state.list() {
                    Ok(runs) => output.unfinished_runs = Some(runs),
                    Err(error) => output.issue(error),
                }
            }
            return output;
        }
        _ => {}
    }
    // Refuse an incompatible host before any network, disk or machine can be created.
    if let Err(error) = host.preflight() {
        return Output::fail(error);
    }
    let api = match async { connect(cancel, Sdk::configured_api()?).await }.await {
        Ok(api) => api,
        Err(error) => return Output::fail(error),
    };
    let mut workflow = Workflow {
        api: &api,
        host: &mut host,
        cancel,
        worker: settings.worker.as_deref(),
        settle: Duration::from_secs(settle_seconds.unwrap_or_default()),
        state: &settings.state,
        memory_budget: settings.memory_budget,
    };
    match operation {
        Operation::Trace(args) => {
            let command = args
                .script
                .as_deref()
                .map_or(Program::Args(&args.command), Program::Script);
            output.include_paths = args.include_paths;
            for _ in 0..args.repeat.get() {
                let attempt = workflow.trace(&args.point, command).await;
                let mut item = Output {
                    settle_seconds,
                    row_limit,
                    include_paths: args.include_paths,
                    ..Output::default()
                };
                match attempt.result {
                    Ok(measurement) => item.measurement(measurement),
                    Err(error) => item.issue(error),
                }
                item.cleaned(attempt.cleanup);
                let code = item.code;
                if let Some(emit) = emit.as_deref_mut() {
                    if let Err(error) = emit(item) {
                        output.issue(error);
                        break;
                    }
                    output.emitted = true;
                } else {
                    output.reports.extend(item.reports);
                    output.cleanup.extend(item.cleanup);
                    output.issues.extend(item.issues);
                }
                if code != 0 {
                    output.code = code;
                }
                if !matches!(code, 0 | 4) {
                    break;
                }
            }
        }
        Operation::Explain(args) => {
            output.include_paths = args.include_paths;
            let attempt = workflow.explain(&args.machine, &args.point).await;
            match attempt.result {
                Ok(measurement) => output.measurement(measurement),
                Err(error) => output.issue(error),
            }
            output.cleaned(attempt.cleanup);
        }
        Operation::Compare(args) => {
            let (report, cleanups) = workflow
                .compare(CompareOptions {
                    point: &args.point,
                    point_after: args.point_after.as_deref(),
                    before: args
                        .scripts
                        .as_ref()
                        .map_or(Program::Args(&args.before), |script| {
                            Program::Script(&script.before)
                        }),
                    after: args
                        .scripts
                        .as_ref()
                        .map_or(Program::Args(&args.after), |script| {
                            Program::Script(&script.after)
                        }),
                    repeat: args.repeat.get(),
                    idle_seconds: args.idle_seconds,
                })
                .await;
            match report {
                Ok(report) => output.comparison = Some(report),
                Err(error) => output.issue(error),
            }
            for cleanup in cleanups {
                output.cleaned(cleanup);
            }
        }
        Operation::Doctor | Operation::Clean(_) => {
            unreachable!("handled before measurement preflight")
        }
    }
    output
}

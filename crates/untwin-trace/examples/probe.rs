use std::{
    env,
    error::Error,
    io::{self, Write},
    process::ExitCode,
    thread,
    time::Duration,
};

use serde::Serialize;
use untwin_host::{Error as HostError, Host, Pages};
use untwin_trace::{Fault, Tracer};

const USAGE: &str = "Usage: probe MACHINE_ID VMM_PID SECONDS";

#[derive(Serialize)]
struct Measurement<'a> {
    machine_id: &'a str,
    seconds: u64,
    holds_before: Vec<Pages>,
    holds_after: Vec<Pages>,
    faults: Vec<Fault>,
    lost: u64,
}

fn lookup_error(error: HostError) -> (u8, Box<dyn Error>) {
    let status = match error {
        HostError::InvalidMachineId => 2,
        HostError::MachineTooLarge(_) => 3,
        _ => 1,
    };
    (status, Box::new(error))
}

fn measure(
    machine_id: &str,
    pid: u32,
    seconds: u64,
) -> Result<Measurement<'_>, (u8, Box<dyn Error>)> {
    let mut host = Host::open().map_err(|error| (3, Box::<dyn Error>::from(error)))?;
    let before = host.find_region(machine_id).map_err(lookup_error)?;
    let holds_before = host
        .holds(&before.own)
        .map_err(|error| (1, Box::<dyn Error>::from(error)))?;
    let mut tracer =
        Tracer::attach(pid, None).map_err(|error| (3, Box::<dyn Error>::from(error)))?;
    thread::sleep(Duration::from_secs(seconds));
    tracer
        .stop()
        .map_err(|error| (1, Box::<dyn Error>::from(error)))?;
    let after = host.find_region(machine_id).map_err(lookup_error)?;
    if (after.region, after.own) != (before.region, before.own) {
        return Err((
            1,
            "the machine's region or own layer changed during the probe".into(),
        ));
    }
    let holds_after = host
        .holds(&after.own)
        .map_err(|error| (1, Box::<dyn Error>::from(error)))?;
    let (faults, lost) = tracer
        .snapshot()
        .map_err(|error| (1, Box::<dyn Error>::from(error)))?;
    Ok(Measurement {
        machine_id,
        seconds,
        holds_before,
        holds_after,
        faults,
        lost,
    })
}

fn run() -> Result<u8, (u8, Box<dyn Error>)> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return Ok(0);
    }
    let [machine, pid, seconds] = args.as_slice() else {
        return Err((2, USAGE.into()));
    };
    let machine = machine.to_str().filter(|id| !id.is_empty()).ok_or((
        2,
        Box::<dyn Error>::from("MACHINE_ID must be a nonempty UTF-8 string"),
    ))?;
    let seconds = seconds
        .to_str()
        .and_then(|seconds| seconds.parse::<u64>().ok())
        .ok_or((
            2,
            Box::<dyn Error>::from("SECONDS must be a nonnegative integer"),
        ))?;
    let pid = pid
        .to_str()
        .and_then(|pid| pid.parse::<u32>().ok())
        .filter(|&pid| pid > 0)
        .ok_or((
            2,
            Box::<dyn Error>::from("VMM_PID must be a positive integer"),
        ))?;
    let measurement = measure(machine, pid, seconds)?;
    let code = if measurement.lost == 0 { 0 } else { 4 };
    let mut output = io::BufWriter::new(io::stdout().lock());
    serde_json::to_writer(&mut output, &measurement)
        .map_err(|error| (1, Box::<dyn Error>::from(error)))?;
    writeln!(output)
        .and_then(|()| output.flush())
        .map_err(|error| (1, Box::<dyn Error>::from(error)))?;
    Ok(code)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err((code, error)) => {
            eprintln!("probe: {error}");
            let mut cause = error.source();
            while let Some(error) = cause {
                eprintln!("  {error}");
                cause = error.source();
            }
            ExitCode::from(code)
        }
    }
}

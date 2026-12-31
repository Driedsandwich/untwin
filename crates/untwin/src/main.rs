#![forbid(unsafe_code)]

mod attribution;
mod backend;
mod commands;
mod journal;
mod mcp;
mod page;
mod render;
mod sdk;
mod transaction;
mod workflow;

use std::{
    io::{self, IsTerminal, Write},
    process::ExitCode,
};

use clap::{
    Parser,
    error::{ContextKind, ErrorKind},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use backend::Failure;
use commands::{Cli, Command, Operation, Settings};
use render::Output;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let help = error.to_string();
            let result = if json {
                writeln!(io::stdout(), "{}", json!({"help": help}))
            } else {
                write!(io::stdout(), "{help}")
            };
            return ExitCode::from(u8::from(result.is_err()));
        }
        Err(error) => {
            let why = match error.kind() {
                ErrorKind::MissingRequiredArgument
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                    "a command or required argument is missing"
                }
                ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
                    "an argument has an invalid value"
                }
                _ => "the command or argument could not be parsed",
            };
            let page = error.get(ContextKind::Usage).is_some_and(|usage| {
                usage.to_string().split_ascii_whitespace().nth(2) == Some("page")
            });
            return print_output(&Output::fail(Failure::args(why)), json && !page);
        }
    };
    if let Command::Page(args) = cli.command {
        return match page::write(args, io::stdout().lock()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => print_output(&Output::fail(error), false),
        };
    }
    run_command(cli)
}

#[tokio::main]
async fn run_command(cli: Cli) -> ExitCode {
    let cancel = CancellationToken::new();
    if signals(cancel.clone()).is_err() {
        return print_output(
            &Output::fail(Failure::measure(
                "Cannot set up interruption handling",
                "the process signal handler could not be installed",
            )),
            cli.json,
        );
    }
    let settings = Settings::new(cli.worker, cli.state_dir, cli.max_memory);
    let operation = match cli.command.operation() {
        Ok(Some(operation)) => operation,
        Ok(None) => return ExitCode::from(mcp::stdio(settings, cancel).await),
        Err(error) => return print_output(&Output::fail(error), cli.json),
    };
    let json = cli.json;
    let streaming = matches!(operation, Operation::Trace(_));
    let mut emit = |item: Output| {
        write_output(&item, json).map_err(|_| {
            Failure::measure("Cannot write the result", "standard output is unavailable")
        })
    };
    let output = commands::execute(
        operation,
        &settings,
        &cancel,
        streaming.then_some(&mut emit as commands::Emit<'_>),
        None,
    )
    .await;
    if output.emitted && output.issues.is_empty() {
        ExitCode::from(output.code)
    } else {
        print_output(&output, json)
    }
}

fn signals(cancel: CancellationToken) -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        cancel.cancel();
    });
    Ok(())
}

fn print_output(output: &Output, json: bool) -> ExitCode {
    if write_output(output, json).is_err() {
        let _ = writeln!(
            io::stderr(),
            "Cannot write the result. Standard output is unavailable.\nRun: untwin --help"
        );
        ExitCode::FAILURE
    } else {
        ExitCode::from(output.code)
    }
}

fn write_output(output: &Output, json: bool) -> io::Result<()> {
    let _ = write!(io::stderr(), "{}", output.diagnostics());
    let stdout = io::stdout();
    let terminal = stdout.is_terminal();
    let mut writer = io::BufWriter::new(stdout.lock());
    let result = if json {
        output
            .write_json(&mut writer, terminal)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(writer))
    } else {
        let color = terminal && std::env::var_os("NO_COLOR").is_none();
        write!(writer, "{}", output.text(None, color))
    };
    result.and_then(|()| writer.flush())
}

#[cfg(test)]
mod tests;

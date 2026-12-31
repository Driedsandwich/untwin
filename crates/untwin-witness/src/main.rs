use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let root = match (args.next(), args.next(), args.next()) {
        (None, None, None) => PathBuf::from("/proc"),
        (Some(flag), Some(path), None) if flag == "--root" => PathBuf::from(path),
        (Some(flag), None, None) if flag == "--help" || flag == "-h" => {
            println!("Usage: untwin-witness [--root PROC_DIRECTORY]");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("Usage: untwin-witness [--root PROC_DIRECTORY]");
            return ExitCode::from(2);
        }
    };
    if !cfg!(target_arch = "x86_64") || rustix::param::page_size() != 4096 {
        eprintln!("untwin-witness requires x86-64 with 4096-byte pages");
        return ExitCode::from(3);
    }
    if root == Path::new("/proc") && !rustix::process::geteuid().is_root() {
        eprintln!("untwin-witness requires root when reading /proc");
        return ExitCode::FAILURE;
    }

    let stdin = io::stdin().lock();
    let stdout = BufWriter::new(io::stdout().lock());
    match untwin_witness::run(&root, stdin, stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("untwin-witness: {error}");
            ExitCode::FAILURE
        }
    }
}

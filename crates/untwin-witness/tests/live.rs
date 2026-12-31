use serde_json::Value;
use std::arch::asm;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

const PAGE: u64 = 4096;
const PRESENT: u64 = 1 << 63;
const PFN_MASK: u64 = (1 << 55) - 1;
const WRITER: &str = "untwin_live_test_writer";

struct RunningChild(Child);

impl Drop for RunningChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// SAFETY: This fixture uses a unique unmangled symbol name so the witness can resolve it.
#[unsafe(no_mangle)]
#[inline(never)]
fn untwin_live_test_writer(page: *mut u8) -> u64 {
    let rip: u64;
    // SAFETY: The child supplies a writable page; the assembly writes one byte and returns that instruction's address.
    unsafe {
        asm!(
            "lea {rip}, [rip + 2f]",
            "2:",
            "mov byte ptr [{page}], 0x5a",
            rip = out(reg) rip,
            page = in(reg) page,
            options(nostack, preserves_flags),
        );
    }
    rip
}

fn child() {
    // SAFETY: This creates a new private anonymous mapping; the child keeps it until exit.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            16 * 1024 * 1024,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);
    let rip = untwin_live_test_writer(page.cast());
    println!("{:x} {rip:x}", page as usize);
    io::stdout().flush().unwrap();
    let _ = io::stdin().read(&mut [0]);
}

fn main() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--fixture-child")
    {
        child();
        return;
    }
    let mut child = RunningChild(
        Command::new(std::env::current_exe().unwrap())
            .arg("--fixture-child")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let pid = child.0.id();
    let mut coordinates = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut coordinates)
        .unwrap();
    let mut coordinates = coordinates
        .split_ascii_whitespace()
        .map(|value| u64::from_str_radix(value, 16).unwrap());
    let va = coordinates.next().unwrap();
    let rip = coordinates.next().unwrap();

    let mut bytes = [0; 8];
    let access = File::open(format!("/proc/{pid}/pagemap"))
        .and_then(|file| file.read_exact_at(&mut bytes, va / PAGE * 8));
    if let Err(error) = access {
        if error.kind() == io::ErrorKind::PermissionDenied {
            println!(
                "SKIP live_child_writer: permission denied reading the child's pagemap; CAP_SYS_ADMIN is required"
            );
            return;
        }
        panic!("could not read the child's pagemap: {error}");
    }
    let entry = u64::from_le_bytes(bytes);
    assert_ne!(entry & PRESENT, 0, "child page must be present");
    let pfn = entry & PFN_MASK;
    if pfn == 0 {
        println!("SKIP live_child_writer: the kernel masks PFNs without CAP_SYS_ADMIN");
        return;
    }

    let request = format!("P {pfn:x}\nR {pfn:x} {rip:x}\nEND\n");
    let mut output = Vec::new();
    untwin_witness::run(Path::new("/proc"), request.as_bytes(), &mut output).unwrap();
    let lines: Vec<Value> = std::str::from_utf8(&output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let page = lines.iter().find(|line| line["t"] == "page").unwrap();
    assert!(
        page["owners"]
            .as_array()
            .unwrap()
            .iter()
            .any(|owner| owner["pid"] == pid && owner["va"] == va),
        "{page}"
    );
    let writer = lines.iter().find(|line| line["t"] == "rip").unwrap();
    assert_eq!(writer["pid"], pid, "{writer}");
    assert_eq!(writer["match"], "owner", "{writer}");
    assert_eq!(writer["sym"], WRITER, "{writer}");
    println!("ok live_child_writer");
}

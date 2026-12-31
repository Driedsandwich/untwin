use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
const PAGE: u64 = 4096;
const KERNEL: u64 = 0xffff_ffff_8100_1000;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "untwin-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::create_dir_all(root.join("sys/kernel")).unwrap();
        fs::write(root.join("sys/kernel/osrelease"), "7.0.0-test\n").unwrap();
        File::create(root.join("kpageflags")).unwrap();
        File::create(root.join("kallsyms")).unwrap();
        Self(root)
    }

    fn pid(&self, sequence: u32) -> u32 {
        std::process::id() + 100_000 + sequence
    }

    fn process(
        &self,
        pid: u32,
        comm: &str,
        maps: &str,
        page_end: u64,
        pages: &[(u64, u64)],
    ) -> PathBuf {
        let dir = self.0.join(pid.to_string());
        fs::create_dir_all(dir.join("root")).unwrap();
        fs::create_dir(dir.join("map_files")).unwrap();
        fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(dir.join("stat"), format!("{pid} ({comm}) S 7 0 0 0\n")).unwrap();
        symlink("/usr/bin/見 本\n", dir.join("exe")).unwrap();
        let pagemap = File::create(dir.join("pagemap")).unwrap();
        pagemap.set_len(page_end / PAGE * 8).unwrap();
        for &(va, entry) in pages {
            pagemap
                .write_all_at(&entry.to_le_bytes(), va / PAGE * 8)
                .unwrap();
        }
        fs::write(dir.join("maps"), maps).unwrap();
        dir
    }

    fn answer(&self, input: &str) -> Vec<Value> {
        let mut bytes = Vec::new();
        untwin_witness::run(&self.0, input.as_bytes(), &mut bytes).unwrap();
        lines(&bytes)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn lines(output: &[u8]) -> Vec<Value> {
    std::str::from_utf8(output)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn select<'a>(answer: &'a [Value], kind: &str) -> Vec<&'a Value> {
    answer.iter().filter(|line| line["t"] == kind).collect()
}

fn file_map(path: &Path, start: u64, offset: u64, perms: &str, name: &str) -> String {
    let info = fs::metadata(path).unwrap();
    format!(
        "{start:x}-{:x} {perms} {offset:08x} {:02x}:{:02x} {}    {name}\n",
        start + PAGE,
        rustix::fs::major(info.dev()),
        rustix::fs::minor(info.dev()),
        info.ino()
    )
}

#[test]
fn ordered_pages_limit_owners_and_ignore_unrequested_or_ineligible_entries() {
    let fixture = Fixture::new();
    let first = fixture.pid(1);
    let maps = "1000-1200000 rw-p 0 00:00 0 [heap]\nffffffffff600000-ffffffffff601000 --xp 0 00:00 0 [vsyscall]\n";
    fixture.process(
        first,
        "前 )\n 後 \n",
        maps,
        0x1200000,
        &[
            (0x1000, PRESENT | 7),
            (0x2000, SWAPPED | 8),
            (0x3000, 8),
            (0x4000, PRESENT),
            (0x11ff000, PRESENT | 14),
            (0x11fe000, PRESENT | 77),
        ],
    );
    for sequence in (2..=9).rev() {
        fixture.process(
            fixture.pid(sequence),
            "shared",
            "2000-3000 rw-p 0 00:00 0 [stack]\n",
            0x3000,
            &[(0x2000, PRESENT | 7)],
        );
    }
    fixture.process(
        std::process::id(),
        "self",
        "2000-3000 rw-p 0 00:00 0\n",
        0x3000,
        &[(0x2000, PRESENT | 7)],
    );
    let flags = File::options()
        .write(true)
        .open(fixture.0.join("kpageflags"))
        .unwrap();
    flags
        .write_all_at(&(1_u64 << 40 | 1 << 26).to_le_bytes(), 8 * 8)
        .unwrap();

    let answer = fixture.answer("P e\nP 8\nP 7\nP 0\nP 7\nEND\n");
    assert_eq!(
        answer[0],
        serde_json::json!({"t":"hello","v":1,"kernel":"7.0.0-test"})
    );
    let procs = select(&answer, "proc");
    assert_eq!(procs.len(), 9);
    assert_eq!(procs[0]["comm"], "前 )\n 後 \n");
    assert_eq!(procs[0]["exe"], "/usr/bin/見 本\n");
    assert_eq!(procs[0]["ppid"], 7);
    assert_eq!(procs[8]["pid"], first + 8);
    let pages = select(&answer, "page");
    assert_eq!(
        pages
            .iter()
            .map(|page| page["pfn"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [0, 7, 8, 14]
    );
    assert_eq!(pages[0]["owners_total"], 0);
    assert_eq!(pages[1]["owners_total"], 9);
    assert_eq!(pages[1]["owners"].as_array().unwrap().len(), 8);
    assert_eq!(
        pages[1]["owners"][0],
        serde_json::json!({"pid":first,"va":4096,"map":"[heap]","kind":"heap"})
    );
    assert_eq!(pages[1]["owners"][7]["pid"], first + 7);
    assert_eq!(pages[1]["owners"][7]["kind"], "stack");
    assert_eq!(pages[2]["flags"], 1_u64 << 40 | 1 << 26);
    assert_eq!(pages[2]["owners_total"], 0);
    assert_eq!(pages[3]["owners"][0]["va"], 0x11ff000);
    assert_eq!(
        *answer.last().unwrap(),
        serde_json::json!({"t":"end","pages":4,"rips":0,"skipped_procs":0,"hidden_pfns":1,"unreadable_kpageflags":1})
    );
}

struct RemoveAfterHello {
    output: Vec<u8>,
    vanished: Option<PathBuf>,
}

impl Write for RemoveAfterHello {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(bytes);
        if bytes == b"\n"
            && let Some(path) = self.vanished.take()
        {
            fs::remove_dir_all(path)?;
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn disappearing_process_and_partial_reads_discard_staged_owners_and_rips() {
    let fixture = Fixture::new();
    let maps = "1000-2000 r-xp 0 00:00 0 [vdso]\n2000-3000 rw-p 0 00:00 0\n";
    let vanished = fixture.process(
        fixture.pid(1),
        "vanished",
        maps,
        0x3000,
        &[(0x1000, PRESENT | 7)],
    );
    fixture.process(
        fixture.pid(2),
        "short",
        maps,
        0x2000,
        &[(0x1000, PRESENT | 7)],
    );
    fixture.process(
        fixture.pid(3),
        "live",
        "1000-2000 rw-p 0 00:00 0\n",
        0x2000,
        &[(0x1000, PRESENT | 7)],
    );

    let mut output = RemoveAfterHello {
        output: Vec::new(),
        vanished: Some(vanished),
    };
    untwin_witness::run(&fixture.0, &b"P 7\nR 7 1000\nEND\n"[..], &mut output).unwrap();
    let answer = lines(&output.output);
    assert_eq!(select(&answer, "proc").len(), 1);
    let page = select(&answer, "page")[0];
    assert_eq!(page["owners_total"], 1);
    assert_eq!(page["owners"][0]["pid"], fixture.pid(3));
    assert_eq!(select(&answer, "rip")[0]["match"], "none");
    assert_eq!(answer.last().unwrap()["skipped_procs"], 1);
}

#[test]
fn retries_after_a_process_disappears() {
    let fixture = Fixture::new();
    let maps = "1000-2000 rw-p 0 00:00 0 [heap]\n";
    let vanished = fixture.process(
        fixture.pid(1),
        "vanished",
        maps,
        0x2000,
        &[(0x1000, PRESENT | 7)],
    );
    let live = fixture.pid(2);
    fixture.process(live, "live", maps, 0x2000, &[(0x1000, PRESENT | 7)]);
    fs::write(fixture.0.join("kpageflags"), [0; 8 * 8]).unwrap();
    let mut output = RemoveAfterHello {
        output: Vec::new(),
        vanished: Some(vanished),
    };
    untwin_witness::run(&fixture.0, &b"P 7\nEND\n"[..], &mut output).unwrap();
    let answer = lines(&output.output);
    let procs = select(&answer, "proc");
    assert_eq!(procs.len(), 1);
    assert_eq!(procs[0]["pid"], live);
    let page = select(&answer, "page")[0];
    assert_eq!(page["owners_total"], 1);
    assert_eq!(
        page["owners"],
        serde_json::json!([{"pid":live,"va":4096,"map":"[heap]","kind":"heap"}])
    );
    assert_eq!(
        *answer.last().unwrap(),
        serde_json::json!({"t":"end","pages":1,"rips":0,"skipped_procs":0,"hidden_pfns":0,"unreadable_kpageflags":0})
    );
}

#[test]
fn retries_stop_at_five_for_a_persistently_unreadable_process() {
    let fixture = Fixture::new();
    let unreadable = fixture.process(
        fixture.pid(1),
        "unreadable",
        "1000-2000 rw-p 0 00:00 0\n",
        0x2000,
        &[],
    );
    // Reading a directory as maps fails even when tests run as root.
    fs::remove_file(unreadable.join("maps")).unwrap();
    fs::create_dir(unreadable.join("maps")).unwrap();
    let notify = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).unwrap();
    // Watch closes as well so inotify cannot coalesce consecutive opens.
    inotify::add_watch(
        &notify,
        unreadable.join("comm"),
        WatchFlags::OPEN | WatchFlags::CLOSE_NOWRITE,
    )
    .unwrap();

    let answer = fixture.answer("P 7\nEND\n");
    assert_eq!(answer.last().unwrap()["skipped_procs"], 1);
    assert!(select(&answer, "proc").is_empty());
    let mut buf = [std::mem::MaybeUninit::uninit(); 512];
    let mut events = inotify::Reader::new(notify, &mut buf);
    let mut attempts = 0;
    loop {
        match events.next() {
            Ok(event) => attempts += usize::from(event.events().contains(ReadFlags::OPEN)),
            Err(rustix::io::Errno::AGAIN) => break,
            Err(err) => panic!("reading inotify events: {err}"),
        }
    }
    assert_eq!(attempts, 5, "process scan attempts");
}

#[test]
fn retries_emit_only_the_selected_sweeps_processes_and_attribution() {
    let fixture = Fixture::new();
    let early = fixture.process(
        fixture.pid(1),
        "first sweep only",
        "10000-12000 r-xp 0 00:00 0 [vdso]\n",
        0x12000,
        &[(0x10000, PRESENT | 7), (0x11000, PRESENT)],
    );
    let image = fixture.0.join("image");
    fs::write(&image, elf_image(true, true)).unwrap();
    let live = fixture.pid(2);
    let process = fixture.process(
        live,
        "live",
        &file_map(&image, 0x10000, 0x2000, "r-xp", "/image"),
        0x11000,
        &[(0x10000, PRESENT | 7)],
    );
    symlink(&image, process.join("map_files/10000-11000")).unwrap();
    let gate = fixture.0.join(fixture.pid(3).to_string());
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &gate,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    let gate_alias = fixture.0.join("gate");
    fs::hard_link(&gate, &gate_alias).unwrap();
    let notify = inotify::init(CreateFlags::CLOEXEC).unwrap();
    inotify::add_watch(&notify, process.join("comm"), WatchFlags::OPEN).unwrap();

    let answer = std::thread::scope(|scope| {
        let remove = scope.spawn(|| {
            let mut buf = [std::mem::MaybeUninit::uninit(); 64];
            inotify::Reader::new(notify, &mut buf).next().unwrap();
            // PID 1 has been read. PID 3 fails on this sweep whether its open
            // finds the FIFO or the removed entry. Release any blocked open
            // only after both entries are gone.
            fs::remove_dir_all(early).unwrap();
            fs::remove_file(gate).unwrap();
            File::options()
                .read(true)
                .write(true)
                .open(gate_alias)
                .unwrap()
        });
        let answer = fixture.answer("P 7\nR 7 10126\nEND\n");
        remove.join().unwrap();
        answer
    });
    let pids: Vec<_> = select(&answer, "proc")
        .iter()
        .map(|line| line["pid"].as_u64().unwrap())
        .collect();
    assert_eq!(pids, [u64::from(live)], "emitted Proc PIDs");
    let page = select(&answer, "page")[0];
    assert_eq!(page["owners_total"], 1);
    assert_eq!(page["owners"][0]["pid"], live);
    let rip = select(&answer, "rip")[0];
    assert_eq!(rip["pid"], live);
    assert_eq!(rip["match"], "owner");
    assert_eq!(rip["sym"], "regular");
    assert_eq!(answer.last().unwrap()["skipped_procs"], 0);
    assert_eq!(answer.last().unwrap()["hidden_pfns"], 0);
}

#[test]
fn distinguishes_file_agreement_conflict_and_ownership_past_the_display_limit() {
    let fixture = Fixture::new();
    let a = fixture.0.join("image a");
    let b = fixture.0.join("image b");
    fs::write(&a, "plain text").unwrap();
    fs::write(&b, "different inode, same display name").unwrap();

    let maps = file_map(&a, 0x4000, 0x2000, "r-xp", "/common")
        + &file_map(&a, 0x6000, 0x3000, "r-xp", "/different spelling")
        + &file_map(&a, 0x8000, 0x2000, "rw-p", "/data")
        + &file_map(&a, 0xc000, 0x1000, "r-xp", "/offset conflict");
    for sequence in 1..=8 {
        fixture.process(
            fixture.pid(sequence),
            "shared",
            &maps,
            0xd000,
            &[
                (0x4000, PRESENT | 0x17),
                (0x6000, PRESENT | 0x17),
                (0x8000, PRESENT | 0x20),
            ],
        );
    }
    let maps = file_map(&b, 0x4000, 0x2000, "r-xp", "/common")
        + &file_map(&a, 0x6000, 0x3000, "r-xp", "/common")
        + &file_map(&b, 0xa000, 0x1000, "r-xp", "/later owner")
        + &file_map(&a, 0xc000, 0x2000, "r-xp", "/offset conflict");
    fixture.process(
        fixture.pid(9),
        "ninth",
        &maps,
        0xd000,
        &[
            (0x4000, PRESENT | 0x17),
            (0xa000, PRESENT | 0x20),
            (0xa000 - PAGE, PRESENT | 0x17),
        ],
    );
    fixture.process(
        fixture.pid(10),
        "nonowner",
        &file_map(&a, 0xa000, 0x1000, "r-xp", "/other"),
        0xb000,
        &[],
    );

    let answer = fixture.answer(
        "R 20 a032\nR 17 4032\nR 18 6032\nR 18 8032\nR 17 6032\nR 18 4032\nR 18 c032\nP 20\nEND\n",
    );
    let rips = select(&answer, "rip");
    assert_eq!(
        rips.iter()
            .map(|rip| rip["match"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "ambiguous",
            "ambiguous",
            "owner",
            "other",
            "none",
            "owner",
            "ambiguous"
        ]
    );
    assert_eq!(rips[3]["off"], 0x3032);
    assert!(rips[3]["sym"].is_null());
    assert_eq!(rips[5]["pid"], fixture.pid(9));
    assert_eq!(rips[5]["map"], "/later owner");
    let page = select(&answer, "page")[0];
    assert_eq!(page["owners_total"], 9);
    assert_eq!(page["owners"][7]["pid"], fixture.pid(8));
}

#[test]
fn translates_relocated_and_fixed_elf_and_never_crosses_a_symbol_gap() {
    let fixture = Fixture::new();
    let pie = fixture.0.join("backing 日本\n file (deleted)");
    let fixed = fixture.0.join("fixed");
    let stale = fixture.0.join("stale");
    let deleted = fixture.0.join("unlinked");
    fs::write(&pie, elf_image(true, true)).unwrap();
    fs::write(&fixed, elf_image(false, false)).unwrap();
    fs::write(&stale, elf_image(true, true)).unwrap();
    fs::write(&deleted, elf_image(true, true)).unwrap();
    let escaped = pie.to_str().unwrap().replace('\n', "\\012");
    let maps = file_map(&pie, 0x10000, 0x2000, "r-xp", &escaped)
        + &file_map(&fixed, 0x20000, 0x2000, "r-xp", "/usr/bin/日本\\012 fixed")
        + &file_map(&fixed, 0x30000, 0x2000, "rw-p", "/data")
        + &file_map(&stale, 0x40000, 0x2000, "r-xp", "/replaced (deleted)")
        + &file_map(&deleted, 0x50000, 0x2000, "r-xp", "/unlinked (deleted)");
    fixture.process(
        fixture.pid(1),
        "owner without image access",
        &file_map(&fixed, 0x20000, 0x2000, "r-xp", "/unreachable"),
        0x21000,
        &[(0x20000, PRESENT | 7)],
    );
    let process = fixture.process(
        fixture.pid(2),
        "elf",
        &maps,
        0x51000,
        &[(0x10000, PRESENT | 7), (0x20000, PRESENT | 7)],
    );
    symlink(&pie, process.join("map_files/10000-11000")).unwrap();
    fs::create_dir_all(process.join("root/usr/bin")).unwrap();
    fs::hard_link(&fixed, process.join("root/usr/bin/日本\n fixed")).unwrap();
    fs::copy(&fixed, process.join("root/replaced")).unwrap();
    let open_deleted = File::open(&deleted).unwrap();
    fs::remove_file(&deleted).unwrap();
    symlink(
        format!("/proc/self/fd/{}", open_deleted.as_raw_fd()),
        process.join("map_files/50000-51000"),
    )
    .unwrap();

    let answer = fixture.answer(
        "P 7\nR 7 10126\nR 7 10140\nR 7 10170\nR 7 1018a\nR 7 20126\nR 7 30126\nR 7 40126\nR 7 50126\nEND\n",
    );
    let rips = select(&answer, "rip");
    assert_eq!(rips[0]["sym"], "regular", "{rips:#?}");
    assert_eq!(rips[0]["sym_off"], 6);
    assert_eq!(rips[0]["off"], 0x2126);
    assert_eq!(rips[0]["map"], pie.to_str().unwrap());
    assert_eq!(
        select(&answer, "page")[0]["owners"][1]["map"],
        pie.to_str().unwrap()
    );
    assert!(rips[1]["sym"].is_null());
    assert_eq!(rips[2]["sym"], "zero");
    assert_eq!(rips[2]["sym_off"], 0x10);
    assert!(rips[3]["sym"].is_null());
    assert_eq!(rips[4]["pid"], fixture.pid(1));
    assert_eq!(rips[4]["sym"], "dynamic");
    assert_eq!(rips[4]["sym_off"], 6);
    assert_eq!(rips[5]["match"], "none");
    assert!(rips[6]["sym"].is_null());
    assert_eq!(rips[7]["map"], "/unlinked (deleted)");
    assert_eq!(rips[7]["sym"], "regular");
}

#[test]
fn kernel_text_is_bounded_and_masked_kallsyms_stays_unknown() {
    let fixture = Fixture::new();
    let kallsyms = fixture.0.join("kallsyms");
    fs::write(
        &kallsyms,
        format!(
            "{KERNEL:016x} T writer\n{:016x} D data\n{:016x} t final\n",
            KERNEL + 0x10,
            KERNEL + 0x20
        ),
    )
    .unwrap();
    let request = format!(
        "R 1 {:x}\nR 1 {:x}\nR 1 {:x}\nR 1 {:x}\nR 1 ffffffffff600010\nEND\n",
        KERNEL + 3,
        KERNEL + 0x13,
        KERNEL + 0x20,
        KERNEL + 0x21
    );
    let answer = fixture.answer(&request);
    let rips = select(&answer, "rip");
    assert_eq!(rips[0]["match"], "kernel");
    assert_eq!(rips[0]["sym"], "writer");
    assert_eq!(rips[0]["sym_off"], 3);
    assert!(rips[1]["sym"].is_null());
    assert_eq!(rips[2]["sym"], "final");
    assert!(rips[3]["sym"].is_null());
    assert_eq!(rips[4]["match"], "none");
    fs::write(
        kallsyms,
        "0000000000000000 T secret\n0000000000000000 t masked\n",
    )
    .unwrap();
    let answer = fixture.answer(&request);
    assert!(
        select(&answer, "rip")
            .iter()
            .all(|rip| rip["sym"].is_null())
    );
    assert_eq!(answer.last().unwrap()["pages"], 0);
}

#[test]
fn cli_uses_root_and_rejects_incomplete_or_malformed_requests() {
    let fixture = Fixture::new();
    let process = fixture.process(
        fixture.pid(1),
        "public",
        "1000-2000 rw-p 0 00:00 0\n",
        0x2000,
        &[(0x1000, PRESENT | 7)],
    );
    fs::write(process.join("cmdline"), b"TOP_SECRET_CMDLINE\0").unwrap();
    fs::write(process.join("environ"), b"TOP_SECRET_ENV=1\0").unwrap();
    let notify = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).unwrap();
    for path in ["cmdline", "environ"] {
        inotify::add_watch(
            &notify,
            process.join(path),
            WatchFlags::OPEN | WatchFlags::ACCESS,
        )
        .unwrap();
    }
    let comm = inotify::add_watch(&notify, process.join("comm"), WatchFlags::OPEN).unwrap();
    let witness = env!("CARGO_BIN_EXE_untwin-witness");
    let invoke = |request: &[u8]| {
        let mut child = Command::new(witness)
            .arg("--root")
            .arg(&fixture.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(request).unwrap();
        child.wait_with_output().unwrap()
    };
    let output = invoke(b"P 7\nEND\n");
    assert!(output.status.success());
    assert_eq!(select(&lines(&output.stdout), "page")[0]["owners_total"], 1);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("TOP_SECRET"));
    let mut buf = [std::mem::MaybeUninit::uninit(); 512];
    let mut events = inotify::Reader::new(notify, &mut buf);
    assert_eq!(events.next().unwrap().wd(), comm);
    assert!(matches!(events.next(), Err(rustix::io::Errno::AGAIN)));
    for request in [
        b"P 7\n".as_slice(),
        b"R 7\nEND\n",
        b"P -1\nEND\n",
        b"P 7 8\nEND\n",
    ] {
        let output = invoke(request);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

fn elf_image(pie: bool, regular: bool) -> Vec<u8> {
    const LOAD: usize = 0x2100;
    const SECTIONS: usize = 0x3000;
    const SYMTAB: usize = 0x2300;
    const DYNSYM: usize = 0x2400;
    const STRINGS: usize = 0x2500;
    const SECTION_NAMES: usize = 0x2600;
    let address = if pie { 0x51100 } else { 0x401100 };
    let mut bytes = vec![0; SECTIONS + 6 * 64];
    fn put(bytes: &mut [u8], offset: usize, value: u64, width: usize) {
        bytes[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
    }
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, value, width) in [
        (16, if pie { 3 } else { 2 }, 2),
        (18, 62, 2),
        (20, 1, 4),
        (24, address + 0x20, 8),
        (32, 64, 8),
        (40, SECTIONS as u64, 8),
        (52, 64, 2),
        (54, 56, 2),
        (56, 1, 2),
        (58, 64, 2),
        (60, 6, 2),
        (62, 5, 2),
        (64, 1, 4),
        (68, 5, 4),
        (72, LOAD as u64, 8),
        (80, address, 8),
        (96, 0x180, 8),
        (104, 0x200, 8),
        (112, 0x1000, 8),
    ] {
        put(&mut bytes, offset, value, width);
    }

    let strings = b"\0regular\0zero\0next\0dynamic\0";
    bytes[STRINGS..STRINGS + strings.len()].copy_from_slice(strings);
    let names = b"\0.text\0.symtab\0.dynsym\0.strtab\0.shstrtab\0";
    bytes[SECTION_NAMES..SECTION_NAMES + names.len()].copy_from_slice(names);
    let mut section = |index: usize, fields: &[(usize, u64, usize)]| {
        put(
            &mut bytes,
            SECTIONS + index * 64,
            [0, 1, 7, 15, 23, 31][index],
            4,
        );
        for &(offset, value, width) in fields {
            put(&mut bytes, SECTIONS + index * 64 + offset, value, width);
        }
    };
    section(
        1,
        &[
            (4, 1, 4),
            (8, 6, 8),
            (16, address + 0x20, 8),
            (24, (LOAD + 0x20) as u64, 8),
            (32, 0x100, 8),
        ],
    );
    if regular {
        section(
            2,
            &[
                (4, 2, 4),
                (24, SYMTAB as u64, 8),
                (32, 96, 8),
                (40, 4, 4),
                (44, 1, 4),
                (56, 24, 8),
            ],
        );
    }
    section(
        3,
        &[
            (4, 11, 4),
            (24, DYNSYM as u64, 8),
            (32, 48, 8),
            (40, 4, 4),
            (44, 1, 4),
            (56, 24, 8),
        ],
    );
    section(
        4,
        &[
            (4, 3, 4),
            (24, STRINGS as u64, 8),
            (32, strings.len() as u64, 8),
        ],
    );
    section(
        5,
        &[
            (4, 3, 4),
            (24, SECTION_NAMES as u64, 8),
            (32, names.len() as u64, 8),
        ],
    );
    let mut symbol = |offset: usize, name: u64, start: u64, size: u64| {
        for (field, value, width) in [
            (0, name, 4),
            (4, 0x12, 1),
            (6, 1, 2),
            (8, address + start, 8),
            (16, size, 8),
        ] {
            put(&mut bytes, offset + field, value, width);
        }
    };
    symbol(SYMTAB + 24, 1, 0x20, 0x10);
    symbol(SYMTAB + 48, 9, 0x60, 0);
    symbol(SYMTAB + 72, 14, 0x80, 8);
    symbol(DYNSYM + 24, 19, 0x20, 0x10);
    bytes
}

#[test]
fn d9_counts_present_hidden_pfns_and_missing_page_flags() {
    let fixture = Fixture::new();
    fixture.process(
        fixture.pid(1),
        "hidden",
        "1000-3000 rw-p 0 00:00 0\n",
        0x3000,
        &[(0x1000, PRESENT), (0x2000, SWAPPED)],
    );
    let answer = fixture.answer("P 7\nEND\n");
    assert_eq!(answer.last().unwrap()["hidden_pfns"], 1);
    assert_eq!(answer.last().unwrap()["unreadable_kpageflags"], 1);
    assert_eq!(select(&answer, "page")[0]["flags_readable"], false);
}

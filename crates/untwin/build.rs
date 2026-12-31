use std::{env, path::PathBuf, process::Command};

const TARGET: &str = "x86_64-unknown-linux-musl";

fn main() {
    println!("cargo:rerun-if-changed=../untwin-witness");
    println!("cargo:rerun-if-changed=../../Cargo.lock");
    println!("cargo:rerun-if-env-changed=UNTWIN_WITNESS");

    let witness = if let Some(path) = env::var_os("UNTWIN_WITNESS") {
        PathBuf::from(path)
            .canonicalize()
            .expect("locate UNTWIN_WITNESS")
    } else {
        // A separate target directory lets Cargo finish this build script while
        // the nested Cargo builds the guest binary, including on native builds.
        let target_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("witness-target");
        let status = Command::new(env::var_os("CARGO").unwrap())
            .args([
                "build",
                "--locked",
                "--release",
                "-p",
                "untwin-witness",
                "--target",
                TARGET,
            ])
            .arg("--target-dir")
            .arg(&target_dir)
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTFLAGS")
            .status()
            .expect("start Cargo to build the witness");
        assert!(
            status.success(),
            "build the witness with the {TARGET} Rust target installed, or set UNTWIN_WITNESS"
        );
        target_dir.join(TARGET).join("release/untwin-witness")
    };
    println!("cargo:rerun-if-changed={}", witness.display());
    println!(
        "cargo:rustc-env=UNTWIN_EMBEDDED_WITNESS={}",
        witness.display()
    );
}

use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use serde_json::{Value, json};

fn untwin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_untwin"));
    command
        .env_remove("VIRTAX_API")
        .env_remove("VIRTAX_API_KEY");
    command
}

#[test]
fn measurement_cli_accepts_zero_settle_and_reports_the_default() {
    for (setting, seconds) in [(&[][..], 6), (&["--settle", "0"][..], 0)] {
        for args in [
            &["trace", "--point", "pnt_test", "--", "true"][..],
            &["explain", "mch_test", "--point", "pnt_test"][..],
            &[
                "compare", "--point", "pnt_test", "--before", "true", "--after", "true",
            ][..],
        ] {
            let output = untwin()
                .arg("--json")
                .arg(args[0])
                .args(setting)
                .args(&args[1..])
                .output()
                .unwrap();
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(matches!(output.status.code(), Some(1 | 3)), "{result}");
            assert_eq!(result["settle_seconds"], seconds, "{result}");
        }
    }
}

struct Server {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl Server {
    fn start() -> Self {
        let mut child = untwin()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self { child, lines }
    }

    fn send(&mut self, message: Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, id: u32, method: &str, params: Value) -> Value {
        let mut request = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if !params.is_null() {
            request["params"] = params;
        }
        self.send(request);
        let line = self.lines.recv_timeout(Duration::from_secs(5)).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], id, "{response}");
        response
    }

    fn shutdown(&mut self) {
        drop(self.child.stdin.take());
        assert_eq!(
            self.lines.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn check_tools_and_doctor(server: &mut Server, modern: bool) {
    let metadata = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let list = server.request(
        2,
        "tools/list",
        if modern {
            json!({"_meta": metadata})
        } else {
            Value::Null
        },
    );
    let tools = list["result"]["tools"].as_array().expect("tool list");
    assert_eq!(tools.len(), 5);
    assert!(tools.iter().any(|tool| tool["name"] == "untwin_doctor"));
    let mut params = json!({"name": "untwin_doctor", "arguments": {}});
    if modern {
        params["_meta"] = metadata;
    }
    let call = server.request(3, "tools/call", params);
    assert_eq!(call["result"].get("resultType").is_some(), modern);
    if modern {
        assert_eq!(call["result"]["resultType"], "complete");
    }
    assert_eq!(call["result"]["content"][0]["type"], "text");
    let checks = call["result"]["structuredContent"]["checks"]
        .as_array()
        .unwrap();
    assert_eq!(checks.len(), 5);
    assert_eq!(checks[4]["name"], "Virtax API and credentials");
    assert_eq!(checks[4]["ok"], false);
    server.shutdown();
}

fn legacy_client(requested: &str, negotiated: &str) {
    let mut server = Server::start();
    let initialize = server.request(
        1,
        "initialize",
        json!({
            "protocolVersion": requested,
            "clientInfo": {"name": "test client", "version": "1"},
            "capabilities": {}
        }),
    );
    assert_eq!(
        initialize["result"]["protocolVersion"], negotiated,
        "{initialize}"
    );
    assert_eq!(initialize["result"]["serverInfo"]["name"], "untwin");
    assert!(initialize["result"]["capabilities"]["tools"].is_object());
    assert!(initialize["result"].get("resultType").is_none());
    let early = server.request(4, "tools/list", Value::Null);
    assert!(early["error"].is_object(), "{early}");
    server.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    check_tools_and_doctor(&mut server, false);
}

#[test]
fn legacy_june_client_lists_tools_and_calls_doctor() {
    legacy_client("2025-06-18", "2025-06-18");
}

#[test]
fn legacy_november_client_lists_tools_and_calls_doctor() {
    legacy_client("2025-11-25", "2025-11-25");
}

#[test]
fn unknown_legacy_version_falls_back_to_latest_legacy_version() {
    legacy_client("2025-03-26", "2025-11-25");
}

#[test]
fn modern_client_discovers_lists_tools_and_calls_doctor() {
    let mut server = Server::start();
    let discovery = server.request(
        1,
        "server/discover",
        json!({"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}
        }}),
    );
    assert_eq!(discovery["result"]["resultType"], "complete");
    assert_eq!(
        discovery["result"]["supportedVersions"],
        json!(["2026-07-28", "2025-11-25", "2025-06-18"])
    );
    assert!(discovery["result"]["capabilities"]["tools"].is_object());
    check_tools_and_doctor(&mut server, true);
}

#[test]
fn d3_clean_without_run_lists_locally_without_api_credentials() {
    let dir = std::env::temp_dir().join(format!("untwin-d3-{}", std::process::id()));
    let output = untwin()
        .env("UNTWIN_STATE_DIR", dir)
        .args(["--json", "clean"])
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{result}");
    assert_eq!(result["unfinished_runs"], json!([]));
}

#[test]
fn d5_max_memory_is_accepted_by_the_measurement_cli() {
    let output = untwin()
        .args([
            "--json",
            "trace",
            "--max-memory",
            "1",
            "--point",
            "pnt_test",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_ne!(output.status.code(), Some(2), "{result}");
}

#[test]
fn d10_help_and_command_file_are_available() {
    let output = untwin().arg("--help").output().unwrap();
    let help = String::from_utf8(output.stdout).unwrap();
    for text in ["VIRTAX_API", "VIRTAX_API_KEY", "untwin doctor", "root"] {
        assert!(help.contains(text), "{help}");
    }
    let mut child = untwin()
        .args([
            "--json",
            "trace",
            "--point",
            "pnt_test",
            "--command-file",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"true\n").unwrap();
    assert_ne!(child.wait_with_output().unwrap().status.code(), Some(2));
    let mut child = untwin()
        .args([
            "--json",
            "compare",
            "--point",
            "pnt_test",
            "--command-file",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"before":"true","after":"exit 0"}"#)
        .unwrap();
    assert_ne!(child.wait_with_output().unwrap().status.code(), Some(2));
}

#[test]
fn explain_capture_limit_in_cli_help() {
    let result = untwin().args(["explain", "--help"]).output().unwrap();
    assert!(result.status.success());
    let help = String::from_utf8(result.stdout).unwrap();
    assert!(help.split_whitespace().collect::<Vec<_>>().join(" ").contains("Explain captures machines with private pages, resetting Virtax's private page count to zero so later reports for the same machine count only pages written since its last capture."), "{help}");
}

#[test]
fn e1_explain_help_and_cli_require_manual_pause() {
    let result = untwin().args(["explain", "--help"]).output().unwrap();
    let help = String::from_utf8(result.stdout).unwrap();
    assert!(!help.contains("--pause"), "{help}");
    assert!(help.contains("vx machine pause"), "{help}");
    assert!(help.contains("vx machine resume"), "{help}");
    assert!(help.contains("stops it briefly"), "{help}");

    let result = untwin()
        .args(["explain", "--pause", "--point", "pnt_test", "mch_test"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("could not be parsed")
    );
}

#[test]
fn g1_cli_rejects_force_run() {
    let output = untwin()
        .args([
            "clean",
            "--run",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--force-run",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("could not be parsed"), "{text}");
}

#[test]
fn g1_mcp_rejects_force_run_and_g3_forget() {
    let mut server = Server::start();
    let metadata = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}
    });
    let list = server.request(1, "tools/list", json!({"_meta": metadata}));
    let clean = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "untwin_clean")
        .unwrap();
    assert_eq!(
        clean["inputSchema"]["properties"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    for (id, arg) in [(2, "force_run"), (3, "--force-run"), (4, "forget")] {
        let reply = server.request(
            id,
            "tools/call",
            json!({
                "_meta": metadata, "name": "untwin_clean",
                "arguments": {"run": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", (arg): true}
            }),
        );
        let result = &reply["result"]["structuredContent"];
        assert_eq!(result["exit_code"], 2, "{reply}");
        assert_eq!(
            result["errors"][0]["why"],
            "tool arguments must match the published inputSchema"
        );
    }
    server.shutdown();
}

#[test]
fn g3_cli_forget_requires_a_run() {
    let help = untwin().args(["clean", "--help"]).output().unwrap();
    assert!(String::from_utf8(help.stdout).unwrap().contains("--forget"));
    let output = untwin().args(["clean", "--forget"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("required argument is missing"), "{text}");
}

#[test]
fn e3_clean_refuses_a_different_api_even_with_forget() {
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };

    let run = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let dir = std::env::temp_dir().join(format!("untwin-e3-{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join(format!("{run}.json"));
    let file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    serde_json::to_writer(
        file,
        &json!({
            "run_id": run, "nonce": run, "point": "pnt_test", "start_time": 0,
            "create_unknown": false, "resources": [], "api_address": "https://old.example.test"
        }),
    )
    .unwrap();
    let results = [false, true].map(|forget| {
        let mut cmd = untwin();
        cmd.env("VIRTAX_API", "https://NEW.example.test/")
            .arg("--json")
            .args(["clean", "--run", run, "--state-dir"])
            .arg(&dir);
        if forget {
            cmd.arg("--forget");
        }
        cmd.output().unwrap()
    });
    fs::remove_dir_all(dir).unwrap();
    for result in results {
        let output: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(result.status.code(), Some(2), "{output}");
        let why = output["errors"][0]["why"].as_str().unwrap();
        assert!(why.contains("https://old.example.test"), "{why}");
        assert!(why.contains("https://new.example.test"), "{why}");
    }
}

use std::{fs, path::PathBuf, process::Command};

const MOCK_VX: &str = r#"#!/usr/bin/env bash
kind=$1 action=$2
shift 2
case "$kind $action" in
    'network create'|'disk from-image'|'machine create')
        while [[ $# -gt 1 && $1 != --name ]]; do shift; done
        [[ $1 == --name && $# -gt 1 ]] || exit 2
        printf '{"id":"%s-%s"}\n' "$kind" "$2"
        ;;
    'machine capture')
        printf '{"id":"point-test"}\n'
        ;;
    'disk wait'|'point wait'|'machine exec'|'disk remove'|'network remove')
        exit 0
        ;;
    'machine stop')
        exit "${VX_STOP_STATUS:-0}"
        ;;
    'machine list')
        printf '[]\n'
        ;;
    'machine remove')
        [[ ${VX_REMOVE_OK:-0} == 1 ]] && exit 0
        echo 'error: request timed out' >&2
        exit 1
        ;;
    *)
        echo "unexpected vx command: $kind $action $*" >&2
        exit 2
        ;;
esac
"#;

struct Lab(PathBuf);

impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn run_lab(test: &str) {
    let lab = Lab(std::env::temp_dir().join(format!("untwin-lab-{}", uuid::Uuid::new_v4())));
    fs::create_dir(&lab.0).unwrap();
    fs::write(lab.0.join("vx"), MOCK_VX).unwrap();
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/lab.sh");
    let output = Command::new("bash")
        .args([
            "-e",
            "-c",
            &format!(
                "chmod +x \"$UNTWIN_LAB/vx\"\nexport PATH=\"$UNTWIN_LAB:$PATH\"\nsource \"$1\"\n{test}"
            ),
            "untwin-lab-test",
        ])
        .arg(script)
        .env_remove("BASH_ENV")
        .env_remove("UNTWIN_WAIT_TIMEOUT")
        .env_remove("UNTWIN_WORKER")
        .env_remove("VX_REMOVE_OK")
        .env_remove("VX_STOP_STATUS")
        .env("UNTWIN_LAB", &lab.0)
        .env("VIRTAX_API", "http://lab.invalid")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn ten_parallel_setups_keep_every_id() {
    run_lab(
        r#"
# Register the API and leave an existing entry in the ledger before parallel appends.
setup test-0 busybox
pids=()
for i in {1..10}; do
    setup "test-$i" busybox &
    pids+=("$!")
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=$?; done
[[ $status == 0 ]]

expected() {
    for kind in network disk machine; do
        for i in {0..10}; do
            printf '%s %s-untwin-test-%s\n' "$kind" "$kind" "$i"
        done
    done
}
diff -u <(expected | sort) <(grep -E '^(network|disk|machine) ' "$UNTWIN_LAB/ids" | sort)
"#,
    );
}

#[test]
fn cleanup_keeps_the_id_when_remove_fails_and_list_is_empty() {
    run_lab(
        r#"
setup test busybox
[[ $(vx machine list --json) == '[]' ]]
status=0
lab_clean 2>"$UNTWIN_LAB/cleanup.log" || status=$?
[[ $status == 1 ]]
grep -Fx "still there: machine $M: error: request timed out" "$UNTWIN_LAB/cleanup.log"
grep -Fx "machine $M" "$UNTWIN_LAB/ids"
"#,
    );
}

#[test]
fn cleanup_keeps_an_id_created_during_ledger_replacement() {
    run_lab(
        r#"
sed() {
    if [[ $1 == -i && $2 == '/^disk old$/d' ]]; then
        command sed "$2" "$3" >"$UNTWIN_LAB/replacement"
        touch "$UNTWIN_LAB/replacing"
        timeout 2 bash -c 'until [[ -f "$UNTWIN_LAB/created" ]]; do sleep 0.02; done' || :
        mv "$UNTWIN_LAB/replacement" "$3"
    else
        command sed "$@"
    fi
}
printf 'disk old\n' >"$UNTWIN_LAB/ids"
printf '%s\n' "$VIRTAX_API" >"$UNTWIN_LAB/api"
lab_clean &
cleaner=$!
timeout 5 bash -c 'until [[ -f "$UNTWIN_LAB/replacing" ]]; do sleep 0.02; done'
_made machine new vx machine create --name new --json
touch "$UNTWIN_LAB/created"
wait "$cleaner"
diff -u <(printf 'machine machine-new\n') <(sed -n '/^\(machine\|disk\) /p' "$UNTWIN_LAB/ids")
"#,
    );
}

#[test]
fn cleanup_removes_the_machine_after_stop_fails_under_errexit() {
    run_lab(
        r#"
setup test busybox
export VX_STOP_STATUS=9 VX_REMOVE_OK=1
lab_clean
[[ ! -s "$UNTWIN_LAB/ids" ]]
"#,
    );
}

#[test]
fn ready_uses_a_kill_deadline() {
    run_lab(
        r#"
timeout() { printf '%s\n' "$*" >"$UNTWIN_LAB/timeout.log"; }
M=machine-test
ready true
diff -u <(printf '%s\n' '-k 5 10 vx machine exec machine-test -- true') "$UNTWIN_LAB/timeout.log"
"#,
    );
}

#[test]
fn setup_reports_a_disk_wait_timeout() {
    run_lab(
        r#"
timeout() {
    [[ $* == '-k 5 300 vx disk wait disk-untwin-test' ]] && return 124
    command timeout "$@"
}
status=0
setup test busybox 2>"$UNTWIN_LAB/wait.log" || status=$?
[[ $status == 1 ]]
grep -F 'disk disk-untwin-test' "$UNTWIN_LAB/wait.log"
"#,
    );
}

#[test]
fn point_reports_a_point_wait_killed_after_timeout() {
    run_lab(
        r#"
timeout() {
    [[ $* == '-k 5 300 vx point wait point-test' ]] && return 137
    command timeout "$@"
}
M=machine-test
status=0
point 2>"$UNTWIN_LAB/wait.log" || status=$?
[[ $status == 1 && -z $POINT ]]
grep -F 'point point-test' "$UNTWIN_LAB/wait.log"
"#,
    );
}

#[test]
fn failed_setup_clears_the_previous_point() {
    run_lab(
        r#"
POINT=previous-point
status=0
VIRTAX_API= setup test busybox || status=$?
diff -u <(printf '1\n\n') <(printf '%s\n' "$status" "$POINT")
"#,
    );
}

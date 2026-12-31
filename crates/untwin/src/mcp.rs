use std::{
    collections::{HashMap, hash_map::Entry},
    io::{self, BufRead, Write},
    sync::Arc,
};

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    backend::{DEFAULT_SETTLE_SECONDS, Failure},
    commands::{self, Operation},
    render::{EXPLAIN_CAPTURE_LIMIT, Output},
};

const VERSION: &str = "2026-07-28";
const LEGACY_VERSIONS: [&str; 2] = ["2025-11-25", "2025-06-18"];
const SUPPORTED_VERSIONS: [&str; 3] = [VERSION, LEGACY_VERSIONS[0], LEGACY_VERSIONS[1]];
const PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
const ROW_LIMIT: usize = 20;
const MAX_REPEAT: usize = 10;

const DOCTOR: &str = "untwin_doctor";
const TRACE: &str = "untwin_trace";
const EXPLAIN: &str = "untwin_explain";
const COMPARE: &str = "untwin_compare";
const CLEAN: &str = "untwin_clean";

enum Incoming {
    Reply(Value),
    Call {
        id: Value,
        operation: Operation,
        protocol: Protocol,
    },
    Cancel(Value),
    Ignore,
}

#[derive(Clone, Copy)]
enum Protocol {
    Modern,
    Legacy,
}

#[derive(Default, PartialEq, Eq)]
enum LegacySession {
    #[default]
    Uninitialized,
    AwaitingNotification,
    Ready,
}

pub async fn stdio(settings: commands::Settings, cancel: CancellationToken) -> u8 {
    let (send, mut receive) = mpsc::channel(32);
    // Stdin's blocking reader is independent of the Tokio runtime so Ctrl-C
    // does not wait for another line before allowing the process to exit.
    let reader = std::thread::Builder::new()
        .name("untwin-mcp-read".into())
        .spawn(move || {
            for line in io::stdin().lock().lines() {
                if send.blocking_send(line).is_err() {
                    break;
                }
            }
        });
    if reader.is_err() {
        let _ = writeln!(
            io::stderr(),
            "Cannot start MCP input. The stdin reader could not be started.\nRun: untwin mcp --help"
        );
        return 1;
    }

    let mut jobs = JoinSet::new();
    let mut legacy = LegacySession::default();
    let mut requests = HashMap::<String, CancellationToken>::new();
    // Bound concurrent requests so they share one host memory budget.
    let serial = Arc::new(Semaphore::new(1));
    let mut stdout = io::BufWriter::new(io::stdout());
    let mut closing = false;
    let mut failed = false;
    while !closing || !jobs.is_empty() {
        let reply = tokio::select! {
            biased;
            () = cancel.cancelled(), if !closing => {
                closing = true;
                failed = true;
                for token in requests.values() { token.cancel(); }
                None
            }
            line = receive.recv(), if !closing => {
                match line {
                    Some(Ok(line)) => match parse(&line, &mut legacy) {
                        Incoming::Reply(reply) => Some(reply),
                        Incoming::Ignore => None,
                        Incoming::Cancel(id) => {
                            if let Some(token) = requests.get(&id.to_string()) { token.cancel(); }
                            None
                        }
                        Incoming::Call { id, operation, protocol } => {
                            if let Entry::Vacant(entry) = requests.entry(id.to_string()) {
                                let token = cancel.child_token();
                                entry.insert(token.clone());
                                let serial = serial.clone();
                                let settings = settings.clone();
                                jobs.spawn(async move {
                                    let _permit = tokio::select! {
                                        biased;
                                        () = token.cancelled() => return (id, Output::default(), protocol),
                                        permit = serial.acquire() => permit.expect("server kept its queue open"),
                                    };
                                    let output = commands::execute(operation, &settings, &token, None, Some(ROW_LIMIT)).await;
                                    (id, output, protocol)
                                });
                                None
                            } else {
                                Some(rpc_error(Some(id), -32600, "Request ID is already in use", None))
                            }
                        }
                    },
                    end => {
                        closing = true;
                        failed |= end.is_some();
                        for token in requests.values() { token.cancel(); }
                        None
                    }
                }
            }
            job = jobs.join_next(), if !jobs.is_empty() => {
                match job {
                    Some(Ok((id, output, protocol))) => {
                        let cancelled = requests.remove(&id.to_string()).is_some_and(|token| token.is_cancelled());
                        if cancelled || closing {
                            if output.cleanup.iter().any(|cleanup| cleanup.failed()) {
                                failed = true;
                                let _ = write!(io::stderr(), "{}", output.diagnostics());
                            }
                            None
                        } else {
                            Some(tool_reply(id, output, protocol))
                        }
                    }
                    Some(Err(_)) => {
                        failed = true;
                        closing = true;
                        for token in requests.values() { token.cancel(); }
                        None
                    }
                    None => None,
                }
            }
        };
        if let Some(reply) = reply
            && crate::render::write_escaped_json(&mut stdout, &reply)
                .map_err(io::Error::other)
                .and_then(|()| writeln!(stdout))
                .and_then(|()| stdout.flush())
                .is_err()
        {
            closing = true;
            failed = true;
            for token in requests.values() {
                token.cancel();
            }
        }
    }
    u8::from(failed)
}

fn parse(line: &str, legacy: &mut LegacySession) -> Incoming {
    let Ok(request) = serde_json::from_str::<Value>(line) else {
        return Incoming::Reply(rpc_error(None, -32700, "Invalid JSON", None));
    };
    let id = request.get("id").filter(|id| valid_id(id)).cloned();
    let method = request.get("method").and_then(Value::as_str);
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || method.is_none()
        || (id.is_none() && request.get("id").is_some())
    {
        return Incoming::Reply(rpc_error(id, -32600, "Invalid JSON-RPC request", None));
    }
    let method = method.unwrap();
    let params = request.get("params").unwrap_or(&Value::Null);
    let Some(id) = id else {
        return match method {
            "notifications/initialized" if *legacy == LegacySession::AwaitingNotification => {
                *legacy = LegacySession::Ready;
                Incoming::Ignore
            }
            "notifications/cancelled" => params
                .get("requestId")
                .filter(|value| valid_id(value))
                .cloned()
                .map_or(Incoming::Ignore, Incoming::Cancel),
            _ => Incoming::Ignore,
        };
    };
    let fail =
        |code, message, data| Incoming::Reply(rpc_error(Some(id.clone()), code, message, data));
    if !params.is_null() && !params.is_object() {
        return fail(-32602, "Request params must be an object", None);
    }
    if method == "initialize" {
        if *legacy != LegacySession::Uninitialized {
            return fail(-32600, "The MCP session is already initialized", None);
        }
        let Some(requested) = params["protocolVersion"].as_str().filter(|s| !s.is_empty()) else {
            return fail(-32602, "A protocolVersion is required to initialize", None);
        };
        if !params["capabilities"].is_object() || !params["clientInfo"].is_object() {
            return fail(
                -32602,
                "Client capabilities and clientInfo are required to initialize",
                None,
            );
        }
        let version = if LEGACY_VERSIONS.contains(&requested) {
            requested
        } else {
            LEGACY_VERSIONS[0]
        };
        *legacy = LegacySession::AwaitingNotification;
        return Incoming::Reply(rpc_result(
            id,
            json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": server_info(),
            }),
            Protocol::Legacy,
        ));
    }

    let metadata = &params["_meta"];
    let protocol = if metadata.get(PROTOCOL_VERSION).is_some() {
        let Some(version) = metadata[PROTOCOL_VERSION].as_str() else {
            return fail(
                -32602,
                "A protocol version is required in params._meta",
                None,
            );
        };
        if LEGACY_VERSIONS.contains(&version) {
            return fail(
                -32602,
                "Use initialize to negotiate legacy MCP versions",
                None,
            );
        }
        if version != VERSION {
            return fail(
                -32022,
                "Unsupported protocol version",
                Some(json!({"supported": SUPPORTED_VERSIONS, "requested": version})),
            );
        }
        if !metadata[CLIENT_CAPABILITIES].is_object() {
            return fail(
                -32602,
                "Client capabilities are required in params._meta",
                None,
            );
        }
        Protocol::Modern
    } else if method == "ping" || *legacy == LegacySession::Ready {
        Protocol::Legacy
    } else {
        return fail(
            -32602,
            "A protocol version or an initialized MCP session is required",
            None,
        );
    };
    match method {
        "server/discover" if matches!(protocol, Protocol::Modern) => Incoming::Reply(rpc_result(
            id,
            json!({
                "supportedVersions": SUPPORTED_VERSIONS, "capabilities": {"tools": {}},
            }),
            protocol,
        )),
        "ping" => Incoming::Reply(rpc_result(id, json!({}), protocol)),
        "tools/list" if params.get("cursor").is_none() => {
            Incoming::Reply(rpc_result(id, json!({"tools": tools()}), protocol))
        }
        "tools/list" => fail(-32602, "Invalid tools/list cursor", None),
        "tools/call" => {
            let Some(name) = params["name"].as_str() else {
                return fail(-32602, "A tool name is required", None);
            };
            if params
                .get("arguments")
                .is_some_and(|arguments| !arguments.is_object())
            {
                return fail(-32602, "Tool arguments must be an object", None);
            }
            let Some(operation) = tool_operation(
                name,
                params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
            ) else {
                return fail(-32602, "Unknown tool", None);
            };
            match operation {
                Ok(operation) => Incoming::Call {
                    id,
                    operation,
                    protocol,
                },
                Err(error) => Incoming::Reply(tool_reply(id, Output::fail(error), protocol)),
            }
        }
        _ => fail(-32601, "Method not found", None),
    }
}

fn valid_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

fn rpc_error(id: Option<Value>, code: i32, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    let mut response = json!({"jsonrpc": "2.0", "error": error});
    if let Some(id) = id {
        response["id"] = id;
    }
    response
}

fn server_info() -> Value {
    json!({"name": "untwin", "version": env!("CARGO_PKG_VERSION")})
}

fn rpc_result(id: Value, mut result: Value, protocol: Protocol) -> Value {
    if matches!(protocol, Protocol::Modern) {
        result["resultType"] = json!("complete");
        result["_meta"] = json!({ SERVER_INFO: server_info() });
    }
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn tool_reply(id: Value, output: Output, protocol: Protocol) -> Value {
    let structured = output.mcp_json(ROW_LIMIT);
    let mut text = output.text(Some(ROW_LIMIT), false);
    text.push_str(&output.diagnostics());
    if text.is_empty() {
        text = structured.to_string();
    }
    rpc_result(
        id,
        json!({
            "isError": output.code != 0,
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
        }),
        protocol,
    )
}

fn tool_operation(name: &str, arguments: Value) -> Option<Result<Operation, Failure>> {
    fn decode<T: DeserializeOwned>(value: Value) -> Result<T, Failure> {
        serde_json::from_value(value)
            .map_err(|_| Failure::args("tool arguments must match the published inputSchema"))
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NoArgs {}
    let operation = match name {
        DOCTOR => decode::<NoArgs>(arguments).map(|_| Operation::Doctor),
        TRACE => decode(arguments).map(Operation::Trace),
        EXPLAIN => decode(arguments).map(Operation::Explain),
        COMPARE => decode(arguments).map(Operation::Compare),
        CLEAN => decode(arguments).map(Operation::Clean),
        _ => return None,
    };
    Some(operation.and_then(|operation| {
        let repeat = match &operation {
            Operation::Trace(args) => args.repeat.get(),
            Operation::Compare(args) => args.repeat.get(),
            _ => return Ok(operation),
        };
        if repeat > MAX_REPEAT {
            return Err(Failure::args(format!(
                "MCP repeat must be at most {MAX_REPEAT}"
            )));
        }
        Ok(operation)
    }))
}

fn tools() -> [Value; 5] {
    fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
        json!({
            "name": name, "description": description,
            "inputSchema": {
                "type": "object", "properties": properties, "required": required,
                "additionalProperties": false,
            },
        })
    }

    let point = json!({"type": "string", "description": "Virtax point ID", "pattern": "^pnt_[A-Za-z0-9_-]+$", "maxLength": 56});
    let machine = json!({"type": "string", "description": "Virtax machine ID", "pattern": "^mch_[A-Za-z0-9_-]+$", "maxLength": 56});
    let command = json!({"type": "array", "minItems": 1, "items": {"type": "string"}, "description": "Guest program followed by its arguments"});
    let settle = json!({
        "type": "integer", "minimum": 0, "default": DEFAULT_SETTLE_SECONDS,
        "description": "Seconds to wait after each fork is running",
    });
    [
        tool(
            DOCTOR,
            "Check the host data source and Virtax access",
            json!({}),
            &[],
        ),
        tool(
            TRACE,
            "Trace a command in isolated Virtax forks",
            json!({
                "point": point, "command": command, "repeat": {"type": "integer", "minimum": 1, "maximum": MAX_REPEAT, "default": 1},
                "settle_seconds": settle,
                "include_paths": {"type": "boolean", "default": false},
            }),
            &["point", "command"],
        ),
        tool(
            EXPLAIN,
            &format!(
                "Explain private pages in a paused machine. Run vx machine pause first and vx machine resume afterward. {EXPLAIN_CAPTURE_LIMIT}"
            ),
            json!({
                "point": point, "machine": machine, "settle_seconds": settle,
                "include_paths": {"type": "boolean", "default": false},
            }),
            &["machine", "point"],
        ),
        tool(
            COMPARE,
            "Compare two guest commands and idle on interleaved Virtax forks",
            json!({
                "point": point, "point_after": point, "before": command, "after": command,
                "repeat": {"type": "integer", "minimum": 1, "maximum": MAX_REPEAT, "default": 3},
                "idle_seconds": {"type": "integer", "minimum": 1, "description": "Fixed idle duration in seconds"},
                "settle_seconds": settle,
            }),
            &["point", "before", "after"],
        ),
        tool(
            CLEAN,
            "List unfinished runs or clean one run by its recorded create IDs. Unanswered creates require operator review.",
            json!({
                "run": {"type": "string", "pattern": "^[a-f0-9]{32}$"},
            }),
            &[],
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, mut params: Value) -> String {
        params["_meta"] = json!({PROTOCOL_VERSION: VERSION, CLIENT_CAPABILITIES: {}});
        json!({"jsonrpc": "2.0", "id": 17, "method": method, "params": params}).to_string()
    }

    fn reply(line: &str) -> Value {
        match parse(line, &mut LegacySession::default()) {
            Incoming::Reply(result) => result,
            _ => panic!("expected an immediate reply"),
        }
    }

    #[test]
    fn e5_mcp_rejects_repeats_above_ten() {
        for (name, args) in [
            (
                TRACE,
                json!({"point": "pnt_test", "command": ["true"], "repeat": 10}),
            ),
            (
                COMPARE,
                json!({"point": "pnt_test", "before": ["true"], "after": ["false"], "repeat": 10}),
            ),
        ] {
            assert!(tool_operation(name, args.clone()).unwrap().is_ok());
            let mut over = args;
            over["repeat"] = json!(11);
            let error = tool_operation(name, over)
                .unwrap()
                .err()
                .expect("MCP repeat must be bounded");
            assert_eq!(error.code, 2);
            let schema = tools()
                .into_iter()
                .find(|tool| tool["name"] == name)
                .unwrap();
            assert_eq!(schema["inputSchema"]["properties"]["repeat"]["maximum"], 10);
        }
    }

    #[test]
    fn discovers_the_current_version_and_lists_the_five_typed_tools() {
        let result = reply(&request("server/discover", json!({})));
        assert_eq!(result["result"]["_meta"][SERVER_INFO]["name"], "untwin");
        assert_eq!(
            result["result"]["supportedVersions"],
            json!([VERSION, "2025-11-25", "2025-06-18"])
        );
        assert_eq!(result["result"]["resultType"], "complete");
        assert!(result["result"]["capabilities"]["tools"].is_object());
        let tools = reply(&request("tools/list", json!({})));
        let tools = tools["result"]["tools"].as_array().unwrap();
        assert_eq!(
            tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [DOCTOR, TRACE, EXPLAIN, COMPARE, CLEAN]
        );
        assert_eq!(
            tools[1]["inputSchema"]["properties"]["command"]["type"],
            "array"
        );
    }

    #[test]
    fn explain_capture_limit_in_tool_description() {
        let response = reply(&request("tools/list", json!({})));
        let tools = response["result"]["tools"].as_array().unwrap();
        let explain = tools.iter().find(|tool| tool["name"] == EXPLAIN).unwrap();
        let description = explain["description"].as_str().unwrap();
        assert!(description.contains("Explain captures machines with private pages, resetting Virtax's private page count to zero so later reports for the same machine count only pages written since its last capture."), "{description}");
    }

    #[test]
    fn rejects_version_mismatches_and_returns_tool_validation_as_is_error() {
        let unsupported = request("tools/list", json!({})).replace(VERSION, "2026-12-31");
        let error = reply(&unsupported);
        assert_eq!(error["error"]["code"], -32022);
        assert_eq!(
            error["error"]["data"]["supported"],
            json!([VERSION, "2025-11-25", "2025-06-18"])
        );
        let legacy_in_modern_frame =
            request("tools/list", json!({})).replace(VERSION, "2025-11-25");
        let error = reply(&legacy_in_modern_frame);
        assert_eq!(error["error"]["code"], -32602);
        let malformed = reply(&request(
            "tools/call",
            json!({"name": TRACE, "arguments": {"repeat": 0}}),
        ));
        assert_eq!(malformed["result"]["isError"], true);
        assert_eq!(malformed["result"]["structuredContent"]["exit_code"], 2);
        let invalid = reply(&request(
            "tools/call",
            json!({"name": TRACE, "arguments": []}),
        ));
        assert_eq!(invalid["error"]["code"], -32602);
        let unknown = reply(&request("tools/call", json!({"name": "unknown"})));
        assert_eq!(unknown["error"]["code"], -32602);
        let parse_error = reply("this is not JSON");
        assert_eq!(parse_error["error"]["code"], -32700);
    }
}

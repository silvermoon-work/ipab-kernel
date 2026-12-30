use ipab_protocol::v2::{self, RootError};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Suite {
    abi_version: String,
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    id: String,
    kind: String,
    input: Value,
    expected: Value,
}

#[test]
fn shared_abi_v2() {
    let bytes = include_bytes!("../../../spec/golden-vectors/kernel-abi-2.0.json");
    let suite: Suite = serde_json::from_slice(bytes).unwrap();
    assert_eq!(suite.abi_version, "2.0.0");
    let mut ids = BTreeSet::new();
    let mut kinds = BTreeMap::new();
    let mut errors = BTreeSet::new();
    let mut decisions = BTreeSet::new();
    let mut mismatches = Vec::new();
    for vector in &suite.vectors {
        assert!(!vector.id.is_empty() && ids.insert(&vector.id));
        *kinds.entry(vector.kind.as_str()).or_insert(0) += 1;
        let actual = evaluate(&vector.kind, &vector.input);
        if actual != vector.expected {
            mismatches.push(format!(
                "{}: actual {actual}; expected {}",
                vector.id, vector.expected
            ));
        }
        if vector.kind == "failure" && actual["ok"] == true {
            errors.insert(
                actual["value"]["error"]["code"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
        } else if vector.kind == "decision" && actual["ok"] == false {
            decisions.insert(actual["code"].as_str().unwrap().to_owned());
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    assert_eq!(
        kinds,
        BTreeMap::from([
            ("decision", 27),
            ("event", 5),
            ("failure", 53),
            ("filter", 13),
            ("request", 188),
            ("route", 61),
            ("success", 117),
        ])
    );
    for error in [
        v2::ROOT_NOT_FOUND,
        v2::ROOT_IMMUTABLE,
        v2::ROOT_LIMIT,
        v2::ROOT_BUSY,
        v2::GC_DISABLED,
        v2::GC_BUSY,
    ] {
        assert!(
            errors.contains(error.code) && decisions.contains(error.code),
            "{}",
            error.code
        );
    }
    let digest = format!("{:x}", Sha256::digest(bytes));
    assert_eq!(
        digest,
        "513eb9e6698a4b5b09d807f06d4f715874b155df4e11c7fb9c83a31df8c2295b"
    );
    eprintln!(
        "kernel-abi-2.0.json: {} vectors {kinds:?} sha256={digest}",
        ids.len()
    );
}

fn evaluate(kind: &str, input: &Value) -> Value {
    let s = |field: &str| input[field].as_str().unwrap();
    let body = || {
        if let Some(array) = input["bodyBytes"].as_array() {
            Some(
                array
                    .iter()
                    .map(|b| u8::try_from(b.as_u64().unwrap()).unwrap())
                    .collect(),
            )
        } else {
            input["bodyText"].as_str().map(|s| s.as_bytes().to_vec())
        }
    };
    match kind {
        "route" => match v2::route(s("method"), s("target")) {
            Ok(route) => json!({"ok":true,"operation":route.operation}),
            Err(error) => rejected(error),
        },
        "request" => match v2::request(s("method"), s("target"), body().as_deref()) {
            Ok(request) => json!({"ok":true,"operation":request.operation,"params":request.params}),
            Err(error) => rejected(error),
        },
        "success" => decoded(v2::success(s("operation"), &body().unwrap())),
        "event" => decoded(v2::event(s("event"), &body().unwrap())),
        "failure" => {
            let status = u16::try_from(input["status"].as_u64().unwrap()).unwrap();
            match v2::failure(status, &body().unwrap()) {
                Ok(value) => json!({"ok":true,"status":status,"value":value}),
                Err(_) => invalid_envelope(),
            }
        }
        "filter" => match v2::request("GET", s("target"), None) {
            Ok(request) => {
                assert_eq!(request.operation, "events");
                match v2::event(s("event"), &body().unwrap()) {
                    Ok(data) => {
                        json!({"ok":true,"deliver":v2::delivers(&request.params, s("event"), &data)})
                    }
                    Err(_) => invalid_envelope(),
                }
            }
            Err(error) => rejected(error),
        },
        "decision" => {
            let request = v2::request("POST", s("target"), body().as_deref())
                .expect("decision needs a legal request");
            decide(&request, &input["state"])
        }
        _ => panic!("unknown vector kind {kind}"),
    }
}

fn rejected(error: v2::RouteRejection) -> Value {
    let mut result = json!({"ok":false,"status":error.error.status,"code":error.error.code});
    if let Some(allow) = error.allow {
        result["allow"] = json!(allow);
    }
    result
}

fn invalid_envelope() -> Value {
    json!({"ok":false,"reason":"invalidEnvelope"})
}

fn decoded(result: Result<Value, v2::InvalidEnvelope>) -> Value {
    match result {
        Ok(value) => json!({"ok":true,"value":value}),
        Err(_) => invalid_envelope(),
    }
}

fn decision_error(status: u16, code: &str, detail: Value) -> Value {
    json!({"ok":false,"status":status,"code":code,"detail":detail})
}

fn domain_error(error: RootError) -> Value {
    decision_error(error.status, error.code, Value::Null)
}

// Abstract pre-state only: no store, time source, queue, or collector.
fn decide(request: &v2::Request, state: &Value) -> Value {
    let params = &request.params;
    let operation = request.operation;
    let allow = json!({"ok":true});
    if operation == "gc.run" {
        return if !state["enabled"].as_bool().unwrap() {
            domain_error(v2::GC_DISABLED)
        } else if state["running"].as_bool().unwrap() {
            domain_error(v2::GC_BUSY)
        } else if !state["physicalSuccess"].as_bool().unwrap() {
            decision_error(500, "storage.failure", Value::Null)
        } else {
            allow
        };
    }
    if operation != "root.inspect"
        && state["waiting"].as_u64().unwrap() >= v2::MAX_ROOT_WAITERS as u64
    {
        return domain_error(v2::ROOT_BUSY);
    }
    if operation == "root.create" {
        if state["liveRoots"].as_u64().unwrap() >= v2::MAX_ROOTS as u64 {
            return domain_error(v2::ROOT_LIMIT);
        }
        return match state["initial"].as_str().unwrap() {
            "valid" => allow,
            "missingStart" => decision_error(404, "content.notFound", Value::Null),
            "missingDescendant" => decision_error(
                409,
                "content.incomplete",
                json!({"kind":"missing","cids":state["missing"]}),
            ),
            "notDirectory" => decision_error(422, "content.wrongKind", Value::Null),
            "invalidLayout" => decision_error(422, "content.invalidGraph", Value::Null),
            "invalidDigest" => decision_error(422, "content.digestMismatch", Value::Null),
            other => panic!("unknown initial pre-state {other}"),
        };
    }
    let root = &state["root"];
    if root.is_null()
        || (!root["deadline"].is_null()
            && state["now"].as_u64().unwrap() >= root["deadline"].as_u64().unwrap())
    {
        return domain_error(v2::ROOT_NOT_FOUND);
    }
    if operation == "root.inspect" {
        return allow;
    }
    match operation {
        "root.renew" if root["deadline"].is_null() => domain_error(v2::ROOT_IMMUTABLE),
        "root.renew" => json!({"ok":true,"deadline":root["deadline"].as_u64().unwrap().max(
            state["now"].as_u64().unwrap() + params["ttlMs"].as_u64().unwrap())}),
        "root.delete" if params["rootId"] == "main" => domain_error(v2::ROOT_IMMUTABLE),
        "root.delete" => allow,
        "content.commit" => {
            if !params["expectedHead"].is_null() && params["expectedHead"] != root["headCid"] {
                return decision_error(
                    409,
                    "content.headConflict",
                    json!({"kind":"head","actual":root["headCid"]}),
                );
            }
            for (index, change) in params["changes"].as_array().unwrap().iter().enumerate() {
                let path = change["path"].as_str().unwrap();
                let actual = &state["paths"][path];
                let condition = &change["expect"];
                let matches = match condition["kind"].as_str().unwrap() {
                    "any" => true,
                    "absent" => actual.is_null(),
                    "equal" => actual == &condition["cid"],
                    _ => unreachable!("validated change"),
                };
                if !matches {
                    return decision_error(
                        409,
                        "content.pathConflict",
                        json!({"kind":"path","index":index,"actual":actual}),
                    );
                }
            }
            assert!(state["nextHead"].is_string());
            json!({"ok":true,"emit":state["nextHead"] != root["headCid"]})
        }
        _ => panic!("unsupported decision operation {operation}"),
    }
}

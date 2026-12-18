//! `@ipab/bundle` `.bundle.yaml` manifest parsing, pure type normalization,
//! and canonical DAG-CBOR TID derivation (ABI §4.1).

use std::collections::HashSet;

use ipab_protocol::{BundleRelativePath, Cid, Manifest};
use serde_json::{Map, Number, Value};
use yaml_rust2::parser::{Event, Parser, Tag};
use yaml_rust2::scanner::TScalarStyle;

use crate::blockstore::{compute_cid, CODEC_DAG_CBOR};
use crate::error::StoreError;

/// Maximum `.bundle.yaml` source size in UTF-8 bytes (64 KiB, ABI §4.1).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Maximum JSON Schema / type data nesting depth (ABI §4.1).
pub const MAX_TYPE_DEPTH: usize = 64;

/// Maximum JSON Schema / type data node count (ABI §4.1).
pub const MAX_TYPE_NODES: usize = 100_000;

/// Maximum canonical DAG-CBOR encoded type block size (1 MiB, ABI §4.1).
pub const MAX_TYPE_CANONICAL_BYTES: usize = 1024 * 1024;

/// Normalized pure bundle type (`{contentType, schema?}`) (ABI §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedBundleType {
    pub content_type: String,
    pub schema: Option<serde_json::Value>,
}

/// Canonical DAG-CBOR encoding and derived `TID` for a [`NormalizedBundleType`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedBundleType {
    pub normalized: NormalizedBundleType,
    pub dag_cbor: Vec<u8>,
    pub tid: Cid,
}

fn invalid_bundle(msg: impl Into<String>) -> StoreError {
    StoreError::invalid_graph(msg)
}

/// Strictly parse a single UTF-8 YAML 1.2 JSON-compatible document into `serde_json::Value`.
/// Rejects invalid UTF-8, multiple documents, aliases, non-JSON tags, non-string mapping keys,
/// duplicate keys at any depth, and non-finite numbers (.nan / .inf).
fn parse_strict_yaml_to_json(yaml_bytes: &[u8]) -> Result<Value, StoreError> {
    let text = std::str::from_utf8(yaml_bytes)
        .map_err(|_| invalid_bundle("YAML source is not valid UTF-8"))?;

    let mut parser = Parser::new_from_str(text);
    let mut events = Vec::new();
    loop {
        match parser.next_token() {
            Ok((ev, _marker)) => {
                let is_end = matches!(ev, Event::StreamEnd);
                // Each value needs at most a key, a start event and an end event.
                if events.len() > 3 * MAX_TYPE_NODES + 8 {
                    return Err(invalid_bundle("too many YAML events"));
                }
                events.push(ev);
                if is_end {
                    break;
                }
            }
            Err(_) => {
                return Err(invalid_bundle("malformed YAML syntax"));
            }
        }
    }

    let mut idx = 0usize;
    if !matches!(events.get(idx), Some(Event::StreamStart)) {
        return Err(invalid_bundle("missing YAML StreamStart"));
    }
    idx += 1;

    if !matches!(events.get(idx), Some(Event::DocumentStart)) {
        return Err(invalid_bundle("empty YAML document"));
    }
    idx += 1;

    let value = parse_yaml_value(&events, &mut idx, 0)?;

    if !matches!(events.get(idx), Some(Event::DocumentEnd)) {
        return Err(invalid_bundle("expected YAML DocumentEnd"));
    }
    idx += 1;

    if !matches!(events.get(idx), Some(Event::StreamEnd)) {
        return Err(invalid_bundle("multiple YAML documents are not allowed"));
    }

    Ok(value)
}

fn validate_json_tag(tag: &Option<Tag>) -> Result<Option<&str>, StoreError> {
    match tag {
        None => Ok(None),
        Some(t) => {
            if t.handle == "tag:yaml.org,2002:" || t.handle == "!!" {
                match t.suffix.as_str() {
                    "null" | "bool" | "int" | "float" | "str" | "seq" | "map" => {
                        Ok(Some(t.suffix.as_str()))
                    }
                    _ => Err(invalid_bundle("unsupported non-JSON YAML tag")),
                }
            } else {
                Err(invalid_bundle("unsupported custom YAML tag"))
            }
        }
    }
}

fn parse_yaml_scalar(
    val: &str,
    style: TScalarStyle,
    tag: &Option<Tag>,
) -> Result<Value, StoreError> {
    let tag_name = validate_json_tag(tag)?;

    // Quoted or block scalars are strings unless explicitly tagged otherwise.
    let is_plain = matches!(style, TScalarStyle::Plain);
    if !is_plain || tag_name == Some("str") {
        if tag_name.is_some() && tag_name != Some("str") {
            return Err(invalid_bundle("incompatible YAML tag on quoted scalar"));
        }
        return Ok(Value::String(val.to_string()));
    }

    if let Some(t) = tag_name {
        return match t {
            "null" => {
                if val.is_empty() || val == "null" || val == "Null" || val == "NULL" || val == "~" {
                    Ok(Value::Null)
                } else {
                    Err(invalid_bundle("invalid !!null scalar"))
                }
            }
            "bool" => match val {
                "true" | "True" | "TRUE" => Ok(Value::Bool(true)),
                "false" | "False" | "FALSE" => Ok(Value::Bool(false)),
                _ => Err(invalid_bundle("invalid !!bool scalar")),
            },
            "int" => parse_yaml_int(val),
            "float" => parse_yaml_float(val),
            _ => Err(invalid_bundle("unexpected tag on scalar")),
        };
    }

    // Plain untagged YAML 1.2 Core Schema (restricted to JSON-compatible values)
    match val {
        "" | "null" | "Null" | "NULL" | "~" => return Ok(Value::Null),
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        ".nan" | ".NaN" | ".NAN" | ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF"
        | "-.inf" | "-.Inf" | "-.INF" => {
            return Err(invalid_bundle("non-finite YAML numbers are not allowed"));
        }
        _ => {}
    }

    let digits = val.strip_prefix(['-', '+']).unwrap_or(val);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return parse_yaml_int(val);
    }
    if looks_like_yaml_float(val) {
        return parse_yaml_float(val);
    }
    Ok(Value::String(val.to_string()))
}

fn parse_yaml_int(val: &str) -> Result<Value, StoreError> {
    if val.is_empty() {
        return Err(invalid_bundle("empty int"));
    }
    let (neg, digits) = if let Some(rest) = val.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = val.strip_prefix('+') {
        (false, rest)
    } else {
        (false, val)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_bundle("not a decimal integer"));
    }
    if neg {
        let n = val
            .parse::<i64>()
            .map_err(|_| invalid_bundle("integer out of i64 range"))?;
        Ok(Value::Number(Number::from(n)))
    } else {
        let n = digits
            .parse::<u64>()
            .map_err(|_| invalid_bundle("integer out of u64 range"))?;
        Ok(Value::Number(Number::from(n)))
    }
}

fn looks_like_yaml_float(val: &str) -> bool {
    val.contains(['.', 'e', 'E']) && val.parse::<f64>().is_ok()
}

fn parse_yaml_float(val: &str) -> Result<Value, StoreError> {
    let f = val
        .parse::<f64>()
        .map_err(|_| invalid_bundle("invalid float"))?;
    if !f.is_finite() {
        return Err(invalid_bundle("non-finite float is not allowed"));
    }
    let num = Number::from_f64(f).ok_or_else(|| invalid_bundle("non-JSON float"))?;
    Ok(Value::Number(num))
}

fn parse_yaml_value(events: &[Event], idx: &mut usize, depth: usize) -> Result<Value, StoreError> {
    if depth > MAX_TYPE_DEPTH + 4 {
        return Err(invalid_bundle("YAML nesting depth exceeds limit"));
    }
    let ev = events
        .get(*idx)
        .ok_or_else(|| invalid_bundle("unexpected end of YAML event stream"))?;
    *idx += 1;

    match ev {
        Event::Scalar(val, style, _anchor, tag) => parse_yaml_scalar(val, *style, tag),
        Event::SequenceStart(_anchor, tag) => {
            if let Some(t) = validate_json_tag(tag)? {
                if t != "seq" {
                    return Err(invalid_bundle("invalid tag on YAML sequence"));
                }
            }
            let mut arr = Vec::new();
            while !matches!(events.get(*idx), Some(Event::SequenceEnd)) {
                arr.push(parse_yaml_value(events, idx, depth + 1)?);
            }
            *idx += 1; // consume SequenceEnd
            Ok(Value::Array(arr))
        }
        Event::MappingStart(_anchor, tag) => {
            if let Some(t) = validate_json_tag(tag)? {
                if t != "map" {
                    return Err(invalid_bundle("invalid tag on YAML mapping"));
                }
            }
            let mut map = Map::new();
            while !matches!(events.get(*idx), Some(Event::MappingEnd)) {
                let key_val = parse_yaml_value(events, idx, depth + 1)?;
                let key = match key_val {
                    Value::String(s) => s,
                    _ => return Err(invalid_bundle("YAML mapping keys must be strings")),
                };
                if map.contains_key(&key) {
                    return Err(invalid_bundle(format!("duplicate YAML mapping key: {key}")));
                }
                let v = parse_yaml_value(events, idx, depth + 1)?;
                map.insert(key, v);
            }
            *idx += 1; // consume MappingEnd
            Ok(Value::Object(map))
        }
        Event::Alias(_) => Err(invalid_bundle("YAML aliases are not allowed")),
        _ => Err(invalid_bundle("unexpected YAML event")),
    }
}

fn validate_optional_version_zero(map: &Map<String, Value>) -> Result<(), StoreError> {
    if let Some(ver) = map.get("version") {
        let is_zero = match ver {
            Value::Number(n) => n.as_u64() == Some(0) && !n.is_f64(),
            _ => false,
        };
        if !is_zero {
            return Err(invalid_bundle("version field must be integer 0"));
        }
    }
    Ok(())
}

/// Parse and validate `.bundle.yaml` source bytes into the five-field ABI [`Manifest`].
pub fn parse_bundle_manifest(yaml_bytes: &[u8]) -> Result<Manifest, StoreError> {
    if yaml_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(invalid_bundle(format!(
            "manifest exceeds {MAX_MANIFEST_BYTES} byte limit"
        )));
    }
    let root = parse_strict_yaml_to_json(yaml_bytes)?;
    let map = root
        .as_object()
        .ok_or_else(|| invalid_bundle("manifest root must be a YAML mapping"))?;

    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "version" | "title" | "description" | "entry" | "type" | "preview"
        ) {
            return Err(invalid_bundle(format!("undeclared manifest field: {key}")));
        }
    }

    validate_optional_version_zero(map)?;

    let title = map
        .get("title")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_bundle("manifest missing string field 'title'"))?
        .to_string();

    let description = match map.get("description") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err(invalid_bundle("manifest 'description' must be a string")),
    };

    let entry_str = map
        .get("entry")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_bundle("manifest missing string field 'entry'"))?;
    let entry = BundleRelativePath::parse(entry_str).map_err(StoreError::from)?;

    let type_str = map
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_bundle("manifest missing string field 'type'"))?;
    let r#type = BundleRelativePath::parse(type_str).map_err(StoreError::from)?;

    let preview = match map.get("preview") {
        None => None,
        Some(Value::String(s)) => Some(BundleRelativePath::parse(s).map_err(StoreError::from)?),
        Some(_) => {
            return Err(invalid_bundle(
                "manifest 'preview' must be a non-null string when declared",
            ));
        }
    };

    let manifest = Manifest {
        title,
        description,
        entry,
        r#type,
        preview,
    };
    manifest.validate().map_err(StoreError::from)?;
    Ok(manifest)
}

fn is_rfc9110_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_rfc9110_token_char)
}

/// Validate RFC 9110 MIME media type syntax (`type/subtype *(; param=value)`), preserving spelling.
fn validate_mime_type(s: &str) -> Result<(), StoreError> {
    let mut parts = s.split(';');
    let essence = parts
        .next()
        .ok_or_else(|| invalid_bundle("empty contentType"))?
        .trim();
    let (ty, subty) = essence
        .split_once('/')
        .ok_or_else(|| invalid_bundle("contentType must be 'type/subtype'"))?;
    if !is_valid_token(ty) || !is_valid_token(subty) {
        return Err(invalid_bundle("invalid MIME type/subtype token"));
    }
    for param in parts {
        let p = param.trim();
        let (name, val) = p
            .split_once('=')
            .ok_or_else(|| invalid_bundle("invalid MIME parameter"))?;
        if !is_valid_token(name) {
            return Err(invalid_bundle("invalid MIME parameter name"));
        }
        if val.starts_with('"') {
            if val.len() < 2 || !val.ends_with('"') {
                return Err(invalid_bundle("unterminated MIME quoted parameter"));
            }
        } else if !is_valid_token(val) {
            return Err(invalid_bundle("invalid MIME parameter value"));
        }
    }
    Ok(())
}

fn is_valid_json_schema_type_name(s: &str) -> bool {
    matches!(
        s,
        "null" | "boolean" | "object" | "array" | "number" | "string" | "integer"
    )
}

/// Validate structural Draft 2020-12 JSON Schema rules without external reference resolution.
fn validate_json_schema(schema: &Value) -> Result<(), StoreError> {
    match schema {
        Value::Bool(_) => Ok(()),
        Value::Object(map) => {
            if let Some(ty) = map.get("type") {
                match ty {
                    Value::String(s) if is_valid_json_schema_type_name(s) => {}
                    Value::Array(arr) if !arr.is_empty() => {
                        let mut seen = HashSet::new();
                        for item in arr {
                            let Some(s) = item.as_str() else {
                                return Err(invalid_bundle(
                                    "schema 'type' array items must be strings",
                                ));
                            };
                            if !is_valid_json_schema_type_name(s) || !seen.insert(s) {
                                return Err(invalid_bundle(
                                    "invalid or duplicate schema 'type' item",
                                ));
                            }
                        }
                    }
                    _ => return Err(invalid_bundle("invalid JSON Schema 'type' keyword")),
                }
            }
            for key in [
                "$defs",
                "definitions",
                "properties",
                "patternProperties",
                "dependentSchemas",
            ] {
                let Some(props) = map.get(key) else { continue };
                let Some(pmap) = props.as_object() else {
                    return Err(invalid_bundle(format!("schema '{key}' must be an object")));
                };
                for v in pmap.values() {
                    validate_json_schema(v)?;
                }
            }
            for key in [
                "items",
                "additionalProperties",
                "not",
                "if",
                "then",
                "else",
                "contains",
                "propertyNames",
                "unevaluatedItems",
                "unevaluatedProperties",
                "contentSchema",
            ] {
                if let Some(subschema) = map.get(key) {
                    validate_json_schema(subschema)?;
                }
            }
            for (key, value) in map {
                let valid = match key.as_str() {
                    "$id" | "$schema" | "$ref" | "$dynamicRef" | "$anchor" | "$dynamicAnchor"
                    | "$comment" | "title" | "description" | "format" | "pattern"
                    | "contentEncoding" | "contentMediaType" => value.is_string(),
                    "deprecated" | "readOnly" | "writeOnly" | "uniqueItems" => value.is_boolean(),
                    "minItems" | "maxItems" | "minContains" | "maxContains" | "minLength"
                    | "maxLength" | "minProperties" | "maxProperties" => {
                        value.as_f64().is_some_and(|n| n >= 0. && n.fract() == 0.)
                    }
                    "multipleOf" => value.as_f64().is_some_and(|n| n > 0.),
                    "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                        value.is_number()
                    }
                    "enum" | "examples" => value.is_array(),
                    "$vocabulary" => value
                        .as_object()
                        .is_some_and(|m| m.values().all(Value::is_boolean)),
                    "dependentRequired" => value
                        .as_object()
                        .is_some_and(|m| m.values().all(unique_strings)),
                    "required" => unique_strings(value),
                    _ => true,
                };
                if !valid {
                    return Err(invalid_bundle("invalid JSON Schema keyword value"));
                }
            }
            for kw in ["allOf", "anyOf", "oneOf", "prefixItems"] {
                if let Some(val) = map.get(kw) {
                    let Some(arr) = val.as_array() else {
                        return Err(invalid_bundle(format!("schema '{kw}' must be an array")));
                    };
                    if arr.is_empty() {
                        return Err(invalid_bundle(format!("schema '{kw}' must not be empty")));
                    }
                    for item in arr {
                        validate_json_schema(item)?;
                    }
                }
            }
            Ok(())
        }

        _ => Err(invalid_bundle("JSON Schema must be a boolean or object")),
    }
}

fn unique_strings(value: &Value) -> bool {
    let mut seen = HashSet::new();
    value.as_array().is_some_and(|items| {
        items
            .iter()
            .all(|item| item.as_str().is_some_and(|s| seen.insert(s)))
    })
}

/// Parse and normalize a bundle pure type definition YAML/JSON document.
pub fn parse_bundle_type(yaml_bytes: &[u8]) -> Result<NormalizedBundleType, StoreError> {
    let root = parse_strict_yaml_to_json(yaml_bytes)?;
    let map = root
        .as_object()
        .ok_or_else(|| invalid_bundle("bundle type root must be a YAML mapping"))?;

    for key in map.keys() {
        if !matches!(key.as_str(), "version" | "contentType" | "schema") {
            return Err(invalid_bundle(format!(
                "undeclared bundle type field: {key}"
            )));
        }
    }

    validate_optional_version_zero(map)?;

    let content_type = map
        .get("contentType")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_bundle("bundle type missing string field 'contentType'"))?
        .to_string();
    validate_mime_type(&content_type)?;

    let schema = match map.get("schema") {
        None => None,
        Some(v) => {
            check_type_limits(v, 1, &mut 2)?;
            validate_json_schema(v)?;
            Some(v.clone())
        }
    };

    Ok(NormalizedBundleType {
        content_type,
        schema,
    })
}

fn check_type_limits(val: &Value, depth: usize, nodes: &mut usize) -> Result<(), StoreError> {
    *nodes += 1;
    if *nodes > MAX_TYPE_NODES {
        return Err(invalid_bundle(format!(
            "bundle type exceeds {MAX_TYPE_NODES} nodes"
        )));
    }
    match val {
        Value::Object(map) => {
            let next_depth = depth + 1;
            if next_depth > MAX_TYPE_DEPTH {
                return Err(invalid_bundle(format!(
                    "bundle type exceeds maximum depth {MAX_TYPE_DEPTH}"
                )));
            }
            for v in map.values() {
                check_type_limits(v, next_depth, nodes)?;
            }
        }
        Value::Array(arr) => {
            let next_depth = depth + 1;
            if next_depth > MAX_TYPE_DEPTH {
                return Err(invalid_bundle(format!(
                    "bundle type exceeds maximum depth {MAX_TYPE_DEPTH}"
                )));
            }
            for v in arr {
                check_type_limits(v, next_depth, nodes)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn cbor_write_major_uint(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_canonical_dag_cbor(val: &Value, out: &mut Vec<u8>) -> Result<(), StoreError> {
    match val {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                cbor_write_major_uint(0, u, out);
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    cbor_write_major_uint(0, i as u64, out);
                } else {
                    cbor_write_major_uint(1, (-1i128 - i as i128) as u64, out);
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(invalid_bundle("DAG-CBOR forbids non-finite floats"));
                }
                out.push(0xfb);
                out.extend_from_slice(&f.to_be_bytes());
            } else {
                return Err(invalid_bundle("unsupported JSON number for DAG-CBOR"));
            }
        }
        Value::String(s) => {
            cbor_write_major_uint(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(arr) => {
            cbor_write_major_uint(4, arr.len() as u64, out);
            for item in arr {
                encode_canonical_dag_cbor(item, out)?;
            }
        }
        Value::Object(map) => {
            // Canonical DAG-CBOR map ordering: sort by CBOR-encoded key bytes
            // (shorter UTF-8 byte length first, then bytewise lexicographical).
            let mut entries: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut k_bytes = Vec::with_capacity(k.len() + 9);
                cbor_write_major_uint(3, k.len() as u64, &mut k_bytes);
                k_bytes.extend_from_slice(k.as_bytes());
                entries.push((k_bytes, v));
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            cbor_write_major_uint(5, entries.len() as u64, out);
            for (k_bytes, v) in entries {
                out.extend_from_slice(&k_bytes);
                encode_canonical_dag_cbor(v, out)?;
            }
        }
    }
    Ok(())
}

/// Encode a [`NormalizedBundleType`] into canonical DAG-CBOR and compute its `TID`.
pub fn encode_bundle_type(
    bundle_type: &NormalizedBundleType,
) -> Result<EncodedBundleType, StoreError> {
    validate_mime_type(&bundle_type.content_type)?;
    if let Some(ref schema) = bundle_type.schema {
        check_type_limits(schema, 1, &mut 2)?;
        validate_json_schema(schema)?;
    }

    let mut obj = Map::new();
    obj.insert(
        "contentType".to_string(),
        Value::String(bundle_type.content_type.clone()),
    );
    if let Some(ref schema) = bundle_type.schema {
        obj.insert("schema".to_string(), schema.clone());
    }
    let root = Value::Object(obj);

    let mut dag_cbor = Vec::new();
    encode_canonical_dag_cbor(&root, &mut dag_cbor)?;
    if dag_cbor.len() > MAX_TYPE_CANONICAL_BYTES {
        return Err(invalid_bundle(format!(
            "canonical DAG-CBOR type block exceeds {MAX_TYPE_CANONICAL_BYTES} bytes"
        )));
    }

    let tid = compute_cid(CODEC_DAG_CBOR, &dag_cbor);
    Ok(EncodedBundleType {
        normalized: bundle_type.clone(),
        dag_cbor,
        tid,
    })
}

/// Parse, validate, canonically encode, and hash a bundle type YAML/JSON document.
pub fn parse_and_encode_bundle_type(yaml_bytes: &[u8]) -> Result<EncodedBundleType, StoreError> {
    let normalized = parse_bundle_type(yaml_bytes)?;
    encode_bundle_type(&normalized)
}

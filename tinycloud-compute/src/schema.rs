//! A strict JSON Schema subset for binding inputs and outputs, canonical JSON
//! serialization, and host-side output clamping.
//!
//! Every schema accepted here has a finite maximum serialized size: strings
//! need `maxLength` (or `enum`/`const`), arrays need `maxItems`, and objects
//! need `"additionalProperties": false`. Unknown keywords are refused when the
//! schema is compiled, so a schema the clamp cannot enforce is never stored.
//!
//! [`Schema::clamp`] parses guest output, validates it, and re-serializes it
//! in canonical form (no insignificant whitespace, object keys sorted by their
//! UTF-8 bytes). Callers receive only that canonical value, so the shape of
//! the answer is fixed by the schema rather than by the guest's formatting.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

/// Deepest schema nesting accepted.
pub const MAX_SCHEMA_DEPTH: usize = 16;

/// A compiled schema.
#[derive(Clone, Debug, PartialEq)]
pub struct Schema {
    root: Node,
    canonical: String,
}

/// The schema of a binding's output.
pub type OutputSchema = Schema;
/// The schema of a binding's input.
pub type InputSchema = Schema;

#[derive(Clone, Debug, PartialEq)]
enum Node {
    Null,
    Boolean {
        constant: Option<bool>,
    },
    Integer {
        minimum: Option<i128>,
        maximum: Option<i128>,
        allowed: Option<Vec<i128>>,
    },
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
    },
    String {
        min_length: usize,
        max_length: usize,
        allowed: Option<Vec<String>>,
    },
    Array {
        items: Box<Node>,
        min_items: usize,
        max_items: usize,
    },
    Object {
        properties: BTreeMap<String, Node>,
        required: BTreeSet<String>,
    },
}

/// Errors compiling a schema.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    #[error("schema at {path} must be a JSON object")]
    NotObject { path: String },
    #[error("schema at {path} needs a single string \"type\"")]
    MissingType { path: String },
    #[error("schema at {path} has unsupported type {ty:?}")]
    UnsupportedType { path: String, ty: String },
    #[error("schema at {path} uses unsupported keyword {keyword:?}")]
    UnsupportedKeyword { path: String, keyword: String },
    #[error("schema at {path}: {message}")]
    Invalid { path: String, message: &'static str },
    #[error("schema nesting is deeper than {MAX_SCHEMA_DEPTH}")]
    TooDeep,
}

/// Why output (or input) was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClampError {
    #[error("value is {len} bytes, above the {max}-byte limit")]
    TooLarge { len: usize, max: u64 },
    #[error("value is not a single JSON document")]
    NotJson,
    #[error("value does not match the schema at {path}")]
    Mismatch { path: String },
}

const ANNOTATIONS: &[&str] = &["title", "description", "$comment"];

impl Schema {
    /// Compiles `schema`.
    pub fn compile(schema: &Value) -> Result<Self, SchemaError> {
        let root = compile_node(schema, "$", 0)?;
        Ok(Schema {
            root,
            canonical: canonical_string(schema),
        })
    }

    /// Parses and compiles a schema from JSON bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SchemaError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| SchemaError::NotObject {
            path: "$".to_owned(),
        })?;
        Self::compile(&value)
    }

    /// The schema in canonical JSON form.
    pub fn canonical_json(&self) -> &str {
        &self.canonical
    }

    /// Lowercase hex SHA-256 of [`Self::canonical_json`]: the value an owner's
    /// binding root pins as `outputSchemaHashHex`.
    pub fn hash_hex(&self) -> String {
        hex::encode(Sha256::digest(self.canonical.as_bytes()))
    }

    /// An upper bound on the canonical size of any value this schema admits.
    pub fn max_canonical_bytes(&self) -> u64 {
        bound(&self.root)
    }

    /// Validates `raw` and returns its canonical serialization. `max_bytes`
    /// bounds both the raw and the canonical form.
    pub fn clamp(&self, raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, ClampError> {
        if raw.len() as u64 > max_bytes {
            return Err(ClampError::TooLarge {
                len: raw.len(),
                max: max_bytes,
            });
        }
        let value: Value = serde_json::from_slice(raw).map_err(|_| ClampError::NotJson)?;
        check(&self.root, &value, "$")?;
        let out = canonical_string(&value).into_bytes();
        if out.len() as u64 > max_bytes {
            return Err(ClampError::TooLarge {
                len: out.len(),
                max: max_bytes,
            });
        }
        Ok(out)
    }
}

impl serde::Serialize for Schema {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: Value =
            serde_json::from_str(&self.canonical).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Schema {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Schema::compile(&value).map_err(serde::de::Error::custom)
    }
}

/// Validates `raw` as a single JSON document of at most `max_bytes` and
/// returns its canonical form. Used for inputs of bindings without an input
/// schema.
pub fn canonicalize(raw: &[u8], max_bytes: u64) -> Result<Vec<u8>, ClampError> {
    if raw.len() as u64 > max_bytes {
        return Err(ClampError::TooLarge {
            len: raw.len(),
            max: max_bytes,
        });
    }
    let value: Value = serde_json::from_slice(raw).map_err(|_| ClampError::NotJson)?;
    let out = canonical_string(&value).into_bytes();
    if out.len() as u64 > max_bytes {
        return Err(ClampError::TooLarge {
            len: out.len(),
            max: max_bytes,
        });
    }
    Ok(out)
}

fn compile_node(v: &Value, path: &str, depth: usize) -> Result<Node, SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(SchemaError::TooDeep);
    }
    let obj = v.as_object().ok_or_else(|| SchemaError::NotObject {
        path: path.to_owned(),
    })?;
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| SchemaError::MissingType {
            path: path.to_owned(),
        })?;
    let allowed: &[&str] = match ty {
        "null" => &[],
        "boolean" => &["const"],
        "integer" => &["minimum", "maximum", "enum", "const"],
        "number" => &["minimum", "maximum"],
        "string" => &["minLength", "maxLength", "enum", "const"],
        "array" => &["items", "minItems", "maxItems"],
        "object" => &["properties", "required", "additionalProperties"],
        other => {
            return Err(SchemaError::UnsupportedType {
                path: path.to_owned(),
                ty: other.to_owned(),
            })
        }
    };
    for key in obj.keys() {
        if key != "type" && !allowed.contains(&key.as_str()) && !ANNOTATIONS.contains(&key.as_str())
        {
            return Err(SchemaError::UnsupportedKeyword {
                path: path.to_owned(),
                keyword: key.clone(),
            });
        }
    }
    let invalid = |message| SchemaError::Invalid {
        path: path.to_owned(),
        message,
    };
    let usize_kw = |k: &str| -> Result<Option<usize>, SchemaError> {
        match obj.get(k) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .map(Some)
                .ok_or_else(|| invalid("length bounds must be non-negative integers")),
        }
    };
    Ok(match ty {
        "null" => Node::Null,
        "boolean" => Node::Boolean {
            constant: match obj.get("const") {
                None => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => return Err(invalid("boolean const must be true or false")),
            },
        },
        "integer" => {
            let int =
                |v: &Value| int_value(v).ok_or_else(|| invalid("integer bounds must be integers"));
            let minimum = obj.get("minimum").map(int).transpose()?;
            let maximum = obj.get("maximum").map(int).transpose()?;
            let mut allowed = match obj.get("enum") {
                None => None,
                Some(Value::Array(items)) if !items.is_empty() => {
                    Some(items.iter().map(int).collect::<Result<Vec<_>, _>>()?)
                }
                Some(_) => return Err(invalid("enum must be a non-empty array")),
            };
            if let Some(c) = obj.get("const") {
                if allowed.is_some() {
                    return Err(invalid("use enum or const, not both"));
                }
                allowed = Some(vec![int(c)?]);
            }
            if let (Some(lo), Some(hi)) = (minimum, maximum) {
                if lo > hi {
                    return Err(invalid("minimum is above maximum"));
                }
            }
            Node::Integer {
                minimum,
                maximum,
                allowed,
            }
        }
        "number" => {
            let num = |v: &Value| {
                v.as_f64()
                    .ok_or_else(|| invalid("number bounds must be numbers"))
            };
            let minimum = obj.get("minimum").map(num).transpose()?;
            let maximum = obj.get("maximum").map(num).transpose()?;
            if let (Some(lo), Some(hi)) = (minimum, maximum) {
                if lo > hi {
                    return Err(invalid("minimum is above maximum"));
                }
            }
            Node::Number { minimum, maximum }
        }
        "string" => {
            let s = |v: &Value| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid("string enum values must be strings"))
            };
            let mut allowed = match obj.get("enum") {
                None => None,
                Some(Value::Array(items)) if !items.is_empty() => {
                    Some(items.iter().map(s).collect::<Result<Vec<_>, _>>()?)
                }
                Some(_) => return Err(invalid("enum must be a non-empty array")),
            };
            if let Some(c) = obj.get("const") {
                if allowed.is_some() {
                    return Err(invalid("use enum or const, not both"));
                }
                allowed = Some(vec![s(c)?]);
            }
            let enum_max = allowed
                .as_ref()
                .map(|a| a.iter().map(|s| s.chars().count()).max().unwrap_or(0));
            let max_length = match (usize_kw("maxLength")?, enum_max) {
                (Some(m), Some(e)) => m.min(e),
                (Some(m), None) => m,
                (None, Some(e)) => e,
                (None, None) => return Err(invalid("strings need maxLength, enum or const")),
            };
            let min_length = usize_kw("minLength")?.unwrap_or(0);
            if min_length > max_length {
                return Err(invalid("minLength is above maxLength"));
            }
            Node::String {
                min_length,
                max_length,
                allowed,
            }
        }
        "array" => {
            let items = obj
                .get("items")
                .ok_or_else(|| invalid("arrays need items"))?;
            let max_items = usize_kw("maxItems")?.ok_or_else(|| invalid("arrays need maxItems"))?;
            let min_items = usize_kw("minItems")?.unwrap_or(0);
            if min_items > max_items {
                return Err(invalid("minItems is above maxItems"));
            }
            Node::Array {
                items: Box::new(compile_node(items, &format!("{path}[]"), depth + 1)?),
                min_items,
                max_items,
            }
        }
        _ => {
            if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
                return Err(invalid("objects need \"additionalProperties\": false"));
            }
            let props = match obj.get("properties") {
                Some(Value::Object(p)) => p,
                None => &Map::new(),
                Some(_) => return Err(invalid("properties must be an object")),
            };
            let mut properties = BTreeMap::new();
            for (name, sub) in props {
                properties.insert(
                    name.clone(),
                    compile_node(sub, &format!("{path}.{name}"), depth + 1)?,
                );
            }
            let mut required = BTreeSet::new();
            match obj.get("required") {
                None => {}
                Some(Value::Array(names)) => {
                    for n in names {
                        let n = n
                            .as_str()
                            .ok_or_else(|| invalid("required must list strings"))?;
                        if !properties.contains_key(n) {
                            return Err(invalid("required names a property that is not declared"));
                        }
                        required.insert(n.to_owned());
                    }
                }
                Some(_) => return Err(invalid("required must be an array")),
            }
            Node::Object {
                properties,
                required,
            }
        }
    })
}

fn int_value(v: &Value) -> Option<i128> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from)),
        _ => None,
    }
}

fn check(node: &Node, v: &Value, path: &str) -> Result<(), ClampError> {
    let fail = || ClampError::Mismatch {
        path: path.to_owned(),
    };
    match (node, v) {
        (Node::Null, Value::Null) => Ok(()),
        (Node::Boolean { constant }, Value::Bool(b)) => match constant {
            Some(c) if c != b => Err(fail()),
            _ => Ok(()),
        },
        (
            Node::Integer {
                minimum,
                maximum,
                allowed,
            },
            Value::Number(_),
        ) => {
            let n = int_value(v).ok_or_else(fail)?;
            if minimum.is_some_and(|lo| n < lo) || maximum.is_some_and(|hi| n > hi) {
                return Err(fail());
            }
            if allowed.as_ref().is_some_and(|a| !a.contains(&n)) {
                return Err(fail());
            }
            Ok(())
        }
        (Node::Number { minimum, maximum }, Value::Number(n)) => {
            let x = n.as_f64().ok_or_else(fail)?;
            if !x.is_finite()
                || minimum.is_some_and(|lo| x < lo)
                || maximum.is_some_and(|hi| x > hi)
            {
                return Err(fail());
            }
            Ok(())
        }
        (
            Node::String {
                min_length,
                max_length,
                allowed,
            },
            Value::String(s),
        ) => {
            let len = s.chars().count();
            if len < *min_length || len > *max_length {
                return Err(fail());
            }
            if allowed.as_ref().is_some_and(|a| !a.iter().any(|x| x == s)) {
                return Err(fail());
            }
            Ok(())
        }
        (
            Node::Array {
                items,
                min_items,
                max_items,
            },
            Value::Array(a),
        ) => {
            if a.len() < *min_items || a.len() > *max_items {
                return Err(fail());
            }
            for (i, item) in a.iter().enumerate() {
                check(items, item, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        (
            Node::Object {
                properties,
                required,
            },
            Value::Object(m),
        ) => {
            if m.keys().any(|k| !properties.contains_key(k)) {
                return Err(fail());
            }
            if required.iter().any(|r| !m.contains_key(r)) {
                return Err(fail());
            }
            for (k, sub) in m {
                if let Some(node) = properties.get(k) {
                    check(node, sub, &format!("{path}.{k}"))?;
                }
            }
            Ok(())
        }
        _ => Err(fail()),
    }
}

fn bound(node: &Node) -> u64 {
    match node {
        Node::Null => 4,
        Node::Boolean { .. } => 5,
        Node::Integer {
            allowed: Some(a), ..
        } => a
            .iter()
            .map(|n| n.to_string().len() as u64)
            .max()
            .unwrap_or(0),
        // "-9223372036854775808" / "18446744073709551615"
        Node::Integer { .. } => 20,
        // Longest shortest-roundtrip f64, e.g. "-2.2250738585072014e-308".
        Node::Number { .. } => 24,
        Node::String {
            allowed: Some(a), ..
        } => a
            .iter()
            .map(|s| canonical_string(&Value::String(s.clone())).len() as u64)
            .max()
            .unwrap_or(2),
        // Worst case every character escapes to six bytes ("\u001f").
        Node::String { max_length, .. } => {
            2u64.saturating_add(6u64.saturating_mul(*max_length as u64))
        }
        Node::Array {
            items, max_items, ..
        } => {
            2u64.saturating_add((*max_items as u64).saturating_mul(bound(items).saturating_add(1)))
        }
        Node::Object { properties, .. } => properties.iter().fold(2u64, |acc, (k, v)| {
            let key = canonical_string(&Value::String(k.clone())).len() as u64;
            acc.saturating_add(key)
                .saturating_add(2)
                .saturating_add(bound(v))
        }),
    }
}

/// Canonical JSON: no insignificant whitespace, object keys sorted by their
/// UTF-8 bytes, strings and numbers in `serde_json`'s shortest form.
pub fn canonical_string(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_string(n)),
        Value::String(s) => out.push_str(&Value::String(s.clone()).to_string()),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                if let Some(item) = m.get(k) {
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
    }
}

fn number_string(n: &Number) -> String {
    n.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn boolean_schema() -> Schema {
        Schema::compile(&json!({
            "type": "object",
            "required": ["present"],
            "properties": { "present": { "type": "boolean" } },
            "additionalProperties": false
        }))
        .unwrap()
    }

    #[test]
    fn boolean_output_is_clamped_to_canonical_form() {
        let s = boolean_schema();
        assert_eq!(
            s.clamp(b"{ \"present\" : true }\n", 64).unwrap(),
            br#"{"present":true}"#
        );
        assert_eq!(s.max_canonical_bytes(), 2 + 9 + 2 + 5);
        for bad in [
            &br#"{"present":"yes"}"#[..],
            br#"{"present":true,"lat":37.77}"#,
            br#"{}"#,
            br#"true"#,
            br#"{"present":1}"#,
        ] {
            assert!(
                matches!(s.clamp(bad, 64), Err(ClampError::Mismatch { .. })),
                "{bad:?}"
            );
        }
        assert_eq!(
            s.clamp(b"{\"present\":true} x", 64),
            Err(ClampError::NotJson)
        );
        assert_eq!(s.clamp(b"not json", 64), Err(ClampError::NotJson));
        assert_eq!(
            s.clamp(&[b' '; 65], 64),
            Err(ClampError::TooLarge { len: 65, max: 64 })
        );
    }

    #[test]
    fn canonical_form_sorts_keys_and_strips_whitespace() {
        let s = Schema::compile(&json!({
            "type": "object",
            "properties": {
                "b": { "type": "integer", "minimum": 0, "maximum": 10 },
                "a": { "type": "string", "maxLength": 4 },
                "c": { "type": "array", "items": { "type": "number" }, "maxItems": 3 }
            },
            "additionalProperties": false
        }))
        .unwrap();
        let out = s
            .clamp(r#" { "c": [1.5, 2], "b": 3, "a": "hé" } "#.as_bytes(), 1024)
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"a":"hé","b":3,"c":[1.5,2]}"#
        );
        assert!(s.clamp(br#"{"b":11}"#, 1024).is_err());
        assert!(s.clamp(br#"{"b":1.0}"#, 1024).is_err());
        assert!(s.clamp(br#"{"a":"toolong"}"#, 1024).is_err());
        assert!(s.clamp(br#"{"c":[1,2,3,4]}"#, 1024).is_err());
    }

    #[test]
    fn schema_hash_is_stable_across_key_order() {
        let a = Schema::compile(&json!({"type":"boolean","title":"x"})).unwrap();
        let b = Schema::from_slice(br#"{ "title": "x", "type": "boolean" }"#).unwrap();
        assert_eq!(a.hash_hex(), b.hash_hex());
        assert_eq!(a.canonical_json(), r#"{"title":"x","type":"boolean"}"#);
        assert_eq!(a.hash_hex().len(), 64);
    }

    #[test]
    fn unbounded_or_unknown_schemas_are_refused() {
        for (schema, expect) in [
            (json!({"type":"string"}), "maxLength"),
            (
                json!({"type":"array","items":{"type":"boolean"}}),
                "maxItems",
            ),
            (
                json!({"type":"object","properties":{}}),
                "additionalProperties",
            ),
            (
                json!({"type":"object","properties":{},"additionalProperties":true}),
                "additionalProperties",
            ),
            (
                json!({"type":"string","maxLength":3,"pattern":"^a"}),
                "pattern",
            ),
            (json!({"type":["string","null"]}), "type"),
            (json!({"type":"integer","minimum":5,"maximum":1}), "minimum"),
            (
                json!({"type":"object","properties":{},"required":["x"],"additionalProperties":false}),
                "required",
            ),
            (json!({"type":"float"}), "float"),
        ] {
            let err = Schema::compile(&schema).unwrap_err().to_string();
            assert!(err.contains(expect), "{schema} -> {err}");
        }
        let mut deep = json!({"type":"boolean"});
        for _ in 0..=MAX_SCHEMA_DEPTH {
            deep = json!({"type":"array","items":deep,"maxItems":1});
        }
        assert_eq!(Schema::compile(&deep), Err(SchemaError::TooDeep));
    }

    #[test]
    fn enums_and_consts() {
        let s = Schema::compile(&json!({
            "type":"object",
            "required":["region","tier"],
            "properties":{
                "region":{"type":"string","enum":["sf-bay","nyc-metro"]},
                "tier":{"type":"integer","const":2},
                "ok":{"type":"boolean","const":true}
            },
            "additionalProperties":false
        }))
        .unwrap();
        s.clamp(br#"{"region":"sf-bay","tier":2,"ok":true}"#, 256)
            .unwrap();
        assert!(s.clamp(br#"{"region":"warsaw","tier":2}"#, 256).is_err());
        assert!(s.clamp(br#"{"region":"sf-bay","tier":3}"#, 256).is_err());
        assert!(s
            .clamp(br#"{"region":"sf-bay","tier":2,"ok":false}"#, 256)
            .is_err());
    }

    #[test]
    fn bound_covers_worst_case_strings() {
        let s = Schema::compile(&json!({"type":"string","maxLength":3})).unwrap();
        assert_eq!(s.max_canonical_bytes(), 20);
        let worst = s.clamp(b"\"\\u0001\\u0002\\u0003\"", 64).unwrap();
        assert!(worst.len() as u64 <= s.max_canonical_bytes());
    }
}

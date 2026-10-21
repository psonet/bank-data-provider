// Build script. The workspace lint policy ("library code must return Result
// or DomainError") is about shipped code; a build script has no caller to
// return an error to, and a generator that cannot parse its own input should
// stop the build loudly rather than emit something half-written.
#![allow(
    clippy::unwrap_used,
    clippy::manual_let_else,
    clippy::collapsible_match
)]

use std::{
    env,
    fs::{self, File},
    path::Path,
};

fn main() {
    let src = "spec/openapi.json";
    println!("cargo:rerun-if-changed={}", src);

    let file = File::open(src).unwrap();
    let mut spec: serde_json::Value = serde_json::from_reader(file).unwrap();

    // Preprocess: fix spec issues that progenitor cannot handle.
    normalize_content_types(&mut spec);
    remove_unsupported_paths(&mut spec);
    fix_default_responses(&mut spec);
    unify_error_responses(&mut spec);
    make_request_bodies_required(&mut spec);
    inline_ref_params(&mut spec);
    open_enums(&mut spec);

    let spec: openapiv3::OpenAPI = serde_json::from_value(spec).unwrap();

    let mut settings = progenitor::GenerationSettings::new();
    settings.with_interface(progenitor::InterfaceStyle::Positional);
    settings.with_tag(progenitor::TagStyle::Merged);

    let mut generator = progenitor::Generator::new(&settings);

    let tokens = generator.generate_tokens(&spec).unwrap();
    let ast = syn::parse2(tokens).unwrap();
    let content = prettyplease::unparse(&ast);

    let mut out_file = Path::new(&env::var("OUT_DIR").unwrap()).to_path_buf();
    out_file.push("codegen.rs");

    fs::write(out_file, content).unwrap();
}

/// Rename non-standard JSON content types to `application/json` and drop
/// non-JSON content types (like `application/pdf`) that progenitor cannot handle.
fn normalize_content_types(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(content) = map.get_mut("content") {
                if let serde_json::Value::Object(content_map) = content {
                    let json_variants: Vec<String> = content_map
                        .keys()
                        .filter(|k| {
                            k.as_str() != "application/json" && k.starts_with("application/json")
                        })
                        .cloned()
                        .collect();
                    for key in json_variants {
                        if let Some(val) = content_map.remove(&key) {
                            content_map.entry("application/json").or_insert(val);
                        }
                    }
                    let non_json: Vec<String> = content_map
                        .keys()
                        .filter(|k| !k.starts_with("application/json"))
                        .cloned()
                        .collect();
                    for key in non_json {
                        content_map.remove(&key);
                    }
                }
            }
            for v in map.values_mut() {
                normalize_content_types(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                normalize_content_types(v);
            }
        }
        _ => {}
    }
}

/// Remove paths/methods that cause progenitor to panic.
fn remove_unsupported_paths(spec: &mut serde_json::Value) {
    let paths = match spec.get_mut("paths") {
        Some(serde_json::Value::Object(p)) => p,
        _ => return,
    };

    // Binary-only response (application/pdf)
    paths.remove("/accounts/{accountId}/statements/{statementId}/file");

    // PATCH methods with JSON Patch bodies (application/json-patch+json) trigger
    // an unreachable!() in progenitor's builder generation. Remove only those;
    // body-less PATCH endpoints (like reAuthoriseAccount) are generated normally.
    for (_path, methods) in paths.iter_mut() {
        if let serde_json::Value::Object(m) = methods {
            let has_json_patch_body = m
                .get("patch")
                .and_then(|op| op.get("requestBody"))
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.as_object())
                .is_some_and(|content| content.keys().any(|k| k.contains("json-patch")));
            if has_json_patch_body {
                m.remove("patch");
            }
        }
    }
}

/// Progenitor panics when `default` response has a different schema than the
/// success response because it doesn't recognize `default` as an error-only
/// status when specific 2xx codes are used (it only handles the `2XX` range).
///
/// Fix: remove `default` and ensure at least one error code (4xx) exists with
/// the same schema so progenitor treats it as the error type.
fn fix_default_responses(spec: &mut serde_json::Value) {
    let paths = match spec.get_mut("paths") {
        Some(serde_json::Value::Object(p)) => p,
        _ => return,
    };

    for (_path, methods) in paths.iter_mut() {
        let methods = match methods {
            serde_json::Value::Object(m) => m,
            _ => continue,
        };
        for (_method, details) in methods.iter_mut() {
            let responses = match details.get_mut("responses") {
                Some(serde_json::Value::Object(r)) => r,
                _ => continue,
            };

            if let Some(default_resp) = responses.remove("default") {
                // Only insert as 4xx fallback if there's no existing error code
                let has_error_code = responses
                    .keys()
                    .any(|k| k.starts_with('4') || k.starts_with('5'));
                if !has_error_code {
                    responses.insert("400".to_string(), default_resp);
                }
            }
        }
    }
}

/// Progenitor requires at most one distinct response type per success/error group.
/// Some Yapily endpoints return `ValidationErrorResponse` for 400 and `ApiErrorResponse`
/// for other error codes — unify them by removing specific error status codes,
/// keeping only one representative error code.
fn unify_error_responses(spec: &mut serde_json::Value) {
    let paths = match spec.get_mut("paths") {
        Some(serde_json::Value::Object(p)) => p,
        _ => return,
    };

    for (_path, methods) in paths.iter_mut() {
        let methods = match methods {
            serde_json::Value::Object(m) => m,
            _ => continue,
        };
        for (_method, details) in methods.iter_mut() {
            let responses = match details.get_mut("responses") {
                Some(serde_json::Value::Object(r)) => r,
                _ => continue,
            };

            let error_codes: Vec<String> = responses
                .keys()
                .filter(|code| code.starts_with('4') || code.starts_with('5'))
                .cloned()
                .collect();

            if error_codes.len() <= 1 {
                continue;
            }

            // Check if there are multiple distinct schemas among error responses
            let schemas: std::collections::HashSet<String> = error_codes
                .iter()
                .filter_map(|code| {
                    responses
                        .get(code)
                        .and_then(|r| r.get("content"))
                        .and_then(|c| c.get("application/json"))
                        .and_then(|m| m.get("schema"))
                        .map(|s| serde_json::to_string(s).unwrap_or_default())
                })
                .collect();

            if schemas.len() > 1 {
                // Keep the first error code's response and remove the rest
                let keep = error_codes[0].clone();
                for code in &error_codes {
                    if code != &keep {
                        responses.remove(code);
                    }
                }
            }
        }
    }
}

/// Progenitor panics on optional body parameters with complex (builder) types.
/// Fix: mark all request bodies as required.
fn make_request_bodies_required(spec: &mut serde_json::Value) {
    let paths = match spec.get_mut("paths") {
        Some(serde_json::Value::Object(p)) => p,
        _ => return,
    };

    for (_path, methods) in paths.iter_mut() {
        let methods = match methods {
            serde_json::Value::Object(m) => m,
            _ => continue,
        };
        for (_method, details) in methods.iter_mut() {
            if let Some(rb) = details.get_mut("requestBody") {
                if let serde_json::Value::Object(rb_map) = rb {
                    rb_map.insert("required".to_string(), serde_json::Value::Bool(true));
                }
            }
        }
    }
}

/// Progenitor panics on optional parameters whose schema is a `$ref` to a type
/// that gets a builder (e.g. enums like SortEnum). Fix: inline the referenced
/// schema directly into the parameter so progenitor treats it as a simple type.
fn inline_ref_params(spec: &mut serde_json::Value) {
    // First, collect all schemas for lookup
    let schemas = spec
        .get("components")
        .and_then(|c| c.get("schemas"))
        .cloned()
        .unwrap_or(serde_json::Value::Object(Default::default()));

    let paths = match spec.get_mut("paths") {
        Some(serde_json::Value::Object(p)) => p,
        _ => return,
    };

    for (_path, methods) in paths.iter_mut() {
        let methods = match methods {
            serde_json::Value::Object(m) => m,
            _ => continue,
        };
        for (_method, details) in methods.iter_mut() {
            let params = match details.get_mut("parameters") {
                Some(serde_json::Value::Array(p)) => p,
                _ => continue,
            };

            for param in params.iter_mut() {
                let param = match param {
                    serde_json::Value::Object(p) => p,
                    _ => continue,
                };
                let is_optional = !param
                    .get("required")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);

                if !is_optional {
                    continue;
                }

                let schema = match param.get("schema") {
                    Some(serde_json::Value::Object(s)) => s.clone(),
                    _ => continue,
                };

                if let Some(ref_str) = schema.get("$ref").and_then(|v| v.as_str()) {
                    // e.g. "#/components/schemas/SortEnum"
                    let schema_name = ref_str.rsplit('/').next().unwrap_or("");
                    if let Some(resolved) = schemas.get(schema_name) {
                        param.insert("schema".to_string(), resolved.clone());
                    }
                }
            }
        }
    }
}

/// Enums the client branches on, by variant or (identification types) by their
/// `Debug` names; every other one is generated as a plain string.
const CLOSED_ENUMS: [&str; 4] = [
    "AuthorisationStatus",
    "TransactionStatusEnum",
    "SortEnum",
    "AccountIdentificationType",
];

/// Yapily adds enum values without notice, and a strict enum fails the whole
/// response on one it does not know; only the enums code branches on stay strict.
fn open_enums(spec: &mut serde_json::Value) {
    let Some(serde_json::Value::Object(schemas)) = spec.pointer_mut("/components/schemas") else {
        return;
    };
    for (name, schema) in schemas.iter_mut() {
        if let serde_json::Value::Object(schema) = schema {
            if !CLOSED_ENUMS.contains(&name.as_str()) {
                schema.remove("enum");
            }
        }
    }
}

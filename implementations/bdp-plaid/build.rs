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
    fix_boolean_string_enums(&mut spec);
    strip_nullable_from_enum_schemas(&mut spec);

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

/// Remove paths/methods that cause progenitor to panic or produce unusable code.
///
/// For Plaid: remove PDF-only endpoints (asset reports, CRA reports, etc.)
/// and PATCH methods (optional JSON Patch bodies trigger progenitor panics).
fn remove_unsupported_paths(spec: &mut serde_json::Value) {
    let paths = match spec.get_mut("paths") {
        Some(serde_json::Value::Object(p)) => p,
        _ => return,
    };

    // Collect paths that only return non-JSON content (e.g. application/pdf)
    let pdf_paths: Vec<String> = paths
        .iter()
        .filter_map(|(path, methods)| {
            let methods = methods.as_object()?;
            // Check if ALL operations on this path have only non-JSON responses
            let all_non_json = methods.iter().all(|(method, details)| {
                if !["get", "post", "put", "delete", "patch"].contains(&method.as_str()) {
                    return true; // skip non-HTTP-method keys
                }
                let responses = match details.get("responses") {
                    Some(serde_json::Value::Object(r)) => r,
                    _ => return false,
                };
                // Check success responses (2xx)
                let success_responses: Vec<_> = responses
                    .iter()
                    .filter(|(code, _)| code.starts_with('2'))
                    .collect();
                if success_responses.is_empty() {
                    return false;
                }
                success_responses.iter().all(|(_, resp)| {
                    match resp.get("content") {
                        Some(serde_json::Value::Object(content)) => {
                            !content.contains_key("application/json")
                        }
                        // No content = 204-style, keep it
                        None => false,
                        _ => false,
                    }
                })
            });
            if all_non_json {
                Some(path.clone())
            } else {
                None
            }
        })
        .collect();

    for path in &pdf_paths {
        paths.remove(path);
    }

    // PATCH methods use optional JSON Patch bodies which trigger an unreachable!()
    // in progenitor's builder generation. Remove the `patch` method from any path.
    for (_path, methods) in paths.iter_mut() {
        if let serde_json::Value::Object(m) = methods {
            m.remove("patch");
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
/// Some endpoints return different error schemas for different status codes —
/// unify them by keeping only one representative error code.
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
                    .and_then(|v| v.as_bool())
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

/// The Plaid YAML spec contains `enum: [true, false]` and `enum: [3, 4]` on
/// `type: string` fields. YAML parsers treat bare `true`/`false` as booleans and
/// bare numbers as numbers, but progenitor expects string enum values for string
/// types. Fix: recursively convert non-string enum/default/example values to their
/// string representation on schemas with `type: string`.
fn fix_boolean_string_enums(value: &mut serde_json::Value) {
    fn coerce_to_string(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Bool(b) => {
                *v = serde_json::Value::String(b.to_string());
            }
            serde_json::Value::Number(n) => {
                *v = serde_json::Value::String(n.to_string());
            }
            _ => {}
        }
    }

    match value {
        serde_json::Value::Object(map) => {
            let is_string_type = map
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s == "string")
                .unwrap_or(false);

            if is_string_type {
                // Fix enum values
                if let Some(serde_json::Value::Array(arr)) = map.get_mut("enum") {
                    for item in arr.iter_mut() {
                        coerce_to_string(item);
                    }
                }
                // Fix default value
                if let Some(v) = map.get_mut("default") {
                    coerce_to_string(v);
                }
                // Fix example value
                if let Some(v) = map.get_mut("example") {
                    coerce_to_string(v);
                }
            }

            for v in map.values_mut() {
                fix_boolean_string_enums(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                fix_boolean_string_enums(v);
            }
        }
        _ => {}
    }
}

/// Plaid uses `nullable: true` extensively. Progenitor generates nullable newtype
/// wrappers that collide with the underlying type definitions, causing E0428
/// (duplicate definitions) and E0072 (recursive types). Fix: strip `nullable`
/// from all schemas globally — Rust handles nullability via `Option<T>` at usage
/// sites. Also remove `null` values from enum arrays.
fn strip_nullable_from_enum_schemas(spec: &mut serde_json::Value) {
    match spec {
        serde_json::Value::Object(map) => {
            map.remove("nullable");

            // Remove null values from enum arrays
            if let Some(serde_json::Value::Array(arr)) = map.get_mut("enum") {
                arr.retain(|v| !v.is_null());
            }

            for v in map.values_mut() {
                strip_nullable_from_enum_schemas(v);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr.iter_mut() {
                strip_nullable_from_enum_schemas(v);
            }
        }
        _ => {}
    }
}

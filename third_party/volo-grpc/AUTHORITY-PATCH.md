# Vendored `volo-grpc` 0.12.2

Verbatim copy of `volo-grpc` 0.12.2 from crates.io
(sha256 `74ddaa4e9a3b36f011ef92503f01b3dc35df14bcf3314340fb13eb017825dc87`)
with `authority.patch` applied on top. Wired in from the workspace root via:

```toml
[patch.crates-io]
volo-grpc = { path = "third_party/volo-grpc" }
```

## Why

`volo-grpc` builds the request URI from the resolved peer address and then parses
that same authority back into a `SocketAddr` to dial, so `:authority` is both the
routing identity and the dial target. HTTP/2 takes `:authority` solely from the
URI — h2's `Pseudo::request` reads `parts.authority` with no `host` header
fallback — so a client behind a proxy that routes on virtual host cannot be fixed
at the header level.

The patch adds `ClientBuilder::authority()`, which sets `:authority` independently
of the dial address. Default is `None`, which reproduces upstream behaviour
exactly; when set, the connector resolves the authority with
`tokio::net::lookup_host` instead of parsing a `SocketAddr`.

```rust
let client = MyServiceClientBuilder::new("grpc.internal.example.com:50051")
    .authority("grpc.internal.example.com:50051")
    .tls_config(ClientTlsConfig::new(
        "grpc.internal.example.com",
        TlsConnector::builder().build()?,
    ))
    .build();
```

The value must include the port, and hyper pools one connection per authority —
client-side load balancing across discovered instances collapses to a single
connection, which is intended when the proxy is doing the balancing.

## Upgrading

1. Copy the new upstream release over this directory, dropping `Cargo.lock`,
   `.cargo_vcs_info.json` and `.cargo-ok`, but keeping `authority.patch` and this
   file.
2. `cd third_party/volo-grpc && patch -p1 < authority.patch`
3. Refresh `authority.patch` if it needed fuzz or manual fixups.

Drop the vendored copy entirely once upstream carries an equivalent API.

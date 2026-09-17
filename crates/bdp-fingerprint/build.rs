fn main() {
    volo_build::ConfigBuilder::default()
        .write()
        .expect("generating the fingerprint-service bindings");
}

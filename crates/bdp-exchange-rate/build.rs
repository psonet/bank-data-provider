fn main() {
    // Regenerate when the exported IDL changes, not only when volo.yml does.
    println!("cargo:rerun-if-changed=proto");
    volo_build::ConfigBuilder::default()
        .write()
        .expect("generating the exchange-rate service bindings");
}

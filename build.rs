fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=src/protobufs");

    let mut config = prost_build::Config::new();
    config.btree_map(&["."]);

    config.compile_protos(
        &[
            "src/protobufs/device_to_device_messages.proto",
            "src/protobufs/offline_wire_formats.proto",
            "src/protobufs/securegcm.proto",
            "src/protobufs/securemessage.proto",
            "src/protobufs/sharing_enums.proto",
            "src/protobufs/ukey.proto",
            "src/protobufs/wire_format.proto",
        ],
        &["src/protobufs"],
    )?;
    Ok(())
}

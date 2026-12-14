use std::path::PathBuf;

fn main() {
    let protoc_path = protoc_bin_vendored::protoc_bin_path().expect("vendored protoc not found");
    std::env::set_var("PROTOC", &protoc_path);

    let proto_root = PathBuf::from("../contracts/proto");
    let protos = [
        proto_root.join("alpha/common/v1/common.proto"),
        proto_root.join("alpha/key/v1/key.proto"),
        proto_root.join("alpha/native/v1/native.proto"),
        proto_root.join("alpha/security/v1/security.proto"),
        proto_root.join("alpha/engine/v1/engine.proto"),
        proto_root.join("alpha/engine/v1/integration.proto"),
        proto_root.join("alpha/transport/v1/desktop_engine.proto"),
    ];

    for p in &protos {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    let mut config = prost_build::Config::new();
    config
        .compile_protos(&protos, &[proto_root])
        .expect("failed to compile WeFlow protobuf contracts");
}

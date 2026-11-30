use std::{env, path::PathBuf};

fn main() {
    // Use the headers from the exact BoringSSL build linked by quiche.
    let root = PathBuf::from(env::var_os("DEP_BORINGSSL_ROOT").expect("boring-sys build root"));
    let include = [root.join("boringssl/include"), root.join("include")]
        .into_iter()
        .find(|path| path.join("openssl/is_boringssl.h").is_file())
        .expect("headers from the linked boring-sys build");
    let common = PathBuf::from("../../../third_party/moonlight-common-c");
    let mut build = cc::Build::new();
    if env::var("ARTEMIS_NDK_DEBUG").as_deref() == Ok("1") {
        build.define("LC_DEBUG", None);
    }
    build
        .include(include)
        .include(common.join("src"))
        .include(common.join("include"))
        .include("../../../third_party/enet/include")
        .file(common.join("src/PlatformCrypto.c"))
        .file("src/gamestream_sha.c")
        .warnings(false)
        .compile("gamestream_crypto");
    println!("cargo:rerun-if-env-changed=ARTEMIS_NDK_DEBUG");
    println!("cargo:rerun-if-changed=src/gamestream_sha.c");
    println!("cargo:rerun-if-changed=include/artemis_gamestream_sha.h");
    println!("cargo:rerun-if-changed={}/src", common.display());
    println!("cargo:rerun-if-changed={}/include", common.display());
    println!("cargo:rerun-if-changed=../../../third_party/enet/include");
}

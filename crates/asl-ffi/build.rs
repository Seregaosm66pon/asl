use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");

    let cpp_include = repo_root.join("cpp").join("include");
    let cpp_src = repo_root.join("cpp").join("src");

    let sources = [
        cpp_src.join("asl_prop_parser.cpp"),
        cpp_src.join("asl_spoof_engine.cpp"),
        cpp_src.join("asl_sensor_sim.cpp"),
        cpp_src.join("asl_linux_container.cpp"),
    ];

    println!("cargo:rerun-if-changed={}", cpp_include.join("asl_native.h").display());
    for src in &sources {
        println!("cargo:rerun-if-changed={}", src.display());
    }

    let mut build = cc::Build::new();
    build.cpp(true).include(&cpp_include);

    let compiler = build.get_compiler();
    if compiler.is_like_msvc() {
        build.flag("/std:c++20").flag("/W4").flag("/EHsc");
    } else {
        build.std("c++20").flag("-Wall").flag("-Wextra").flag("-Wpedantic");
    }

    for src in &sources {
        build.file(src);
    }

    build.compile("asl_native");
}

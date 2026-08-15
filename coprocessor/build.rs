fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Compile gRPC protobuf definitions
    tonic_build::compile_protos("proto/fhe_coprocessor.proto")?;

    // Link HEonGPU wrapper when feature is enabled
    #[cfg(feature = "heongpu")]
    {
        // Tell cargo to look for the heongpu wrapper libraries
        println!("cargo:rustc-link-search=native=/usr/local/lib");

        // Link BFV wrapper (matches heongpu/ffi.rs bindings)
        // Note: Do NOT link heongpu_wrapper (legacy) - it has conflicting symbols
        println!("cargo:rustc-link-lib=dylib=heongpu_bfv_wrapper");

        // Also link CUDA runtime
        println!("cargo:rustc-link-lib=dylib=cudart");

        // Rerun build if wrapper changes
        println!("cargo:rerun-if-changed=src/gpu/heongpu_bfv_wrapper.cpp");
    }

    Ok(())
}

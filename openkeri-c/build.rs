//! Names the shared library by its file alone, so that a program finds it by its own search path.
//! Without this, macOS records the path of the build directory in each program linked to it.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos" | "ios") => {
            println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libopenkeri_c.dylib")
        }
        Ok("linux" | "android") => {
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libopenkeri_c.so")
        }
        _ => {}
    }
}

//! Both programs run with high rights, so they must not load a DLL from the
//! folder they are in, nor need one that may be missing.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    for arg in [
        // DLLs come from System32 only, even those Windows loads before `main`.
        "/DEPENDENTLOADFLAG:0x800",
        // Link the C runtime statically. The UCRT is part of Windows, and the TLS library is built against it.
        "/NODEFAULTLIB:msvcrt.lib",
        "/NODEFAULTLIB:vcruntime.lib",
        "/NODEFAULTLIB:libucrt.lib",
        "/DEFAULTLIB:libcmt.lib",
        "/DEFAULTLIB:libvcruntime.lib",
        "/DEFAULTLIB:ucrt.lib",
    ] {
        println!("cargo::rustc-link-arg-bins={arg}");
    }
    for arg in [
        // Without this Windows guesses from the name that setup wants to be
        // started as administrator. The app asks for that.
        "/MANIFEST:EMBED",
        "/MANIFESTUAC:level='asInvoker' uiAccess='false'",
    ] {
        println!("cargo::rustc-link-arg-bin=vex-setup={arg}");
    }

    println!("cargo::rustc-check-cfg=cfg(service_inside)");
    println!("cargo::rerun-if-env-changed=VEX_SERVICE_EXE");
    if let Ok(exe) = std::env::var("VEX_SERVICE_EXE") {
        // The compiler reports it if there is no such file.
        println!("cargo::rerun-if-changed={exe}");
        println!("cargo::rustc-env=VEX_SERVICE_EXE={exe}");
        println!("cargo::rustc-cfg=service_inside");
    }
}

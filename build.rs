fn main() {
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        cc::Build::new()
            .include("vendor/minhook")
            .file("vendor/minhook/MinHook.c")
            .file("vendor/minhook/buffer.c")
            .file("vendor/minhook/trampoline.c")
            .file("vendor/minhook/hde/hde64.c")
            .compile("minhook");
    }
}

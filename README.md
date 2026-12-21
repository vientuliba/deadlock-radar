# deadlock-radar

## build

```bash
cargo build --release --target x86_64-pc-windows-msvc
```

```bash
env RUSTC_BOOTSTRAP=1 cargo build --release --target x86_64-pc-windows-gnu -Z build-std=std,panic_abort
```

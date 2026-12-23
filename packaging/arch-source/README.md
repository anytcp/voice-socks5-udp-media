# Source build on Arch

`serein-privacy-git` builds this fork from source with `makepkg`. It installs the same
files as the release packages (`/usr/bin/serein`, the desktop entry, the hicolor icons
and the licences) and conflicts with `serein`, `serein-bin` and `serein-git`.

```sh
cd packaging/arch-source
makepkg -si
```

Notes:

- `rust-toolchain.toml` pins Rust 1.100.1, which the Arch `rust` package may not ship yet.
  The recipe depends on `rustup` and installs the pinned toolchain in `prepare()`.
- BoringSSL (wreq's TLS) needs `cmake`, `clang` and `pkgconf` at build time.
- The build overrides the repository's fat-LTO release profile with thin LTO: fat LTO plus a
  single codegen unit needs a lot of RAM and time. Set `CARGO_PROFILE_RELEASE_LTO=fat` yourself
  if you want the exact release profile.
- A cold release build needs roughly 10 GB of free disk and downloads the crates and the
  toolchain once.
- Screenshots/voice need the GStreamer Good set and PipeWire plugin at runtime; both are in
  `depends`.

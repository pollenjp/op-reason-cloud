# op-reason-cloud

日本語版は [README.ja.md](README.ja.md) にあります。

> **Unofficial.** op-reason-cloud is an independent project. It is not made, endorsed, or supported by 1Password (AgileBits Inc.), Amazon Web Services, or Google Cloud. 1Password is a trademark of AgileBits Inc. AWS and Amazon Web Services are trademarks of Amazon.com, Inc. Google Cloud is a trademark of Google LLC.

`op-reason-cloud` is an on-demand short-lived credential broker for **AWS** and **GCP** written in Rust, backed by **1Password** and **[op-reason](https://github.com/pollenjp/op-reason)**.

## Design & Architecture

See [docs/superpowers/specs/2026-12-26-op-reason-cloud-design.md](docs/superpowers/specs/2026-12-26-op-reason-cloud-design.md) and [docs/superpowers/plans/2026-12-26-op-reason-cloud-v0.1.md](docs/superpowers/plans/2026-12-26-op-reason-cloud-v0.1.md).

## Building

```sh
nix develop path:./nix --command cargo build --locked --workspace
```

Or directly with Cargo:

```sh
cargo test --locked --workspace
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

# op-reason-cloud

English: [README.md](README.md)

> **非公式の道具です。** op-reason-cloud は個人のプロジェクトであり、1Password (AgileBits Inc.)、Amazon Web Services、Google Cloud が制作・承認・サポートするものではありません。1Password は AgileBits Inc. の商標です。AWS および Amazon Web Services は Amazon.com, Inc. の商標です。Google Cloud は Google LLC の商標です。

`op-reason-cloud` は、**1Password** と **[op-reason](https://github.com/pollenjp/op-reason)** に連携する Rust 製の **AWS・GCP 短命認証ブローカー**です。

## 設計・実装計画

[docs/superpowers/specs/2026-12-26-op-reason-cloud-design.md](docs/superpowers/specs/2026-12-26-op-reason-cloud-design.md) および [docs/superpowers/plans/2026-12-26-op-reason-cloud-v0.1.md](docs/superpowers/plans/2026-12-26-op-reason-cloud-v0.1.md) を参照してください。

## ビルド

```sh
nix develop path:./nix --command cargo build --locked --workspace
```

または Cargo 単体で実行します:

```sh
cargo test --locked --workspace
```

## ライセンス

[MIT](LICENSE-MIT) または [Apache-2.0](LICENSE-APACHE) のデュアルライセンスです。

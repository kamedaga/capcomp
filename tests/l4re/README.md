# L4Re 試験

リポジトリのルートで実行する。ソフトウェア実行を選ぶ場合は `L4RE_ACCEL=tcg` を指定する。

```sh
make check-runtime
make check
make check-linux
```

## 基本試験（`make check`）

| ケース | 確認内容 |
|---|---|
| `dynamic` | 動的 musl、PIE、TLS、共有ライブラリ内 syscall、UID/GID、fork / wait、memfd、eventfd、epoll、Unix ソケットと FD 転送 |
| `files` | ファイル操作、private 写像、ページ保護変更 |
| `pthread` | スレッド生成・回収、TLS、futex、計算中のシグナル配送 |
| `db-full` / `db-hide` | 公開ファイルへのアクセスおよび shim 迂回時の非公開ファイル・起動 ROM へのアクセス拒否 |
| `cap-ok` | 必要 Capability 付与時の出力・ファイル・mmap・fork の成功 |
| `no-out` / `no-file` | 出力・ファイル Capability 未付与時の `EACCES` |
| `low-mem` / `no-mem` | メモリ上限超過時の `ENOMEM` および未付与時の `EACCES` |
| `no-proc` / `lo-proc` | プロセス生成 Capability 未付与時の `EACCES` および上限超過時の `ENOMEM` |

`L4RE_CASE=dynamic` や `L4RE_CASE=bypass-dynamic` で個別実行できる。モジュールロード単体の検証は `make check-runtime`（`L4RE_CASE=module`）で行う。

## 配布バイナリとシェル

```sh
L4RE_CASE=busybox make check
L4RE_CASE=sqlite make check
L4RE_CASE=exec make check
L4RE_CASE=shell make check
L4RE_CASE=dash make check
```

- `busybox` / `sqlite`: Alpine の配布 ELF を用い、ネイティブ Linux での実行結果と出力・終了値を照合する（計 9 ケース）。
- `exec`: 連続 exec、vfork、パイプ、FD 継承・`CLOEXEC`、シグナルおよび割当失敗時の継続を検証する。
- `shell` / `dash`: BusyBox sh および Alpine の dash を用いて、パイプ・リダイレクト・ジョブ制御（`Ctrl-C`、`Ctrl-Z`、`jobs`、`bg`、`fg`）を検証する。

対話シェルを起動する場合は以下を実行する。QEMU の終了は `Ctrl+A` → `x`。

```sh
L4RE_CASE=shell make run
L4RE_CASE=dash make run
```

## 補足

- ゲストと互換層は同一 Task 内で動作するため、本試験は完全な閉じ込めを検証するものではない。
- PTY、完全な termios、多スレッド親からの `vfork` は未対応である。
- シリアルログは `l4re/logs/` 配下に出力される。

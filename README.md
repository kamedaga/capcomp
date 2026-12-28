# capcomp

Fiasco.OC / L4Re 向けの x86-64 Linux ELF プロセス内互換レイヤーである。
静的実行ファイル `capcomp-runtime` が共有モジュールとして `linux-comp.so` を読み込み、L4Re の Capability モデルに沿った実行環境を構成する。

## 概要

- ibtpolineまたはzpolineを用いたプロセス内で完結するバイナリレベル互換レイヤー。
- ファイル・メモリ・プロセス生成・入出力などのリソースを L4Re の Capability に対応づけ、Task に付与された権限とクォータの範囲で動作する。
- ゲストと互換層は同一 Task 内で動作し、隔離境界は L4Re の Capability およびサービス側の検証によって規定される。
- `capcomp-runtime` は複数の共有モジュールをロードでき、syscall・デバイス・プロセス生成を外部モジュールで拡張可能。

## android-comp

[android-comp](https://github.com/kamedaga/android-comp)はandroid-comp.soとbinder-comp.soの２つの外部モジュールとandroidの動作に必要なドライバを持ったリポジトリである。
L4Re上でLinuxに依存せずに無編集のAndroid 16を実行することが可能。

## ビルドと実行

```sh
git clone https://github.com/kamedaga/capcomp.git
cd capcomp
make l4re-build
make
make check-runtime
make check-linux
L4RE_CASE=shell make run
```

<details>
<summary>依存パッケージ（Debian 系 x86-64）</summary>

```sh
sudo apt-get install build-essential git python3 flex bison gawk libncurses-dev \
  libc6-dev-i386 liburi-perl libxml-parser-perl libgit-repository-perl \
  libtemplate-perl pkg-config qemu-system-x86 device-tree-compiler xorriso \
  mtools dialog curl xz-utils ripgrep musl-tools
```

</details>

| コマンド | 内容 |
|---|---|
| `make` | `build/capcomp-runtime` および `build/linux-comp.so` を生成 |
| `make check-runtime` | ランタイムのモジュールロード・相互参照を検証 |
| `make check` | 基本 12 ケースを実行 |
| `make check-linux` | BusyBox・SQLite・シェルを含む全 25 ケースを実行 |

構築済みの L4Re 環境を用いる場合は `make l4re-build` を省略し、`L4RE_LAB_DIR` に絶対パスを指定する（既定: `l4re/`、対象: L4Re 26.09.0）。`musl-gcc` がない場合は `make musl` で導入できる。QEMU は既定で KVM を用いる（ソフトウェア実行は `L4RE_ACCEL=tcg`、終了は `Ctrl+A` → `x`）。

## ライセンス

[MIT ライセンス](LICENSE)。Zydis / Zycore は [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)

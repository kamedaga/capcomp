# capcomp

Fiasco.OC / L4Re 向けの x86-64 Linux ELF プロセス内互換レイヤーである。
静的実行ファイル `capcomp-runtime` が共有モジュールとして `linux-comp.so` を読み込み、L4Re の Capability モデルに沿った実行環境を構成する。

## 概要

- ibtpolineまたはzpolineを用いたプロセス内で完結するバイナリレベル互換レイヤー。
- ファイル・メモリ・プロセス生成・入出力などのリソースを L4Re の Capability に対応づけ、Task に付与された権限とクォータの範囲で動作する。
- ゲストと互換層は同一 Task 内で動作し、隔離境界は L4Re の Capability およびサービス側の検証によって規定される。
- `capcomp-runtime` は複数の共有モジュールをロードでき、syscall・デバイス・プロセス生成を外部モジュールで拡張可能。

- [scheduler-proxy](scheduler/README.md) はスレッドの初期配置と動的負荷分散を行う独立した L4Re Task。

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
| `make` | `build/capcomp-runtime`、`build/linux-comp.so`、`build/scheduler-proxy` を生成 |
| `make check-scan` | x86-64 の syscall 命令と分岐オペランドの識別をホスト上で検証 |
| `make check-runtime` | ランタイムのモジュールロード・相互参照を検証 |
| `make check` | 基本 12 ケースを実行。既定は 1 vCPU。複数 CPU で試す場合は `L4RE_CPUS=4 make check` |
| `make check-scheduler` | 初期配置と許可 CPU 集合の扱いをホスト上で検証 |
| `make check-migration` | 4 vCPU の QEMU 上で実行先の変化と許可 CPU の制約を検証 |
| `make check-linux` | BusyBox・SQLite・シェルを含む全 25 ケースを実行 |

構築済みの L4Re 環境を用いる場合は `make l4re-build` を省略し、`L4RE_LAB_DIR` に絶対パスを指定する（既定: `l4re/`、対象: L4Re 26.09.0）。`musl-gcc` がない場合は `make musl` で導入できる。QEMU は既定で KVM を用いる（ソフトウェア実行は `L4RE_ACCEL=tcg`、終了は `Ctrl+A` → `x`）。

公開ファイルの名前と内容が変わらない場合、`--immutable-files` を指定すると、開き直したファイルの実体を再利用する。保持上限はプロセスごとに 16 件、合計 1 MiB で、`--file-cache-mib N` で容量を変更できる。fork した子は上限を引き継ぎ、空のキャッシュから開始する。

## syscall と外部モジュールの同期

`linux/syscalls/dispatch.cc` の `syscall_domain()` で、入口で取得するロックを選ぶ。外部モジュールで上書きした syscall にも同じ規則が適用される。

| 範囲 | 主な処理 |
|---|---|
| `Files` | FD 表、VFS、ソケット、デバイスの I/O |
| `Process` | private futex、時刻取得、資格情報の参照 |
| `Both` | fork、exec、シグナル配送、写像や資格情報の変更、未分類の syscall |

両方が必要な場合は `Files` → `Process` の順に取得する。`Files` の処理中に短時間だけ `Process` を使う場合は `Process_guard` を使う。待機から復帰したときや `State_release` で一時解放した後は、共有状態が変わり得るため、待機条件と参照先の有効性を再確認する。同期 API を更新したときは、同じヘッダーで外部モジュールも再ビルドする。

## 外部モジュールと浮動小数点状態

通常の syscall では、すべてのモジュールが x87 の状態を維持すると宣言した場合に限り、入口で XMM0–15 と MXCSR を保存する。未宣言のモジュールが 1 つでもあれば、Task 全体で従来の FXSAVE64 と FXRSTOR64 を使う。fork、clone、シグナル配送では常に 512 バイトの完全な状態を渡す。

この宣言にはリンク時に `--defsym=capcomp_preserves_x87=1` を指定し、バージョンスクリプトで同名のシンボルを公開する。モジュール本体と呼び出す関数の両方で x87 と MMX を使わないか、使用箇所で状態を退避・復元する必要がある。標準のビルドでは `tools/check-x87.py` が機械語を検査し、Runtime の浮動小数点書式変換は `vfprintf` のラッパーで保護する。外部の間接呼び出し先まで確認できない場合は宣言を省く。

## ライセンス

[MIT ライセンス](LICENSE)。Zydis / Zycore は [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)

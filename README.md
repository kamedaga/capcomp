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
| `make check` | 基本 13 ケースを実行。既定は 1 vCPU。複数 CPU で試す場合は `L4RE_CPUS=4 make check` |
| `make check-scheduler` | 初期配置と許可 CPU 集合の扱いをホスト上で検証 |
| `make check-migration` | 4 vCPU の QEMU 上で実行先の変化と許可 CPU の制約を検証 |
| `make check-pool` | 6 vCPU の KVM で匿名ページの並列フォルト・CoW・異常終了・64 MiB のクォータを検証 |
| `make check-linux` | BusyBox・SQLite・シェルを含む全 26 ケースを実行 |

構築済みの L4Re 環境を用いる場合は `make l4re-build` を省略し、`L4RE_LAB_DIR` に絶対パスを指定する（既定: `l4re/`、対象: L4Re 26.09.0）。`musl-gcc` がない場合は `make musl` で導入できる。QEMU は既定で KVM を用いる（ソフトウェア実行は `L4RE_ACCEL=tcg`、終了は `Ctrl+A` → `x`）。

公開ファイルの名前と内容が変わらない場合、`--immutable-files` を指定すると、開き直したファイルの実体を再利用する。保持上限はプロセスごとに 16 件、合計 1 MiB で、`--file-cache-mib N` で容量を変更できる。fork した子は上限を引き継ぎ、空のキャッシュから開始する。

## 匿名メモリと CoW

`linux_commit` は非共有の匿名写像に対する予約用の Capability である。実ページの割り当てには `linux_memory` を使う。予約は物理メモリの確保を保証しない。

小さな写像は 1 MiB または 2 MiB 単位で予約を共有する。残りの枠が足りない場合は要求サイズで再試行する。`fork` 後も親子で同じ予約を参照し、最後の参照がなくなると予約枠が戻る。

独立 Task の `capcomp-memory` を起動し、Runtime に `linux_pool` を渡すと、1 写像あたり 1 GiB 以下の非共有匿名メモリをローカルページャで管理する。x86-64 の `pf_trampoline` が必要である。単一の割当元を使う構成例は [pool.cfg](tests/l4re/pool.cfg) を参照。複数の割当元を使う場合は、信頼する Launcher だけに管理用の窓口を渡し、割当元ごとに `Account` で `linux_pool` を取得する。`linux_pool` のない環境でも従来の Dataspace 経由で動作する。

- 管理 Task は Moe から連続した 1 MiB の Dataspace を確保し、Runtime にまとめて写像する。Dataspace の Capability と所有ビットマップは管理 Task 内に保持する。Runtime は専用の仮想領域から 4 KiB 単位でページを割り当て、通常のフォルトは自 Task 内の `task_map` で解決する。
- `fork` は `MADV_DONTFORK` を除く実体化済みページの派生写像から書き込み権限を取り消す。子が初めてアクセスしたときは、継承範囲内の整列した連続区間を管理 Task から読み取り専用で取得する。書き込み時の複製には書き込む Task の枠を使う。元の 1 MiB は最後の所有者が手放すまで元の割当元に課金する。
- CoW 後の旧ページはまとめて返却する。未共有ページは同じ Task 内でゼロクリアして再利用できる。別 Task への再割り当ては最後の所有権を回収して根の写像を解除してから行う。管理 Task はセッションの IPC ゲートの失効を定期的に検出し、異常終了した Task の所有情報も回収する。
- ファイル・共有写像、固定 ELF 領域と初期スタック、1 GiB を超える単一の写像は既存の Dataspace 経路を使う。実行属性の付与時は命令走査用、`vfork` 時は親子で書き込みを共有するために通常の Dataspace に移す。プールの上限は 1 MiB 枠 16,383 個、管理窓口を含めて 4,096 セッションである。

`make check-pool` の `pool cycles` は 16 MiB の書き込み済み領域を持つ親での `fork` 復帰時間と、子での先頭 2,048 ページの初回読み取り、同じ範囲への書き込み、後半 2,048 ページへの初回書き込みの順で TSC 差分を出力する。測定用の [pool-linux.c](tests/l4re/pool-linux.c) は Linux でも実行できる。

## syscall と外部モジュールの同期

通常の syscall は `Running` で自分の実行状態を公開し、停止要求を確認する。ここでは複数のスレッドが同時に進める。外部モジュールは `register_syscall(number, handler, state)` で `Running`、`Files`、`Both` のいずれかを選ぶ。省略時は `Both` を使う。

| 範囲 | 主な処理 |
|---|---|
| `Running` | スレッド自身の状態、資格情報の参照、FD の強参照取得、private futex の待機・起床・移動 |
| `Process` | 汎用の待機列への登録・通知、PI futex |
| `Files` | FD 表の変更、VFS、poll の購読、epoll の監視登録と通知 |
| `Device` | デバイスのコマンド処理、epoll インスタンスごとのイベント配送 |
| `Maps` | アドレス空間ごとの匿名 mmap、mprotect、munmap、msync |
| `Both` | fork、exec、シグナル配送、ファイルの mmap、共有 futex、未分類の syscall |

`Both` は lifecycle を排他的に取得し、Files と Process の両方を取得する。Running、Device、Maps は lifecycle を共有する。デバイスから FD 表と待機列を使うときの順序はデバイス → Files → Process。デバイスのロックを待つときは Files を手放す。

lifecycle、FD 表、写像の参照には [Read_mostly_lock](linux/read_mostly.h) を使う。読み手は native スレッドごとに決まった区画を共有取得する。書き手はすべての区画を取得する。区画の取得に失敗したら、取得済みの区画を手放してから待つ。CPU の移動で参照先が変わることはない。

写像の参照では読み手を優先する。Files を持つ読み手が Process を待つ間、Process を持つ別の読み手も写像を参照できる必要がある。待機中の書き手が後者を止めると、三者が互いに待つ。書き手が実際に取得した区画には新しい読み手は入れない。

eventfd の read と write はファイル記述を保持してカウンタを更新する。同一 Task 内の待機にはカウンタの世代番号を鍵に private futex と同じ待機列を使う。fork や FD 転送で公開するときはローカルの待機者を起こし、以降の待機を Task 間の共有待機表に移す。読み取り先の検査から値の消費、ゲストへのコピーまで写像を保持し、通知や待機の前に手放す。

写像の変更手順は `Address_space` ごとの mutex で保護する。実際に写像を書き換える区間では `Mapping_write` がゲスト番地の参照終了を待つ。Files と Process でゲスト番地を直接使う既存処理には、状態ロックを保持する間だけ参照を登録する。それ以外のゲストメモリ参照には `Guest_access` を使う。

private futex はアドレス空間と番地で待機列を選ぶ。値の照合と登録は同じバケット内で行う。待機者ごとに条件変数と mutex を持ち、WAKE は対象の待機者にだけ起床済みの印を付けて通知する。REQUEUE は移動元と移動先をバケット番号順にロックする。条件変数は移動後も変わらない。タイムアウトやシグナルで待機を解除するときは現在の登録先を確認し直す。

poll は監視元ごとに待機を登録する。端末や epoll 自体を含む場合は共通の状態変更通知を使う。

待機や `State_release` をまたいでファイルを使う場合は `Fd_table::share()` で保持する。FD 番号は再利用されるため、同じ登録が必要なら復帰後に再確認する。同期 API や `File_ops` の変更後は Runtime とすべてのモジュールを同じヘッダーで再ビルドする。

## 外部モジュールと浮動小数点状態

通常の syscall では、すべてのモジュールが x87 の状態を維持すると宣言した場合に限り、入口で XMM0–15 と MXCSR を保存する。未宣言のモジュールが 1 つでもあれば、Task 全体で従来の FXSAVE64 と FXRSTOR64 を使う。fork、clone、シグナル配送では常に 512 バイトの完全な状態を渡す。

この宣言にはリンク時に `--defsym=capcomp_preserves_x87=1` を指定し、バージョンスクリプトで同名のシンボルを公開する。モジュール本体と呼び出す関数の両方で x87 と MMX を使わないか、使用箇所で状態を退避・復元する必要がある。標準のビルドでは `tools/check-x87.py` が機械語を検査し、Runtime の浮動小数点書式変換は `vfprintf` のラッパーで保護する。外部の間接呼び出し先まで確認できない場合は宣言を省く。

## ライセンス

[MIT ライセンス](LICENSE)。Zydis / Zycore は [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)

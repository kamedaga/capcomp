# capcomp

x86-64 の Fiasco.OC と L4Re 上で Linux ELF を動かす互換レイヤーです。
静的実行ファイル `capcomp-runtime` が起動時に `linux-comp.so` を読み込みます。
Linux プログラムの実行に Android や Binder は不要です。

旧 zcomp の履歴はこのリポジトリに引き継いでいます。分割前の Linux ホスト版や Debian 向けの試験は [旧 main の最終コミット](https://github.com/kamedaga/capcomp/tree/a8b2e852d0f50da3e1f572fe9cf8c5104813d252) にあります。

## ビルドと実行

Debian 系 x86-64 ホストでの例です。

```sh
sudo apt-get install build-essential git python3 flex bison gawk libncurses-dev \
  libc6-dev-i386 liburi-perl libxml-parser-perl libgit-repository-perl \
  libtemplate-perl pkg-config qemu-system-x86 device-tree-compiler xorriso \
  mtools dialog curl xz-utils ripgrep musl-tools
git clone https://github.com/kamedaga/capcomp.git
cd capcomp
make l4re-build
make
make check-runtime
make check-linux
L4RE_CASE=shell make run
```

`make l4re-build` は L4Re snapshot 26.09.0 と Fiasco を amd64 向けに構築します。構築済みの環境がある場合は、この手順を省き、`L4RE_LAB_DIR` にその絶対パスを指定できます。既定はリポジトリ直下の `l4re/` です。

Zydis と Zycore は初回ビルドで、配布バイナリ試験の Alpine パッケージは試験時に取得します。`musl-gcc` がない場合は試験前に `make musl` で musl 1.2.5 を `build/musl/` に導入できます。

QEMU の終了は Ctrl+A に続けて x です。
既定は KVM です。ソフトウェア実行を選ぶ場合は `L4RE_ACCEL=tcg` を指定します。

| コマンド | 内容 |
|---|---|
| `make` | `build/capcomp-runtime` と `build/linux-comp.so` を生成 |
| `make check-runtime` | 2個の試験用モジュールを起動し、相互参照、初期化順、TLS、引数、終了値を検査 |
| `make check` | 動的 musl、fork、pthread、ファイル、権限などの基本12ケース |
| `make check-linux` | 基本12ケースと exec、BusyBox、SQLite、BusyBox sh、dash の計25ケース |

テストの詳細は [tests/l4re/README.md](tests/l4re/README.md) を参照してください。
各ケースは Ned で順番に起動します。ケース内のスレッドや親子プロセスは並行動作します。
シリアルログは `l4re/logs/capcomp-*-kvm.log` などに残ります。

## 実行の流れ

1. [起動設定](linux/capcomp.cfg) が、先頭モジュールの読み取り専用 Dataspace を `comp_module` として Runtime に渡します。追加モジュールは `comp_module2` から `comp_module8` に渡せます。
2. [Runtime](runtime/main.cc) が全モジュールを配置し、相互参照を解決します。全ての再配置が済んでから番号順にコンストラクタを実行し、先頭 ELF のエントリポイント [capcomp_main](include/capcomp.h) を呼びます。
3. [Linux 互換層](linux/main.cc) がゲストの ELF とインタプリタ、スタック、TLS を準備します。命令走査、syscall の捕捉と[ディスパッチ](linux/syscalls/dispatch.cc)、プロセス、メモリ、FD の管理もこの層にあります。
4. [fork](linux/syscalls/fork.cc) では全モジュールの Dataspace を子 Task に渡します。子の Runtime が同じ順で再ロードし、Linux 側の `--fork-child` がゲスト状態を復元します。モジュールの書き込み可能領域は Task ごとに初期化します。

### 資格情報とプロセスの管理

[identity.cc](linux/syscalls/identity.cc) の `prepare_id_change` は変更後の実・実効・保存 ID を計算し、権限を検査します。`commit_id_change` が ID とゲストの `CAP_BLOCK_SUSPEND` を反映します。発行元の承認が必要な場合は、この二つの関数の間に承認処理を置けます。ゲストの ID 変更によって L4Re の Capability が増えることはありません。

- [fork.cc](linux/syscalls/fork.cc) が clone フラグの解釈、子の登録と起動、復元を行います。[共有 VM の clone](linux/syscalls/threads.cc) では同一 Task 内にスレッドを作ります。`CLONE_THREAD` の有無でプロセスの共有を決めます。
- [fork_memory.cc](linux/syscalls/fork_memory.cc) がメモリ、[fork_files.cc](linux/syscalls/fork_files.cc) が FD とファイル名前空間を担当します。[スナップショット](linux/syscalls/fork_snapshot.h) では mmap と FD が共有する実体を一度だけ複製します。呼び出し元の seccomp フィルタも引き継ぎます。
- [Child_task](linux/task.h) は親が wait で回収する子の記録です。別 Task の生成時だけ `Native_task` が L4Re の資源を所有し、起動失敗時または Task の停止時に解放します。子の終了状態は wait まで保持できます。

### モジュール間の境界

[linux/exports.map](linux/exports.map) で公開する C++ シンボルを指定します。追加モジュールは同じヘッダとツールチェーンでビルドします。C++ のオブジェクト配置を共有するため、関連するヘッダを変更した場合は両側を再ビルドしてください。

[追加モジュールの登録](linux/extension.h) は各モジュールのコンストラクタで行います。

- `register_setup` で起動時の初期化関数と子に渡す名前付き Capability の権限を指定します。初回は標準 FD の設定後に環境変数を編集できます。fork 時は FD の復元後に環境引数を空のポインタにして呼びます。
- モジュール固有の起動引数は `Guest_setup::option` で解釈し、消費した引数の数を返します。未対応の引数には 0 を返します。初期化時に設定した `settings`（64ビット）は fork 後の初期化前に復元します。
- 子 Task の作成を外部に依頼する場合は [Task_provider](linux/task.h) を `clone_process` に渡します。作成元は PID と Task の受け取り先を受け、配置済みの Capability、名前付き Capability の継承有無、起動待ち時間を `Task_setup` に指定します。`inherit_named = false` の場合も、実行モジュールと fork の復元に必要な状態は渡します。起動に失敗した場合も作成元の資源を解放します。
- `register_syscall` は番号ごとに一つの実装を登録します。重複は起動時に検出します。seccomp の検査後に呼ばれ、標準動作を使う場合は `linux_syscall` または Linux 側の関数を直接呼びます。例えば `prepare_open` と `open_path` に分けると、ゲストのパスを一度だけ読み、正規化した名前で処理を選べます。
- [Unix Socket](linux/syscalls/socket_namespace.h) の FD と入出力経路は Linux 側にあります。接続ごとのローカルサービスは `Unix_service`、ストリームの実転送範囲を処理するプロトコルは `Stream_protocol` が担当します。

[File_ops](linux/file_ops.h) はモジュールが所有する FD の操作を定義します。read、write、ioctl、mmap、ソケット操作、stat と準備状態の判定を必要に応じて実装します。デバイスのパス登録は [Device_driver](linux/device.h) で行います。通知を受け取れない実装は `poll_interval_ns()` を指定でき、poll とレベルトリガーの epoll は待機中だけ状態を再取得します。

- `path_at` は絶対パス、カレントディレクトリ、ディレクトリ FD を区別します。名前の変更には `prepare_path_change` と `change_named_path` を使います。仮想パスの属性は `Guest_setup::stat` で返せます。追加の procfs ファイルは `Guest_setup::proc_text` で内容だけを提供し、Linux 側が open ごとのスナップショットと FD を管理します。
- fork では `File_ops::fork_cap` がモジュール番号・Capability・権限を指定し、子の `Guest_setup::restore_file` が新しい操作オブジェクトを作ります。dup した FD は同じ記述を参照します。通常のディレクトリではパスと列挙内容を保存し、位置を親子で共有します。
- 継承非対応の外部 FD は CLOEXEC があれば exec まで子で番号を予約します。CLOEXEC がない別名が一つでもあれば fork は `EOPNOTSUPP` を返します。外部 FD の SCM_RIGHTS 転送には対応していません。

[FD表](linux/fd_table.h) では FD ごとの属性と、dup 後も共有されるファイル位置や状態フラグを分けています。FD を登録し直すたびに世代番号が変わります。借用 FD の回収には登録時のトークンを使います。
[FD転送](linux/syscalls/fd_transfer.cc) は Unix ソケットと追加モジュールで共有します。複数 FD の受信時は、呼び出し側が必要な個数を確認してから登録できます。Unix ソケットの部分受信では従来どおり `MSG_CTRUNC` を返します。

別 Task と接続した Unix ストリームは、fork 後も同じ通信バッファを使います。子には独立した所有者番号と FD 転送用の gate を割り当てます。`SCM_RIGHTS` は受信側の Task が一意に決まる場合に限ります。未受信の FD が残っている接続の fork には対応していません。

### ローダーの適用範囲

- 信頼済み x86-64 ELF 共有オブジェクトを最大8個、`0x14000000` から各32 MiBの領域に配置します。
- 対応する再配置は R_X86_64_RELATIVE、64、GLOB_DAT、JUMP_SLOT、TPOFF64 です。同名の定義は強い定義を優先し、同じ強さならロード順で決めます。
- モジュール用 TLS は initial-exec 方式で、ゼロ初期化領域の合計がアラインメント込みで64バイトまでです。ゲスト ELF の TLS は別に管理します。
- [ビルドスクリプト](tools/build.sh) に追加モジュールの絶対パスを引数として渡すと、モジュール間で解決できる参照を除外して Runtime の公開表を生成します。libc、libstdc++、L4Re などのシンボルは静的リンクした Runtime から供給します。
- Runtime 用モジュールの `DT_NEEDED` 探索や `dlopen` は未対応です。Runtime、互換層、ゲストは同一 Task 内で動きます。

## ライセンス

プロジェクトのコードは [MIT ライセンス](LICENSE) です。Zydis と Zycore の著作権表示とライセンスは [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) にあります。別途取得する Fiasco、L4Re、musl、試験用パッケージにはそれぞれのライセンスが適用されます。

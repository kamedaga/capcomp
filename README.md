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

## 資源の割り当てと回収

[Resource_caps](linux/resources.h) は Task の起動環境から借りた Capability をまとめる。子は自分に配布されたものを使う。割り当てに失敗しても他の枠から補填しない。

| 割り当て元 | 用途 |
|---|---|
| `mem_alloc` | Runtime とモジュール、初期 ELF の固定領域、固定スタック、trampoline |
| `linux_memory` | ゲストの mmap、memfd、ファイルの展開先 |
| `linux_process` | 子の起動用メモリ、RM、fork のスナップショット |
| `factory` | スレッド、IPC gate、セマフォなどのカーネルオブジェクト |
| `linux_commit` | 匿名写像の予約枠 |
| `linux_pool` | ローカルページャが使うページの課金先 |

[Dataspace の確保](linux/resources.cc) では、指定された範囲の事前確保まで成功してから所有権を渡す。ローカル写像は `Local_dataspace` が Capability より先に解除する。共有する参照は `Unique_cap` で管理し、生成した Task など、終了時にオブジェクト自体を削除するものは `Unique_del_cap` で管理する。

`fork` 時に親が配置した無名の Capability は子のスロットアロケータの管理範囲外にある。子は [import_slot](linux/resources.h) で一度だけ管理範囲へ移し、以後は移動先を使う。FD の別名や同じ slab を参照する写像は復元済みの所有者を共有する。外部モジュールにも復元するファイルと写像の Capability を所有権付きで渡す。

## 匿名メモリと CoW

`linux_commit` は非共有の匿名写像に対する予約用の Capability である。実ページの割り当てには `linux_memory` を使う。予約は物理メモリの確保を保証しない。

小さな写像は 1 MiB または 2 MiB 単位で予約を共有する。残りの枠が足りない場合は要求サイズで再試行する。`fork` 後も親子で同じ予約を参照し、最後の参照がなくなると予約枠が戻る。

独立 Task の `capcomp-memory` を起動し、Runtime に `linux_pool` を渡すと、非共有匿名メモリをローカルページャで管理する。x86-64 の `pf_trampoline` が必要である。単一の割当元を使う構成例は [pool.cfg](tests/l4re/pool.cfg) を参照。複数の割当元を使う場合は、信頼する Launcher だけに管理用の窓口を渡し、割当元ごとに `Account` で `linux_pool` を取得する。`linux_pool` のない環境でも従来の Dataspace 経由で動作する。

- 管理 Task は Moe から連続した 1 MiB の Dataspace を確保し、Runtime にまとめて写像する。Dataspace の Capability と所有ビットマップは管理 Task 内に保持する。Runtime は専用の仮想領域から 4 KiB 単位でページを割り当て、通常のフォルトは自 Task 内の `task_map` で解決する。
- `fork` は `MADV_DONTFORK` を除く実体化済みページの派生写像から書き込み権限を取り消す。子が初めてアクセスしたときは、継承範囲内の整列した連続区間を管理 Task から読み取り専用で取得する。書き込み時の複製には書き込む Task の枠を使う。元の 1 MiB は最後の所有者が手放すまで元の割当元に課金する。
- CoW 後の旧ページはまとめて返却する。未共有ページは同じ Task 内でゼロクリアして再利用できる。別 Task への再割り当ては最後の所有権を回収して根の写像を解除してから行う。管理 Task はセッションの IPC ゲートの失効を定期的に検出し、異常終了した Task の所有情報も回収する。
- ファイル・共有写像、固定 ELF 領域と初期スタックは既存の Dataspace 経路を使う。実行属性の付与時は命令走査用、`vfork` 時は親子で書き込みを共有するために通常の Dataspace に移す。プールは 4 TiB の仮想領域を予約する。枠の管理情報とセッションは使用量に応じて増やす。
- fork のスナップショットは、写像区間、実体化済みページ、開いている FD、ディレクトリ名などを数えてから必要なサイズの Dataspace を確保する。

`make check-pool` の `pool cycles` は 16 MiB の書き込み済み領域を持つ親での `fork` 復帰時間と、子での先頭 2,048 ページの初回読み取り、同じ範囲への書き込み、後半 2,048 ページへの初回書き込みの順で TSC 差分を出力する。測定用の [pool-linux.c](tests/l4re/pool-linux.c) は Linux でも実行できる。

## PID と TID の発行

標準の Linux 実装では起点 Task の `Process_index` が PID と TID を共通の [Id_allocator](include/id_allocator.h) から発行する。子からの採番には既存の `capcomp_index` gate を使う。外部モジュールは初期化時に `Guest_setup::ids` に [Id_provider](include/process_ids.h) を指定できる。指定できるのは Task ごとに 1 モジュールで、`fork` 先でも同じモジュールが自分の発行窓口を設定する。スナップショットにはモジュール番号だけを保存する。

`allocate` の引数は新しい L4 Task なら `Task`、同じ Task 内の別プロセスなら `Process`、同じプロセスのスレッドなら `Thread`。成功時は 2 以上 `Id_limit` 未満の未使用の番号、失敗時は負の errno を返す。発行に失敗した場合はそのエラーを呼び出し側に返す。生成の取り消しと終了は `retire` で通知する。非リーダーの `exec` では元の TID を解放して PID を引き継ぐ。

採番は 2〜32767 を巡回し、空きがなければ 4194303 まで段階的に広げる。生成中の予約、登録中の PID・TID、監視中の native Task、プロセスグループとセッションの識別子を除外する。ゾンビは wait または自動回収まで番号を保持する。発行世代は番号と独立して進み、シグナル配送権限の照合にも使う。

## 子プロセスの終了と回収

親の `Process_state::children` にある [Child_task](linux/task.h) が、Linux の親子関係、終了コード、終了シグナルと回収状態を保持する。生成中の子は起動が確定すると `Running` に移り、起動に失敗した子は待機対象から外れる。終了時には `Zombie` に一度だけ移る。`waitid(WNOWAIT)` は結果を残し、通常の回収や `SIG_IGN`、`SA_NOCLDWAIT` による自動回収で `Reaped` に移る。子孫への資源供給が続く間は、回収後も監視元が L4 Task を保持する。

同じ Task の `CLONE_VM` 子は同じ記録を参照する。別 Task の子の `getppid` は起点 Task が公開する親 PID を読む。親が先に終了すると、未回収の子を家族の起点へ引き継ぎ、生きている子の終了結果は引き継ぎ時と同じ経路で転送する。

[Process_index](linux/syscalls/process_index.cc) の所有者は起点 Task だけである。PID・TID の採番状態、登録表、シグナル配送表、ジョブ制御は起点の私有メモリに置く。`CLONE_VM` で同じ Task 内に作るプロセスは同じ窓口を使う。別 Task に作る子は、公開情報の読み取り専用マッピングと通知先の gate だけを持つ。

既存の子監視スレッドが、直下の子ごとに異なる IPC gate で子孫の生成・終了・回収とスレッドの登録・解除を受ける。直接の子と養子は `Child_task` を弱参照する。別 Task の親が管理する子は、その系統からの生成・終了・回収通知に従って表示用の情報を更新する。引き継ぎ時には登録元と通知元を照合し、以降は養子の記録を参照する。

プロセス情報の公開
--------------------
起点 Task だけが [Family_events](linux/syscalls/process_snapshot.h) を更新する。子や孫には `capcomp_events` の R 権限だけを渡し、読み取り専用でマップする。復元時には受領した capability を R だけの複製と比較し、権限が異なれば起動を中止する。[Id_table](linux/id_table.h) の仮想領域を確保し、起点 Task が必要なページを実体化してから公開する。未使用の ID を照会してもページは増えない。

外部モジュールは `published_process` で対象の PID または TID 一件分の [Process_view](include/process_ids.h) を値として受け取る。FD の複製には fork の呼び出し元が渡すメモリ割り当て用 capability を使い、番号の返却は対応する `Id_provider` に直接通知する。

プロセスごとに PID・親 PID・生存状態・ジョブ制御情報・実／実効／保存 UID と GID・プロセス名を一緒に公開する。起動が確定するまで予約は起点 Task だけが保持する。親の変更や停止・再開を反映し、ゾンビの情報は回収まで残す。名前と資格情報の更新にはシグナル配送と同じプロセス固有の gate を使う。fork 時の名前は呼び出したスレッドから引き継ぐ。

別プロセスの `/proc/<pid>/stat`、`status`、`comm` は open 時に [スナップショット](linux/syscalls/process_snapshot.cc) を取得する。読み取り中に更新された場合は同じスロットを読み直し、PID を再確認する。TID には所属する PID とその発行世代を記録し、所属先が終了した場合や同じ PID が再発行された場合は照会対象から外す。参照に IPC やプロセス間ロックは使わない。

シグナル配送とジョブ制御
-------------------------
シグナルで終了した子の終了理由は、親が native Task の終了通知まで保持する。子孫や同じアドレス空間のプロセスが残る場合は、先にゲストの終了を通知する。
`waitpid` はシグナル番号を Linux の待機ステータスで返す。単独起動したゲストの終了コードはシグナル終了時に `128 + シグナル番号` となる。

起点 Task の [Signal_routes](linux/syscalls/signal_route.cc) がプロセスごとの配送権限と保留中のシグナルを管理する。新しい L4 Task には送信元に固有の IPC gate を `capcomp_signal` として R 権限で渡す。既存の子監視スレッドが gate のラベルから送信元を判定する。起点 Task 内のプロセスは同じ処理を直接呼ぶ。終了時に gate と未配送分を破棄し、回収時にジョブ情報を解放する。

`kill` の PID・グループ・全体指定と `tkill`・`tgkill` は、シグナル 0 の照会も含めて宛先ごとに生存状態と権限を確認する。通常の Linux では実効 UID 0、送信元の実 UID・実効 UID と宛先の実 UID・保存 UID の一致、同一セッションでの `SIGCONT` を認める。外部モジュールは Task 生成時に `Signal_grant` で配送範囲を指定できる。端末の制御文字による配送は起点 Task がフォアグラウンドグループに対して行う。

変更通知用の世代番号も `capcomp_events` に置く。各プロセスは世代が変わると自分の gate 経由で自分宛てのシグナルを取り出し、マスクとハンドラを適用する。家族全体の管理用に書き込み可能な Dataspace を配る経路は廃止した。

[Job_control](linux/syscalls/job_control.cc) は起点 Task の私有メモリにプロセスグループ、セッション、exec 済みかどうか、停止・再開状態を保持する。子の起動時に親の所属を引き継ぎ、`setpgid` と `setsid`、停止・再開の確定時にシグナル配送と公開用の情報を更新する。短命なパイプラインの先頭が先に終了しても、親が回収するまで後続の子は同じグループに入れる。

対話シェルの端末
-----------------
起点 Task に `linux_tty` がある場合だけ [端末](linux/syscalls/terminal.cc) を作る。Vcon、termios、入力キュー、制御セッションとフォアグラウンドグループはこの端末が持つ。`capcomp_events` に公開する端末情報は `poll` の読み取り可否、変更の世代番号、`/proc` 用のセッションとフォアグラウンドグループに限る。

子は `capcomp_signal` のジョブ制御用プロトコルで `/dev/tty` の open、読み書き、ioctl を依頼する。データは IPC にコピーする。入力待ちや停止中の待機は要求元が行い、子監視スレッドは別の要求を処理できる。fork や同じ家族内の FD 転送では端末の印とファイル記述の共有状態だけを渡す。独立した相手への端末 FD の転送は `EOPNOTSUPP` になる。

制御文字はフォアグラウンドグループへ送る。バックグラウンドでの読み取りは `SIGTTIN`、端末設定の変更と `TOSTOP` 有効時の書き込みは `SIGTTOU` の対象になる。セッションを離れると `/dev/tty` の open は `ENXIO` になる。[対話試験](tests/l4re/shell.py) は BusyBox ash と dash で停止、`jobs`、`bg`、`fg`、入出力の再開を確認する。

共有オブジェクトの寿命
-----------------------
監視元の [Native_task](linux/task.h) は、子に渡した pipe の端点、ソケットの所有者、共有 futex の所有者を `Task_resources` に記録する。正常な close では各オブジェクトが参照を解放する。起動失敗や異常終了時も、[L4 Task の停止後](linux/task.cc) に同じ記録から残った参照を回収する。Linux の終了通知や wait による回収は、子孫が使用中の native 資源を破棄する条件にはしない。

- [FD 表](linux/fd_table.h) は 64 件ごとに必要な部分だけを確保する。`RLIMIT_NOFILE` の初期ソフト制限は 1,024、ハード制限は 1,048,576。制限を下げても、すでに開いている FD は fork で継承する。
- [pipe](linux/syscalls/pipe.cc) の容量は既定で 16 ページ。`F_SETPIPE_SZ` で 1 MiB まで変更できる。端点は読み書きの別、スロット番号、世代の組で識別する。dup は同じ枠を共有する。fork と FD 転送では新しい枠を確保する。古い世代を解放しても再利用済みの枠は変わらない。
- [socketpair](linux/syscalls/socket.cc) の SCM_RIGHTS では 1 通に含まれる全ヘッダの合計で 253 FD まで送れる。1 回の IPC に収まらない場合は専用の Namespace とメタデータ用 Dataspace を使う。子へ渡す pipe は送信前に仮予約し、受信時に一度だけ確定する。送信が途中で失敗すると未受領分を取り消す。ソケットの終了処理は該当する接続の参照、未完了の送信、配送先だけを外す。pipe の端点と socket の所有者は [Shared_records](linux/shared_records.h) に登録し、必要なページだけを割り当てる。
- [共有 futex](linux/syscalls/futex.cc) は匿名共有写像、memfd、eventfd ごとに待機表内の所有者番号を発行する。ソケットの待機表には接続内の端点番号を使う。fork した子の停止時に待機スロットを解放し、選択済みの起床通知が残っていれば監視元が完了させる。

[共有の待機表](linux/shared_directory.h) は共有実体ごとに独立した L4Re の名前空間を持つ。共有 futex は最初の待機枠とセマフォを直接渡し、追加の待機ページとセマフォは必要時に取得する。poll と epoll も監視先の名前空間から各 Task の IRQ を取得する。待機者や監視者が増えても fork と FD 転送のメッセージ長は変わらない。確保済みの枠は共有実体の寿命内で再利用する。

`make check-snapshots` は採番の巡回と拡張、発行世代の照合、並行読み取りを検査する。`make check-pool` は 260 個の CLONE_VM 子プロセスの共有 futex を別 Task から移動・起床する試験と、8 Task が同じ pipe を監視する試験を含む。

別の起動元との Binder などの FD 転送では、受信側のオブジェクトが独自に参照を取得し、close 時に解放する。親子の関係を持たない相手の停止監視は行わない。

共有オブジェクトのロック取得は有限回の試行で行う。通常の blocking read/write、共有 futex と共有ファイル位置の操作は、競合時に Task の状態ロックを解放して再試行する。非 blocking 操作や fork の準備など再試行できない箇所は errno を返す。poll・epoll では競合をイベントとして返さず、その監視先だけ再確認する。close や停止後の回収で取得できなかったものは制御スレッドの私有キューへ移し、一巡ごとの試行数を限って次の実体の回収を進める。永久に使用できない共有実体は回収待ちになる。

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

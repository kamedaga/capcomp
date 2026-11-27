# L4Reのテスト

リポジトリのルートで実行します。

```sh
make check-l4re-zcomp
L4RE_ACCEL=tcg make check-l4re-zcomp
```

通常は次の12ケースを実行します。

| ケース | 確認内容 |
|---|---|
| `dynamic` | 動的musl、PIE、TLS、共有ライブラリ内のsyscall、fork／wait |
| `files` | ファイル操作、private写像、ゼロ化、部分保護・解除 |
| `pthread` | スレッド生成・回収、TLS、mutex／condvar／futex |
| `db-full` | shimと直接L4 IPCの両方で、公開したファイルへアクセスできる |
| `db-hide` | shimを迂回しても、非公開ファイルと破棄済み起動ROMへアクセスできない |
| `cap-ok` | 同じ権限試験ELFでwrite、openat／read／close、128 KiBのmmap／munmap、fork／wait4が成功する |
| `no-out`・`no-file` | linux_stdout／linux_filesを渡さず、write／openatがEACCESになる |
| `low-mem`・`no-mem` | linux_memoryが64 KiBなら128 KiBのmmapがENOMEM、未付与ならEACCESになる |
| `no-proc`・`lo-proc` | linux_processが未付与ならforkがEACCES、64 KiBならENOMEMになる |

`L4RE_CASE=dynamic`または`L4RE_CASE=bypass-dynamic`で部分実行できます。
同じLinux ELFをnative Linuxでも先に実行します。capabilityの省略・quotaによる拒否と直接L4 IPCはL4Reで確認します。
拒否試験はゲストが戻り値を検査し、ホストが終了状態と初期capability・quotaを確認します。
迂回試験は通常syscallで呼び出し回数が増えることと、直接L4 IPCの前後で変わらないことも確認します。
判定は終了状態・ゲストの検査結果・dispatchの証拠を使い、内部カウンタの固定値には依存しません。

## 配布バイナリと性能測定

```sh
L4RE_CASE=busybox make check-l4re-zcomp
L4RE_CASE=sqlite make check-l4re-zcomp
make bench-l4re-zcomp
```

デモは通常試験に含めません。取得するAlpineの配布物はhashで固定し、
BusyBoxはecho、公開ファイルのcat、非公開ファイルのcat（2件）、secret公開時のcat、sha256sum、wcの7件です。
SQLiteはメモリ上の表の作成・挿入・更新・COMMIT・集計と、公開DBの読み取りの2件です。
同じ配布ELFによるLinuxの出力と比較し、BusyBoxの拒否2件は終了値1も照合します。
ベンチマークは`ports/l4re/zcomp-bench/`で別管理します。

対話的なBusyBox shを起動する場合と、その入力・fork/exec/waitを自動確認する場合：

```sh
L4RE_CASE=shell make l4re-zcomp
L4RE_CASE=shell make check-l4re-zcomp
L4RE_CASE=dash make l4re-zcomp
L4RE_CASE=dash make check-l4re-zcomp
L4RE_CASE=exec make check-l4re-zcomp
```

シェルでは次の操作を実行できます。

```sh
cat < public.txt | wc -c
echo hello > /tmp/out
echo world >> /tmp/out
cat /tmp/out
```

入力用のkernel Vconは`linux_stdin`としてRWで渡し、`/bin`には明示したコマンドだけを公開します。
`/tmp`は`linux_tmp`のRW Dataspaceを使う一時領域で、8ファイル・各64 KiBまでです。公開ROMは読み取り専用です。
パイプは`linux_memory`で確保した共有Dataspaceを使い、バッファは4 KiBです。別Taskの更新待ちは1 ms間隔で再確認します。
`shell`はパイプ・EOF・リダイレクトと拒否も確認します。
`exec`は連続exec、argv/envp・TLS・signal状態、fd共有とCLOEXEC、割当失敗後の継続に加え、
パイプの複製・nonblocking・writevの不可分性・SIGPIPEを確認します。
RだけのVconによる入力がkernelに拒否されることも確認します。

`sleep 60`や`sh -c 'while :; do :; done'`をCtrl-Cで中断できます。
Ctrl-Zで停止し、`jobs`で確認、`bg`で裏へ再開、`fg`で前景へ戻せます。QEMUの終了はCtrl-Aの後に`x`です。
`shell`の試験は待機中・計算中・パイプのCtrl-C、Ctrl-Z／jobs／bg／fg、背景のjobを巻き込まないこと、端末EOFも確認します。
`dash`はAlpineのdash 0.5.13.1-r2を無変更で使い、同じ試験を実行します。外部コマンドは公開したBusyBoxです。
dashとAPKのhashを固定し、同じ配布muslでnative Linuxの組込み・外部実行・パイプも先に確認します。
`exec`はvforkのデータ・写像内容の共有、親の待機、失敗したexec後の継続、exec／終了時の再開も確認します。
vfork先はnative環境を分けてguestのページを共有します。exec前のmmap／mprotect／munmapと多thread親からのvforkは未対応です。

`linux_tty`はkernel VconのRW capabilityです。最小限の端末処理はshim内に置き、前景のprocess groupへsignalを送ります。
signal送信先・session・process groupはforkで共有する家族のDataspace内に限定し、各Taskの制御threadが自Taskのthreadだけを操作します。
計算中への配送と停止・再開は1 ms間隔で確認し、レジスタを専用stackへ保存してから停止中のthreadを待機させます。
`pthread`ではsyscallなしの計算中にsignal handlerから復帰し、GPR・flags・XMM・red zone・TLSが保たれることも確認します。
PTYと完全なtermiosは未対応です。

ゲストとshimは同じTaskです。完全な閉じ込めや出力禁止を主張する試験ではありません。
汎用allocatorなどの初期権限も残るため、Capabilityの範囲とLinux syscallの範囲を同一視しません。

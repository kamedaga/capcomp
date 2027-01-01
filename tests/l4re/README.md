# L4Reのテスト

リポジトリのルートで実行します。

```sh
make check
L4RE_ACCEL=tcg make check
```

通常は次の13ケースを実行します。

| ケース | 確認内容 |
|---|---|
| `dynamic` | 動的musl、PIE、TLS、共有ライブラリ内のsyscall、getresuid／setresuid、fork／wait、memfd、eventfd、epoll、UnixソケットとFD転送 |
| `quota` | 共有 mmap の予約と 64 MiB の制限下での fork |
| `files` | ファイル操作、private写像、ゼロ化、部分保護・解除 |
| `pthread` | スレッド生成・回収、TLS、mutex／condvar／futex、`--guest-gs` での syscall・スレッド切替・fork 後の GS 復元 |
| `db-full` | shimと直接L4 IPCの両方で、公開したファイルへアクセスできる |
| `db-hide` | shimを迂回しても、非公開ファイルと破棄済み起動ROMへアクセスできない |
| `cap-ok` | 同じ権限試験ELFでwrite、openat／read／close、128 KiBのmmap／munmap、fork／wait4が成功する |
| `no-out`・`no-file` | linux_stdout／linux_filesを渡さず、write／openatがEACCESになる |
| `low-mem`・`no-mem` | linux_memoryが64 KiBなら128 KiBのmmapがENOMEM、未付与ならEACCESになる |
| `no-proc`・`lo-proc` | linux_processが未付与ならforkがEACCES、64 KiBならENOMEMになる |

## 端末とジョブ制御

```sh
L4RE_CASE=exec make check
L4RE_CASE=shell L4RE_CPUS=4 make check
L4RE_CASE=dash L4RE_CPUS=4 make check
```

`all` と `pool` は 64 MiB の割当枠で、40 MiB を使用した子を SIGKILL で終了します。
親は waitpid 直後に pipe とソケットの EOF、CoW の分離、44 MiB の再確保とゼロ初期化を確認します。
同じ親で 6 回繰り返します。

`pool` では 2 GiB の匿名写像の両端に書き込み、fork 後の親子の分離を検査します。この試験だけコミット枠を 2,304 MiB にします。

`exec` は FD の残りが 1 枠のときに pipe・socketpair の作成が失敗しても枠が失われず、
SCM_RIGHTS の部分受信後に転送できなかった書き込み端が解放されることを検査します。

また、FD 65536 を開いた後にソフト制限を下げ、fork 後も FD とディレクトリ情報を使えることを検査します。1,100 要素の poll と epoll での一括受信も検査します。プロセスグループの継承・回収、短命なパイプラインの先頭が終了した後のグループ参加、`setsid` 後の動作をネイティブ Linux と比較します。起点から子、子から孫の両段階で、受領したプロセス情報の capability が読み取り専用であることも起動ログから確認します。

`shell` は BusyBox ash、`dash` は dash にシリアル経由で入力します。`/dev/tty` の読み書き、`stty`、`/proc/self/stat` の前景グループ、バックグラウンドの読み書きによる停止と `fg` 後の再開を確認します。対話時は Fiasco の UART 割り込みとタイマーによる入力確認を併用します。

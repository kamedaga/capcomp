# L4Reのテスト

リポジトリのルートで実行します。

```sh
make check
L4RE_ACCEL=tcg make check
```

通常は次の12ケースを実行します。

| ケース | 確認内容 |
|---|---|
| `dynamic` | 動的musl、PIE、TLS、共有ライブラリ内のsyscall、getresuid／setresuid、fork／wait、memfd、eventfd、epoll、UnixソケットとFD転送 |
| `files` | ファイル操作、private写像、ゼロ化、部分保護・解除 |
| `pthread` | スレッド生成・回収、TLS、mutex／condvar／futex、`--guest-gs` での syscall・スレッド切替・fork 後の GS 復元 |
| `db-full` | shimと直接L4 IPCの両方で、公開したファイルへアクセスできる |
| `db-hide` | shimを迂回しても、非公開ファイルと破棄済み起動ROMへアクセスできない |
| `cap-ok` | 同じ権限試験ELFでwrite、openat／read／close、128 KiBのmmap／munmap、fork／wait4が成功する |
| `no-out`・`no-file` | linux_stdout／linux_filesを渡さず、write／openatがEACCESになる |
| `low-mem`・`no-mem` | linux_memoryが64 KiBなら128 KiBのmmapがENOMEM、未付与ならEACCESになる |
| `no-proc`・`lo-proc` | linux_processが未付与ならforkがEACCES、64 KiBならENOMEMになる |

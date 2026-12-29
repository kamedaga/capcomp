# scheduler-proxy

L4Re の Scheduler を中継する独立 Task。通常の capcomp のビルドで `build/scheduler-proxy` を生成する。起動イメージにこのファイルを加え、Ned から次のように利用できる。

```lua
local L4 = require("L4")
local loader = L4.default_loader
local control = loader:new_channel()
local proxy = loader:startv({
    caps = {control = control:svr()},
    scheduler = L4.Env.scheduler:m("rws")
}, "rom/scheduler-proxy")
local function start(program)
    local scheduler = control:m("rs")
    return loader:startv({scheduler = scheduler}, program)
end
```

- Proxy は実 Scheduler の `info`、`run_thread`、`idle_time` を使う。クライアントには Proxy の Scheduler Capability を渡す。優先度の上限は 2、時間枠は要求値を維持する。許可 CPU が一つもない要求はエラーにする。
- 再登録では直近に更新したスレッドから順に Capability の同一性を確認する。更新に成功した要素を先頭へ移すため、優先度の変更と復元が続く場合にリスト全体を再走査する必要がない。
- すべての新規スレッドに同じ配置規則を適用する。同じスレッドの再登録では許可範囲に現在の CPU が含まれる限り配置を維持する。
- 初期配置の候補はオンラインの CPU と要求された CPU 集合の共通部分。直近の 50 ms の集計区間で配置に成功した回数が少ない CPU を優先し、同数なら直前の区間で非アイドル率が低い CPU を選ぶ。同点なら前回の配置先の次から順に選ぶ。プロセス名、PID、TID、スレッドの役割は使用しない。
- スレッドの登録に使う Capability は Proxy 側で保持し、カーネルによる削除を検出したサンプルで解放する。クライアントはスレッドを終了時に明示的に削除すること。単なるローカルの unmap では Proxy 側の参照が残り得る。

## 動的負荷分散

通常起動は動的負荷分散が有効。`--place` を指定すると初期配置と明示的な CPU 集合の変更だけを処理する。`--balance` で通常の動作を明示できる。

50 ms ごとに各 CPU のアイドル時間と各スレッドの実行時間の差分を取る。登録直後、CPU の指定変更による移動直後、計測に失敗した直後は基準値を取り直す。実行時間を取得できない場合、カーネルが Capability の消滅を確認したときだけ登録を解除する。

1. 使用率が 65% 以上の CPU 上で、1 CPU の 5% 以上を使用したスレッドを調べる。
2. 許可された CPU のうち、使用率が移動元より 30 ポイント以上低く、同じ区間の計測値があるものを移動先の候補にする。
3. スレッドの負荷を移動元から引き、移動先に加える。両 CPU の使用率の高い方が最も下がる組を 1 区間に最大 1 組だけ選ぶ。下がらない場合は移動しない。
4. 直近に受理した優先度と時間枠を維持して実 Scheduler に移動を依頼する。成功後は同じスレッドを 10 区間（設定上 500 ms）、移動候補から外す。

## 統計と検証

`--stats` で 100 サンプルごとに統計を出力する。`samples` は起動からの観測回数、`elapsed_us` は観測区間の累積時間（µs）。`initial_cpus` は起動から初期配置先として使用した CPU のビットマスク、`reassigned` は CPU 集合の変更により配置先を変更した件数、`moves` は負荷に基づく移動件数。移動時間は Proxy が実 Scheduler を呼び出す区間の TSC 差分で、キャッシュへの影響は含まない。

現状の対象は amd64 の固定 CPU 構成、1 ワードの CPU マスク、標準の固定優先度形式。CPU ホットプラグの IRQ 通知には対応していない。登録時の同一性確認は保持中のスレッド数に比例する。多重登録を避けるため、同じスレッドには同じ権限の Capability を使う。

`make check-scheduler` は配置規則、移動条件、欠測時の扱い、再移動の抑制をホスト上で検証する。

`make check-migration` は上記に加えて 4 vCPU の QEMU でネイティブのテスト Task を起動する。CPU 1 に置いた 2 本のうち片方だけに CPU 3 も許可し、各スレッドが実行中に読み取った APIC ID を確認する。`--place` では両方が CPU 1 に留まり、通常起動では許可を広げた方だけが CPU 3 に移る。

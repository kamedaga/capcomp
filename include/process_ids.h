#pragma once
#include <cstdint>

namespace Capcomp {
// PID と TID は同じ番号空間を使う。Launcher と Linux の共通の上限を維持する。
inline constexpr uint32_t Id_limit = 1U << 22;
// モジュールへ返すのは一件分の値だけ。Thread の parent は所属プロセスの PID。
struct Process_view {
    enum Kind : uint32_t { Missing, Root, Running, Zombie, Thread } kind = Missing;
    uint32_t parent = 0;
    uint64_t instance = 0;
    bool live() const { return kind == Root || kind == Running; }
};

enum class Id_kind : uint32_t {
    Task,       // fork / vfork
    Process,    // CLONE_VM without CLONE_THREAD
    Thread,
};

// 2 <= id < Id_limit の空き番号を発行する。失敗時は負の errno を返す。
// Task の予約は生成元から子に移る。生成失敗時は生成元からも解放できること。
// retire は初期 PID や解放済みの番号に対しても安全に呼べること。回収後に再利用できる。
struct Id_provider {
    long (*allocate)(Id_kind kind);
    void (*retire)(uint32_t id);
};
}

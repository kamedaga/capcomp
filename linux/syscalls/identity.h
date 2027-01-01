#pragma once
#include <cstdint>

namespace Capcomp {
constexpr uint32_t Guest_uid = 1000;
constexpr uint32_t Guest_gid = 1000;

struct Ids {
    uint32_t real, effective, saved;
    bool contains(uint32_t id) const { return real == id || effective == id || saved == id; }
};

struct Guest_identity {
    Ids uid{Guest_uid, Guest_uid, Guest_uid};
    Ids gid{Guest_gid, Guest_gid, Guest_gid};
    bool keep_caps = false;
    bool dumpable = true; // ゲストの属性のみ。ホストへのコア出力は行わない。
    uint32_t group_count = 0;
    uint32_t groups[64]{};
};

struct Id_change {
    bool group;
    Ids next;
};

struct Thread_state;
struct Registers;
// 検査中は資格情報を変更しない。commit は承認済みの値を反映するだけで失敗しない。
long prepare_id_change(Guest_identity const &, Registers const &, Id_change &);
void commit_id_change(Thread_state &, Id_change const &);
long identity_call(Thread_state &thread, Registers const &r);
}

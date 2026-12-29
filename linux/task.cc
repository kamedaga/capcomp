#include "task.h"
#include "syscalls/lifecycle.h"
#include "syscalls/control.h"
#include "syscalls/socket.h"
#include <l4/re/env>
#include <l4/sys/kip.h>
#include <l4/sys/scheduler>
#include <l4/sys/task>
#include <algorithm>
#include <cerrno>
#include <cstring>

namespace Capcomp {
// L4Re固有auxv。l4/util/elf.h全体はlibcのelf.hと型・マクロが重複するため併用しない。
namespace {
constexpr uintptr_t Native_aux_env = 0xf1;
constexpr uintptr_t Native_aux_kip = 0xf2;
constexpr uintptr_t Native_utcb = 0xb3000000;
constexpr uintptr_t Native_stack = 0xb2000000;
constexpr uintptr_t Native_image_base = 0x10000000;
constexpr size_t Native_stack_size = 64 * 1024;
constexpr size_t Max_native_image_size = 32 * 1024 * 1024;

enum Native_cap_slot : l4_cap_idx_t {
    Factory_slot = 0x2000,
    Thread_slot = 0x3000,
    Log_slot = 0x5000,
    Scheduler_slot = 0x7000,
    Rm_slot = 0x10000,
    Memory_slot = 0x11000,
    Parent_slot = 0x13000,
};
}
bool same_dataspace(L4::Cap<L4Re::Dataspace> first, L4::Cap<L4Re::Dataspace> second)
{
    auto task = L4Re::Env::env()->task();
    auto a = L4Re::Util::make_unique_cap<void>();
    auto b = L4Re::Util::make_unique_cap<void>();
    if (!a.is_valid() || !b.is_valid())
        return false;
    // RWSとRWのように転送時の権利が異なっても、同じ実体かだけを比較する。
    if (l4_error(task->map(task, first.fpage(L4_CAP_FPAGE_R), a.get().snd_base())) < 0
        || l4_error(task->map(task, second.fpage(L4_CAP_FPAGE_R), b.get().snd_base())) < 0)
        return false;
    return l4_error(task->cap_equal(a.get(), b.get())) > 0;
}

Local_dataspace::~Local_dataspace() { detach(); }

bool Process_family::task_dead(uint32_t pid) const
{
    auto bits = reinterpret_cast<uint32_t const *>(ids.data + Page_size);
    return __atomic_load_n(bits + pid / 32, __ATOMIC_ACQUIRE) & (uint32_t(1) << (pid % 32));
}

void Process_family::mark_task_dead(uint32_t pid)
{
    auto bits = reinterpret_cast<uint32_t *>(ids.data + Page_size);
    __atomic_fetch_or(bits + pid / 32, uint32_t(1) << (pid % 32), __ATOMIC_RELEASE);
    __atomic_add_fetch(&control().death_generation, 1, __ATOMIC_RELEASE);
    notify_state_change();
}

long Local_dataspace::attach(size_t bytes, L4Re::Rm::Flags flags, size_t offset)
{
    size = bytes;
    long result = L4Re::Env::env()->rm()->attach(&data, size,
        flags | L4Re::Rm::F::Search_addr | L4Re::Rm::F::No_eager_map,
        L4::Ipc::make_cap(cap.get(), flags & L4Re::Rm::F::W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R), offset);
    if (result < 0)
        return result;
    return cap->map_region(offset, L4Re::Dataspace::Flags(flags.raw & L4Re::Rm::F::RWX),
                          reinterpret_cast<uintptr_t>(data), reinterpret_cast<uintptr_t>(data) + size);
}

long Local_dataspace::allocate(size_t bytes, L4::Cap<L4Re::Mem_alloc> allocator)
{
    if (!cap.is_valid())
        return -ENOMEM;
    long result = allocator->alloc(bytes, cap.get());
    if (result < 0)
        return result;
    result = cap->allocate(0, bytes);
    if (result < 0)
        return result;
    result = attach(bytes, L4Re::Rm::F::RW);
    if (result >= 0)
        std::memset(data, 0, bytes);
    return result;
}

long Local_dataspace::detach()
{
    if (!data)
        return 0;
    long result = L4Re::Env::env()->rm()->detach(data, nullptr);
    if (result >= 0)
        data = nullptr;
    return result;
}

Native_task::~Native_task()
{
    // 途中で失敗した起動もここを通る。供給元の回収前に子を停止する。
    thread.reset();
    task.reset();
    provider.reset();
    family->mark_task_dead(pid);
    notify_socket_task_dead(family.get(), pid);
    for (auto const &file : inherited_files)
        if (file.object->pipe)
            file.object->pipe->readiness.notify();
}

void Child_task::stop()
{
    if (!native) return;
    auto family = native->family;
    native.reset();
    if (!ready) {
        // fork が PID を返していないので wait の対象に残さない。
        Family_lock lock(*family);
        if (auto record = find_record(lock.get(), pid)) {
            record->state = Process_record::Exited;
            record->reaped = 1;
        }
    }
}

Child_task::~Child_task() { stop(); }

long Native_task::map_cap(L4::Cap<void> source, l4_cap_idx_t destination, L4_cap_fpage_rights rights)
{
    return l4_error(task->map(L4Re::Env::env()->task(), source.fpage(rights),
                            L4::Cap<void>(destination).snd_base()));
}

long Native_task::add_cap(L4::Cap<void> source, L4_cap_fpage_rights rights, l4_cap_idx_t *destination)
{
    *destination = next_cap;
    next_cap += L4_CAP_OFFSET;
    return map_cap(source, *destination, rights);
}

long Native_task::add_named(char const *name, L4::Cap<void> source, L4_cap_fpage_rights rights)
{
    l4_cap_idx_t slot;
    long result = add_cap(source, rights, &slot);
    if (result >= 0)
        named_caps.emplace_back(name, slot);
    return result;
}

long Native_task::create(L4::Cap<L4Re::Mem_alloc> memory, L4::Cap<L4::Thread> receiver, Task_setup &setup)
{
    // 同じ Task 内の clone や養子の監視には native の slot を消費しない。
    task = L4Re::Util::make_unique_del_cap<L4::Task>();
    thread = L4Re::Util::make_unique_del_cap<L4::Thread>();
    rm = L4Re::Util::make_unique_del_cap<L4Re::Rm>();
    parent = L4Re::Util::make_unique_del_cap<L4::Ipc_gate>();
    if (!task.is_valid() || !thread.is_valid() || !rm.is_valid() || !parent.is_valid())
        return -ENOMEM;
    auto env = L4Re::Env::env();
    // RMの匿名ページも子の資源枠に課金する。親のstartup allocatorに逃がさない。
    long result = l4_error(L4::cap_cast<L4::Factory>(memory)->create(rm.get()));
    if (result < 0)
        return result;
    if (provider) {
        result = provider->create(pid, task.get(), setup);
    } else {
        l4_fpage_t utcbs = l4_fpage(Native_utcb, L4_PAGESHIFT, 0);
        result = l4_error(env->factory()->create_task(task.get(), &utcbs));
    }
    if (result < 0)
        return result;

    named_caps = std::move(setup.installed);
    for (auto const &cap : named_caps)
        next_cap = std::max(next_cap, cap.cap + L4_CAP_OFFSET);
    result = l4_error(env->factory()->create(thread.get()));
    if (result < 0)
        return result;
    return l4_error(env->factory()->create_gate(parent.get(), receiver, uintptr_t(pid) << 2));
}

namespace {
long load_native_image(Native_task &child, L4::Cap<L4Re::Mem_alloc> memory,
                       Local_dataspace &binary, Elf64_Ehdr &header)
{
    auto env = L4Re::Env::env();
    // 親の稼働中の.data/TLSを読まず、公開済みのnative ELFから新規初期化する。
    auto native_elf = env->get_cap<L4Re::Dataspace>("capcomp_binary");
    if (!native_elf.is_valid())
        return -EACCES;
    long result = l4_error(env->task()->map(env->task(), native_elf.fpage(L4_CAP_FPAGE_R),
                                          binary.cap.get().snd_base()));
    if (result < 0)
        return result;
    L4Re::Dataspace::Stats stats{};
    result = binary.cap->info(&stats);
    if (result < 0)
        return result;
    if (stats.size < sizeof(Elf64_Ehdr) || stats.size > Max_native_image_size)
        return -ENOEXEC;
    result = binary.attach((stats.size + Page_size - 1) & ~(Page_size - 1), L4Re::Rm::F::R);
    if (result < 0)
        return result;
    std::memcpy(&header, binary.data, sizeof(header));
    if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_type != ET_EXEC
        || header.e_machine != EM_X86_64 || header.e_phentsize != sizeof(Elf64_Phdr)
        || header.e_phnum > 32 || header.e_phoff > stats.size
        || header.e_phnum * sizeof(Elf64_Phdr) > stats.size - header.e_phoff)
        return -ENOEXEC;
    for (unsigned i = 0; i < header.e_phnum; ++i) {
        Elf64_Phdr p;
        std::memcpy(&p, binary.data + header.e_phoff + i * sizeof(p), sizeof(p));
        if (p.p_type == PT_INTERP || p.p_type == PT_DYNAMIC)
            return -ENOEXEC;
        if (p.p_type != PT_LOAD)
            continue;
        if (p.p_filesz > p.p_memsz || p.p_offset > stats.size || p.p_filesz > stats.size - p.p_offset
            || p.p_memsz > Max_native_image_size || p.p_vaddr > UINT64_MAX - p.p_memsz - Page_size)
            return -ENOEXEC;
        uintptr_t address = p.p_vaddr & ~(Page_size - 1);
        size_t size = ((p.p_vaddr + p.p_memsz + Page_size - 1) & ~(Page_size - 1)) - address;
        auto segment = std::make_unique<Local_dataspace>();
        result = segment->allocate(size, memory);
        if (result < 0)
            return result;
        std::memcpy(segment->data + p.p_vaddr - address, binary.data + p.p_offset, p.p_filesz);
        L4Re::Rm::Flags flags = L4Re::Rm::F::No_eager_map;
        if (p.p_flags & PF_R)
            flags |= L4Re::Rm::F::R;
        if (p.p_flags & PF_W)
            flags |= L4Re::Rm::F::W;
        if (p.p_flags & PF_X)
            flags |= L4Re::Rm::F::X;
        // 外部RMへ暗黙変換で渡すとRのみになるため、書込み可能segmentではWも明示する。
        result = child.rm->attach(&address, size, flags,
            L4::Ipc::make_cap(segment->cap.get(), p.p_flags & PF_W ? L4_CAP_FPAGE_RW : L4_CAP_FPAGE_R));
        if (result < 0)
            return result;
        result = segment->detach();
        if (result < 0)
            return result;
        child.storage.push_back(std::move(segment));
    }

    return 0;
}

long map_native_environment(Native_task &child, L4::Cap<L4Re::Mem_alloc> memory, uintptr_t &kip)
{
    auto env = L4Re::Env::env();

    // 子に親のtask/thread/UTCBを渡さない。標準slotには子自身のオブジェクトを置く。
    for (auto mapping : {std::pair<L4::Cap<void>, l4_cap_idx_t>{child.task.get(), L4RE_THIS_TASK_CAP},
                         {child.thread.get(), Thread_slot}, {child.rm.get(), Rm_slot}}) {
        long result = child.map_cap(mapping.first, mapping.second, L4_CAP_FPAGE_RWS);
        if (result < 0)
            return result;
    }
    // 子にgateのbind権限を与えると、親への通知先を書き換えられてしまう。
    long result = child.map_cap(child.parent.get(), Parent_slot, L4_CAP_FPAGE_R);
    if (result < 0)
        return result;
    for (auto mapping : {std::pair<L4::Cap<void>, l4_cap_idx_t>{env->factory(), Factory_slot},
                         {env->scheduler(), Scheduler_slot}, {memory, Memory_slot}, {env->log(), Log_slot}}) {
        if (mapping.second == Memory_slot &&
            std::any_of(child.named_caps.begin(), child.named_caps.end(),
                        [](auto const &cap) { return cap.cap == Memory_slot; }))
            continue;
        auto rights = mapping.second == Factory_slot ? L4_CAP_FPAGE_RWS
                    : mapping.second == Log_slot ? L4_CAP_FPAGE_R : L4_CAP_FPAGE_RS;
        result = child.map_cap(mapping.first, mapping.second, rights);
        if (result < 0)
            return result;
    }
    kip = reinterpret_cast<uintptr_t>(l4re_kip());
    result = l4_error(child.task->map(env->task(), l4_fpage(kip, L4_PAGESHIFT, L4_FPAGE_RX), kip));
    if (result < 0)
        return result;
    l4_addr_t reserved = Native_utcb;
    result = child.rm->reserve_area(&reserved, Page_size, L4Re::Rm::F::Kernel);
    if (result < 0)
        return result;
    reserved = kip;
    result = child.rm->reserve_area(&reserved, Page_size, L4Re::Rm::F::Kernel);
    if (result < 0)
        return result;
    return 0;
}

long prepare_native_stack(Native_task &child, L4::Cap<L4Re::Mem_alloc> memory,
                          Elf64_Ehdr const &header, uintptr_t kip, uintptr_t &sp)
{
    auto stack = std::make_unique<Local_dataspace>();
    long result = stack->allocate(Native_stack_size, memory);
    if (result < 0)
        return result;
    size_t cursor = stack->size;
    auto push = [&](void const *data, size_t bytes, size_t alignment) {
        cursor = (cursor - bytes) & ~(alignment - 1);
        std::memcpy(stack->data + cursor, data, bytes);
        return Native_stack + cursor;
    };
    char const arg0[] = "capcomp-runtime";
    char const arg1[] = "--fork-child";
    uintptr_t a0 = push(arg0, sizeof(arg0), 1);
    uintptr_t a1 = push(arg1, sizeof(arg1), 1);
    child.named_caps.emplace_back();
    auto caps = push(child.named_caps.data(), child.named_caps.size() * sizeof(child.named_caps[0]), 8);
    l4re_env_t initial{};
    initial.parent = Parent_slot;
    initial.rm = Rm_slot;
    initial.mem_alloc = Memory_slot;
    initial.log = Log_slot;
    initial.main_thread = Thread_slot;
    initial.factory = Factory_slot;
    initial.scheduler = Scheduler_slot;
    initial.itas = L4_INVALID_CAP;
    initial.dbg_events = L4_INVALID_CAP;
    // 標準slotと受領済みのDataspace・名前付きcapを、CRTのallocatorで上書きしない。
    initial.first_free_cap = child.next_cap >> L4_CAP_SHIFT;
    initial.utcb_area = l4_fpage(Native_utcb, L4_PAGESHIFT, 0);
    initial.first_free_utcb = Native_utcb + L4_UTCB_OFFSET;
    initial.caps = reinterpret_cast<l4re_env_cap_entry_t *>(caps);
    auto environment = push(&initial, sizeof(initial), 8);
    uintptr_t words[] = {2, a0, a1, 0, 0,
        AT_PHDR, Native_image_base + header.e_phoff, AT_PHENT, sizeof(Elf64_Phdr), AT_PHNUM, header.e_phnum,
        AT_PAGESZ, Page_size, Native_aux_env, environment, Native_aux_kip, kip, AT_NULL, 0};
    sp = push(words, sizeof(words), 16);
    l4_addr_t stack_address = Native_stack;
    result = child.rm->attach(&stack_address, stack->size, L4Re::Rm::F::RW | L4Re::Rm::F::No_eager_map,
                       L4::Ipc::make_cap(stack->cap.get(), L4_CAP_FPAGE_RW));
    if (result < 0)
        return result;
    result = stack->detach();
    if (result < 0)
        return result;
    child.storage.push_back(std::move(stack));
    return 0;
}
}

long Native_task::prepare_start(L4::Cap<L4Re::Mem_alloc> memory)
{
    Local_dataspace binary;
    Elf64_Ehdr header;
    long result = load_native_image(*this, memory, binary, header);
    if (result < 0)
        return result;
    uintptr_t kip = 0;
    result = map_native_environment(*this, memory, kip);
    if (result < 0)
        return result;
    entry = header.e_entry;
    result = prepare_native_stack(*this, memory, header, kip, initial_sp);
    if (result < 0)
        return result;

    L4::Thread::Attr attributes;
    // pager/exception selectorは呼出側ではなく、bind先taskのcap表で解釈される。
    attributes.pager(L4::Cap<void>(Rm_slot));
    attributes.exc_handler(L4::Cap<void>(Parent_slot));
    attributes.bind(reinterpret_cast<l4_utcb_t *>(Native_utcb), task.get());
    return l4_error(thread->control(attributes));
}

long Native_task::start()
{
    auto env = L4Re::Env::env();
    long result = l4_error(env->scheduler()->run_thread(thread.get(), l4_sched_param(2)));
    if (result < 0)
        return result;
    return l4_error(thread->ex_regs(entry, initial_sp, 0));
}
}

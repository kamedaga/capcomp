#include "capcomp.h"
#include <l4/re/env>
#include <l4/re/rm>
#include <l4/re/mem_alloc>
#include <l4/re/util/unique_cap>
#include <vector>
#include <l4/rtc/rtc>
#include <l4/util/rdtsc.h>
#include <ctime>
#include <elf.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// libpthread は FS 設定前にも UTCB を使う。selector 0 の起動時は
// 標準の GS:0 を使い、native FS を登録したスレッドだけ TLS を参照する。
static thread_local l4_utcb_t *native_utcb;

extern "C" void capcomp_bind_utcb(l4_utcb_t *utcb)
{
    native_utcb = utcb;
}

extern "C" [[gnu::noinline]] l4_utcb_t *l4_utcb_wrap() noexcept
{
    unsigned short fs;
    asm volatile("mov %%fs,%0" : "=r"(fs));
    if (fs && native_utcb)
        return native_utcb;
    return l4_utcb_direct();
}

static bool preserve_x87;

extern "C" bool capcomp_preserves_x87_state()
{
    return preserve_x87;
}

namespace {
using L4Re::Env;
using L4Re::Rm;
using Ds = L4::Cap<L4Re::Dataspace>;
constexpr uintptr_t First_base = 0x14000000;
constexpr size_t Limit = 32U << 20;
constexpr uintptr_t Mask = L4_PAGESIZE - 1;

// モジュールごとに静的TLS領域を割り当て、全threadで同じオフセットを使う。
// initial-exec TLSのゼロ初期化領域を全native threadに確保する。
alignas(16) thread_local unsigned char module_tls[64];
struct Export { char const *name; void *address; };
#include "exports.inc"

[[noreturn]] void fail(char const *what, long value = 0)
{
    std::fprintf(stderr, "[capcomp-runtime] %s (%ld)\n", what, value);
    std::exit(1);
}

uintptr_t host_symbol(char const *name, bool weak)
{
    for (auto const &entry : exports)
        if (!std::strcmp(entry.name, name) && entry.address)
            return reinterpret_cast<uintptr_t>(entry.address);
    if (weak) return 0;
    fail(name);
}

struct Module {
    // 書込み可能な LOAD の供給元はモジュールの実行中保持する。
    std::vector<L4Re::Util::Unique_cap<L4Re::Dataspace>> writable;
    uintptr_t base;
    unsigned char *raw;
    Elf64_Phdr const *ph;
    size_t count;
    size_t tls_size = 0, tls_offset = 0;
    uintptr_t tags[DT_NUM]{};
    char const *strings;
    Elf64_Sym const *symbols;
    size_t symbol_count;
    uintptr_t entry;


    // モジュールの仮想アドレスを、対応するLOAD内に限定して変換する。
    template<class T>
    T *at(uintptr_t offset, size_t bytes = sizeof(T), unsigned flags = PF_R) const
    {
        for (size_t i = 0; i < count; ++i) {
            auto &p = ph[i];
            if (p.p_type == PT_LOAD && (p.p_flags & flags) == flags &&
                offset >= p.p_vaddr && bytes <= p.p_memsz &&
                offset - p.p_vaddr <= p.p_memsz - bytes && offset % alignof(T) == 0)
                return reinterpret_cast<T *>(base + offset);
        }
        fail("invalid module address", offset);
    }

    void map(Ds source, unsigned char const *raw, Elf64_Phdr const &p)
    {
        if (p.p_vaddr >= Limit || p.p_memsz > Limit - p.p_vaddr || p.p_filesz > p.p_memsz ||
            ((p.p_vaddr ^ p.p_offset) & Mask) || !(p.p_flags & PF_R) ||
            ((p.p_flags & PF_X) && (p.p_flags & PF_W)))
            fail("invalid LOAD");
        auto first = p.p_vaddr & ~Mask;
        auto length = ((p.p_vaddr + p.p_memsz + Mask) & ~Mask) - first;
        l4_addr_t address = base + first;
        auto env = Env::env();
        long error;
        if (p.p_flags & PF_W) {
            // forkした子でも.dataと.bssは初期状態から作る。
            auto data = L4Re::Util::make_unique_cap<L4Re::Dataspace>();
            if (!data.is_valid() || env->mem_alloc()->alloc(length, data.get()) < 0)
                fail("module data allocation");
            error = env->rm()->attach(&address, length, Rm::F::RW,
                                      L4::Ipc::make_cap(data.get(), L4_CAP_FPAGE_RW));
            writable.push_back(std::move(data));
            if (error >= 0 && address == base + first)
                std::memcpy(reinterpret_cast<void *>(base + p.p_vaddr), raw + p.p_offset, p.p_filesz);
        } else {
            if (p.p_filesz != p.p_memsz) fail("read-only BSS");
            error = env->rm()->attach(&address, length, (p.p_flags & PF_X) ? Rm::F::RX : Rm::F::R,
                                      L4::Ipc::make_cap(source, L4_CAP_FPAGE_R), p.p_offset & ~Mask);
        }
        if (error < 0 || address != base + first) fail("module mapping", error);
    }

    void parse(Elf64_Phdr const &dynamic)
    {
        auto table = at<Elf64_Dyn>(dynamic.p_vaddr, dynamic.p_filesz);

        size_t n = 0;
        for (; n < dynamic.p_filesz / sizeof(*table); ++n) {
            auto tag = table[n].d_tag;
            if (tag == DT_NULL) break;
#ifdef DT_RELR
            if (tag == DT_RELR) fail("unsupported packed relocations");
#endif
            if (tag == DT_NEEDED || tag == DT_REL || tag == DT_TEXTREL || tag == DT_INIT)
                fail("unsupported dynamic tag", tag);
            if (tag > 0 && tag < DT_NUM) tags[tag] = table[n].d_un.d_val;
        }
        if (n == dynamic.p_filesz / sizeof(*table) || !tags[DT_HASH] ||
            tags[DT_INIT_ARRAYSZ] % sizeof(uintptr_t) || tags[DT_SYMENT] != sizeof(Elf64_Sym) ||
            tags[DT_RELAENT] != sizeof(Elf64_Rela) || (tags[DT_PLTRELSZ] && tags[DT_PLTREL] != DT_RELA))
            fail("invalid dynamic table");
        strings = at<char>(tags[DT_STRTAB], tags[DT_STRSZ]);
        symbol_count = at<uint32_t>(tags[DT_HASH], 8)[1];
        symbols = at<Elf64_Sym>(tags[DT_SYMTAB], sizeof(Elf64_Sym) * symbol_count);
    }

    char const *name(Elf64_Sym const &sym) const
    {
        if (sym.st_name >= tags[DT_STRSZ] ||
            !std::memchr(strings + sym.st_name, 0, tags[DT_STRSZ] - sym.st_name))
            fail("invalid symbol name");
        return strings + sym.st_name;
    }

    bool preserves_x87() const
    {
        for (size_t i = 1; i < symbol_count; ++i) {
            auto const &sym = symbols[i];
            if (sym.st_shndx == SHN_ABS && sym.st_value == 1
                && !std::strcmp(name(sym), "capcomp_preserves_x87"))
                return true;
        }
        return false;
    }

    uintptr_t tls_address(size_t offset) const
    {
        if (offset >= tls_size) fail("invalid TLS offset");
        return reinterpret_cast<uintptr_t>(module_tls) + tls_offset + offset
             - reinterpret_cast<uintptr_t>(__builtin_thread_pointer());
    }

    uintptr_t resolve(size_t index, Module const *modules, size_t total, bool tls) const
    {
        if (index >= symbol_count) fail("invalid symbol index");
        auto &import = symbols[index];
        if (import.st_shndx != SHN_UNDEF) {
            if (tls) return tls_address(import.st_value);
            return base + import.st_value;
        }
        auto key = name(import);
        // 明示されたロード順で探索する。C++のweak定義より強い定義を優先する。
        uintptr_t fallback = 0;
        for (size_t m = 0; m < total; ++m) {
            auto &provider = modules[m];
            for (size_t i = 1; i < provider.symbol_count; ++i) {
                auto &sym = provider.symbols[i];
                if (sym.st_shndx == SHN_UNDEF || ELF64_ST_BIND(sym.st_info) == STB_LOCAL ||
                    (sym.st_other & 3) == STV_HIDDEN || std::strcmp(key, provider.name(sym)))
                    continue;
                if ((ELF64_ST_TYPE(sym.st_info) == STT_TLS) != tls) fail("symbol type mismatch");
                auto value = tls ? provider.tls_address(sym.st_value) : provider.base + sym.st_value;
                if (ELF64_ST_BIND(sym.st_info) != STB_WEAK) return value;
                if (!fallback) fallback = value;
            }
        }
        if (fallback) return fallback;
        if (tls) fail(key);
        return host_symbol(key, ELF64_ST_BIND(import.st_info) == STB_WEAK);
    }

    void link(Module const *modules, size_t total)
    {
        auto relocate = [&](uintptr_t start, size_t bytes) {
            if (!bytes) return;
            if (bytes % sizeof(Elf64_Rela)) fail("invalid relocation table");
            auto rel = at<Elf64_Rela>(start, bytes);
            for (size_t i = 0; i < bytes / sizeof(*rel); ++i) {
                auto &r = rel[i];
                uintptr_t value;
                auto slot = at<char>(r.r_offset, sizeof(uintptr_t), PF_W);
                auto index = ELF64_R_SYM(r.r_info);
                switch (ELF64_R_TYPE(r.r_info)) {
                case R_X86_64_RELATIVE:
                    value = base + r.r_addend;
                    break;
                case R_X86_64_TPOFF64:
                    value = index ? resolve(index, modules, total, true) + r.r_addend : tls_address(r.r_addend);
                    break;
                case R_X86_64_64:
                case R_X86_64_GLOB_DAT:
                case R_X86_64_JUMP_SLOT:
                    value = resolve(index, modules, total, false) + r.r_addend;
                    break;
                default: fail("unsupported relocation", ELF64_R_TYPE(r.r_info));
                }
                std::memcpy(slot, &value, sizeof(value));
            }
        };
        relocate(tags[DT_RELA], tags[DT_RELASZ]);
        relocate(tags[DT_JMPREL], tags[DT_PLTRELSZ]);
    }

    void initialize() const
    {
        if (!tags[DT_INIT_ARRAYSZ]) return;
        using Init = void (*)();
        auto init = at<Init>(tags[DT_INIT_ARRAY], tags[DT_INIT_ARRAYSZ]);
        for (size_t i = 0; i < tags[DT_INIT_ARRAYSZ] / sizeof(Init); ++i)
            init[i]();
    }
};

void load(Module &mod, Ds ds, size_t &tls_used)
{
    auto env = Env::env();
    L4Re::Dataspace::Stats stats{};
    if (!ds.is_valid() || ds->info(&stats) < 0 || stats.size < sizeof(Elf64_Ehdr) || stats.size > Limit)
        fail("missing or invalid comp_module");
    unsigned char *raw = nullptr;
    long error = env->rm()->attach(&raw, stats.size, Rm::F::R | Rm::F::Search_addr,
                                   L4::Ipc::make_cap(ds, L4_CAP_FPAGE_R));
    if (error < 0) fail("cannot read module", error);
    auto &eh = *reinterpret_cast<Elf64_Ehdr *>(raw);
    if (std::memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_machine != EM_X86_64 || eh.e_type != ET_DYN ||
        eh.e_phoff % alignof(Elf64_Phdr) || eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phoff > stats.size ||
        eh.e_phnum * sizeof(Elf64_Phdr) > stats.size - eh.e_phoff)
        fail("invalid shared object");
    mod.raw = raw;
    mod.ph = reinterpret_cast<Elf64_Phdr *>(raw + eh.e_phoff);
    mod.count = eh.e_phnum;
    mod.entry = eh.e_entry;
    Elf64_Phdr const *dynamic = nullptr;
    for (size_t i = 0; i < mod.count; ++i) {
        auto &p = mod.ph[i];
        if (p.p_offset > stats.size || p.p_filesz > stats.size - p.p_offset)
            fail("invalid segment");
        if (p.p_type == PT_LOAD) mod.map(ds, raw, p);
        if (p.p_type == PT_DYNAMIC) dynamic = &p;
        if (p.p_type == PT_TLS) {
            size_t align = p.p_align ? p.p_align : 1;
            if (p.p_filesz || align > 16 || (align & (align - 1)) || mod.tls_size)
                fail("unsupported TLS layout");
            mod.tls_offset = (tls_used + align - 1) & ~(align - 1);
            if (mod.tls_offset > sizeof(module_tls) || p.p_memsz > sizeof(module_tls) - mod.tls_offset)
                fail("unsupported TLS layout");
            mod.tls_size = p.p_memsz;
            tls_used = mod.tls_offset + mod.tls_size;
        }
    }
    if (!dynamic) fail("missing PT_DYNAMIC");
    mod.parse(*dynamic);
}
}

int main(int argc, char **argv)
{
    Module modules[sizeof(Module_caps) / sizeof(*Module_caps)]{};
    size_t count = 0, tls_used = 0;
    auto env = Env::env();
    // Set the task-local libc clock. libpthread uses the same offset when
    // translating absolute realtime deadlines to the kernel clock.
    auto rtc = env->get_cap<L4rtc::Rtc>("rtc");
    if (rtc.is_valid()) {
        L4rtc::Rtc::Time offset;
        if (rtc->get_timer_offset(&offset) != 0) fail("RTC unavailable");
        l4_calibrate_tsc(l4re_kip());
        auto ns = L4rtc::Rtc::get_timer() + offset;
        timespec now{time_t(ns / 1000000000), long(ns % 1000000000)};
        if (clock_settime(CLOCK_REALTIME, &now)) fail("cannot set realtime clock");
    }
    preserve_x87 = true;
    for (auto name : Module_caps) {
        auto ds = env->get_cap<L4Re::Dataspace>(name);
        if (!ds.is_valid()) {
            if (!count) fail("missing comp_module");
            continue;
        }
        auto &mod = modules[count];
        mod.base = First_base + Limit * count;
        load(mod, ds, tls_used);
        preserve_x87 = preserve_x87 && mod.preserves_x87();
        ++count;
    }
    // 全モジュールの再配置が終わるまでコンストラクタを呼ばない。
    for (size_t i = 0; i < count; ++i)
        modules[i].link(modules, count);
    auto entry = reinterpret_cast<decltype(&capcomp_main)>(modules[0].at<char>(modules[0].entry, 1, PF_X));
    for (size_t i = 0; i < count; ++i) {
        modules[i].initialize();
        if (env->rm()->detach(modules[i].raw, nullptr) < 0) fail("cannot detach module file");
    }
    return entry(argc, argv);
}

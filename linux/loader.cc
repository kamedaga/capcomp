#include "resources.h"
#include "guest.h"
#include "syscalls/identity.h"
#include "syscalls/random.h"
#include <l4/re/env>
extern "C" {
#include "scan.h"
}
#include <cstdio>
#include <cerrno>
#include <cstring>
#include <algorithm>

namespace Capcomp {
namespace {
struct Patch_plan {
    std::vector<size_t> sites;
    bool uncertain = false;
};

int collect_site(size_t offset, capcomp_site_kind kind, void *context)
{
    auto &plan = *static_cast<Patch_plan *>(context);
    if (kind == CAPCOMP_SITE_ACCEPT)
        plan.sites.push_back(offset);
    else if (kind != CAPCOMP_SITE_COVERED)
        plan.uncertain = true;
    return 0;
}

}

long rewrite_syscalls(unsigned char *code, size_t size, Code_policy policy)
{
    Patch_plan plan;
    capcomp_scan_stats stats;
    if (capcomp_scan(code, size, collect_site, &plan, &stats))
        return -L4_EIO;
    // Linuxと違い、見送った命令をホストLinuxに処理してもらうことはできない。
    if (plan.uncertain || (policy == Code_policy::Verify_only && !plan.sites.empty()))
        return -ENOEXEC;
    // 走査中の変更は後続の収束判定を変えるため、全候補の判定後に書き換える。
    if (use_ibtpoline) {
        long result = rewrite_ibt(code, plan.sites);
        if (result < 0)
            return result;
    } else {
        for (size_t offset : plan.sites) {
            code[offset] = 0xff;
            code[offset + 1] = 0xd0;
        }
    }
    if (verbose_startup)
        std::printf("[linux-comp] Scan: candidates=%zu accepted=%zu covered=%zu\n",
                    stats.candidates, stats.accepted, stats.covered);
    return 0;
}

namespace {
std::vector<unsigned char> read_elf_file(char const *path)
{
    FILE *file = std::fopen(path, "rb");
    if (!file)
        fail("Cannot open the guest ELF");
    if (std::fseek(file, 0, SEEK_END) || std::ftell(file) < 0)
        fail("Cannot determine the guest ELF size");
    long length = std::ftell(file);
    if (length > 64 * 1024 * 1024)
        fail("The guest ELF exceeds the prototype's size limit");
    std::rewind(file);
    std::vector<unsigned char> bytes(static_cast<size_t>(length));
    if (std::fread(bytes.data(), 1, bytes.size(), file) != bytes.size())
        fail("Cannot read the entire guest ELF");
    std::fclose(file);
    return bytes;
}

void place_elf(Address_space &space, Loaded_elf &loaded, unsigned char const *bytes, uintptr_t placement_min)
{
    auto const &image = loaded.image;
    size_t size = image.last_page - image.first_page;
    uintptr_t address = image.first_page;
    if (image.header.e_type == ET_DYN) {
        // 固定の基点を仮定せず、imageの全範囲とalignmentを満たす空きを選ぶ。ASLRは行わない。
        address = space.find_free(placement_min, Mmap_end, size, image.alignment, image.first_page);
        if (!address)
            fail("No aligned guest range is available for the ELF");
        loaded.load_bias = address - image.first_page;
    }
    long result = space.reserve_elf_area(address, size);
    if (result < 0)
        fail("Cannot reserve the ELF guest range", result);
    for (size_t i = 0; i < loaded.image.count; ++i) {
        auto const &segment = loaded.image.segments[i];
        uintptr_t start = loaded.load_bias + segment.p_vaddr;
        uintptr_t segment_address = start & ~(Page_size - 1);
        size_t prefix = start - segment_address;
        size_t segment_size = (prefix + segment.p_memsz + Page_size - 1) & ~(Page_size - 1);
        // ページ先頭を含むファイル内容とELF BSSを区別する。BSSとページ端数はcreateでゼロ化する。
        if ((segment.p_vaddr & (Page_size - 1)) != (segment.p_offset & (Page_size - 1)) || segment.p_offset < prefix)
            fail("The ELF segment is not page-congruent");
        auto backing = std::make_shared<Memory_backing>();
        result = backing->create(segment_size, space.memory, bytes + segment.p_offset - prefix,
                                 segment.p_filesz ? prefix + segment.p_filesz : 0);
        Guest_mapping span{segment_address, segment_size, 0, segment.p_flags, backing};
        span.label = &loaded == &space.main_elf ? space.info.executable : space.main_elf.image.interpreter;
        span.file_base = segment.p_offset - prefix;
        if (result >= 0)
            result = prepare_executable(space, span, true);
        if (result >= 0)
            result = change_mappings(space, segment_address, segment_size,
                                     space.mappings.replace(segment_address, segment_size, &span));
        if (result < 0)
            fail("Cannot place and rewrite an ELF segment", result);
    }
}

void load_static_segments(Address_space &space, Loaded_elf const &loaded, unsigned char const *bytes)
{
    for (size_t i = 0; i < loaded.image.count; ++i) {
        auto const &p = loaded.image.segments[i];
        uintptr_t address = p.p_vaddr & ~(Page_size - 1);
        size_t size = ((p.p_vaddr + p.p_memsz + Page_size - 1) & ~(Page_size - 1)) - address;
        auto region = std::make_unique<Region>(address, size, p.p_flags);
        region->create();
        auto data = region->alias + (p.p_vaddr - address);
        std::memcpy(data, bytes + p.p_offset, p.p_filesz);
        // ネイティブのL4 IPCにもsyscallがある。ロードしたLinux領域だけを走査する。
        if (p.p_flags & PF_X) {
            long result = rewrite_syscalls(data, p.p_filesz);
            if (result < 0)
                fail("Cannot rewrite the executable region; hybrid is not supported", result);
        }
        space.regions.push_back(std::move(region));
    }
}

}

void load_elf(Thread_state &thread, char const *path, uintptr_t placement_min)
{
    auto &space = *thread.process->address_space;
    auto bytes = read_elf_file(path);
    auto &main = space.main_elf;
    if (auto error = capcomp_elf_validate(bytes.data(), bytes.size(), &main.image))
        fail(error);
    if (main.image.interpreter[0]) {
        if (!space.memory.is_valid())
            fail("Dynamic ELF loading requires linux_memory");
        if (space.mmap_area.reserve() < 0)
            fail("Cannot reserve the guest address arena");
        std::shared_ptr<File_object> interpreter;
        long result = lookup_file(*thread.filesystem->root, main.image.interpreter, interpreter);
        if (result < 0)
            fail("Cannot resolve the ELF interpreter in linux_files", result);
        if (auto error = capcomp_elf_validate(interpreter->data, interpreter->size, &space.interpreter.image))
            fail(error);
        if (space.interpreter.image.header.e_type != ET_DYN || space.interpreter.image.interpreter[0]
            || !space.interpreter.image.dynamic.p_type)
            fail("Expected a self-contained ET_DYN interpreter");
        // ET_EXECの指定番地は先に確保する。PIEはinterpreter配置後の空きから選び、相互衝突を避ける。
        if (main.image.header.e_type == ET_EXEC)
            place_elf(space, main, bytes.data(), placement_min);
        place_elf(space, space.interpreter, interpreter->data, placement_min);
        if (main.image.header.e_type == ET_DYN)
            place_elf(space, main, bytes.data(), placement_min);
        if (verbose_startup) {
            std::printf("[capcomp-loader] main_type=%s bias=%#lx entry=%#lx phdr=%#lx\n",
                        main.image.header.e_type == ET_DYN ? "ET_DYN" : "ET_EXEC",
                        main.load_bias, main.entry(), main.phdr());
            std::printf("[capcomp-loader] interpreter=%s bias=%#lx entry=%#lx\n", main.image.interpreter,
                        space.interpreter.load_bias, space.entry());
        }
        return;
    }
    if (main.image.header.e_type == ET_DYN) {
        if (auto error = capcomp_elf_validate_static_pie(bytes.data(), &main.image))
            fail(error);
        if (!space.memory.is_valid())
            fail("Static PIE loading requires linux_memory");
        if (space.mmap_area.reserve() < 0)
            fail("Cannot reserve the guest address arena");
        // 自己再配置はguestのCRTが行う。ここで再配置すると、guestによる加算と二重適用になる。
        place_elf(space, main, bytes.data(), placement_min);
        std::printf("[capcomp-loader] static_pie=yes bias=%#lx entry=%#lx phdr=%#lx\n",
                    main.load_bias, main.entry(), main.phdr());
        return;
    }
    if (main.image.dynamic.p_type)
        fail("A dynamic ET_EXEC without an interpreter is not supported");
    load_static_segments(space, main, bytes.data());
}

long prepare_stack(Address_space &space, Guest_identity const &ids, int argc, char **argv,
                   std::vector<std::string> const &environment, bool reserve_address, size_t stack_size)
{
    // ARTは主スレッドのスタックにもmprotectでguardを置く。サイズ指定時は通常の匿名写像を使う。
    std::unique_ptr<Region> region;
    uintptr_t base = Stack_address;
    unsigned char *data;
    if (stack_size) {
        if (!space.memory.is_valid() || space.mmap_area.reserve() < 0)
            return -ENOMEM;
        base = space.find_free(Mmap_end - stack_size, Mmap_end, stack_size);
        if (!base)
            return -ENOMEM;
        auto backing = std::make_shared<Memory_backing>();
        if (backing->create(stack_size, space.memory) < 0)
            return -ENOMEM;
        Guest_mapping stack{base, stack_size, 0, PF_R | PF_W, backing};
        stack.label = "[stack]";
        if (change_mappings(space, base, stack_size, space.mappings.replace(base, stack_size, &stack)) < 0)
            return -ENOMEM;
        data = reinterpret_cast<unsigned char *>(base);
    } else {
        stack_size = Stack_size;
        region = std::make_unique<Region>(base, stack_size, PF_R | PF_W);
        long result = region->try_create(resource_caps().startup, reserve_address);
        if (result < 0)
            return result;
        data = region->alias;
    }
    space.info.stack_limit = stack_size;
    size_t cursor = stack_size;
    // /proc/self/cmdlineはゲストが書き換えたargvも反映する。文字列を引数順に連続させる。
    std::vector<uint64_t> arguments(argc);
    for (int i = argc - 1; i >= 0; --i) {
        size_t length = std::strlen(argv[i]) + 1;
        if (length > cursor || cursor - length < 4096)
            return -E2BIG;
        cursor -= length;
        std::memcpy(data + cursor, argv[i], length);
        arguments[i] = base + cursor;
    }
    space.info.arguments = base + cursor;
    space.info.argument_bytes = stack_size - cursor;
    // vDSOは未対応。乱数はCPUが提供できる環境でだけauxvに載せる。
    std::vector<uint64_t> words{static_cast<uint64_t>(argc)};
    words.insert(words.end(), arguments.begin(), arguments.end());
    // Linuxの起動コードが配列を安全にたどれるよう、argvのNULL終端を置く。
    words.push_back(0);
    // execveで指定した環境だけをコピーし、nativeランタイムの環境は暗黙に渡さない。
    for (auto const &value : environment) {
        size_t length = value.size() + 1;
        if (length > cursor || cursor - length < 4096)
            return -E2BIG;
        cursor -= length;
        std::memcpy(data + cursor, value.c_str(), length);
        words.push_back(base + cursor);
    }
    words.push_back(0);
    auto aux = [&words](uint64_t type, uint64_t value) {
        words.push_back(type);
        words.push_back(value);
    };
    aux(AT_PAGESZ, Page_size);
    // Bionicはsysconf(_SC_CLK_TCK)を補助ベクタから読む。x86_64 LinuxのUSER_HZに合わせる。
    aux(AT_CLKTCK, 100);
    // libcの起動判定とgetuid/getgidの結果を一致させる。native側のIDや権限を引き継ぐ値ではない。
    aux(AT_UID, ids.uid.real);
    aux(AT_EUID, ids.uid.effective);
    aux(AT_GID, ids.gid.real);
    aux(AT_EGID, ids.gid.effective);
    aux(AT_SECURE, 0);
    aux(AT_ENTRY, space.main_elf.entry());
    aux(AT_BASE, space.interpreter.load_bias);
    aux(AT_PHENT, sizeof(Elf64_Phdr));
    aux(AT_PHNUM, space.main_elf.image.header.e_phnum);
    // 存在しないヘッダーをauxvに指させず、初版の配置方法で読める対象に限定する。
    if (!space.main_elf.image.phdr_address)
        fail("The prototype requires program headers to be included in PT_LOAD");
    aux(AT_PHDR, space.main_elf.phdr());
    aux(AT_EXECFN, arguments[0]);
    unsigned char random[16];
    if (hardware_random(random, sizeof(random)) == sizeof(random)) {
        if (cursor < sizeof(random) + 4096)
            return -E2BIG;
        cursor -= sizeof(random);
        std::memcpy(data + cursor, random, sizeof(random));
        aux(AT_RANDOM, base + cursor);
    }
    aux(AT_NULL, 0);
    size_t bytes = words.size() * sizeof(uint64_t);
    if (bytes > cursor || cursor - bytes < 4096)
        return -E2BIG;
    cursor = (cursor - bytes) & ~size_t(15);
    std::memcpy(data + cursor, words.data(), bytes);
    if (region)
        space.regions.push_back(std::move(region));
    space.info.initial_sp = base + cursor;
    return space.info.initial_sp;
}

long prepare_trampoline(Address_space &space, bool reserve_address)
{
    if (use_ibtpoline) {
        std::puts("[linux-comp] IBTpoline: using native stubs without page zero");
        return 0;
    }
    auto region = std::make_unique<Region>(0, Page_size, PF_R | PF_X);
    long result = region->try_create(resource_caps().startup, reserve_address);
    if (result < 0)
        return result;
    auto code = region->alias;
    std::memset(code, 0x90, Syscall_limit);
    // 任意の64ビット番地へ、レジスタを変更せずに飛ぶRIP相対の間接jmp。
    const unsigned char jump[] = {0xff, 0x25, 0, 0, 0, 0};
    std::memcpy(code + Syscall_limit, jump, sizeof(jump));
    uintptr_t entry = syscall_entry();
    std::memcpy(code + Syscall_limit + sizeof(jump), &entry, sizeof(entry));
    // 範囲外の番号は未対応。偶然ゼロ埋め領域で走り続けないよう停止命令で埋める。
    for (size_t i = Syscall_limit + 14; i + 1 < Page_size; i += 2) {
        code[i] = 0x0f;
        code[i + 1] = 0x0b;
    }
    space.regions.push_back(std::move(region));
    return 0;
}
}

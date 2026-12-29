#include "scan.h"
#include "elf_image.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void check(const unsigned char *bytes, size_t length, enum capcomp_site_kind expected)
{
    struct capcomp_scan_stats stats;
    assert(capcomp_scan(bytes, length, NULL, NULL, &stats) == 0);
    assert(stats.candidates == 1);
    assert(stats.accepted == (expected == CAPCOMP_SITE_ACCEPT));
    assert(stats.covered == (expected == CAPCOMP_SITE_COVERED));
    assert(stats.ambiguous == (expected == CAPCOMP_SITE_AMBIGUOUS));
    assert(stats.undecodable == (expected == CAPCOMP_SITE_UNDECODABLE));
}

static void check_elf_prefix(void)
{
    // ファイルの途中にある ELF。セクション表は RX 写像の外側にある。
    unsigned char file[8193] = {0};
    unsigned char *base = file + 1;
    Elf64_Ehdr h = {.e_type = ET_DYN, .e_machine = EM_X86_64,
                    .e_phoff = sizeof h, .e_phnum = 1, .e_phentsize = sizeof(Elf64_Phdr),
                    .e_shoff = 4096, .e_shnum = 3, .e_shentsize = sizeof(Elf64_Shdr)};
    memcpy(h.e_ident, ELFMAG, SELFMAG);
    h.e_ident[EI_CLASS] = ELFCLASS64;
    h.e_ident[EI_DATA] = ELFDATA2LSB;
    Elf64_Phdr load = {.p_type = PT_LOAD, .p_filesz = 4000, .p_memsz = 4000, .p_flags = PF_R | PF_X};
    Elf64_Shdr text = {.sh_type = SHT_PROGBITS, .sh_flags = SHF_ALLOC | SHF_EXECINSTR,
                       .sh_addr = 512, .sh_offset = 512, .sh_size = 64};
    memcpy(base, &h, sizeof h);
    memcpy(base + h.e_phoff, &load, sizeof load);
    assert(capcomp_elf_code_start(base, 8192, 4096) == 0);
    memcpy(base + h.e_shoff + sizeof text, &text, sizeof text);
    assert(capcomp_elf_code_start(base, 8192, 4096) == 512);
    assert(capcomp_elf_code_start(base, 4096, 4096) == 0);
    assert(capcomp_elf_code_start(base, 8192, 2048) == 0);
    text.sh_size = UINT64_MAX;
    memcpy(base + h.e_shoff + 2 * sizeof text, &text, sizeof text);
    assert(capcomp_elf_code_start(base, 8192, 4096) == 0);
}

int main(void)
{
    check_elf_prefix();
    const unsigned char syscall[] = {0x0f, 0x05};
    const unsigned char ambiguous[] = {0xb0, 0xb0, 0x0f, 0x05};
    check(syscall, sizeof syscall, CAPCOMP_SITE_ACCEPT);
    check(ambiguous, sizeof ambiguous, CAPCOMP_SITE_AMBIGUOUS);

    // 64 bit モードで無効な命令が続き、通常の窓からはどの列も到達できない。
    unsigned char code[320];
    memset(code, 0x90, sizeof code);
    memset(code + 96, 0x06, 32);
    const unsigned char jump[] = {0x0f, 0x85, 0x0f, 0x05, 0, 0};
    memcpy(code + 300, jump, sizeof jump);
    check(code, sizeof code, CAPCOMP_SITE_COVERED);
    check(code, 305, CAPCOMP_SITE_UNDECODABLE); // 末尾が欠けた分岐
    code[300] = 0x8b;
    code[301] = 0x89; // mov disp32(%rcx),%ecx
    check(code, sizeof code, CAPCOMP_SITE_COVERED);
    check(code, 305, CAPCOMP_SITE_UNDECODABLE);
    code[301] = 0xe9; // jmp rel32
    code[300] = 0x90;
    check(code, sizeof code, CAPCOMP_SITE_COVERED);
    code[301] = 0xb8; // 分岐以外の即値
    check(code, sizeof code, CAPCOMP_SITE_UNDECODABLE);
    code[301] = 0x90; // 短い窓でだけ見える syscall は採用しない
    check(code, sizeof code, CAPCOMP_SITE_UNDECODABLE);
    code[301] = 0xe9;
    memset(code + 224, 0x06, 10); // 片方の窓だけでは不足
    check(code, sizeof code, CAPCOMP_SITE_UNDECODABLE);
    puts("PASS: ELF code ranges, syscall boundaries and displacement operands");
    return 0;
}

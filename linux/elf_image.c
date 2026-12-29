#include "elf_image.h"
#include <string.h>

enum { Elf_page_size = 4096, Max_program_headers = 64 };
static const uint64_t User_address_end = 0x0000800000000000ULL;
static const uint64_t Max_segment_size = 64 * 1024 * 1024;

static int in_file(uint64_t offset, uint64_t length, size_t size)
{
    /* 足し算してから比較すると、細工されたELFの桁あふれを見逃す。 */
    return offset <= size && length <= size - offset;
}

static int file_backed_header(const struct capcomp_elf_image *image, const Elf64_Phdr *header)
{
    int mapped = 0;
    for (size_t i = 0; i < image->count; ++i) {
        const Elf64_Phdr *segment = &image->segments[i];
        if (header->p_vaddr >= segment->p_vaddr
            && header->p_vaddr - segment->p_vaddr <= segment->p_filesz
            && header->p_filesz <= segment->p_filesz - (header->p_vaddr - segment->p_vaddr)
            && header->p_offset >= segment->p_offset
            && header->p_offset - segment->p_offset == header->p_vaddr - segment->p_vaddr)
            mapped = 1;
    }
    return mapped;
}

static const char *validate_interpreter(const void *bytes, size_t size,
                                      const Elf64_Phdr *segment, struct capcomp_elf_image *image)
{
    if (image->interpreter[0] || segment->p_filesz < 2 || segment->p_filesz > sizeof(image->interpreter)
        || !in_file(segment->p_offset, segment->p_filesz, size))
        return "Invalid or duplicate interpreter header";
    const char *path = (const char *)bytes + segment->p_offset;
    if (path[0] != '/' || path[segment->p_filesz - 1] || memchr(path, 0, segment->p_filesz - 1))
        return "Expected a terminated absolute interpreter path";
    memcpy(image->interpreter, path, segment->p_filesz);
    return NULL;
}

static const char *validate_dynamic(const void *bytes, size_t size,
                                      const Elf64_Phdr *segment, struct capcomp_elf_image *image)
{
    if (image->dynamic.p_type || !segment->p_filesz || segment->p_filesz % sizeof(Elf64_Dyn)
        || segment->p_filesz > segment->p_memsz || !in_file(segment->p_offset, segment->p_filesz, size))
        return "Invalid or duplicate dynamic header";
    int terminated = 0;
    for (uint64_t offset = 0; offset < segment->p_filesz; offset += sizeof(Elf64_Dyn)) {
        Elf64_Dyn entry;
        memcpy(&entry, (const char *)bytes + segment->p_offset + offset, sizeof(entry));
        if (entry.d_tag == DT_NULL) {
            terminated = 1;
            break;
        }
    }
    if (!terminated)
        return "Unterminated dynamic table";
    image->dynamic = *segment;
    return NULL;
}

const char *capcomp_elf_validate_static_pie(const void *bytes,
                                         const struct capcomp_elf_image *image)
{
    /* 範囲検査済みのimageだけを渡す。PIEフラグはtoolchainごとに異なるため必須にしない。 */
    if (image->header.e_type != ET_DYN || image->interpreter[0] || !image->dynamic.p_type)
        return "Expected an ET_DYN static PIE with a dynamic table and no interpreter";
    for (uint64_t offset = 0; offset < image->dynamic.p_filesz; offset += sizeof(Elf64_Dyn)) {
        Elf64_Dyn entry;
        memcpy(&entry, (const char *)bytes + image->dynamic.p_offset + offset, sizeof(entry));
        if (entry.d_tag == DT_NULL)
            return NULL;
        if (entry.d_tag == DT_NEEDED)
            return "An ELF without an interpreter cannot require shared libraries";
        if (entry.d_tag == DT_TEXTREL || (entry.d_tag == DT_FLAGS && (entry.d_un.d_val & DF_TEXTREL)))
            return "Static PIE text relocations are not supported";
    }
    return "Unterminated static PIE dynamic table";
}

const char *capcomp_elf_validate(const void *bytes, size_t size,
                              struct capcomp_elf_image *image)
{
    memset(image, 0, sizeof(*image));
    image->alignment = Elf_page_size;
    if (size < sizeof(Elf64_Ehdr))
        return "Truncated ELF header";
    memcpy(&image->header, bytes, sizeof(image->header));
    const Elf64_Ehdr *h = &image->header;
    if (memcmp(h->e_ident, ELFMAG, SELFMAG)
        || h->e_ident[EI_CLASS] != ELFCLASS64
        || h->e_ident[EI_DATA] != ELFDATA2LSB
        || h->e_ident[EI_VERSION] != EV_CURRENT
        || h->e_machine != EM_X86_64 || h->e_version != EV_CURRENT
        || h->e_ehsize != sizeof(*h))
        return "Expected a little-endian x86-64 ELF";
    if (h->e_type != ET_EXEC && h->e_type != ET_DYN)
        return "Expected an ET_EXEC or ET_DYN image";
    if (!h->e_phnum || h->e_phnum > Max_program_headers
        || h->e_phentsize != sizeof(Elf64_Phdr)
        || !in_file(h->e_phoff, (uint64_t)h->e_phnum * h->e_phentsize, size))
        return "Invalid program header range or count";

    int entry_found = 0;
    int tls_found = 0;
    Elf64_Phdr tls = {0};
    for (unsigned i = 0; i < h->e_phnum; ++i) {
        Elf64_Phdr p;
        memcpy(&p, (const char *)bytes + h->e_phoff + i * sizeof(p), sizeof(p));
        if (p.p_type == PT_INTERP) {
            const char *error = validate_interpreter(bytes, size, &p, image);
            if (error)
                return error;
        }
        if (p.p_type == PT_DYNAMIC) {
            const char *error = validate_dynamic(bytes, size, &p, image);
            if (error)
                return error;
        }
        if (p.p_type == PT_TLS) {
            if (tls_found++ || p.p_filesz > p.p_memsz || !in_file(p.p_offset, p.p_filesz, size)
                || p.p_memsz > Max_segment_size || p.p_vaddr >= User_address_end
                || p.p_memsz > User_address_end - p.p_vaddr
                || p.p_align > 1024 * 1024 || (p.p_align > 1 && (p.p_align & (p.p_align - 1))))
                return "Invalid static TLS template";
            tls = p;
        }
        if (p.p_type == PT_GNU_STACK && (p.p_flags & PF_X))
            return "Executable stacks are not supported";
        if (p.p_type != PT_LOAD || !p.p_memsz)
            continue;
        if (image->count == CAPCOMP_MAX_SEGMENTS)
            return "Too many loadable segments for the prototype";
        if (p.p_filesz > p.p_memsz || !in_file(p.p_offset, p.p_filesz, size)
            || (h->e_type == ET_EXEC && p.p_vaddr < Elf_page_size) || p.p_memsz > Max_segment_size
            || p.p_vaddr >= User_address_end
            || p.p_memsz > User_address_end - p.p_vaddr)
            return "Invalid loadable segment address or file range";
        if ((p.p_flags & (PF_W | PF_X)) == (PF_W | PF_X)
            || !(p.p_flags & PF_R))
            return "Writable executable or unreadable segments are not supported";
        if (p.p_align > 1 && ((p.p_align & (p.p_align - 1))
            || (p.p_vaddr % p.p_align != p.p_offset % p.p_align)))
            return "Invalid loadable segment alignment";
        uint64_t begin = p.p_vaddr & ~4095ULL;
        uint64_t end = (p.p_vaddr + p.p_memsz + 4095) & ~4095ULL;
        if (!image->count || begin < image->first_page)
            image->first_page = begin;
        if (end > image->last_page)
            image->last_page = end;
        if (p.p_align > image->alignment)
            image->alignment = p.p_align;
        for (size_t j = 0; j < image->count; ++j) {
            const Elf64_Phdr *q = &image->segments[j];
            uint64_t qbegin = q->p_vaddr & ~4095ULL;
            uint64_t qend = (q->p_vaddr + q->p_memsz + 4095) & ~4095ULL;
            if (begin < qend && qbegin < end)
                return "Page-overlapping loadable segments are not supported";
        }
        if ((p.p_flags & PF_X) && h->e_entry >= p.p_vaddr
            && h->e_entry - p.p_vaddr < p.p_filesz)
            entry_found = 1;
        uint64_t phsize = (uint64_t)h->e_phnum * h->e_phentsize;
        if (h->e_phoff >= p.p_offset && h->e_phoff - p.p_offset <= p.p_filesz
            && phsize <= p.p_filesz - (h->e_phoff - p.p_offset))
            image->phdr_address = p.p_vaddr + h->e_phoff - p.p_offset;
        image->segments[image->count++] = p;
    }
    if (!entry_found)
        return "Entry point is not in the file-backed part of an executable segment";
    if (image->dynamic.p_type && !file_backed_header(image, &image->dynamic))
        return "Dynamic table is not included in a loadable segment";
    if (image->interpreter[0] && !image->dynamic.p_type)
        return "Interpreter requires a dynamic table";
    /* AT_PHDR経由でmusl自身がコピーする。未写像の初期値を参照させてはいけない。 */
    if (tls_found && tls.p_filesz && !file_backed_header(image, &tls))
        return "Static TLS template is not included in a loadable segment";
    return NULL;
}

/* 共有ライブラリの最初の PT_LOAD が RX の場合、再配置表や .rodata も
 * 同じ mmap に含まれる。後続のファイル領域にあるセクション表を参照する。
 * 呼び出し元は不変のファイルでのみ使う。情報が不完全なら全域を走査する。 */
size_t capcomp_elf_code_start(const void *bytes, size_t size, size_t mapped)
{
    const unsigned char *data = bytes;
    Elf64_Ehdr h;
    if (size < sizeof h || mapped < sizeof h || memcmp(data, ELFMAG, SELFMAG))
        return 0;
    memcpy(&h, data, sizeof h);
    if (h.e_ident[EI_CLASS] != ELFCLASS64 || h.e_ident[EI_DATA] != ELFDATA2LSB
        || h.e_machine != EM_X86_64 || h.e_type != ET_DYN
        || h.e_phentsize != sizeof(Elf64_Phdr) || h.e_phnum > Max_program_headers
        || !in_file(h.e_phoff, h.e_phnum * sizeof(Elf64_Phdr), size)
        || h.e_shentsize != sizeof(Elf64_Shdr) || !h.e_shnum
        || !in_file(h.e_shoff, h.e_shnum * sizeof(Elf64_Shdr), size))
        return 0;
    Elf64_Phdr load;
    for (unsigned i = 0; i < h.e_phnum; ++i) {
        memcpy(&load, data + h.e_phoff + i * sizeof load, sizeof load);
        if (load.p_type != PT_LOAD) continue;
        if (load.p_offset || load.p_flags != (PF_R | PF_X) || !load.p_filesz
            || load.p_filesz > size || load.p_filesz > mapped
            || mapped - load.p_filesz >= Elf_page_size)
            return 0;
        size_t start = mapped;
        for (unsigned j = 0; j < h.e_shnum; ++j) {
            Elf64_Shdr s;
            memcpy(&s, data + h.e_shoff + j * sizeof s, sizeof s);
            if (!(s.sh_flags & SHF_EXECINSTR) || !s.sh_size) continue;
            if (!(s.sh_flags & SHF_ALLOC) || s.sh_type != SHT_PROGBITS
                || s.sh_addr - load.p_vaddr != s.sh_offset
                || !in_file(s.sh_offset, s.sh_size, load.p_filesz))
                return 0;
            if (s.sh_offset < start) start = s.sh_offset;
        }
        return start == mapped ? 0 : start;
    }
    return 0;
}

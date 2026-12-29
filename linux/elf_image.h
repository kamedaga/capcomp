#ifndef CAPCOMP_ELF_IMAGE_H
#define CAPCOMP_ELF_IMAGE_H

#include <elf.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    CAPCOMP_MAX_SEGMENTS = 16,
    CAPCOMP_MAX_INTERPRETER = 256,
};
struct capcomp_elf_image {
    Elf64_Ehdr header;
    Elf64_Phdr segments[CAPCOMP_MAX_SEGMENTS];
    size_t count;
    uint64_t phdr_address;
    uint64_t first_page;
    uint64_t last_page;
    uint64_t alignment;
    Elf64_Phdr dynamic;
    char interpreter[CAPCOMP_MAX_INTERPRETER];
};

/* 先頭の RX セグメントで命令より前に置かれたデータの長さ。判別できなければ 0。 */
size_t capcomp_elf_code_start(const void *bytes, size_t size, size_t mapped);

/* 検査をホストでも実行できるよう、L4Reへの依存とメモリへの配置を分離する。 */
const char *capcomp_elf_validate(const void *bytes, size_t size,
                             struct capcomp_elf_image *image);

/* capcomp_elf_validate成功後にだけ使う。外部interpreterなしで起動を試せる範囲へ絞る。 */
const char *capcomp_elf_validate_static_pie(const void *bytes,
                                       const struct capcomp_elf_image *image);

#ifdef __cplusplus
}
#endif
#endif

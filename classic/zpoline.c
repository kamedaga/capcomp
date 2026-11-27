#include <ansidecl.h>
#include <assert.h>
#include <bfd.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <stdint.h>
#include <unistd.h>
#include <dis-asm.h>

__attribute__((visibility("hidden")))
extern void asm_syscall_hook(void); 

static int put_char(char c) {
    long ret;
    __asm__ __volatile__(
        "syscall"
        : "=a" (ret)
        : "a" (1L), "D" (1L), "S" (&c), "d" (1L)
        : "rcx", "r11", "memory"
    );
    return (ret == 1) ? 1 : -1;
}

static int put_str(const char *s) {
    int count = 0;
    if (!s) s = "(null)";
    while (*s) {
        if (put_char(*s++) < 0) return -1;
        count++;
    }
    return count;
}

static int put_int(int n) {
    char buf[12]; // 32-bit int: "-2147483648\0"
    unsigned int u;
    int i = 0;
    int count = 0;

    if (n < 0) {
        if (put_char('-') < 0) return -1;
        count++;
        u = (unsigned int)(-(n + 1)) + 1U;
    } else {
        u = (unsigned int)n;
    }

    if (u == 0) {
        buf[i++] = '0';
    } else {
        while (u > 0) {
            buf[i++] = (char)('0' + (u % 10U));
            u /= 10U;
        }
    }

    while (i > 0) {
        if (put_char(buf[--i]) < 0) return -1;
        count++;
    }
    return count;
}

static int put_hex(uintptr_t n, int prefix) {
    char buf[17]; // 64-bit: 最大16桁
    int i = 0;
    int count = 0;

    if (prefix) {
        if (put_str("0x") < 0) return -1;
        count += 2;
    }

    if (n == 0) {
        buf[i++] = '0';
    } else {
        while (n > 0) {
            unsigned int d = n & 0xf;
            buf[i++] = (char)(d < 10 ? '0' + d : 'a' + (d - 10));
            n >>= 4;
        }
    }

    while (i > 0) {
        if (put_char(buf[--i]) < 0) return -1;
        count++;
    }
    return count;
}


int print(const char *fmt, ...) {
    va_list args;
    int total = 0;

    if (!fmt) return -1;
    va_start(args, fmt);

    while (*fmt) {
        if (*fmt == '%') {
            fmt++;
            if (*fmt == '\0') break;

            int ret = 0;
            if (*fmt == 'c') {
                char c = (char)va_arg(args, int);
                ret = put_char(c);
            } else if (*fmt == 's') {
                const char *s = va_arg(args, const char *);
                ret = put_str(s);
            } else if (*fmt == 'd') {
                int d = va_arg(args, int);
                ret = put_int(d);
            } else if (*fmt == 'p') {
                uintptr_t p = (uintptr_t)va_arg(args, void *);
                ret = put_hex(p, 1);
            } else if (*fmt == 'x') {
                unsigned int x = va_arg(args, unsigned int);
                ret = put_hex(x, 0);
            } else if (*fmt == '%') {
                ret = put_char('%');
            } else {
                ret = put_char(*fmt);
            }

            if (ret < 0) {
                va_end(args);
                return -1;
            }
            total += ret;
        } else {
            if (put_char(*fmt) < 0) {
                va_end(args);
                return -1;
            }
            total++;
        }
        fmt++;
    }

    va_end(args);
    return total;
}


long c_syscall_hook(long a1, long a2, long a3, long a4, long a5, long a6, long sysno, void *retaddr) {
  long ret;

  // print("sysno:%d retaddr:%p\n", (int)sysno, retaddr);

  register long r10 __asm__("r10") = a4;
  register long r8  __asm__("r8")  = a5;
  register long r9  __asm__("r9")  = a6;

  __asm__ __volatile__(
    "syscall"
    : "=a" (ret)
    : "a" (sysno), "D" (a1), "S" (a2), "d" (a3), "r" (r10), "r" (r8), "r" (r9)
    : "rcx", "r11", "memory"
  );

  return ret;
}

struct disassembly_state {
    char *code;
    size_t off;
};

static int do_rewrite(void *data, enum disassembler_style style ATTRIBUTE_UNUSED, const char *fmt, ...) {
    struct disassembly_state *s = (struct disassembly_state *)data;
    char buf[4096];
    va_list arg;
    va_start(arg, fmt);
    vsprintf(buf, fmt, arg);

    if(!strncmp(buf, "syscall", 7) || !strncmp(buf, "sysenter", 8)) {
        uint8_t *ptr = (uint8_t *)(((uintptr_t) s->code) + s->off);
        ptr[0] = 0xff;
        ptr[1] = 0xd0;
    }

    va_end(arg);
    return 0;
}

static int ignore_fprintf(void *stream, const char *fmt, ...) { (void)stream; (void)fmt; return 0; }

static void disassemble_and_rewrite(char *code, size_t code_size, int mem_prot) {
    //PROT_WRITEを追加して書き換える
    if (mprotect(code, code_size, PROT_WRITE | PROT_READ | PROT_EXEC) != 0) {
        print("mprotect failed: %p\n", code);  
        return;                                 // この領域は諦めて次へ
    }

    //dis-asm(binutils 2.42)
    struct disassemble_info info = {0};

    struct disassembly_state s = {0};
    //printfだとおかしくなるからignore_fprintf
    init_disassemble_info(&info, &s, ignore_fprintf, do_rewrite);
    info.arch = bfd_arch_i386;
    info.mach = bfd_mach_x86_64;
    info.buffer = (bfd_byte *)code;
    // info.buffer_vma = (bfd_vma)code;
    info.buffer_length = code_size;
    disassemble_init_for_target(&info);
    disassembler_ftype disasm = disassembler(bfd_arch_i386, false, bfd_mach_x86_64, NULL);

    s.code = code;
    while(s.off < code_size) 
      s.off += disasm(s.off, &info);

    mprotect(code, code_size, mem_prot);
}

static void rewrite_code(void) {
  FILE *fp;
  fp = fopen("/proc/self/maps", "r");

  char buf[4096];
  while(fgets(buf, sizeof(buf), fp) != NULL) {
    if((strstr(buf, "[stack]\n") == NULL) && (strstr(buf, "[vsyscall]\n") == NULL)) {
      int i = 0;
      char addr[65] = {0};
      char *c = strtok(buf, " ");
      while (c != NULL) {
        switch (i) {
        case 0:
          strncpy(addr, c, sizeof(addr) - 1);
          break;
        case 1: {
          int mem_prot = 0;
          {
            size_t j;
            for(j = 0;j < strlen(c); j++) {
              if(c[j] == 'r')
                mem_prot |= PROT_READ;
              if(c[j] == 'w')
                mem_prot |= PROT_WRITE;
              if(c[j] == 'x')
                mem_prot |= PROT_EXEC;
            }
          }
          // 実行可能なら書き換える
          if(mem_prot & PROT_EXEC) {
            size_t k;
            for(k = 0; k < strlen(addr); k++) {
              if(addr[k] == '-') {
                addr[k] = '\0';
                break;
              }
            }
            {
              uint64_t from, to;
              from = strtoull(&addr[0], NULL, 16);
              if(from == 0) {
                // トランポリン領域なのでスキップ
                break;
              }
              to = strtoull(&addr[k + 1], NULL, 16);

              if (from <= (uint64_t)(uintptr_t)asm_syscall_hook &&
                    (uint64_t)(uintptr_t)asm_syscall_hook < to) {
                break;
              }
              disassemble_and_rewrite((char *) from, (size_t) to - from, mem_prot);
            }
          }
        }
        break;
        }
        if(i == 1)
            break;
        c = strtok(NULL, " ");
        i++;
      }
    }
  }
  fclose(fp);
}

__attribute__((constructor))
static void zpoline_init(void) {
  void *zero = (void *) 0x0;
  size_t len = 1024;
  //0番地mmap
  void *ptr = mmap(zero, len, 
                   PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if(ptr == MAP_FAILED) {
    printf("Please set mmap_min_addr to 0.\n");
    return;
  }

  for(size_t i = 0; i < 512; i++) {
    ((uint8_t *)ptr)[i] = 0x90;
  }
  //sub $0x80, %rsp
  uint8_t codes[] = {
    0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00,   //sub $0x80, %rsp
    0x49, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs r11, <addr>
    0x41, 0xFF, 0xE3 //jmp r11
  };
  uint64_t addr = (uint64_t)(uintptr_t)&asm_syscall_hook;

  memcpy(&codes[9], &addr, sizeof(addr));

  memcpy((uint8_t *)ptr + 512, codes, sizeof(codes));

  rewrite_code();
  /*

  //実行されるコード風
  const char msg[] = "Hello from zpoline!\n";
  long ret = 1; // write のシステムコール番号 (rax)


  __asm__ __volatile__(
    "call *%%rax"
    : "+a" (ret)
    : "D" (1), "S" (msg), "d" (sizeof(msg) - 1)
    : "rcx", "r11", "memory"
  );
  (void)!write(1, msg, sizeof(msg) - 1);
  int pid = getpid();
  */
  printf("zpoline!!\n");
}
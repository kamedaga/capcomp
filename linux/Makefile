PKGDIR ?= .
L4DIR ?= $(error L4DIRに公式L4Reソースの絶対パスを指定してください)
CAPCOMP_DIR ?= $(abspath $(PKGDIR)/..)
ZYDIS_DIR ?= $(CAPCOMP_DIR)/build/zydis

TARGET = libcapcomp-linux.p.a
SYSTEMS = amd64-l4f
SRC_CC = extension.cc device.cc fd_table.cc main.cc ibtpoline.cc state.cc memory.cc \
         mappings.cc local_pages.cc loader.cc resources.cc capabilities.cc bootstrap.cc \
         task.cc syscalls/dispatch.cc syscalls/netlink.cc syscalls/drm.cc \
         syscalls/kms.cc syscalls/identity.cc syscalls/seccomp.cc syscalls/control.cc \
         syscalls/files.cc syscalls/archive.cc syscalls/ram_files.cc syscalls/temporary.cc syscalls/proc.cc \
         syscalls/terminal.cc syscalls/mmap.cc syscalls/memfd.cc syscalls/tls.cc \
         syscalls/futex.cc syscalls/threads.cc syscalls/signals.cc syscalls/signal_route.cc syscalls/job_control.cc \
         syscalls/fork.cc syscalls/fork_memory.cc syscalls/fork_files.cc \
         syscalls/exec.cc syscalls/execution.cc syscalls/lifecycle.cc syscalls/process_index.cc syscalls/process_snapshot.cc syscalls/wait.cc syscalls/evdev.cc \
         syscalls/readiness.cc syscalls/epoll.cc syscalls/eventfd.cc syscalls/timerfd.cc \
         syscalls/pipe.cc syscalls/socket.cc syscalls/socket_namespace.cc syscalls/fd_transfer.cc
SRC_C = elf_image.c scan.c Decoder.c DecoderData.c SharedData.c Register.c
SRC_S = entry.S fault_entry.S
REQUIRES_LIBS = l4re-util libstdc++ libpthread zlib

# Linux用に構築したデコーダを流用せず、同じソースをL4Re向けにコンパイルする。
vpath %.c $(ZYDIS_DIR)/src
PRIVATE_INCDIR = $(ZYDIS_DIR)/include $(ZYDIS_DIR)/src \
                 $(ZYDIS_DIR)/dependencies/zycore/include
DEFINES += -DZYDIS_STATIC_BUILD -DZYAN_STATIC_BUILD -DZYDIS_MINIMAL_MODE \
           -DZYDIS_DISABLE_ENCODER -DZYDIS_DISABLE_FORMATTER
# 実行時に触れる拡張状態を限定し、Linux側のred zoneをランタイム自身は使わない。
CXXFLAGS += -ftls-model=initial-exec -std=c++17 -Wall -Wextra -Werror -mgeneral-regs-only \
            -mno-red-zone -fno-exceptions -fno-rtti -fno-stack-protector -fcf-protection=none
CFLAGS += -ffile-prefix-map=$(ZYDIS_DIR)=zydis -mno-red-zone -fno-stack-protector -fcf-protection=none
ifeq ($(CAPCOMP_VM_PROFILE),1)
CXXFLAGS += -DCAPCOMP_VM_PROFILE
endif
include $(L4DIR)/mk/lib.mk

PKGDIR ?= .
TARGET = capcomp-runtime
SYSTEMS = amd64-l4f
SRC_CC = main.cc cap_slots.cc
SRC_S = vfprintf.S
REQUIRES_LIBS = rtc l4re-util libstdc++ libpthread zlib
PRIVATE_INCDIR = $(CAPCOMP_DIR)/build $(CAPCOMP_DIR)/include
CXXFLAGS += -DL4SYS_USE_UTCB_WRAP -std=c++17 -Wall -Wextra -Werror -fno-exceptions -fno-rtti -mno-red-zone
# 単独ビルドとサブモジュールでデバッグ情報のパスを揃える。
CXXFLAGS += -fdebug-prefix-map=$(CAPCOMP_DIR)=. -fdebug-prefix-map=$(CURDIR)=.
LDFLAGS += -Ttext-segment=0x10000000 --wrap=vfprintf
include $(L4DIR)/mk/prog.mk

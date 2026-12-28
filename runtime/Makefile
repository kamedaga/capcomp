PKGDIR ?= .
TARGET = capcomp-runtime
SYSTEMS = amd64-l4f
SRC_CC = main.cc cap_slots.cc
REQUIRES_LIBS = l4re-util libstdc++ libpthread zlib
PRIVATE_INCDIR = $(CAPCOMP_DIR)/build $(CAPCOMP_DIR)/include
CXXFLAGS += -std=c++17 -Wall -Wextra -Werror -fno-exceptions -fno-rtti -mno-red-zone
LDFLAGS += -Ttext-segment=0x10000000
include $(L4DIR)/mk/prog.mk

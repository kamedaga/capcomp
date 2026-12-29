PKGDIR ?= .
TARGET = scheduler-proxy
SYSTEMS = amd64-l4f
SRC_CC = main.cc
REQUIRES_LIBS = l4re-util libstdc++
CXXFLAGS += -std=c++17 -Wall -Wextra -Werror -fno-exceptions -fno-rtti
include $(L4DIR)/mk/prog.mk

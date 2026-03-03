CC     := gcc
CLANG  := clang

CFLAGS := -Wall -Wextra -std=c11 -O2 -D_GNU_SOURCE \
          -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
          -Wformat -Wformat-security \
          $(shell pkg-config --cflags libbpf)

LDFLAGS := $(shell pkg-config --libs libbpf) -lelf -lz

# Detect the host machine architecture and map it to the BPF target arch
# define expected by bpf_helpers.h / bpf_tracing.h.
# Add new entries here as support for additional architectures is verified.
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
  BPF_ARCH := x86
else ifeq ($(UNAME_M),aarch64)
  BPF_ARCH := arm64
else ifeq ($(UNAME_M),armv7l)
  BPF_ARCH := arm
else ifeq ($(UNAME_M),riscv64)
  BPF_ARCH := riscv
else
  $(warning Unsupported architecture '$(UNAME_M)'; defaulting BPF arch to x86)
  BPF_ARCH := x86
endif

BPF_CFLAGS := -O2 -target bpf -g -D__TARGET_ARCH_$(BPF_ARCH)

BUILD   := build
TARGET  := $(BUILD)/bpf_write_monitor
BPF_OBJ := $(BUILD)/kern.o

.PHONY: all clean

all: $(BUILD) $(TARGET) $(BPF_OBJ)

$(BUILD):
	mkdir -p $(BUILD)

$(TARGET): src/main.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

$(BPF_OBJ): src/kern.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD)

CLANG ?= clang
BPFTOOL ?= bpftool
MULTIARCH := $(shell $(CC) -print-multiarch)
BUILD := build

.PHONY: all clean
.DELETE_ON_ERROR:
all: $(BUILD)/packet-capture

$(BUILD):
	mkdir -p $@

$(BUILD)/capture.o: src/bpf/capture.c include/packet.h | $(BUILD)
	$(CLANG) $(CPPFLAGS) -g -O2 -Wall -target bpf -Iinclude -I/usr/include/$(MULTIARCH) -c $< -o $@

$(BUILD)/capture.skel.h: $(BUILD)/capture.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD)/packet-capture: src/userspace/main.c $(BUILD)/capture.skel.h include/packet.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -Iinclude -I$(BUILD) $< $(LDFLAGS) -lbpf -o $@

clean:
	rm -rf $(BUILD)

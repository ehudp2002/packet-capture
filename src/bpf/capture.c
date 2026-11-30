#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "packet.h"

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
} events SEC(".maps");

SEC("xdp")
int capture_packet(struct xdp_md *ctx) {
    void *data = NULL;
    void *data_end = NULL;
    __s64 frame_len = 0;
    packet_event_t event = {};

    // Calculating packet length
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    frame_len = data_end - data;
    if (frame_len <= 0)
        return XDP_PASS;

    // Recording the lengths seen at the XDP hook
    event.frame_len = frame_len;
    event.captured_len = frame_len;

    // Appending the frame bytes after the event header
    __u64 flags = BPF_F_CURRENT_CPU | ((__u64)event.captured_len << 32);
    bpf_perf_event_output(ctx, &events, flags, &event, sizeof(event));
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

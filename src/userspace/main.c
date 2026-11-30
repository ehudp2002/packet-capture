#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <sys/time.h>
#include <stdio.h>
#include <string.h>
#include "packet.h"
#include "capture.skel.h"

static volatile sig_atomic_t running = 1;

static void stop_capture(int sig) {
    (void)sig;
    running = 0;
}

static int write_pcap_header(FILE *file) {
    struct {
        uint32_t magic;
        uint16_t major, minor;
        uint32_t timezone, accuracy, snaplen, link_type;
    } header = { 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1 };

    return fwrite(&header, sizeof(header), 1, file) == 1;
}

static int write_pcap_packet(FILE *file, const packet_event_t *event) {
    struct timeval now;

    // Timestamping the frame when userspace receives it
    if (gettimeofday(&now, NULL))
        return 0;

    uint32_t header[] = { now.tv_sec, now.tv_usec, event->captured_len, event->frame_len };
    return fwrite(header, sizeof(header), 1, file) == 1 &&
           fwrite(event->bytes, 1, event->captured_len, file) == event->captured_len;
}

static void print_packet(void *ctx, int cpu, void *data, __u32 size) {
    const packet_event_t *event = data;
    FILE *file = ctx;
    (void)cpu;

    // Checking the header before reading the frame
    if (size < sizeof(*event) || event->captured_len != size - sizeof(*event) ||
        event->captured_len != event->frame_len)
        return;

    // Saving the complete frame when recording is enabled
    if (file && !write_pcap_packet(file, event)) {
        perror("write capture");
        running = 0;
        return;
    }

    // Decoding the captured Ethernet frame

    const unsigned char *p = event->bytes;
    unsigned int len = event->captured_len;
    printf("rx len=%u captured=%u", event->frame_len, len);
    if (len >= 14) {
        unsigned int type = ((unsigned int)p[12] << 8) | p[13];
        printf(" eth=0x%04x", type);
        if (type == 0x0800 && len >= 34 && (p[14] >> 4) == 4) {
            unsigned int ihl = (p[14] & 15) * 4;
            if (ihl >= 20 && len - 14 >= ihl) {
                char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, p + 26, src, sizeof(src));
                inet_ntop(AF_INET, p + 30, dst, sizeof(dst));
                printf(" IPv4 %s -> %s proto=%u", src, dst, p[23]);
            }
        }
    }
    putchar('\n');
}

static void report_lost(void *ctx, int cpu, __u64 count) {
    (void)ctx;
    fprintf(stderr, "CPU %d lost %llu capture events\n", cpu, (unsigned long long)count);
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "Usage: %s INTERFACE [OUTPUT.pcap]\n", argv[0]);
        return 1;
    }
    unsigned int index = if_nametoindex(argv[1]);
    if (!index) {
        perror("if_nametoindex");
        return 1;
    }

    struct sigaction sa = { .sa_handler = stop_capture };
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL)) {
        perror("sigaction");
        return 1;
    }

    struct capture *skel = capture__open_and_load();
    if (!skel) {
        perror("capture__open_and_load");
        return 1;
    }
    FILE *file = NULL;
    if (argc == 3) {
        file = fopen(argv[2], "wbx");
        if (!file || !write_pcap_header(file)) {
            perror("create capture");
            if (file)
                fclose(file);
            capture__destroy(skel);
            return 1;
        }
    }

    // Creating one capture buffer per CPU
    struct perf_buffer *pb = perf_buffer__new(bpf_map__fd(skel->maps.events), 64,
                                             print_packet, report_lost, file, NULL);
    int status = 1;
    if (!pb) {
        perror("perf_buffer__new");
        goto out;
    }

    skel->links.capture_packet = bpf_program__attach_xdp(skel->progs.capture_packet, index);
    if (!skel->links.capture_packet) {
        perror("bpf_program__attach_xdp");
        goto out;
    }

    fprintf(stderr, "Listening on %s (ingress). Ctrl+C to stop.\n", argv[1]);
    while (running) {
        int ret = perf_buffer__poll(pb, 100);
        if (ret < 0 && ret != -EINTR) {
            fprintf(stderr, "perf_buffer__poll: %s\n", strerror(-ret));
            goto out;
        }
    }
    status = file && ferror(file);
out:
    if (file && fclose(file)) {
        perror("close capture");
        status = 1;
    }
    perf_buffer__free(pb);
    capture__destroy(skel);
    return status;
}

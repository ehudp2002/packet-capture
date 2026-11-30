#ifndef PACKET_H
#define PACKET_H

#include <linux/types.h>

typedef struct {
    __u32 frame_len;
    __u32 captured_len;
    __u8 bytes[];
} packet_event_t;

#endif

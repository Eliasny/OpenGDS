/* OpenGDS test: takes connections on 127.0.0.1, prints the buffers,
 * MaxMessageSize and MaxChunkCount of each Hello (OPC 10000-6 §7.1.2.3) and
 * closes. "ready" once it listens.
 * Usage: hello_sink PORT
 * SPDX-License-Identifier: MPL-2.0 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/banned.h"

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int main(int argc, char **argv) {
    unsigned long port = argc == 2 ? strtoul(argv[1], NULL, 10) : 0;
    if(port == 0 || port > 65535) {
        fprintf(stderr, "usage: hello_sink PORT\n");
        return 2;
    }
    int l = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(l < 0 || setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
       bind(l, (const struct sockaddr *)&a, sizeof(a)) != 0 || listen(l, 4) != 0) {
        perror("hello_sink");
        return 1;
    }
    printf("ready\n");
    (void)fflush(stdout);
    for(;;) {
        int c = accept(l, NULL, NULL);
        if(c < 0) {
            perror("hello_sink: accept");
            return 1;
        }
        uint8_t h[28]; /* header, ProtocolVersion and the four numbers */
        size_t n = 0;
        while(n < sizeof(h)) {
            ssize_t r = recv(c, h + n, sizeof(h) - n, 0);
            if(r <= 0)
                break;
            n += (size_t)r;
        }
        if(n == sizeof(h) && memcmp(h, "HELF", 4) == 0) {
            printf("%u %u %u %u\n", le32(h + 12), le32(h + 16), le32(h + 20), le32(h + 24));
            (void)fflush(stdout);
        }
        (void)close(c);
    }
}

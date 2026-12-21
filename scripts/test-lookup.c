#include "../src/lookup.h"
#include "../src/tcp_level.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int slow_ok(const char *host, uint16_t port, op_addr *out) {
    (void)host;
    op_sleep_ms(50);
    memset(out, 0, sizeof(*out));
    out->u.in.sin_family = AF_INET;
    out->u.in.sin_addr.s_addr = htonl(0x7f000001);
    out->len = sizeof(out->u.in);
    op_addr_set_port(out, port);
    return 0;
}
static int slower_fail(const char *host, uint16_t port, op_addr *out) {
    (void)host;
    (void)port;
    (void)out;
    op_sleep_ms(200);
    return -1;
}

static int wait_answer(fp_lookup *lookup, op_addr *out) {
    for (int i = 0; i < 400; ++i) {
        int answer = fp_lookup_poll(lookup, out);
        if (answer)
            return answer;
        op_sleep_ms(5);
    }
    return 0;
}

int main(void) {
    op_addr address;
    fp_lookup *lookup = fp_lookup_start("example.invalid", 4242, slow_ok);
    assert(lookup);
    assert(fp_lookup_poll(lookup, &address) == 0);
    assert(wait_answer(lookup, &address) == 1);
    assert(op_addr_port(&address) == 4242);
    fp_lookup_release(lookup);

    lookup = fp_lookup_start("example.invalid", 1, slower_fail);
    assert(lookup);
    assert(wait_answer(lookup, &address) == -1);
    fp_lookup_release(lookup);

    /* Released while the thread still runs: the thread frees it. */
    lookup = fp_lookup_start("example.invalid", 1, slower_fail);
    assert(lookup);
    fp_lookup_release(lookup);

    /* The TCP level probe resolves off the loop, then dials. Nothing listens
     * on the discard port here, so it ends without a verdict. */
    fp_tcp_level level;
    assert(fp_tcp_level_configure(&level, "localhost:9") == 1);
    level.listener = level.dialer = -1;
    fp_tcp_level_start(&level);
    assert(level.phase == 1 && level.lookup && level.dialer < 0);
    for (int i = 0; i < 2000 && level.phase != 4; ++i) {
        fp_tcp_level_step(&level, op_monotonic_ns());
        op_sleep_ms(5);
    }
    assert(level.phase == 4);
    assert(!level.lookup);
    assert(level.resolved_at && level.server.len);
    fp_tcp_level_close(&level);

    op_sleep_ms(300);
    puts("lookup ok");
    return 0;
}

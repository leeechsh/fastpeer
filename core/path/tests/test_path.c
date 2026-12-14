#include "fp_path.h"

#include <stdio.h>
#include <stdlib.h>

/* Keep checks active in Release builds. All times are synthetic nanoseconds. */
#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

static const fp_path_ref site = {10, 1, FP_PATH_SITE};
static const fp_path_ref relay = {10, 1, FP_PATH_PEER_RELAY};
static const fp_path_ref direct = {10, 1, FP_PATH_DIRECT};

static void expect(const fp_path *paths, uint64_t now, fp_path_ref ref) {
    fp_path_ref chosen = fp_path_select(paths, now);
    CHECK(chosen.kind == ref.kind);
    CHECK(chosen.generation == ref.generation);
    CHECK(chosen.scope == ref.scope);
}

static void upgrade_and_recover(void) {
    fp_path paths;
    fp_path_init(&paths, site.scope);
    CHECK(fp_path_begin(&paths, site));
    CHECK(fp_path_begin(&paths, relay));
    CHECK(fp_path_begin(&paths, direct));
    expect(&paths, 0, (fp_path_ref){0});

    CHECK(fp_path_confirm(&paths, site, site, 1, 100));
    expect(&paths, 1, site);
    CHECK(!fp_path_confirm(&paths, relay, site, 2, 100));
    expect(&paths, 2, site);
    CHECK(fp_path_confirm(&paths, relay, relay, 3, 100));
    expect(&paths, 3, relay);
    CHECK(!fp_path_confirm(&paths, direct, relay, 4, 100));
    expect(&paths, 4, relay);
    CHECK(fp_path_confirm(&paths, direct, direct, 5, 100));
    expect(&paths, 5, direct);
    fp_path_forget(&paths, direct);
    expect(&paths, 6, relay);
    fp_path_forget(&paths, relay);
    expect(&paths, 7, site);
    expect(&paths, 100, (fp_path_ref){0});
}

static void every_arrival_order(void) {
    const fp_path_ref refs[] = {site, relay, direct};
    const unsigned orders[][3] = {
        {0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0},
    };
    for (size_t i = 0; i < sizeof(orders) / sizeof(orders[0]); ++i) {
        fp_path paths;
        fp_path_init(&paths, site.scope);
        unsigned best = 0;
        for (unsigned j = 0; j < 3; ++j) {
            unsigned k = orders[i][j];
            CHECK(fp_path_begin(&paths, refs[k]));
            CHECK(fp_path_confirm(&paths, refs[k], refs[k], 10, 20));
            if (k > best)
                best = k;
            expect(&paths, 10, refs[best]);
        }
        /* Relay has already been retired when the direct path fails. */
        fp_path_forget(&paths, relay);
        expect(&paths, 11, direct);
        fp_path_forget(&paths, direct);
        expect(&paths, 12, site);
    }
}

static void generations_and_expiry(void) {
    fp_path paths;
    fp_path_init(&paths, site.scope);
    CHECK(fp_path_begin(&paths, site));
    CHECK(fp_path_confirm(&paths, site, site, 0, 90));
    CHECK(fp_path_begin(&paths, direct));
    fp_path_ref d2 = {direct.scope, 2, FP_PATH_DIRECT};
    CHECK(fp_path_begin(&paths, d2));
    CHECK(!fp_path_confirm(&paths, direct, direct, 10, 80));
    CHECK(!fp_path_confirm(&paths, d2, direct, 10, 80));
    expect(&paths, 10, site);
    CHECK(fp_path_confirm(&paths, d2, d2, 11, 30));
    CHECK(!fp_path_confirm(&paths, d2, d2, 12, 80));
    fp_path_forget(&paths, direct);
    fp_path_ref d3 = {direct.scope, 3, FP_PATH_DIRECT};
    CHECK(fp_path_begin(&paths, d3));
    expect(&paths, 15, d2);
    CHECK(!fp_path_confirm(&paths, d3, d3, 16, 16));
    expect(&paths, 29, d2);
    expect(&paths, 30, site);
    CHECK(!fp_path_begin(&paths, d2));
    CHECK(fp_path_begin(&paths, relay));
    fp_path_forget(&paths, relay);
    fp_path_forget(&paths, relay);
    CHECK(!fp_path_begin(&paths, relay));
    CHECK(!fp_path_confirm(&paths, relay, relay, 31, 70));
    expect(&paths, 31, site);
}

static void separate_peers_and_revocation(void) {
    fp_path b, c;
    fp_path_ref other = {20, 1, FP_PATH_SITE};
    fp_path_init(&b, site.scope);
    fp_path_init(&c, other.scope);
    CHECK(!fp_path_begin(&b, (fp_path_ref){site.scope, 0, FP_PATH_SITE}));
    CHECK(!fp_path_begin(&b, (fp_path_ref){site.scope, 1, FP_PATH_COUNT}));
    CHECK(!fp_path_begin(&b, other));
    CHECK(fp_path_begin(&b, site));
    CHECK(fp_path_begin(&c, other));
    CHECK(!fp_path_confirm(&b, site, other, 1, 50));
    CHECK(fp_path_confirm(&b, site, site, 2, 50));
    CHECK(fp_path_confirm(&c, other, other, 2, 50));
    CHECK(fp_path_begin(&b, direct));
    fp_path_revoke(&b);
    CHECK(!fp_path_confirm(&b, direct, direct, 3, 50));
    CHECK(!fp_path_begin(&b, site));
    expect(&b, 4, (fp_path_ref){0});
    fp_path_init(&b, 30);
    CHECK(!fp_path_begin(&b, direct));
    fp_path_forget(&c, site);
    expect(&c, 4, other);
}

int main(void) {
    upgrade_and_recover();
    every_arrival_order();
    generations_and_expiry();
    separate_peers_and_revocation();
    return EXIT_SUCCESS;
}

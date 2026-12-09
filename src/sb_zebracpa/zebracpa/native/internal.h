#ifndef ZEBRACPA_INTERNAL_H
#define ZEBRACPA_INTERNAL_H
#include "zebra.h"
#include "fips202.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef struct {
    int test, failed;
    keccak_state state;
    uint8_t bytes[4096];
    size_t pos;
} zrng;
struct zctx {
    int N, optimized;
    double tau_a, tau_rs, sa, sy;
    int la, ly;
    zmod q, qh;
    zrng rng;
    uint8_t seed[32];
    zpoly M[Z_N*Z_M], Mt[Z_N*Z_M];
    zpoly A[Z_NH*(Z_MH+2*Z_MAX_RING)];
    zpoly At[Z_NH*(Z_MH+2*Z_MAX_RING)];
    zpoly s[Z_NH], e[Z_MH+Z_MAX_RING];
    unsigned forced_rejections;
    uint64_t test_verify_calls; /* Counts only in explicit test RNG contexts. */
};
static inline uint32_t z_norm(int64_t x, uint32_t q) {
    int64_t r=x%(int64_t)q;
    return (uint32_t)(r<0?r+q:r);
}
static inline double z_now(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (double)t.tv_sec*1000.0+(double)t.tv_nsec/1e6;
}
int z_rng_init(zrng *, const uint8_t *);
int z_rng_bytes(zrng *, uint8_t *, size_t);
uint32_t z_uniform(zrng *, uint32_t);
double z_unit(zrng *);
int z_gaussian(zrng *, double, int);
void z_small(zrng *, zpoly *);
int z_accept(zrng *, const int32_t *, const int32_t *, size_t, double);
void z_expand(zpoly *, int, int, const uint8_t *, const char *, uint32_t);
void z_matvec(zpoly *, const zpoly *, const zpoly *, int, int, const zpoly *, const zmod *, int);
void z_challenge(zpoly *, const uint8_t *, size_t, const zsig *);
void z_commit(zpoly *, zctx *, const zpoly *, const zpoly *, const zpoly *);
void z_clean(void *, size_t);
#endif

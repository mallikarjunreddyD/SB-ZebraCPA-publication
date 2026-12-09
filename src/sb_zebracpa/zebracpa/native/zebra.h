#ifndef ZEBRACPA_H
#define ZEBRACPA_H
#include <stddef.h>
#include <stdint.h>
#define Z_D 256
#define Z_N 4
#define Z_M 8
#define Z_NH 5
#define Z_MH 10
#define Z_MAX_RING 20
#define Z_OMEGA 60
#define Z_Q 8380417U
#define Z_QH 2013265921U
typedef struct { int32_t c[Z_D]; } zpoly;
typedef struct {
    uint32_t q, psi, psi_inv, root, root_inv, inv_d;
    uint32_t twist[Z_D], untwist[Z_D];
} zmod;
typedef struct zctx zctx;
typedef struct {
    zpoly za[Z_MH], z[Z_M], f[Z_MAX_RING-1], x;
    zpoly E[Z_NH], F[Z_NH], H[Z_N];
} zsig;
/* zsig is internal, never hashed as a C struct. */
zctx *z_setup(int N, double tau_a, double tau_rs, int optimized,
              const uint8_t *test_seed, double *milliseconds);
int z_keygen_ring(zctx *,int32_t *,int32_t *,double *);
void z_free(zctx *);
int z_keygen(zctx *, int32_t *pk, int32_t *sk, double *);
typedef enum { Z_SIGN_VALIDATE = 0, Z_SIGN_BENCHMARK = 1 } z_sign_mode;
int z_sign_with_mode(zctx *, const uint8_t *, size_t, const int32_t *ring,
           int signer, const int32_t *sk, uint64_t max_attempts, z_sign_mode,
           zsig *, uint64_t *attempts, double *);
uint64_t z_test_verify_calls(const zctx *);
int z_sign(zctx *, const uint8_t *, size_t, const int32_t *ring,
           int signer, const int32_t *sk, uint64_t max_attempts,
           zsig *, uint64_t *attempts, double *);
int z_verify(zctx *, const uint8_t *, size_t, const int32_t *ring, const zsig *, double *);
int z_export(zctx *, int what, int32_t *, size_t);
int z_check_key(zctx *, const int32_t *, const int32_t *);
int z_check_trapdoor(zctx *);
int z_test_force_rejections(zctx *, unsigned);
int z_test_gaussian(zctx *, double sigma, int bound, int32_t *, size_t);
int z_test_accept(zctx *, const int32_t *, const int32_t *, size_t, double);
int z_mod_init(zmod *, uint32_t);
int32_t z_center(int64_t, uint32_t);
void z_ntt(zpoly *, const zmod *, int inverse);
void z_mul(zpoly *, const zpoly *, const zpoly *, const zmod *, int optimized);
void z_add(zpoly *, const zpoly *, const zpoly *, uint32_t);
void z_sub(zpoly *, const zpoly *, const zpoly *, uint32_t);
int z_poly_api(int32_t *, const int32_t *, const int32_t *, uint32_t, int operation);
void z_shake_api(uint8_t *, size_t, const uint8_t *, size_t, int);
size_t z_sig_struct_size(void);
#endif

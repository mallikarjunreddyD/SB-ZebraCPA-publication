#include "internal.h"
int z_keygen(zctx *c,int32_t *pk,int32_t *sk,double *ms) {
    if(!c||!pk||!sk)return 0;
    double start=z_now();zpoly w[Z_M],p[Z_N];
    for(int i=0;i<Z_M;i++)z_small(&c->rng,&w[i]);
    z_matvec(p,c->M,c->Mt,Z_N,Z_M,w,&c->q,c->optimized);
    if(!c->rng.failed){memcpy(pk,p,sizeof(p));memcpy(sk,w,sizeof(w));}
    z_clean(w,sizeof(w));if(ms)*ms=z_now()-start;return !c->rng.failed;
}
int z_check_key(zctx *c,const int32_t *pk,const int32_t *sk) {
    if(!c||!pk||!sk)return 0;
    for(int i=0;i<Z_M*256;i++)if(sk[i]<-1||sk[i]>1)return 0;
    zpoly p[Z_N];z_matvec(p,c->M,c->Mt,Z_N,Z_M,(const zpoly*)sk,&c->q,c->optimized);
    return memcmp(p,pk,sizeof(p))==0;
}

/* Batch TGen measurement: includes N calls and their loop, no Python overhead. */
int z_keygen_ring(zctx *c,int32_t *pk,int32_t *sk,double *ms) {
    if(!c||!pk||!sk)return 0;
    double start=z_now();
    for(int i=0;i<c->N;i++)
        if(!z_keygen(c,pk+i*Z_N*Z_D,sk+i*Z_M*Z_D,NULL))return 0;
    if(ms)*ms=z_now()-start;
    return 1;
}

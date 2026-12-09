#include "internal.h"
#include <assert.h>
zctx *z_setup(int N,double ta,double tr,int optimized,const uint8_t *seed,double *ms) {
    double start=z_now();
    if(N<2||N>Z_MAX_RING||!isfinite(ta)||!isfinite(tr)||ta<2||ta>8||tr<2||tr>8||
       (optimized!=0&&optimized!=1))return NULL;
    zctx *c=calloc(1,sizeof(*c));if(!c)return NULL;
    c->N=N;c->tau_a=ta;c->tau_rs=tr;c->optimized=optimized;
    c->sa=ta*sqrt(Z_OMEGA);c->sy=tr*Z_OMEGA*sqrt(Z_D*Z_M);
    c->la=(int)floor(c->sa)-1;c->ly=(int)floor(c->sy)+1-Z_OMEGA;
    z_mod_init(&c->q,Z_Q);z_mod_init(&c->qh,Z_QH);
    z_rng_init(&c->rng,seed);
    if(!z_rng_bytes(&c->rng,c->seed,32)){z_free(c);return NULL;}
    z_expand(c->M,Z_N,Z_M,c->seed,"ck",Z_Q);
    int L=Z_MH+2*N,errors=L-N;
    assert(errors==Z_MH+N);
    z_expand(c->A,Z_NH,L,c->seed,"tck",Z_QH);
    /* Algorithm 4: bottom row of T and K; C stays uniformly expanded. */
    for(int i=0;i<Z_NH-1;i++)z_small(&c->rng,&c->s[i]);
    c->s[Z_NH-1].c[0]=-1;
    for(int j=0;j<errors;j++)z_small(&c->rng,&c->e[j]);
    zpoly sum,tmp;
    for(int j=0;j<errors;j++){
        int column=j<Z_MH?j:j+N;sum=c->e[j];
        for(int i=0;i<Z_NH-1;i++){
            z_mul(&tmp,&c->A[i*L+column],&c->s[i],&c->qh,optimized);
            z_add(&sum,&sum,&tmp,Z_QH);
        }
        c->A[(Z_NH-1)*L+column]=sum;
    }
    if(c->rng.failed){z_free(c);return NULL;}
    if(optimized){
        for(int i=0;i<Z_N*Z_M;i++){c->Mt[i]=c->M[i];z_ntt(&c->Mt[i],&c->q,0);}
        for(int i=0;i<Z_NH*L;i++){c->At[i]=c->A[i];z_ntt(&c->At[i],&c->qh,0);}
    }
    if(ms)*ms=z_now()-start;return c;
}
void z_free(zctx *c){if(c){z_clean(c,sizeof(*c));free(c);}}
size_t z_sig_struct_size(void){return sizeof(zsig);}
int z_export(zctx *c,int what,int32_t *out,size_t capacity) {
    if(!c||!out)return 0;
    size_t count;const zpoly *p;
    if(what==0){count=Z_N*Z_M;p=c->M;}
    else if(what==1){count=Z_NH*(Z_MH+2*c->N);p=c->A;}
    else if(what==2){count=Z_NH;p=c->s;}
    else if(what==3){count=Z_MH+c->N;p=c->e;}
    else return 0;
    if(capacity<count*256)return 0;memcpy(out,p,count*sizeof(zpoly));return (int)(count*256);
}
int z_check_trapdoor(zctx *c) {
    if(!c)return 0;zpoly sum,t;int L=Z_MH+2*c->N;
    for(int j=0;j<Z_MH+c->N;j++){
        int col=j<Z_MH?j:j+c->N;sum=c->e[j];
        for(int i=0;i<Z_NH;i++){
            z_mul(&t,&c->s[i],&c->A[i*L+col],&c->qh,c->optimized);
            z_add(&sum,&sum,&t,Z_QH);
        }
        for(int k=0;k<256;k++)if(sum.c[k])return 0;
    }
    return 1;
}

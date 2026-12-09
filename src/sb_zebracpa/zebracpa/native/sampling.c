#include "internal.h"
#include <sys/random.h>
#include <errno.h>
void z_clean(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
int z_rng_init(zrng *r,const uint8_t *seed) {
    memset(r,0,sizeof(*r));r->test=seed!=NULL;r->pos=sizeof(r->bytes);
    if(seed){
        static const uint8_t domain[]="ZebraCPA/test-rng/v1";
        shake256_init(&r->state);
        shake256_absorb(&r->state,domain,sizeof(domain)-1);
        shake256_absorb(&r->state,seed,32);shake256_finalize(&r->state);
    }
    return 1;
}
int z_rng_bytes(zrng *r,uint8_t *out,size_t length) {
    if(r->failed)return 0;
    while(length){
        if(r->pos==sizeof(r->bytes)){
            if(r->test)shake256_squeeze(r->bytes,sizeof(r->bytes),&r->state);
            else{
                size_t done=0;
                while(done<sizeof(r->bytes)){
                    ssize_t n=getrandom(r->bytes+done,sizeof(r->bytes)-done,0);
                    if(n<0&&errno==EINTR)continue;
                    if(n<=0){r->failed=1;return 0;}done+=(size_t)n;
                }
            }
            r->pos=0;
        }
        size_t n=sizeof(r->bytes)-r->pos;if(n>length)n=length;
        memcpy(out,r->bytes+r->pos,n);r->pos+=n;out+=n;length-=n;
    }
    return 1;
}
static uint32_t rng_word(zrng *r) {
    uint8_t b[4]={0};z_rng_bytes(r,b,4);
    return (uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24;
}
uint32_t z_uniform(zrng *r,uint32_t bound) {
    if(!bound){r->failed=1;return 0;}
    uint32_t threshold=(uint32_t)(-bound)%bound,x;
    do{x=rng_word(r);if(r->failed)return 0;}while(x<threshold);
    return x%bound;
}
double z_unit(zrng *r) {
    uint64_t x=(uint64_t)rng_word(r)|((uint64_t)rng_word(r)<<32);
    return (double)(x>>11)*0x1p-53;
}
void z_small(zrng *r,zpoly *p) {
    for(int i=0;i<256;i++)p->c[i]=(int32_t)z_uniform(r,3)-1;
}
int z_gaussian(zrng *r,double sigma,int bound) {
    for(;;){
        int k=(int)z_uniform(r,(uint32_t)(2*bound+1))-bound;
        if(r->failed)return 0;
        if(z_unit(r)<exp(-((double)k*k)/(2*sigma*sigma)))return k;
    }
}
int z_accept(zrng *r,const int32_t *z,const int32_t *v,size_t n,double sigma) {
    long double dot=0,square=0;
    for(size_t i=0;i<n;i++){dot+=(long double)z[i]*v[i];square+=(long double)v[i]*v[i];}
    long double logp=-logl(3.0L)+(-2*dot+square)/(2*(long double)sigma*sigma);
    double u=z_unit(r);
    return !r->failed && (logp>=0 || (u==0 || logl(u)<logp));
}
int z_test_gaussian(zctx *c,double s,int b,int32_t *out,size_t n) {
    if(!c||!c->rng.test||!out||!isfinite(s)||s<=0||b<0||b>1000000)return 0;
    for(size_t i=0;i<n;i++)out[i]=z_gaussian(&c->rng,s,b);
    return !c->rng.failed;
}
int z_test_accept(zctx *c,const int32_t *z,const int32_t *v,size_t n,double s) {
    if(!c||!c->rng.test||!z||!v||!isfinite(s)||s<=0)return -1;
    return z_accept(&c->rng,z,v,n,s);
}
int z_test_force_rejections(zctx *c,unsigned n) {
    if(!c||!c->rng.test)return 0;c->forced_rejections=n;return 1;
}

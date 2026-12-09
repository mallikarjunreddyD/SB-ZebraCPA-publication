#include "internal.h"
static void le32(uint8_t *b,uint32_t x){for(int i=0;i<4;i++)b[i]=(uint8_t)(x>>(8*i));}
void z_expand(zpoly *a,int rows,int cols,const uint8_t *seed,const char *label,uint32_t q) {
    static const uint8_t domain[]="ZebraCPA/matrix/v1";
    uint8_t info[64],b[4];size_t ll=strlen(label);
    if(ll>32)abort();
    le32(info,(uint32_t)ll);memcpy(info+4,label,ll);
    uint32_t mask=q==Z_Q?0x7fffffU:0x7fffffffU;
    for(int i=0;i<rows;i++)for(int j=0;j<cols;j++){
        keccak_state st;shake128_init(&st);
        shake128_absorb(&st,domain,sizeof(domain)-1);shake128_absorb(&st,seed,32);
        le32(info+4+ll,(uint32_t)i);le32(info+8+ll,(uint32_t)j);le32(info+12+ll,q);
        shake128_absorb(&st,info,ll+16);shake128_finalize(&st);
        for(int k=0;k<256;){
            shake128_squeeze(b,4,&st);
            uint32_t x=((uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24)&mask;
            if(x<q)a[i*cols+j].c[k++]=(int32_t)x;
        }
    }
}
static void absorb_polys(keccak_state *s,const zpoly *p,int n,uint32_t q) {
    uint8_t h[8],b[1024];le32(h,q);le32(h+4,(uint32_t)n);
    shake256_absorb(s,h,sizeof(h));
    for(int j=0;j<n;j++){
        for(int k=0;k<256;k++)le32(b+4*k,z_norm(p[j].c[k],q));
        shake256_absorb(s,b,sizeof(b));
    }
}
void z_challenge(zpoly *x,const uint8_t *message,size_t len,const zsig *sig) {
    static const uint8_t domain[]="ZebraCPA/transcript/v1";
    keccak_state st;uint8_t b,sign,l[8];
    for(int i=0;i<8;i++)l[i]=(uint8_t)((uint64_t)len>>(8*i));
    shake256_init(&st);shake256_absorb(&st,domain,sizeof(domain)-1);
    shake256_absorb(&st,l,8);shake256_absorb(&st,message,len);
    absorb_polys(&st,sig->E,Z_NH,Z_QH);absorb_polys(&st,sig->F,Z_NH,Z_QH);
    absorb_polys(&st,sig->H,Z_N,Z_Q);shake256_finalize(&st);
    memset(x,0,sizeof(*x));
    for(unsigned i=256-Z_OMEGA;i<256;i++){
        do{shake256_squeeze(&b,1,&st);}while(b>i);
        shake256_squeeze(&sign,1,&st);
        x->c[i]=x->c[b];x->c[b]=(sign&1)?-1:1;
    }
}
void z_shake_api(uint8_t *out,size_t outlen,const uint8_t *in,size_t inlen,int bits) {
    if(bits==128)shake128(out,outlen,in,inlen);else shake256(out,outlen,in,inlen);
}

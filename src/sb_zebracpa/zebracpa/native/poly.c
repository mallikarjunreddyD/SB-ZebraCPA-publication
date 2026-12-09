#include "internal.h"
static uint32_t power(uint32_t x, uint32_t e, uint32_t q) {
    uint64_t r=1,b=x;
    while(e){if(e&1)r=r*b%q;b=b*b%q;e>>=1;}
    return (uint32_t)r;
}
int z_mod_init(zmod *m,uint32_t q) {
    if(q!=Z_Q && q!=Z_QH)return 0;
    memset(m,0,sizeof(*m));m->q=q;
    for(uint32_t a=2;;a++){
        uint32_t p=power(a,(q-1)/512,q);
        if(power(p,256,q)==q-1){m->psi=p;break;}
    }
    m->psi_inv=power(m->psi,q-2,q);
    m->root=power(m->psi,2,q);m->root_inv=power(m->root,q-2,q);
    m->inv_d=power(256,q-2,q);
    uint64_t a=1,b=1;
    for(int i=0;i<256;i++){
        m->twist[i]=(uint32_t)a;m->untwist[i]=(uint32_t)b;
        a=a*m->psi%q;b=b*m->psi_inv%q;
    }
    return 1;
}
int32_t z_center(int64_t x,uint32_t q) {
    uint32_t r=z_norm(x,q);
    return r>q/2?(int32_t)((int64_t)r-q):(int32_t)r;
}
void z_add(zpoly *o,const zpoly *a,const zpoly *b,uint32_t q) {
    for(int i=0;i<256;i++)o->c[i]=(int32_t)z_norm((int64_t)a->c[i]+b->c[i],q);
}
void z_sub(zpoly *o,const zpoly *a,const zpoly *b,uint32_t q) {
    for(int i=0;i<256;i++)o->c[i]=(int32_t)z_norm((int64_t)a->c[i]-b->c[i],q);
}
void z_ntt(zpoly *a,const zmod *m,int inverse) {
    uint32_t q=m->q;
    for(int i=0;i<256;i++){
        uint32_t v=z_norm(a->c[i],q);
        a->c[i]=(int32_t)(inverse?v:(uint64_t)v*m->twist[i]%q);
    }
    for(unsigned i=1,j=0;i<256;i++){
        unsigned bit=128;
        for(;j&bit;bit>>=1)j^=bit;
        j^=bit;
        if(i<j){int32_t t=a->c[i];a->c[i]=a->c[j];a->c[j]=t;}
    }
    for(unsigned len=2;len<=256;len<<=1){
        uint32_t step=power(inverse?m->root_inv:m->root,256/len,q);
        for(unsigned i=0;i<256;i+=len){
            uint64_t w=1;
            for(unsigned j=0;j<len/2;j++){
                uint32_t u=(uint32_t)a->c[i+j];
                uint32_t v=(uint32_t)(w*(uint32_t)a->c[i+j+len/2]%q);
                uint64_t s=(uint64_t)u+v;
                a->c[i+j]=(int32_t)(s>=q?s-q:s);
                a->c[i+j+len/2]=(int32_t)(u>=v?u-v:(uint64_t)u+q-v);
                w=w*step%q;
            }
        }
    }
    if(inverse)for(int i=0;i<256;i++)
        a->c[i]=(int32_t)((uint64_t)a->c[i]*m->inv_d%q*m->untwist[i]%q);
}
void z_mul(zpoly *o,const zpoly *a,const zpoly *b,const zmod *m,int optimized) {
    if(optimized){
        zpoly x=*a,y=*b;
        z_ntt(&x,m,0);z_ntt(&y,m,0);
        for(int i=0;i<256;i++)x.c[i]=(int32_t)((uint64_t)x.c[i]*y.c[i]%m->q);
        z_ntt(&x,m,1);*o=x;
    }else{
        __int128 acc[512]={0};
        for(int i=0;i<256;i++)for(int j=0;j<256;j++)
            acc[i+j]+=(int64_t)a->c[i]*b->c[j];
        for(int i=0;i<256;i++){
            int64_t r=(int64_t)((acc[i]-acc[i+256])%m->q);
            o->c[i]=(int32_t)(r<0?r+m->q:r);
        }
    }
}
void z_matvec(zpoly *out,const zpoly *a,const zpoly *at,int rows,int cols,
              const zpoly *v,const zmod *m,int optimized) {
    zpoly vt[Z_MH+2*Z_MAX_RING],tmp;
    if(cols>Z_MH+2*Z_MAX_RING)abort();
    if(optimized){
        for(int j=0;j<cols;j++){vt[j]=v[j];z_ntt(&vt[j],m,0);}
        for(int i=0;i<rows;i++){
            memset(&out[i],0,sizeof(zpoly));
            for(int j=0;j<cols;j++)for(int k=0;k<256;k++){
                uint64_t t=(uint64_t)at[i*cols+j].c[k]*vt[j].c[k]%m->q;
                uint64_t sum=(uint32_t)out[i].c[k]+t;
                out[i].c[k]=(int32_t)(sum>=m->q?sum-m->q:sum);
            }
            z_ntt(&out[i],m,1);
        }
    }else{
        for(int i=0;i<rows;i++){
            memset(&out[i],0,sizeof(zpoly));
            for(int j=0;j<cols;j++){
                z_mul(&tmp,&a[i*cols+j],&v[j],m,0);
                z_add(&out[i],&out[i],&tmp,m->q);
            }
        }
    }
}
int z_poly_api(int32_t *o,const int32_t *a,const int32_t *b,uint32_t q,int op) {
    zmod m;zpoly x,y,r;if(!o||!a||!z_mod_init(&m,q))return 0;
    memcpy(x.c,a,sizeof(x));if(b)memcpy(y.c,b,sizeof(y));
    if(op==0||op==1){if(!b)return 0;z_mul(&r,&x,&y,&m,op);}
    else if(op==2||op==3){r=x;z_ntt(&r,&m,op==3);}
    else if(op==4){for(int i=0;i<256;i++)r.c[i]=z_center(a[i],q);}
    else if(op==5||op==6){if(!b)return 0;if(op==5)z_add(&r,&x,&y,q);else z_sub(&r,&x,&y,q);}
    else return 0;
    memcpy(o,r.c,sizeof(r));return 1;
}

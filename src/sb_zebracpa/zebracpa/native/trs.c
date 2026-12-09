#include "internal.h"
static void ring_matrix(zpoly *p,zpoly *pt,const zpoly *ring,zctx *c) {
    for(int i=0;i<Z_N;i++)for(int j=0;j<c->N;j++){
        p[i*c->N+j]=ring[j*Z_N+i];
        if(c->optimized){pt[i*c->N+j]=p[i*c->N+j];z_ntt(&pt[i*c->N+j],&c->q,0);}
    }
}
void z_commit(zpoly *out,zctx *c,const zpoly *r,const zpoly *b,const zpoly *k) {
    zpoly v[Z_MH+2*Z_MAX_RING];
    memcpy(v,r,Z_MH*sizeof(zpoly));memcpy(v+Z_MH,b,c->N*sizeof(zpoly));
    memcpy(v+Z_MH+c->N,k,c->N*sizeof(zpoly));
    z_matvec(out,c->A,c->At,Z_NH,Z_MH+2*c->N,v,&c->qh,c->optimized);
    z_clean(v,sizeof(v));
}
static int equal_polys(const zpoly *a,const zpoly *b,int n) {
    return memcmp(a,b,(size_t)n*sizeof(zpoly))==0;
}
static void compute_g(zpoly *g,const zpoly *f,const zpoly *x,zctx *c) {
    zpoly t;
    for(int i=0;i<c->N;i++){z_sub(&t,x,&f[i],Z_QH);z_mul(&g[i],&f[i],&t,&c->qh,c->optimized);}
}
static int g_valid(const zpoly *g,zctx *c) {
    double bound=c->sa*c->sa*256;
    for(int i=0;i<c->N;i++)for(int k=0;k<256;k++){
        int32_t x=z_center(g[i].c[k],Z_QH);
        if(fabs((double)x)>bound*(i==0?c->N-1:1))return 0;
    }
    return 1;
}
int z_verify(zctx *c,const uint8_t *msg,size_t len,const int32_t *ring,const zsig *sig,double *ms) {
    double start=z_now();int ok=0;
    if(c && c->rng.test)c->test_verify_calls++;
    zpoly f[Z_MAX_RING],g[Z_MAX_RING],value[Z_NH],tmp;
    zpoly P[Z_N*Z_MAX_RING],Pt[Z_N*Z_MAX_RING],h[Z_N],mw[Z_N],challenge;
    if(!c||!sig||!ring||(!msg&&len))goto done;
    for(int i=0;i<c->N*Z_N*256;i++)if(ring[i]<0||(uint32_t)ring[i]>=Z_Q)goto done;
    int weight=0;
    for(int k=0;k<256;k++){int x=sig->x.c[k];if(x< -1||x>1)goto done;weight+=x!=0;}
    if(weight!=Z_OMEGA)goto done;
    /* Canonical input-domain validation precedes Algorithm 8. */
    const zpoly *fields[]={sig->E,sig->F,sig->H};int counts[]={Z_NH,Z_NH,Z_N};
    for(int a=0;a<3;a++)for(int i=0;i<counts[a];i++)for(int k=0;k<256;k++)
        if(fields[a][i].c[k]<0||(uint32_t)fields[a][i].c[k]>=(a==2?Z_Q:Z_QH))goto done;
    for(int i=0;i<Z_MH;i++)for(int k=0;k<256;k++)if(fabs((double)sig->za[i].c[k])>72)goto done;
    f[0]=sig->x;
    for(int i=1;i<c->N;i++)f[i]=sig->f[i-1];
    /* Validate f before polynomial operations to avoid hostile integer overflow. */
    for(int i=1;i<c->N;i++)for(int k=0;k<256;k++)
        if(fabs((double)f[i].c[k])>floor(c->sa))goto done;
    for(int i=1;i<c->N;i++)for(int k=0;k<256;k++)f[0].c[k]-=f[i].c[k];
    compute_g(g,f,&sig->x,c);
    long double norm=0;
    for(int i=0;i<Z_M;i++)for(int k=0;k<256;k++){
        int32_t v=sig->z[i].c[k];if(fabs((double)v)>floor(c->sy)+1)goto done;
        norm+=(long double)v*v;
    }
    long double maxnorm=2*c->tau_rs*Z_OMEGA*Z_M*256;
    if(norm>maxnorm*maxnorm)goto done;
    z_commit(value,c,sig->za,f,g);
    for(int i=0;i<Z_NH;i++){
        z_mul(&tmp,&sig->x,&sig->E[i],&c->qh,c->optimized);
        z_sub(&value[i],&value[i],&tmp,Z_QH);
    }
    if(!equal_polys(value,sig->F,Z_NH))goto done;
    if(!g_valid(g,c))goto done;
    ring_matrix(P,Pt,(const zpoly*)ring,c);
    z_matvec(h,P,Pt,Z_N,c->N,f,&c->q,c->optimized);
    z_matvec(mw,c->M,c->Mt,Z_N,Z_M,sig->z,&c->q,c->optimized);
    for(int i=0;i<Z_N;i++)z_sub(&h[i],&mw[i],&h[i],Z_Q);
    if(!equal_polys(h,sig->H,Z_N))goto done;
    z_challenge(&challenge,msg,len,sig);if(!equal_polys(&challenge,&sig->x,1))goto done;
    ok=1;
done:
    if(ms)*ms=z_now()-start;return ok;
}
int z_sign_with_mode(zctx *c,const uint8_t *msg,size_t len,const int32_t *ring,int signer,
           const int32_t *sk,uint64_t max_attempts,z_sign_mode mode,zsig *out,uint64_t *attempts,double *ms) {
    double start=z_now();int ok=0;uint64_t count=0;
    if(!c||!ring||!sk||!out||!attempts||(!msg&&len)||signer<0||signer>=c->N)return -1;
    if(mode!=Z_SIGN_VALIDATE && mode!=Z_SIGN_BENCHMARK)return -1;
    *attempts=0;memset(out,0,sizeof(*out));
    if(!z_check_key(c,ring+signer*Z_N*256,sk))return -1;
    for(int i=0;i<c->N*Z_N*256;i++)if(ring[i]<0||(uint32_t)ring[i]>=Z_Q)return -1;
    zsig *sig=calloc(1,sizeof(*sig));if(!sig)return -1;
    zpoly a[Z_MAX_RING],b[Z_MAX_RING]={0},d[Z_MAX_RING],cv[Z_MAX_RING];
    zpoly ra[Z_MH],rb[Z_MH],y[Z_M],f[Z_MAX_RING],g[Z_MAX_RING],v[Z_MAX_RING],xw[Z_M];
    zpoly P[Z_N*Z_MAX_RING],Pt[Z_N*Z_MAX_RING],ap[Z_N],my[Z_N],t;
    ring_matrix(P,Pt,(const zpoly*)ring,c);
    b[signer].c[0]=1;
    for(;;){
        if(max_attempts&&count>=max_attempts)break;
        if(c->rng.failed)break;count++;
        memset(a,0,sizeof(a));
        for(int i=1;i<c->N;i++)for(int k=0;k<256;k++){
            a[i].c[k]=z_gaussian(&c->rng,c->sa,c->la);a[0].c[k]-=a[i].c[k];
        }
        for(int i=0;i<c->N;i++){
            z_mul(&d[i],&a[i],&a[i],&c->qh,c->optimized);
            for(int k=0;k<256;k++){d[i].c[k]=(int32_t)z_norm(-(int64_t)d[i].c[k],Z_QH);
                cv[i].c[k]=a[i].c[k]*(i==signer?-1:1);}
        }
        for(int i=0;i<Z_MH;i++){for(int k=0;k<256;k++)ra[i].c[k]=z_gaussian(&c->rng,1,12);z_small(&c->rng,&rb[i]);}
        z_commit(sig->E,c,rb,b,cv);z_commit(sig->F,c,ra,a,d);
        for(int i=0;i<Z_M;i++)for(int k=0;k<256;k++)y[i].c[k]=z_gaussian(&c->rng,c->sy,c->ly);
        z_matvec(my,c->M,c->Mt,Z_N,Z_M,y,&c->q,c->optimized);
        z_matvec(ap,P,Pt,Z_N,c->N,a,&c->q,c->optimized);
        for(int i=0;i<Z_N;i++)z_sub(&sig->H[i],&my[i],&ap[i],Z_Q);
        z_challenge(&sig->x,msg,len,sig);memset(v,0,sizeof(v));
        for(int i=0;i<c->N;i++)for(int k=0;k<256;k++){
            f[i].c[k]=a[i].c[k]+(i==signer?sig->x.c[k]:0);
            if(i==signer)v[i].c[k]=sig->x.c[k];
        }
        if(!z_accept(&c->rng,(int32_t*)(f+1),(int32_t*)(v+1),(c->N-1)*256,c->sa))continue;
        compute_g(g,f,&sig->x,c);if(!g_valid(g,c))continue;
        for(int i=0;i<Z_MH;i++){
            z_mul(&t,&sig->x,&rb[i],&c->qh,c->optimized);
            for(int k=0;k<256;k++)sig->za[i].c[k]=ra[i].c[k]+z_center(t.c[k],Z_QH);
        }
        for(int i=0;i<Z_M;i++){
            z_mul(&t,&sig->x,((const zpoly*)sk)+i,&c->q,c->optimized);
            for(int k=0;k<256;k++){xw[i].c[k]=z_center(t.c[k],Z_Q);sig->z[i].c[k]=y[i].c[k]+xw[i].c[k];}
        }
        if(!z_accept(&c->rng,(int32_t*)sig->z,(int32_t*)xw,Z_M*256,c->sy))continue;
        memcpy(sig->f,f+1,(c->N-1)*sizeof(zpoly));
        if(c->forced_rejections){c->forced_rejections--;continue;}
        if(!c->rng.failed&&(mode==Z_SIGN_BENCHMARK||z_verify(c,msg,len,ring,sig,NULL))){*out=*sig;ok=1;break;}
    }
    *attempts=count;if(ms)*ms=z_now()-start;
    z_clean(sig,sizeof(*sig));free(sig);z_clean(a,sizeof(a));z_clean(ra,sizeof(ra));
    z_clean(rb,sizeof(rb));z_clean(y,sizeof(y));z_clean(xw,sizeof(xw));
    return ok;
}

/* Existing C API preserves validation behavior. Both APIs share one signing core. */
int z_sign(zctx *c,const uint8_t *msg,size_t len,const int32_t *ring,int signer,
           const int32_t *sk,uint64_t max_attempts,zsig *out,uint64_t *attempts,double *ms) {
    return z_sign_with_mode(c,msg,len,ring,signer,sk,max_attempts,Z_SIGN_VALIDATE,out,attempts,ms);
}
uint64_t z_test_verify_calls(const zctx *c) {
    return c && c->rng.test ? c->test_verify_calls : 0;
}

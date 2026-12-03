/* Exhaustive search for singular k x k minors of a t x t circulant matrix over F_p
 * (docs/reviews/poseidon1-mds-provenance.md; analysis tool, not part of any build).
 * Build: gcc -O3 -march=native -fopenmp -o minors minors.c   (-DPRIME=... for another field;
 * default KoalaBear 2^31 - 2^24 + 1).
 * usage: OMP_NUM_THREADS=n ./minors K ROW0 ... ROW23
 *        (first row of the circulant, M[i][j] = row[(j - i) mod t]; for M^-1 pass the first row
 *        printed by poseidon1_mds_check.py)
 * Circulant symmetry: det M[I+s, J+s] = det M[I, J], so only row sets I with 0 in I are searched.
 * For each I the column sets J are enumerated depth-first with incremental Gaussian elimination
 * of the chosen columns of M[I, :]; a column that reduces to zero makes every J containing the
 * chosen prefix and that column singular (reported once, as the k-subset at the leaf level, or as
 * the dependent prefix when it occurs earlier). Prints "SINGULAR k I... | J..." and a summary. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#ifndef PRIME
#define PRIME 2130706433ULL
#endif
#define T 24
static uint64_t M[T][T];
static int K;
static uint64_t inv(uint64_t a){uint64_t r=1,e=PRIME-2;while(e){if(e&1)r=r*a%PRIME;a=a*a%PRIME;e>>=1;}return r;}
typedef struct { uint64_t b[T][T]; int piv[T]; int cols[T]; } State; /* basis vectors (length K) */
static long long found=0, leaves=0;
static void report(const int*I,const int*J,int n){
  #pragma omp critical
  { printf("SINGULAR k=%d I=",K); for(int a=0;a<K;a++)printf("%d ",I[a]); printf("| J="); for(int a=0;a<n;a++)printf("%d ",J[a]); printf("\n"); fflush(stdout); found++; }
}
static void dfs(State*s,int d,int start,const int*I,uint64_t A[T][T],long long*lv){
  for(int c=start;c<=T-(K-d);c++){
    uint64_t v[T];
    for(int r=0;r<K;r++) v[r]=A[r][c];
    for(int q=0;q<d;q++){ uint64_t f=v[s->piv[q]]; if(f){ for(int r=0;r<K;r++){ v[r]=(v[r]+ (PRIME-f)*s->b[q][r])%PRIME; } } }
    int pv=-1; for(int r=0;r<K;r++) if(v[r]){pv=r;break;}
    s->cols[d]=c;
    if(pv<0){ /* dependent: every K-set containing cols[0..d] is singular */
      report(I,s->cols,d+1); continue; }
    if(d+1==K){ (*lv)++; continue; }
    uint64_t iv=inv(v[pv]);
    for(int r=0;r<K;r++) s->b[d][r]=v[r]*iv%PRIME;
    s->piv[d]=pv;
    dfs(s,d+1,c+1,I,A,lv);
  }
}
int main(int argc,char**argv){
  if(argc!=2+T){fprintf(stderr,"usage\n");return 2;}
  K=atoi(argv[1]); uint64_t row[T];
  for(int i=0;i<T;i++) row[i]=strtoull(argv[2+i],0,0)%PRIME;
  for(int i=0;i<T;i++)for(int j=0;j<T;j++) M[i][j]=row[((j-i)%T+T)%T];
  /* enumerate I = {0} u (K-1)-subset of 1..23 */
  int n=0; long cap=1500000; int (*Is)[T]=malloc(sizeof(int[T])*cap);
  int idx[T]; for(int a=0;a<K-1;a++) idx[a]=a+1;
  for(;;){ Is[n][0]=0; for(int a=0;a<K-1;a++) Is[n][a+1]=idx[a]; n++;
    int a=K-2; while(a>=0 && idx[a]==T-1-(K-2-a)) a--; if(a<0) break; idx[a]++; for(int b=a+1;b<K-1;b++) idx[b]=idx[b-1]+1; if(K==1) break; }
  if(K==1) n=1;
  long long total=0;
  #pragma omp parallel for schedule(dynamic,16) reduction(+:total)
  for(int q=0;q<n;q++){
    uint64_t A[T][T]; for(int r=0;r<K;r++) for(int c=0;c<T;c++) A[r][c]=M[Is[q][r]][c];
    State s; long long lv=0; dfs(&s,0,0,Is[q],A,&lv); total+=lv;
  }
  printf("DONE k=%d row-sets=%d nonsingular-leaves=%lld singular-reports=%lld\n",K,n,total,found);
  return 0;
}

from phase6_common import *
def run(run):
 c=run.config;run.checkpoint(mode='cached local verification with real, explicitly reused ledger context')
 for n in c['ring_sizes']:
  crypto=Crypto(c,n,'E1')
  try:
   requests=crypto.requests(c['microbenchmark_warmups']+c['microbenchmark_repetitions'])
   reg=registry(c,crypto.ring.public_keys);evidence=prove_ring(reg,crypto.ring.public_keys)
   ledger=Ledger(run,'E1-N'+str(n));ctx=ledger.context(reg,crypto.ring,evidence);verifier=ledger.verifier(crypto)
   assert verifier.verify(requests[0],ctx,c['default_delta_blocks']).decision is Decision.ACCEPT
   run.row('fixture',-1,N=n,M=c['normal_registry_size'],context=ctx.anchor_receipt,reference=ctx.latest_finalized_reference,
    finality=ctx.anchor_finality,proof=transport(evidence),**components(evidence,requests[0]))
   for i,request in enumerate(requests):
    def baseline():return timed(crypto.auth.verify,request.public_parameters,request.ring,request.message,request.signature)
    if (i-c['microbenchmark_warmups'])%2==0:base,elapsed=baseline();sb=verifier.verify(request,ctx,c['default_delta_blocks'])
    else:sb=verifier.verify(request,ctx,c['default_delta_blocks']);base,elapsed=baseline()
    assert base and sb.decision is Decision.ACCEPT
    fingerprint=request_hash(request)
    run.row('trial',i-c['microbenchmark_warmups'],N=n,M=c['normal_registry_size'],delta=c['default_delta_blocks'],
     warmup=i<c['microbenchmark_warmups'],order='baseline_first' if (i-c['microbenchmark_warmups'])%2==0 else 'sb_first',
     baseline_input_sha256=fingerprint,sb_input_sha256=fingerprint,baseline_valid=base,
     baseline_verify_ns=elapsed,sb_total_cached_ns=sb.timings.T_total_cached_ns,
     sb_base_verify_ns=sb.timings.T_base_verify_ns,sb_fresh_ns=sb.timings.T_fresh_ns,
     sb_state_proof_verify_ns=sb.timings.T_state_proof_verify_ns,sb_predicate_ns=sb.timings.T_predicate_ns,
     incremental_latency_ns=sb.timings.T_total_cached_ns-elapsed,decision=sb.decision.name,reason=sb.reason.value)
  finally:crypto.close()
if __name__=='__main__':run_driver('E1',run)

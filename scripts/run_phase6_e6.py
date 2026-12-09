from phase6_common import *
def run(run):
 c=run.config;run.checkpoint(mode='paired cached policy comparison')
 for n in c['ring_sizes']:
  crypto=Crypto(c,n,'E6')
  try:
   requests=crypto.requests(c['microbenchmark_warmups']+c['microbenchmark_repetitions'])
   reg=registry(c,crypto.ring.public_keys);ledger=Ledger(run,'E6-N'+str(n))
   ctx=ledger.context(reg,crypto.ring);verifier=ledger.verifier(crypto)
   run.row('fixture',-1,N=n,M=c['normal_registry_size'],anchor_receipt=ctx.anchor_receipt,finality=ctx.anchor_finality,reference=ctx.latest_finalized_reference,proof=transport(ctx.state_evidence),**components(ctx.state_evidence,requests[0]))
   matching=RequiredDomainPolicy(c['domain_id'])
   for i,request in enumerate(requests):
    if (i-c['microbenchmark_warmups'])%2==0:
     without=verifier.verify(request,ctx,c['default_delta_blocks']);with_=verifier.verify(request,ctx,c['default_delta_blocks'],matching)
    else:
     with_=verifier.verify(request,ctx,c['default_delta_blocks'],matching);without=verifier.verify(request,ctx,c['default_delta_blocks'])
    assert without.decision is with_.decision is Decision.ACCEPT
    run.row('trial',i-c['microbenchmark_warmups'],N=n,M=c['normal_registry_size'],warmup=i<c['microbenchmark_warmups'],
     order='without_first' if (i-c['microbenchmark_warmups'])%2==0 else 'with_first',input_sha256=request_hash(request),
     sb_without_policy_ns=without.timings.T_total_cached_ns,sb_with_policy_ns=with_.timings.T_total_cached_ns,
     policy_increment_ns=with_.timings.T_total_cached_ns-without.timings.T_total_cached_ns,
     T_predicate_without_policy_ns=without.timings.T_predicate_ns,T_predicate_with_policy_ns=with_.timings.T_predicate_ns,
     decision_without_policy=without.decision.name,decision_with_policy=with_.decision.name,decision='ACCEPT',reason='ACCEPT')
   bad=verifier.verify(requests[0],ctx,c['default_delta_blocks'],RequiredDomainPolicy(8))
   assert bad.reason is Reason.DOMAIN_POLICY_MISMATCH
   run.row('correctness',0,N=n,**result_fields(bad))
  finally:crypto.close()
if __name__=='__main__':run_driver('E6',run)

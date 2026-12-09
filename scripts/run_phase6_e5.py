from phase6_common import *
class CachedFinality:
 def __init__(self,fin):self.fin=fin
 def observe_finality(self,receipt):return self.fin
class DelayedLatest:
 def __init__(self,provider,delay):self.provider=provider;self.delay=delay;self.calls=0
 def observe(self):
  self.calls+=1;sleep(self.delay/1000)
  return self.provider.observe()
class Unavailable:
 def observe(self):return None
 def observe_finality(self,receipt):return None

def run(run):
 c=run.config;n=c['live_ring_size'];run.checkpoint(mode='live latest reference with one injected delay; cached finality')
 crypto=Crypto(c,n,'E5')
 try:
  request=crypto.request(0);reg=registry(c,crypto.ring.public_keys);ledger=Ledger(run,'E5');verifier=ledger.verifier(crypto)
  episode=0
  for delay in c['evidence_delay_ms']:
   for i in range(c['evidence_delay_repetitions']):
    ctx=ledger.renew(reg,crypto.ring,('E5',episode));episode+=1
    provider=DelayedLatest(ledger.latest,delay)
    service=OnlineVerificationService(verifier,CachedFinality(ctx.anchor_finality),provider)
    result=service.verify_online(request,ctx.anchor_receipt,ctx.state_evidence,c['default_delta_blocks'])
    ref=ledger.latest.last_observation
    run.row('trial',i,N=n,M=c['normal_registry_size'],mode='available',delay_ms=delay,
     anchor_height=ctx.anchor_receipt.block_number,latest_finalized_height=result.latest_finalized_height,
     delta=c['default_delta_blocks'],state_lag_blocks=result.state_lag_blocks,latest_calls=provider.calls,
     finality_quorum=len(ctx.anchor_finality.agreeing_validator_ids),latest_reference=ref,
     anchor_receipt=ctx.anchor_receipt,finality=ctx.anchor_finality,proof=transport(ctx.state_evidence),**result_fields(result))
    assert provider.calls==1 and result.decision is Decision.ACCEPT
  for i in range(c['evidence_delay_repetitions']):
   ctx=ledger.renew(reg,crypto.ring,('E5-recovery',i))
   service=OnlineVerificationService(verifier,CachedFinality(ctx.anchor_finality),Unavailable())
   missing=service.verify_online(request,ctx.anchor_receipt,ctx.state_evidence,c['default_delta_blocks'])
   run.row('trial',i,N=n,mode='unavailable',**result_fields(missing))
   assert missing.decision is Decision.DEFER and missing.reason is Reason.LATEST_REFERENCE_UNAVAILABLE
   recovered=OnlineVerificationService(verifier,CachedFinality(ctx.anchor_finality),ledger.latest).verify_online(
    request,ctx.anchor_receipt,ctx.state_evidence,c['default_delta_blocks'])
   run.row('trial',i,N=n,mode='recovery',recovery_latency_ns=recovered.timings.T_total_online_ns,**result_fields(recovered))
   assert recovered.decision is Decision.ACCEPT
  result=OnlineVerificationService(verifier,Unavailable(),ledger.latest).verify_online(request,ctx.anchor_receipt,ctx.state_evidence,c['default_delta_blocks'])
  run.row('correctness',0,mode='finality_unavailable',**result_fields(result))
  assert result.decision is Decision.DEFER and result.reason is Reason.FINALITY_EVIDENCE_UNAVAILABLE
 finally:crypto.close()
if __name__=='__main__':run_driver('E5',run)

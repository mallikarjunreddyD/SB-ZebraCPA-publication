from phase6_common import *
def run(run):
 c=run.config;n=c['live_ring_size'];run.checkpoint(mode='live historical-proof freshness episode')
 crypto=Crypto(c,n,'E4')
 try:
  request=crypto.request(0);reg=registry(c,crypto.ring.public_keys);ledger=Ledger(run,'E4');verifier=ledger.verifier(crypto)
  # Generate proof before anchoring to maximize the opportunity to observe lag 0.
  evidence=prove_ring(reg,crypto.ring.public_keys);ctx=ledger.context(reg,crypto.ring,evidence)
  assert verifier.verify(request,ctx,c['default_delta_blocks']).decision is Decision.ACCEPT
  saved=transport(evidence);proof_hash=hashlib.sha256(json.dumps(saved,sort_keys=True).encode()).hexdigest()
  run.row('fixture',-1,N=n,M=c['normal_registry_size'],proof=saved,receipt=ctx.anchor_receipt,
   finality=ctx.anchor_finality,proof_sha256=proof_hash)
  seen=set();deadline=monotonic_ns()+c['rpc_deadline_seconds']*10**9;ref=ctx.latest_finalized_reference
  while monotonic_ns()<deadline:
   lag=ref.block_number-ctx.anchor_receipt.block_number
   if lag not in seen:
    seen.add(lag);current=replace(ctx,latest_finalized_reference=ref)
    valid=verify_ring_state(ctx.anchor_receipt.application_state_root,crypto.ring.public_keys,evidence)
    for delta in c['freshness_windows']:
     result=verifier.verify(request,current,delta)
     run.row('trial',len(seen)-1,N=n,M=c['normal_registry_size'],delta=delta,lag=lag,
      anchor_height=ctx.anchor_receipt.block_number,latest_finalized_height=ref.block_number,
      state_proof_valid=valid,finality_valid=True,finality_quorum=len(ctx.anchor_finality.agreeing_validator_ids),
      proof_sha256=proof_hash,receipt_sha256=hashlib.sha256(json.dumps(jsonable(ctx.anchor_receipt),sort_keys=True).encode()).hexdigest(),
      reference=ref,**result_fields(result))
     assert valid and (result.decision is Decision.ACCEPT if lag<=delta else result.reason is Reason.STALE_STATE)
   if lag>=max(c['freshness_lags']):break
   sleep(c['poll_interval_seconds']);ref=ledger.reference(ctx.anchor_receipt.block_number)
  run.row('coverage',-1,observed_lags=sorted(seen),skipped_target_lags=sorted(set(c['freshness_lags'])-seen))
  assert set(c['freshness_lags'])<=seen,'actual polling skipped required lag; retain episode and investigate'
 finally:crypto.close()
if __name__=='__main__':run_driver('E4',run)

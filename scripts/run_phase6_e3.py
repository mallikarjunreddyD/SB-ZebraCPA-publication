from phase6_common import *
def run(run):
 c=run.config;n=c['live_ring_size'];count=c['revocation_repetitions'];run.checkpoint(mode='live revocation')
 crypto=Crypto(c,n,'E3',count+n-1)
 try:
  reg=registry(c,tuple(k.public_key for k in crypto.pairs));ledger=Ledger(run,'E3');verifier=ledger.verifier(crypto)
  stable=crypto.pairs[count:];targets=crypto.pairs[:count]
  for i,target in enumerate(targets):
   ring=Ring((target.public_key,)+tuple(p.public_key for p in stable));request=crypto.request(i,ring,target)
   pre=ledger.renew(reg,ring,('E3',i));accepted=verifier.verify(request,pre,c['default_delta_blocks'])
   assert accepted.decision is Decision.ACCEPT
   before=reg.snapshot().version;key=vehicle_registry_key(target.public_key)
   t_revoke=monotonic_ns();_,local=timed(reg.revoke,key)
   evidence,proof_ns=timed(prove_ring,reg,ring.public_keys)
   receipt=ledger.anchor.anchor_snapshot(reg.snapshot());anchor_timing=ledger.anchor.last_timing
   fin,quorum_time,_=ledger.fin.wait(receipt)
   reference=ledger.reference(receipt.block_number);latest_time=monotonic_ns()
   ctx=StateBoundContext(receipt,fin,reference,evidence)
   result=verifier.verify(request,ctx,c['default_delta_blocks']);reject_time=monotonic_ns()
   proof_valid=verify_ring_state(receipt.application_state_root,ring.public_keys,evidence)
   # Persist outcomes before asserting so failed scientific rows remain visible.
   run.row('trial',i,N=n,M=c['normal_registry_size'],delta=c['default_delta_blocks'],target_key=key.hex(),
    registry_version_before=before,registry_version_after=reg.snapshot().version,
    anchor_height=receipt.block_number,latest_finalized_height=reference.block_number,state_lag_blocks=result.state_lag_blocks,
    t_revoke_apply_ns=t_revoke,t_anchor_submit_ns=anchor_timing['t_submit_ns'],t_receipt_ns=anchor_timing['t_receipt_ns'],
    t_quorum_final_ns=quorum_time,t_latest_reference_ns=latest_time,t_first_safe_reject_ns=reject_time,
    local_revoke_ns=local,proof_generation_ns=proof_ns,
    W_rev_end_to_end_ns=reject_time-t_revoke,W_rev_ledger_ns=reject_time-anchor_timing['t_submit_ns'],
    receipt_delay_ns=anchor_timing['t_receipt_ns']-anchor_timing['t_submit_ns'],
    quorum_delay_ns=quorum_time-anchor_timing['t_submit_ns'],latest_delay_ns=latest_time-anchor_timing['t_submit_ns'],
    proof_valid=proof_valid,finality_quorum=len(fin.agreeing_validator_ids),pre_decision=accepted.decision.name,
    anchor_receipt=receipt,finality=fin,reference=reference,anchor_transaction=anchor_timing,proof=transport(evidence),**result_fields(result))
   assert proof_valid and result.reason is Reason.REVOKED_KEY and result.decision is Decision.REJECT
 finally:crypto.close()
if __name__=='__main__':run_driver('E3',run)

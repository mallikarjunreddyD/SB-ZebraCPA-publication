"""Offline correctness/completeness/provenance validation; never contacts Besu."""
from phase6_common import *
from aggregate_phase6 import raw_rows,summarize,output_dir
from sb_zebracpa.state.serialization import decode_multiproof
from sb_zebracpa.state.records import decode_record
from sb_zebracpa.state.proofs import verify_multiproof
import io

def require(value,message):
 if not value:raise ValueError(message)
def measured(rows):return [r for r in rows if r['kind']=='trial' and not r.get('warmup',False)]
def check_proof(p):
 keys=tuple(bytes.fromhex(k) for k in p['keys']);records=tuple(None if r is None else decode_record(bytes.fromhex(r)) for r in p['records'])
 return verify_multiproof(bytes.fromhex(p['root']),keys,records,decode_multiproof(bytes.fromhex(p['proof']),keys))
def validate_payload(run):
 frozen_check();c=run.config;meta=run.meta
 require(meta['frozen_file_sha256']==frozen_hashes(),'publication source snapshot changed')
 require(meta['source_sha256']==source_hashes(),'measurement source changed')
 require(meta['config_sha256']==sha(ROOT/meta['config_path']),'config changed')
 require(load(ROOT/meta['config_path'])==c,'configuration mismatch')
 if not meta['smoke']:
  require(c['classification']=='paper evaluation','paper classification')
  require(c['ring_sizes']==[6,10,20] and c['registry_sizes']==[1000,10000,100000],'full matrix')
  require(c['microbenchmark_repetitions']==200 and c['microbenchmark_warmups']==20,'micro counts')
  require(c['build_repetitions']==3 and c['revocation_repetitions']==30 and c['evidence_delay_repetitions']==30,'live/build counts')
  for path,digest in meta['source_sha256'].items():
   blob=subprocess.check_output(['git','show',meta['measured_source_commit']+':'+path],cwd=ROOT)
   require(hashlib.sha256(blob).hexdigest()==digest,'source not at measured commit: '+path)
 require(c['message_bytes']==5120 and c['normal_registry_size']==(1000 if meta['smoke'] else 10000),'fixed message/registry size')
 require(c['default_delta_blocks']==2 and c['freshness_windows']==[1,2,5] and c['evidence_delay_ms']==[0,50,100,250,500,1000],'windows/delays')
 expected_files={f'E{i}.jsonl' for i in range(1,7)}|{f'E2-M{m}-build{b}.jsonl' for m in c['registry_sizes'] for b in range(c['build_repetitions'])}
 require({p.name for p in run.path.glob('*.jsonl')}==expected_files,'raw file set incomplete')
 rows={}
 def no_fresh_proof(value):
  if isinstance(value,dict):
   require('pi_fresh' not in value,'unexpected freshness proof')
   for v in value.values():no_fresh_proof(v)
  elif isinstance(value,list):
   for v in value:no_fresh_proof(v)
 for exp in ('E1','E2','E3','E4','E5','E6'):
  rows[exp]=raw_rows(run.path,exp)
  for r in rows[exp]:
   require(r['valid'] is True and r['kind']!='failure','failed raw observation')
   require(r['run_id']==meta['run_id'] and r['measured_source_commit']==meta['measured_source_commit'] and r['config_sha256']==meta['config_sha256'],'row provenance')
   require(r['seed']==c['seed'],'row seed');datetime.fromisoformat(r['timestamp']);no_fresh_proof(r)
 for file in run.path.glob('*.jsonl'):require(file.stat().st_size>0,'empty raw file')
 for exp in ('E1','E6'):
  for n in c['ring_sizes']:
   group=[r for r in measured(rows[exp]) if r['N']==n]
   require(len(group)==c['microbenchmark_repetitions'],exp+' measured count')
   require(sum(r.get('warmup',False) and r.get('N')==n for r in rows[exp])==c['microbenchmark_warmups'],exp+' warmup count')
   require({r['trial'] for r in group}==set(range(c['microbenchmark_repetitions'])),exp+' trial IDs')
   for r in group:
    require(r['decision']=='ACCEPT',exp+' decision')
    if exp=='E1':
     require(r['baseline_valid'] and r['baseline_input_sha256']==r['sb_input_sha256'],'paired input')
     require(r['incremental_latency_ns']==r['sb_total_cached_ns']-r['baseline_verify_ns'],'paired difference')
    else:
     require(r['decision_without_policy']==r['decision_with_policy']=='ACCEPT','policy accept')
     require(r['policy_increment_ns']==r['sb_with_policy_ns']-r['sb_without_policy_ns'],'policy difference')
   fixture=next(r for r in rows[exp] if r['kind']=='fixture' and r['N']==n)
   require(check_proof(fixture['proof']),exp+' fixture proof')
  if exp=='E6':require(all(r['reason']=='DOMAIN_POLICY_MISMATCH' for r in rows[exp] if r['kind']=='correctness'),'policy mismatch check')
 for m in c['registry_sizes']:
  builds=[r for r in rows['E2'] if r['kind']=='build' and r['M']==m]
  require(len(builds)==c['build_repetitions'] and len({r['root'] for r in builds})==1,'independent builds')
  require(all(r['logical_node_count']==2*m-1 and r['registry_version']==m for r in builds),'registry structure')
  for n in c['ring_sizes']:
   group=[r for r in measured(rows['E2']) if r['M']==m and r['N']==n]
   require(len(group)==c['microbenchmark_repetitions'],'proof query count')
   require(len({r['query_sha256'] for r in group})==len(group),'varying queries')
   require(all(r['verification_success'] for r in group),'proof verification')
   require(sum(r.get('warmup',False) and r.get('M')==m and r.get('N')==n for r in rows['E2'])==c['microbenchmark_warmups'],'proof warmups')
 e3=measured(rows['E3']);require(len(e3)==c['revocation_repetitions'],'revocation count')
 require(len({r['target_key'] for r in e3})==len(e3),'revocation targets repeat')
 for r in e3:
  require(r['decision']=='REJECT' and r['reason']=='REVOKED_KEY' and r['pre_decision']=='ACCEPT','revocation semantic')
  require(r['proof_valid'] and check_proof(r['proof']) and r['finality_quorum']>=3,'revocation evidence')
  times=[r[k] for k in ('t_revoke_apply_ns','t_anchor_submit_ns','t_receipt_ns','t_quorum_final_ns','t_latest_reference_ns','t_first_safe_reject_ns')]
  require(times==sorted(times),'revocation time ordering')
  require(r['W_rev_end_to_end_ns']==times[-1]-times[0] and r['W_rev_ledger_ns']==times[-1]-times[1],'revocation window definition')
  require(0<=r['state_lag_blocks']<=2 and r['registry_version_after']==r['registry_version_before']+1,'revocation version/lag')
 e4=measured(rows['E4']);fixture=next(r for r in rows['E4'] if r['kind']=='fixture')
 require(check_proof(fixture['proof']),'historical proof invalid')
 require(set(c['freshness_lags'])<={r['lag'] for r in e4},'actual lag coverage incomplete')
 require({r['delta'] for r in e4}==set(c['freshness_windows']),'Delta coverage')
 require(len({r['proof_sha256'] for r in e4})==len({r['receipt_sha256'] for r in e4})==1,'historical evidence changed')
 for r in e4:
  expected=('ACCEPT','ACCEPT') if r['lag']<=r['delta'] else ('REJECT','STALE_STATE')
  require((r['decision'],r['reason'])==expected and r['state_proof_valid'] and r['finality_valid'],'freshness semantic')
  require(r['lag']==r['latest_finalized_height']-r['anchor_height'],'actual lag')
 e5=measured(rows['E5'])
 for delay in c['evidence_delay_ms']:
  group=[r for r in e5 if r['mode']=='available' and r['delay_ms']==delay]
  require(len(group)==c['evidence_delay_repetitions'],'delay sample count')
  require(all(r['decision']=='ACCEPT' and r['latest_calls']==1 and r['finality_quorum']>=3 and check_proof(r['proof']) for r in group),'available delay decision/evidence')
 for mode,decision,reason in [('unavailable','DEFER','LATEST_REFERENCE_UNAVAILABLE'),('recovery','ACCEPT','ACCEPT')]:
  group=[r for r in e5 if r['mode']==mode]
  require(len(group)==c['evidence_delay_repetitions'] and all((r['decision'],r['reason'])==(decision,reason) for r in group),'unavailable/recovery semantic')
 require(any(r['kind']=='correctness' and r['reason']=='FINALITY_EVIDENCE_UNAVAILABLE' and r['decision']=='DEFER' for r in rows['E5']),'finality-unavailable check')
 destination=output_dir(run)
 for exp in rows:
  summary=load(destination/f'phase6_{exp.lower()}_summary.json')
  expected=dict(classification=c['classification'],run_id=meta['run_id'],experiment=exp,measured_source_commit=meta['measured_source_commit'],**summarize(rows[exp]))
  require(summary==expected,'summary regeneration differs: '+exp)
  stream=io.StringIO(newline='');writer=csv.writer(stream);writer.writerow(['condition','metric','count','mean','median','sample_stddev','p95','min','max'])
  for group in summary['groups']:
   for name,stat in group['metrics'].items():writer.writerow([json.dumps(group['condition'],sort_keys=True),name,*[stat[k] for k in ('count','mean','median','sample_stddev','p95','min','max')]])
  require((destination/f'phase6_{exp.lower()}_summary.csv').read_bytes()==stream.getvalue().encode(),'CSV differs: '+exp)
 return True

def validate_manifest(run):
 validate_payload(run);manifest=load(output_dir(run)/'phase6_manifest.json')
 require(manifest['status']=='PASS','manifest status')
 for key in ('raw_sha256','processed_sha256','figure_sha256'):
  for path,digest in manifest[key].items():require(sha(ROOT/path)==digest,'artifact hash changed: '+path)
 require(set(manifest['completion_flags'])=={f'E{i}' for i in range(1,7)} and all(manifest['completion_flags'].values()),'completion flags')
 print('PASS: publication source snapshot, fixed source/config, complete E1–E6 samples, security decisions, raw hashes and regenerated summaries.')
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--run');a=p.parse_args()
 if a.run:r=Run(a.run)
 else:
  manifests=sorted((ROOT/'results/processed/phase6').glob('*/phase6_manifest.json'))
  if not manifests:p.error('no completed paper run; use --run for a smoke run')
  r=Run(ROOT/load(manifests[-1])['raw_run_path'])
 validate_manifest(r)

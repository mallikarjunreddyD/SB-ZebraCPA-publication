"""Deterministic summaries generated solely from retained JSONL observations."""
from phase6_common import *
CONDITIONS=('kind','M','N','mode','delay_ms','delta','lag')
def raw_rows(path,experiment):
 rows=[]
 for p in sorted(Path(path).glob(experiment+'*.jsonl')):
  rows.extend(json.loads(line) for line in p.read_text().splitlines())
 return rows
def summarize(rows):
 selected=[r for r in rows if not r.get('warmup',False) and r['kind'] in ('trial','build','fixture','correctness','coverage')]
 groups={}
 for row in selected:
  condition={key:row[key] for key in CONDITIONS if key in row};key=json.dumps(condition,sort_keys=True)
  groups.setdefault(key,[]).append(row)
 output=[]
 for key,group in sorted(groups.items()):
  metrics={}
  for field in sorted(set().union(*(r.keys() for r in group))):
   if (field.endswith('_ns') and not field.startswith('t_') or field.endswith('_bytes') or field in ('peak_rss_kib','logical_node_count')):
    values=[r[field] for r in group if type(r.get(field)) in (int,float)]
    if values:metrics[field]=stats(values)
  decisions=collections.Counter(r['decision'] for r in group if isinstance(r.get('decision'),str))
  reasons=collections.Counter(r['reason'] for r in group if 'reason' in r)
  output.append(dict(condition=json.loads(key),count=len(group),metrics=metrics,decision_counts=dict(decisions),
   decision_rates={k:v/len(group) for k,v in decisions.items()},reason_counts=dict(reasons)))
 return dict(groups=output,measured_trial_count=sum(r['kind']=='trial' for r in selected),warmup_trial_count=sum(r.get('warmup',False) for r in rows))
def output_dir(run):
 return run.path/'processed' if run.meta['smoke'] else ROOT/'results/processed/phase6'/run.meta['run_id']
def aggregate(run):
 destination=output_dir(run);destination.mkdir(parents=True,exist_ok=False)
 overall={}
 for experiment in ('E1','E2','E3','E4','E5','E6'):
  summary=dict(classification=run.config['classification'],run_id=run.meta['run_id'],experiment=experiment,
   measured_source_commit=run.meta['measured_source_commit'],**summarize(raw_rows(run.path,experiment)))
  save_new(destination/f'phase6_{experiment.lower()}_summary.json',summary)
  with (destination/f'phase6_{experiment.lower()}_summary.csv').open('x',newline='') as f:
   writer=csv.writer(f);writer.writerow(['condition','metric','count','mean','median','sample_stddev','p95','min','max'])
   for group in summary['groups']:
    for name,stat in group['metrics'].items():writer.writerow([json.dumps(group['condition'],sort_keys=True),name,*[stat[k] for k in ('count','mean','median','sample_stddev','p95','min','max')]])
  overall[experiment]=summary
 save_new(destination/'phase6_summary.json',overall)
 fixtures=[r for r in raw_rows(run.path,'E1') if r['kind']=='fixture']
 builds=[r for r in raw_rows(run.path,'E2') if r['kind']=='build']
 anchors=[r['anchor_transaction'] for r in raw_rows(run.path,'E3') if r['kind']=='trial']
 communications=dict(classification=run.config['classification'],authentication_state_conditions=fixtures,
  registry_build_observations=builds,ledger_transactions=anchors,
  field_accounting=dict(version_bytes=8,root_bytes=32,record_bytes=46,
   anchor_calldata_bytes=68,event_payload_bytes=128,
   finality_logical_fields=['block_number:uint256','block_hash:bytes32','agreeing_validator_ids:variable tuple','required_quorum:int','observed_validator_count:int'],
   latest_logical_fields=['chain_id:uint256','block_number:uint256','block_hash:bytes32','agreeing_validator_ids:variable tuple','required_quorum:int','observed_validator_count:int','observed_at_ns:int']),
  caveat='Component bytes exclude unspecified evidence envelope/mapping transport. No canonical finality/reference wire encoding exists. JSON debug sizes are labeled separately; RSS is process memory, not network payload.')
 save_new(destination/'phase6_communication_storage.json',communications)
 return destination
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args();print(aggregate(Run(a.run)))

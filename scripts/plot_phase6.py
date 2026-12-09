"""Figures generated directly from retained observations; all outliers retained."""
from phase6_common import *
def plot(run):
 import matplotlib
 matplotlib.use('Agg')
 import matplotlib.pyplot as plt
 from aggregate_phase6 import raw_rows
 plt.rcParams.update({'font.size':10,'figure.dpi':150,'savefig.bbox':'tight','pdf.fonttype':42})
 out=(run.path/'figures') if run.meta['smoke'] else ROOT/'results/figures/phase6'/run.meta['run_id']
 out.mkdir(parents=True,exist_ok=False)
 def finish(fig,name,ylabel):
  fig.axes[0].set_ylabel(ylabel)
  for ext in ('pdf','png'):fig.savefig(out/(name+'.'+ext))
  plt.close(fig)
 e1=[r for r in raw_rows(run.path,'E1') if r['kind']=='trial' and not r['warmup']]
 fig,ax=plt.subplots(figsize=(5,3));ns=run.config['ring_sizes']
 for key,label in [('baseline_verify_ns','Baseline'),('sb_total_cached_ns','SB cached')]:
  ax.plot(ns,[statistics.mean(r[key] for r in e1 if r['N']==n)/1e6 for n in ns],marker='o',label=label)
 ax.set_xlabel('Ring size N');ax.legend();finish(fig,'e1_cached_latency','Mean verification (ms)')
 e2=[r for r in raw_rows(run.path,'E2') if r['kind']=='trial' and not r['warmup']]
 for key,name,ylabel,scale in [('proof_generation_ns','e2_generation','Mean proof generation (ms)',1e6),('proof_verification_ns','e2_verification','Mean proof verification (ms)',1e6),('multiproof_bytes','e2_size','Mean multiproof (bytes)',1)]:
  fig,ax=plt.subplots(figsize=(5,3))
  for n in ns:
   ax.plot(run.config['registry_sizes'],[statistics.mean(r[key] for r in e2 if r['N']==n and r['M']==m)/scale for m in run.config['registry_sizes']],marker='o',label=f'N={n}')
  ax.set_xscale('log');ax.set_xlabel('Registry records M');ax.legend();finish(fig,name,ylabel)
 e3=[r for r in raw_rows(run.path,'E3') if r['kind']=='trial']
 fig,ax=plt.subplots(figsize=(5,3));ax.boxplot([[r[key]/1e6 for r in e3] for key in ('W_rev_end_to_end_ns','W_rev_ledger_ns')],tick_labels=['End-to-end','From submit'],showfliers=True)
 finish(fig,'e3_revocation','First safe REJECT (ms)')
 e4=[r for r in raw_rows(run.path,'E4') if r['kind']=='trial'];lags=sorted({r['lag'] for r in e4})
 fig,ax=plt.subplots(figsize=(5,3));matrix=[[next(1 if r['decision']=='ACCEPT' else 0 for r in e4 if r['lag']==lag and r['delta']==d) for lag in lags] for d in run.config['freshness_windows']]
 ax.imshow(matrix,vmin=0,vmax=1,cmap='RdYlGn',aspect='auto');ax.set_xticks(range(len(lags)),lags);ax.set_yticks(range(len(matrix)),run.config['freshness_windows']);ax.set_xlabel('Actual observed lag (blocks)')
 for i,row in enumerate(matrix):
  for j,value in enumerate(row):ax.text(j,i,'A' if value else 'R',ha='center',va='center')
 finish(fig,'e4_freshness','Freshness window Delta (blocks)')
 e5=[r for r in raw_rows(run.path,'E5') if r['kind']=='trial' and r.get('mode')=='available']
 fig,ax=plt.subplots(figsize=(5,3));delays=run.config['evidence_delay_ms']
 ax.plot(delays,[statistics.mean(r['T_total_online_ns'] for r in e5 if r['delay_ms']==d)/1e6 for d in delays],marker='o');ax.set_xlabel('Injected latest-reference delay (ms)');finish(fig,'e5_evidence_delay','Mean online verification (ms)')
 e6=[r for r in raw_rows(run.path,'E6') if r['kind']=='trial' and not r['warmup']]
 fig,ax=plt.subplots(figsize=(5,3));ax.boxplot([[r['policy_increment_ns']/1e3 for r in e6 if r['N']==n] for n in ns],tick_labels=list(map(str,ns)),showfliers=True);ax.set_xlabel('Ring size N');finish(fig,'e6_policy','Paired policy increment (microseconds)')
 return out
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--run',required=True);a=p.parse_args();print(plot(Run(a.run)))

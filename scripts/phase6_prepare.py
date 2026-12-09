"""Sequential controlled execution; every invocation gets an exclusive run ID."""
from phase6_common import *
import traceback,uuid
from aggregate_phase6 import aggregate,output_dir
from plot_phase6 import plot
from validate_phase6_artifacts import validate_payload,validate_manifest

def execute(smoke):
 frozen_check()
 config_path=ROOT/'configs'/('phase6_smoke.json' if smoke else 'phase6.json')
 config=load(config_path);commit=git('rev-parse','HEAD');sources=source_hashes()
 if not smoke:
  if git('status','--porcelain','--untracked-files=no'):raise ValueError('commit implementation/config before measurement')
  for path,digest in sources.items():
   data=subprocess.check_output(['git','show',commit+':'+path],cwd=ROOT)
   if hashlib.sha256(data).hexdigest()!=digest:raise ValueError('uncommitted measurement source: '+path)
 ident=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')+'-'+uuid.uuid4().hex[:8]
 path=(ROOT/'results/smoke/phase6' if smoke else ROOT/'results/raw/phase6')/ident
 path.mkdir(parents=True,exist_ok=False)
 meta=dict(run_id=ident,classification=config['classification'],smoke=smoke,configuration=config,
  measured_source_commit=commit,source_sha256=sources,config_path=str(config_path.relative_to(ROOT)),
  config_sha256=sha(config_path),frozen_tags=TAGS,frozen_file_sha256=frozen_hashes(),start_time=utc(),environment=environment())
 save_new(path/'run.json',meta);run=Run(path)
 print('RUN',ident,'SMOKE' if smoke else 'PAPER',str(path),flush=True)
 try:
  compose=['docker','compose','-p','sb-zebracpa-publication','-f',str(ROOT/'configs/besu/qbft4/docker-compose.yml')]
  # Frozen up.sh rewrites Phase-4 tooling evidence; use unchanged Compose directly.
  subprocess.run(compose+['up','-d'],check=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  deadline=monotonic_ns()+config['rpc_deadline_seconds']*10**9
  while True:
   try:health=healthcheck(load(ROOT/'configs/besu/qbft4/network.json'));break
   except Exception:
    if monotonic_ns()>=deadline:raise
    sleep(.5)
  save_new(path/'network-health.json',health)
  for exp in ('E1','E2','E6','E3','E4','E5'):
   print(exp,'START',utc(),flush=True)
   with (path/(exp+'-console.txt')).open('x') as output:
    subprocess.run([sys.executable,str(ROOT/'scripts'/('run_phase6_'+exp.lower()+'.py')),'--run',str(path)],check=True,stdout=output,stderr=subprocess.STDOUT)
   print(exp,'COMPLETE',utc(),flush=True)
  destination=aggregate(run);figures=plot(run);validate_payload(run)
  save_new(path/'outcome.json',dict(status='PASS',end_time=utc()))
  manifest=dict(classification=config['classification'],status='PASS',run_id=ident,smoke=smoke,
   raw_run_path=str(path.relative_to(ROOT)),measured_source_commit=commit,config_sha256=meta['config_sha256'],
   source_sha256=sources,environment=meta['environment'],frozen_tags=TAGS,start_time=meta['start_time'],end_time=utc(),
   completion_flags={f'E{i}':True for i in range(1,7)},
   raw_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted(path.iterdir()) if p.is_file()},
   processed_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted(destination.iterdir()) if p.is_file()},
   figure_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted(figures.iterdir()) if p.is_file()})
  save_new(destination/'phase6_manifest.json',manifest);validate_manifest(run)
  print('PASS',ident,'OUTPUT',destination,flush=True)
 except BaseException as exc:
  failure=path/'failure.json'
  if not failure.exists():save_new(failure,dict(status='FAILED',error=str(exc),traceback=traceback.format_exc(),end_time=utc()))
  print('FAILED; retained run:',path,flush=True);raise
 finally:
  subprocess.run(['docker','compose','-p','sb-zebracpa-publication','-f',str(ROOT/'configs/besu/qbft4/docker-compose.yml'),'down'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True)
 return path
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--smoke',action='store_true');p.add_argument('--paper',action='store_true');a=p.parse_args()
 if a.smoke==a.paper:p.error('choose exactly one explicit profile: --smoke or --paper')
 execute(a.smoke)

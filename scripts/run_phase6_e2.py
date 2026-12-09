from phase6_common import *
def child(run,m,build):
 run.begin('E2',f'-M{m}-build{build}')
 run.row('environment',-1,M=m,build=build,environment=environment())
 # Fixture key/metadata derivation is excluded from the registry build timer.
 entries=[(derive_registry_key(seed_bytes(run.seed,'registry',i)),seed_bytes(run.seed,'metadata',i)) for i in range(m)]
 reg=VehicleStateRegistry();begin=perf_counter_ns()
 for key,metadata in entries:reg.register(key,run.config['domain_id'],metadata)
 duration=perf_counter_ns()-begin
 run.row('build',build,M=m,build_ns=duration,root=reg.root().hex(),registry_version=reg.snapshot().version,
  logical_node_count=reg.storage_stats()['materialized_tree_nodes'],peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
 if build==0:
  for n in run.config['ring_sizes']:
   rng=random.Random(int.from_bytes(seed_bytes(run.seed,m,n),'big'))
   queries=[tuple(entries[i][0] for i in rng.sample(range(m),n)) for _ in range(run.config['microbenchmark_warmups']+run.config['microbenchmark_repetitions'])]
   for i,keys in enumerate(queries):
    evidence,generation=timed(reg.prove_many,keys)
    verified,verification=timed(verify_evidence,reg.root(),keys,evidence)
    assert verified
    run.row('trial',i-run.config['microbenchmark_warmups'],M=m,N=n,
     warmup=i<run.config['microbenchmark_warmups'],query_sha256=hashlib.sha256(b''.join(keys)).hexdigest(),
     proof_generation_ns=generation,proof_verification_ns=verification,verification_success=verified,
     decision='ACCEPT',reason='PROOF_VALID',**components(evidence))
 run.close()
def run(run):
 run.checkpoint(mode='fresh process per build; proof queries only on build 0')
 run.row('dispatch',-1,registry_sizes=run.config['registry_sizes'])
 for m in run.config['registry_sizes']:
  for build in range(run.config['build_repetitions']):
   subprocess.run([sys.executable,__file__,'--run',str(run.path),'--child',str(m),str(build)],check=True)
if __name__=='__main__':
 import argparse
 parser=argparse.ArgumentParser();parser.add_argument('--run',required=True);parser.add_argument('--child',nargs=2,type=int);args=parser.parse_args()
 r=Run(args.run)
 if args.child:child(r,*args.child)
 else:
  r.begin('E2')
  try:run(r)
  except BaseException as exc:r.fail(exc);raise
  finally:r.close()

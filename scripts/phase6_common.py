"""Experiment-only fixtures, append-only rows and frozen provenance."""
from pathlib import Path
from dataclasses import asdict,replace
from time import perf_counter_ns,monotonic_ns,sleep
from datetime import datetime,timezone
import collections,csv,hashlib,importlib.metadata,json,math,os,platform,random,resource,statistics,subprocess,sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'src'))
from sb_zebracpa.common.models import Ring,Message,Signature
from sb_zebracpa.zebracpa.adapter import ZebraCPAAuthentication
from sb_zebracpa.zebracpa.backend import ZebraCPA
from sb_zebracpa.state.registry import VehicleStateRegistry
from sb_zebracpa.state.hashing import derive_registry_key
from sb_zebracpa.state.integration import vehicle_registry_key,prove_ring,verify_ring_state
from sb_zebracpa.state.proofs import verify_evidence
from sb_zebracpa.state.serialization import encode_multiproof
from sb_zebracpa.state.records import encode_record
from sb_zebracpa.ledger.anchor_contract import AnchorContract,historical_reader
from sb_zebracpa.ledger.besu import endpoints,healthcheck
from sb_zebracpa.ledger.finality import QuorumFinalityProvider
from sb_zebracpa.ledger.metrics import jsonable
from sb_zebracpa.state_bound import *
TAGS={}  # Publication snapshot has no development-history tags.
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT,text=True).strip()
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def utc():return datetime.now(timezone.utc).isoformat()
def load(path):return json.loads(Path(path).read_text())
def save_new(path,data):
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('x') as f:json.dump(jsonable(data),f,indent=2);f.write('\n')
def source_paths():
 return sorted(set(p for pattern in ('scripts/*phase6*.py','configs/phase6*.json','requirements-phase6.txt','tests/test_phase6*.py') for p in ROOT.glob(pattern)))
def source_hashes():return {str(p.relative_to(ROOT)):sha(p) for p in source_paths()}
def frozen_check():
 for path,digest in frozen_hashes().items():
  if not (ROOT/path).is_file() or sha(ROOT/path)!=digest:
   raise ValueError('publication source changed: '+path)
def frozen_hashes():
 return load(ROOT/'publication_manifest.json')['sha256']
def environment():
 cpu=next((line.split(':',1)[1].strip() for line in Path('/proc/cpuinfo').read_text().splitlines() if line.startswith('model name')),'unknown')
 return dict(python=sys.version,os=platform.platform(),kernel=platform.release(),cpu_model=cpu,
 logical_cpus=os.cpu_count(),meminfo=Path('/proc/meminfo').read_text().splitlines()[:3],
 loadavg=os.getloadavg(),packages={d.metadata['Name']:d.version for d in importlib.metadata.distributions()},
 gcc=subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],
 docker=subprocess.check_output(['docker','--version'],text=True).strip(),
 compose=subprocess.check_output(['docker','compose','version'],text=True).strip(),
 running_containers=subprocess.check_output(['docker','ps','--format','{{.Names}}'],text=True).splitlines(),
 clock=vars(__import__('time').get_clock_info('perf_counter')),native_library_sha256=sha(ROOT/'build/libzebracpa.so'))
def seed_bytes(*parts):return hashlib.sha256('/'.join(map(str,parts)).encode()).digest()
def timed(function,*args,**kwargs):
 begin=perf_counter_ns();value=function(*args,**kwargs);return value,perf_counter_ns()-begin

def stats(values):
 values=list(values)
 if not values:return None
 ordered=sorted(values)
 return dict(count=len(values),mean=statistics.mean(values),median=statistics.median(values),
 sample_stddev=statistics.stdev(values) if len(values)>1 else 0.0,
 p95=ordered[math.ceil(.95*len(values))-1],min=ordered[0],max=ordered[-1])

class Run:
 def __init__(self,path):
  self.path=Path(path).resolve();self.meta=load(self.path/'run.json');self.config=self.meta['configuration']
  self.seed=self.config['seed'];self.writer=None;self.experiment=None
 def begin(self,experiment,suffix=''):
  self.experiment=experiment;self.writer=(self.path/(experiment+suffix+'.jsonl')).open('x')
 def row(self,kind,trial,**values):
  row=dict(experiment=self.experiment,run_id=self.meta['run_id'],trial=trial,seed=self.seed,
   measured_source_commit=self.meta['measured_source_commit'],config_sha256=self.meta['config_sha256'],
   timestamp=utc(),kind=kind,**values)
  row.setdefault("valid",True)
  row.setdefault("decision",None)
  row.setdefault("reason","NOT_APPLICABLE")
  self.writer.write(json.dumps(jsonable(row),separators=(',',':'))+'\n');self.writer.flush()
 def close(self):
  if self.writer:self.writer.close()
 def fail(self,exc):
  if self.writer:self.row('failure',-1,valid=False,validity_error=str(exc))
  self.close()
 def checkpoint(self,**kw):save_new(self.path/(self.experiment+'-environment.json'),dict(environment=environment(),**kw))

class Crypto:
 def __init__(self,config,n,label,count=None):
  self.c=config;self.n=n;self.auth=ZebraCPAAuthentication()
  self.auth.context=ZebraCPA(n,config['tau_a'],config['tau_rs'],test_seed=seed_bytes(config['seed'],label,n))
  self.pp=self.auth.context.public_parameters
  self.pairs=[self.auth.keygen(self.pp) for _ in range(count or n)]
  self.ring=Ring(tuple(k.public_key for k in self.pairs[:n]))
 def request(self,index,ring=None,signer=None):
  ring=ring or self.ring;signer=signer or self.pairs[0]
  message=Message(hashlib.shake_256(seed_bytes(self.c['seed'],self.n,index)).digest(self.c['message_bytes']))
  return AuthenticationInput(self.pp,ring,message,self.auth.sign(self.pp,signer,ring,message))
 def requests(self,total):return [self.request(i) for i in range(total)]
 def close(self):self.auth.close()

def registry(config,public_keys=(),size=None):
 m=size or config['normal_registry_size'];reg=VehicleStateRegistry()
 real=tuple(vehicle_registry_key(pk) for pk in public_keys)
 for key in real:reg.register(key,config['domain_id'],bytes(32))
 for i in range(m-len(real)):
  material=seed_bytes(config['seed'],'registry',i)
  reg.register(derive_registry_key(material),config['domain_id'],hashlib.sha256(material).digest())
 return reg

def components(evidence,request=None):
 e=evidence.evidence if hasattr(evidence,'evidence') else evidence
 proof=encode_multiproof(e.proof,tuple(entry.key for entry in e.entries))
 result=dict(multiproof_bytes=len(proof),authenticated_record_bytes=sum(46 for entry in e.entries if entry.record is not None),
 application_root_bytes=32,registry_version_bytes=8,frontier_slots=e.proof.frontier_count,
 frontier_hashes=len(e.proof.hashes),canonical_transport_mapping_bytes=None,
 mapping_note='No canonical mapping/envelope wire format; mapping reported as logical integer count only.',
 mapping_logical_integer_count=len(evidence.caller_to_canonical) if hasattr(evidence,'caller_to_canonical') else 0,
 state_debug_json_bytes=len(json.dumps(jsonable(evidence),separators=(',',':')).encode()))
 result['state_evidence_component_bytes']=result['multiproof_bytes']+result['authenticated_record_bytes']+40
 if request:result.update(signature_bytes=len(request.signature.encoded),public_key_bytes=len(request.ring.public_keys[0]),secret_key_bytes=512)
 return result

def transport(evidence):
 e=evidence.evidence
 return dict(root=e.root.hex(),version=e.registry_version,keys=[entry.key.hex() for entry in e.entries],
 records=[None if entry.record is None else encode_record(entry.record).hex() for entry in e.entries],
 proof=encode_multiproof(e.proof,tuple(entry.key for entry in e.entries)).hex())

def request_hash(request):
 return hashlib.sha256(request.public_parameters+b''.join(request.ring.public_keys)+request.message.payload+request.signature.encoded).hexdigest()

class Ledger:
 def __init__(self,run,label):
  self.run=run;self.config=load(ROOT/'configs/besu/qbft4/network.json')
  artifact=load(ROOT/'contracts/artifacts/StateAnchorRegistry.json')
  self.rpcs=endpoints(self.config);key=(ROOT/'configs/besu/qbft4/accounts/authority.key').read_text().strip()
  self.anchor=AnchorContract(self.config['validators'][0]['rpc_url'],artifact,private_key=key,chain_id=self.config['chain_id'])
  receipt,code,timing=self.anchor.deploy()
  save_new(run.path/(label+'-deployment.json'),dict(address=self.anchor.contract.address,chain_id=self.config['chain_id'],
   tx_hash=bytes(receipt['transactionHash']),block_number=receipt['blockNumber'],block_hash=bytes(receipt['blockHash']),
   gas_used=receipt['gasUsed'],runtime_sha256=hashlib.sha256(code).hexdigest(),timing=timing))
  self.fin=QuorumFinalityProvider(self.rpcs,historical_reader(artifact))
  self.latest=QuorumLatestFinalizedProvider(self.rpcs,self.config['chain_id'])
 def reference(self,minimum):
  deadline=monotonic_ns()+self.run.config['rpc_deadline_seconds']*10**9
  while monotonic_ns()<deadline:
   reference=self.latest.observe()
   if reference is not None and reference.block_number>=minimum:return reference
   sleep(self.run.config['poll_interval_seconds'])
  raise TimeoutError('latest-finalized quorum unavailable')
 def verifier(self,crypto):
  return ZebraCPAStateBoundVerifier(crypto.auth,chain_id=self.config['chain_id'],
   contract_address=bytes.fromhex(self.anchor.contract.address[2:]),validator_ids=tuple(self.rpcs))
 def context(self,reg,ring,evidence=None):
  evidence=evidence or prove_ring(reg,ring.public_keys)
  receipt=self.anchor.anchor_snapshot(reg.snapshot());fin,_,_=self.fin.wait(receipt)
  ref=self.reference(receipt.block_number)
  return StateBoundContext(receipt,fin,ref,evidence)
 def renew(self,reg,ring,index):
  reg.update(vehicle_registry_key(ring.public_keys[-1]),metadata_hash=seed_bytes('renew',index))
  return self.context(reg,ring)

def result_fields(result):return dict(decision=result.decision.name,reason=result.reason.value,**asdict(result.timings))

def run_driver(experiment,function):
 import argparse
 parser=argparse.ArgumentParser();parser.add_argument('--run',required=True);args=parser.parse_args()
 run=Run(args.run);run.begin(experiment)
 try:function(run)
 except BaseException as exc:run.fail(exc);raise
 finally:run.close()

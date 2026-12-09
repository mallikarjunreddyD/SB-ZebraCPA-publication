"""Harness tests for paired accounting, outliers, exclusive outputs and profiles."""
import importlib.util,io,json,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'scripts'))
from phase6_common import stats,save_new,load
from aggregate_phase6 import summarize
class Phase6HarnessTests(unittest.TestCase):
 def test_outliers_and_nearest_rank(self):
  result=stats([1,2,3,4,1000])
  self.assertEqual(result['max'],1000);self.assertEqual(result['p95'],1000)
  self.assertEqual(result['count'],5);self.assertEqual(result['median'],3)
 def test_exclusive_outputs_do_not_overwrite(self):
  with tempfile.TemporaryDirectory() as directory:
   path=Path(directory)/'result.json';save_new(path,{'first':1})
   with self.assertRaises(FileExistsError):save_new(path,{'second':2})
   self.assertEqual(load(path),{'first':1})
 def test_warmups_excluded_and_negative_pair_preserved(self):
  rows=[dict(kind='trial',N=6,warmup=True,incremental_latency_ns=999,decision='ACCEPT',reason='ACCEPT'),
        dict(kind='trial',N=6,warmup=False,incremental_latency_ns=-10,decision='ACCEPT',reason='ACCEPT')]
  result=summarize(rows);self.assertEqual(result['measured_trial_count'],1)
  self.assertEqual(result['warmup_trial_count'],1)
  self.assertEqual(result['groups'][0]['metrics']['incremental_latency_ns']['min'],-10)
 def test_explicit_full_smoke_configuration(self):
  full=load(ROOT/'configs/phase6.json');smoke=load(ROOT/'configs/phase6_smoke.json')
  self.assertEqual(full['microbenchmark_repetitions'],200);self.assertEqual(full['microbenchmark_warmups'],20)
  self.assertEqual(full['registry_sizes'],[1000,10000,100000])
  self.assertEqual(smoke['microbenchmark_repetitions'],2)
  self.assertNotEqual(full['classification'],smoke['classification'])

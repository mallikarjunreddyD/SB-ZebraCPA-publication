"""Signing-mode boundary regression tests; no timing-based assertions."""
import ctypes as C
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dataclasses import replace
from sb_zebracpa.zebracpa.backend import ZebraCPA, SignMode, SigningLimitError
from sb_zebracpa.zebracpa.serialization import pack_signature
from sb_zebracpa.experiments.e0 import execute, summarize
from sb_zebracpa.experiments.harness import Component, Dependencies, run_experiment
from sb_zebracpa.common.config import ExperimentConfig
ROOT=Path(__file__).resolve().parents[1]

class SigningModeTests(unittest.TestCase):
    def test_modes_equal_and_benchmark_has_no_internal_verifier(self):
        for n in (6,10,20):
            with ZebraCPA(n,2,2,test_seed=bytes(32)) as validate, ZebraCPA(n,2,2,test_seed=bytes(32)) as benchmark:
                kv=[validate.keygen() for _ in range(n)]
                kb=[benchmark.keygen() for _ in range(n)]
                for signer in (0,n//2,n-1):
                    before=validate.test_verify_calls
                    validated=validate.sign(bytes(5120),kv,signer,max_attempts=10000)
                    self.assertEqual(validate.test_verify_calls-before,1)
                    before=benchmark.test_verify_calls
                    measured=benchmark.sign(bytes(5120),kb,signer,max_attempts=10000,mode=SignMode.BENCHMARK)
                    self.assertEqual(benchmark.test_verify_calls,before)
                    self.assertEqual(measured.signature,validated.signature)
                    self.assertEqual(measured.attempts,validated.attempts)
                    self.assertTrue(benchmark.verify(bytes(5120),kb,measured.signature)[0])
                    self.assertEqual(benchmark.test_verify_calls,before+1)
                    self.assertTrue(validate.verify(bytes(5120),kv,validated.signature)[0])

    def test_modes_preserve_retry_limit_and_input_checks(self):
        for mode in SignMode:
            with ZebraCPA(6,2,2,test_seed=bytes(32)) as c:
                keys=[c.keygen() for _ in range(6)]
                c.force_test_rejections(1)
                with self.assertRaises(SigningLimitError):c.sign(b"x",keys,0,max_attempts=1,mode=mode)
                sig=c.sign(b"x",keys,0,max_attempts=10000,mode=mode)
                self.assertTrue(c.verify(b"x",keys,sig.signature)[0])
                with self.assertRaises(ValueError):
                    c.sign_native(b"x",c.ring_array(keys),0,keys[1],mode=mode)
                with self.assertRaises(ValueError):c.sign(b"x",keys,0,mode=42)
        with ZebraCPA(6,2,2) as production:
            with self.assertRaises(ValueError):_ = production.test_verify_calls

    def test_failed_external_verification_is_recorded_once(self):
        settings=json.loads((ROOT/"configs/zebracpa.json").read_text())
        config=replace(ExperimentConfig.load(ROOT/"configs/default.json"),ring_sizes=(6,),crypto_trials=1)
        deps=Dependencies({"authentication":Component(settings,"E0 failure-recording test",True)},{"E0":execute})
        original=ZebraCPA.sign_native
        calls=[]
        def spy(context,*args,**kwargs):
            calls.append(kwargs["mode"])
            return original(context,*args,**kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(ZebraCPA,"verify_native",return_value=(False,.1)) as verify,patch.object(ZebraCPA,"sign_native",spy):
                with self.assertRaisesRegex(RuntimeError,"FAILED"):
                    run_experiment("E0",config,deps,Path(tmp),ROOT)
                self.assertEqual(verify.call_count,1)
                self.assertEqual(calls,[SignMode.BENCHMARK])
            manifest=json.loads(next(Path(tmp).glob("*.manifest.json")).read_text())
            self.assertEqual(manifest["status"],"failed")
            self.assertEqual(manifest["trials_written"],1)
            rows=[json.loads(line) for line in Path(manifest["output"]).read_text().splitlines()]
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0]["trial_status"],"FAILED")
            self.assertEqual(rows[0]["decision"],"0")
            with self.assertRaises(ValueError):summarize(Path(manifest["output"]),Path(tmp)/"summary.csv")

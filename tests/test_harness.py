from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from sb_zebracpa.common.config import ExperimentConfig
from sb_zebracpa.common.models import VerificationDecision
from sb_zebracpa.common.seeding import trial_seed
from sb_zebracpa.metrics.results import TrialResult, ResultWriter
from sb_zebracpa.metrics.timing import EventRecorder
from sb_zebracpa.experiments.harness import Component, Dependencies, MissingDependencies, run_experiment, trial_plan, REQUIREMENTS
from sb_zebracpa.experiments.cli import main

ROOT = Path(__file__).resolve().parents[1]

class HarnessTests(unittest.TestCase):
    def config(self):
        return ExperimentConfig.load(ROOT / "configs/default.json")

    def test_agreed_configuration(self):
        c = self.config()
        self.assertEqual(c.ring_sizes, (6, 10, 20))
        self.assertEqual(c.registry_sizes, (1000, 10000, 100000))
        self.assertEqual(c.message_size_bytes, 5120)
        self.assertEqual(c.crypto_trials, 200)
        self.assertEqual((c.qbft_validators, c.qbft_block_period_seconds), (4, 1))
        self.assertEqual(c.freshness_bounds_blocks, (1, 2, 5))
        self.assertEqual(c.evidence_delays_ms, (0, 50, 100, 250, 500, 1000))

    def test_invalid_configuration(self):
        base = json.loads((ROOT / "configs/default.json").read_text())
        for mutation in ({"crypto_trials": 0}, {"ring_sizes": []},
                         {"crypto_trials": True}, {"evidence_delays_ms": [-1]},
                         {"unknown": 1}, {"ring_sizes": [6, 6]}):
            with self.subTest(mutation=mutation), TemporaryDirectory() as tmp:
                path = Path(tmp) / "config.json"
                path.write_text(json.dumps(base | mutation))
                with self.assertRaises(ValueError):
                    ExperimentConfig.load(path)

    def test_decision_enum(self):
        self.assertEqual([d.value for d in VerificationDecision], ["1", "0", "BOT"])

    def test_jsonl_serialization_and_no_overwrite(self):
        row = TrialResult("E0", "trial", "2026-10-09T00:00:00+00:00", 42,
                          decision=VerificationDecision.DEFER)
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "raw.jsonl"
            with ResultWriter(path) as writer:
                writer.write(row)
            parsed = json.loads(path.read_text())
            self.assertEqual(parsed["decision"], "BOT")
            self.assertIsNone(parsed["proof_verification_time_ms"])
            self.assertEqual(parsed["random_seed"], 42)
            with self.assertRaises(FileExistsError):
                with ResultWriter(path):
                    pass

    def test_invalid_metric(self):
        for value in (-1.0, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                TrialResult("E0", "x", "t", 1, sign_time_ms=value).to_dict()

    def test_monotonic_timing(self):
        times = iter([1000000, 4500000])
        recorder = EventRecorder(lambda: next(times))
        start = recorder.record("sign_start")
        end = recorder.record("sign_end")
        self.assertEqual(recorder.elapsed_ms(start, end), 3.5)
        self.assertEqual(len(recorder.serialize()), 2)
        with self.assertRaises(ValueError):
            recorder.elapsed_ms(end, start)

    def test_deterministic_seeding(self):
        self.assertEqual(trial_seed(1, "E0", {"a": 1, "b": 2}, 0),
                         trial_seed(1, "E0", {"b": 2, "a": 1}, 0))
        seeds = {trial_seed(1, exp, {"ring_size": n}, r)
                 for exp in REQUIREMENTS for n in (6, 10, 20) for r in range(10)}
        self.assertEqual(len(seeds), 180)

    def test_matrix_and_boundaries(self):
        c = self.config()
        self.assertEqual(len(list(trial_plan("E0", c))), 600)
        self.assertEqual(len(list(trial_plan("E2", c))), 1800)
        self.assertEqual(len(list(trial_plan("E5", c))), 3600)
        e4 = list(trial_plan("E4", c))
        for bound in c.freshness_bounds_blocks:
            ages = {t.parameters["state_age"] for t in e4
                    if t.parameters["freshness_bound"] == bound}
            self.assertTrue({bound - 1, bound, bound + 1} <= ages)

    def test_every_experiment_refuses_missing_dependencies(self):
        for experiment in REQUIREMENTS:
            with self.subTest(experiment=experiment), self.assertRaises(MissingDependencies):
                Dependencies({}, {}).validate(experiment)

    def test_unreviewed_component_is_blocked(self):
        deps = Dependencies({"authentication": Component(object(), "unit test")}, {"E0": lambda *a: None})
        with self.assertRaises(MissingDependencies):
            deps.validate("E0")

    def test_failure_manifest_has_no_raw_rows(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp)
            with self.assertRaises(MissingDependencies):
                run_experiment("E0", self.config(), Dependencies({}, {}), output, ROOT)
            manifest = json.loads(next(output.glob("*.manifest.json")).read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual(manifest["trials_written"], 0)
            self.assertFalse(list(output.glob("*.events.jsonl")))
            self.assertFalse([p for p in output.glob("*.jsonl")])

    def test_executor_integration_test_double_only(self):
        def execute(trial, components, recorder):
            recorder.record("verify_start")
            recorder.record("verify_end")
            return TrialResult(trial.experiment_id, trial.trial_id, "test", trial.random_seed)
        # Local test wiring only; production CLI never registers this component.
        deps = Dependencies({"authentication": Component(object(), "TEST ONLY", True)}, {"E0": execute})
        with TemporaryDirectory() as tmp:
            path = run_experiment("E0", replace(self.config(), crypto_trials=1), deps, Path(tmp), ROOT)
            self.assertEqual(len(path.read_text().splitlines()), 3)
            events = next(Path(tmp).glob("*.events.jsonl"))
            self.assertEqual(len(events.read_text().splitlines()), 3)
            manifest = json.loads(next(Path(tmp).glob("*.manifest.json")).read_text())
            self.assertEqual(manifest["status"], "completed")

    def test_executor_failure_logged(self):
        def fail(*args):
            raise RuntimeError("test failure")
        deps = Dependencies({"authentication": Component(object(), "TEST ONLY", True)}, {"E0": fail})
        with TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                run_experiment("E0", self.config(), deps, Path(tmp), ROOT)
            manifest = json.loads(next(Path(tmp).glob("*.manifest.json")).read_text())
            self.assertIn("test failure", manifest["error"])
            self.assertEqual(manifest["status"], "failed")

    def test_cli_plan(self):
        self.assertEqual(main(["E0", "--config", str(ROOT / "configs/default.json"), "--plan"]), 0)

if __name__ == "__main__":
    unittest.main()

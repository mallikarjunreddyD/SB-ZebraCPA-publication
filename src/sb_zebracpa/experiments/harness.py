from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import itertools
import json
import logging
import platform
from pathlib import Path
import subprocess
import uuid
from typing import Callable, Protocol

from sb_zebracpa import __version__
from sb_zebracpa.common.config import ExperimentConfig
from sb_zebracpa.common.seeding import trial_seed
from sb_zebracpa.metrics.results import TrialResult, ResultWriter
from sb_zebracpa.metrics.timing import EventRecorder

REQUIREMENTS = {
    "E0": ("authentication",),
    "E1": ("authentication", "registry", "blockchain", "verifier"),
    "E2": ("registry",),
    "E3": ("authentication", "registry", "blockchain", "verifier"),
    "E4": ("authentication", "registry", "blockchain", "verifier"),
    "E5": ("authentication", "registry", "blockchain", "verifier"),
}

class MissingDependencies(RuntimeError):
    pass

@dataclass(frozen=True)
class TrialSpec:
    experiment_id: str
    trial_id: str
    random_seed: int
    repetition: int
    parameters: dict

class TrialExecutor(Protocol):
    def __call__(self, trial: TrialSpec, components: dict,
                 recorder: EventRecorder) -> TrialResult: ...

@dataclass(frozen=True)
class Component:
    implementation: object
    provenance: str
    research_ready: bool = False
    # An explicit review declaration, not an automated proof of fidelity.

@dataclass
class Dependencies:
    components: dict[str, Component]
    executors: dict[str, TrialExecutor]

    def validate(self, experiment_id: str):
        if experiment_id not in REQUIREMENTS:
            raise ValueError(f"Unknown experiment {experiment_id}")
        missing = [name for name in REQUIREMENTS[experiment_id]
                   if name not in self.components or
                   not self.components[name].research_ready or
                   not self.components[name].provenance.strip() or
                   self.components[name].implementation is None]
        if experiment_id not in self.executors or not callable(self.executors[experiment_id]):
            missing.append("experiment executor")
        if missing:
            raise MissingDependencies(f"{experiment_id} requires reviewed real implementations: "
                                      + ", ".join(missing))

def trial_plan(experiment_id: str, config: ExperimentConfig):
    if experiment_id not in REQUIREMENTS:
        raise ValueError(f"Unknown experiment {experiment_id}")
    axes = {"ring_size": config.ring_sizes}
    if experiment_id != "E0":
        axes["registry_size"] = (config.registry_sizes if experiment_id == "E2"
                                  else (config.default_registry_size,))
    if experiment_id == "E4":
        axes["freshness_bound"] = config.freshness_bounds_blocks
        # Inclusive boundary, one below and one above; h is a later fixture.
        axes["state_age"] = tuple(range(max(config.freshness_bounds_blocks) + 3))
    if experiment_id == "E5":
        axes["injected_delay_ms"] = config.evidence_delays_ms
    keys = list(axes)
    for configuration_index, values in enumerate(itertools.product(*axes.values())):
        params = dict(zip(keys, values))
        params["message_size_bytes"] = config.message_size_bytes
        for repetition in range(config.crypto_trials):
            yield TrialSpec(experiment_id, f"{experiment_id}-{configuration_index:04d}-{repetition:04d}",
                            trial_seed(config.master_seed, experiment_id, params, repetition),
                            repetition, params.copy())

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def commit_version(repository: Path):
    try:
        return subprocess.check_output(["git", "-C", str(repository), "rev-parse", "HEAD"],
                                       stderr=subprocess.DEVNULL, text=True, timeout=5).strip()
    except (OSError, subprocess.SubprocessError):
        return None

def run_experiment(experiment_id: str, config: ExperimentConfig, dependencies: Dependencies,
                   output_directory: Path, repository: Path) -> Path:
    output_directory.mkdir(parents=True, exist_ok=True)
    run_id = f"{experiment_id}-{uuid.uuid4().hex}"
    output = output_directory / f"{run_id}.jsonl"
    manifest_path = output_directory / f"{run_id}.manifest.json"
    logger = logging.getLogger(run_id)
    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(output_directory / f"{run_id}.log", encoding="utf-8")
    logger.addHandler(handler)
    manifest = {"schema_version": 1, "experiment_id": experiment_id,
                "config": asdict(config), "software_version": __version__,
                "commit": commit_version(repository), "start_time": utc_now(),
                "host": platform.node(), "platform": platform.platform(),
                "python": platform.python_version(), "output": str(output),
                "components": {k: v.provenance for k, v in dependencies.components.items()},
                "status": "running", "trials_written": 0}
    logger.info("Run metadata: %s", json.dumps(manifest))
    try:
        dependencies.validate(experiment_id)
        components = {k: v.implementation for k, v in dependencies.components.items()}
        with ResultWriter(output) as writer, (output_directory / f"{run_id}.events.jsonl").open(
                "x", encoding="utf-8") as events:
            for trial in trial_plan(experiment_id, config):
                recorder = EventRecorder()
                result = dependencies.executors[experiment_id](trial, components, recorder)
                if (result.experiment_id, result.trial_id, result.random_seed) != (
                        trial.experiment_id, trial.trial_id, trial.random_seed):
                    raise ValueError("Executor changed trial identity or seed")
                writer.write(result)
                events.write(json.dumps({"trial_id": trial.trial_id,
                                         "events": recorder.serialize()}) + "\n")
                events.flush()
                manifest["trials_written"] += 1
                if result.trial_status == "FAILED":
                    raise RuntimeError(f"Trial {trial.trial_id} FAILED: {result.failure_reason}")
        manifest["status"] = "completed"
        return output
    except Exception as exc:
        manifest["status"] = "failed"
        manifest["error"] = f"{type(exc).__name__}: {exc}"
        logger.exception("Run failed")
        raise
    finally:
        manifest["end_time"] = utc_now()
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        logger.info("Run ended: %s", manifest["status"])
        logger.removeHandler(handler)
        handler.close()

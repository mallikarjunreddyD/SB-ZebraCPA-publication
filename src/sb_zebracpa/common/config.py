from dataclasses import dataclass, fields
import json
from pathlib import Path

@dataclass(frozen=True)
class ExperimentConfig:
    ring_sizes: tuple[int, ...]
    registry_sizes: tuple[int, ...]
    default_registry_size: int
    message_size_bytes: int
    freshness_bounds_blocks: tuple[int, ...]
    evidence_delays_ms: tuple[int, ...]
    crypto_trials: int
    qbft_validators: int
    qbft_block_period_seconds: int
    master_seed: int

    @classmethod
    def load(cls, path: str | Path) -> "ExperimentConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        expected = {f.name for f in fields(cls)}
        if set(data) != expected:
            raise ValueError(f"Configuration keys must be {sorted(expected)}")
        sequence_names = {"ring_sizes", "registry_sizes", "freshness_bounds_blocks", "evidence_delays_ms"}
        for name, value in data.items():
            values = value if name in sequence_names else [value]
            if name in sequence_names and (not isinstance(value, list) or not value):
                raise ValueError(f"{name} must be a nonempty list")
            minimum = 0 if name in {"master_seed", "evidence_delays_ms", "freshness_bounds_blocks"} else 1
            if any(type(v) is not int or v < minimum for v in values):
                raise ValueError(f"Invalid values for {name}")
            if name in sequence_names:
                if len(set(value)) != len(value):
                    raise ValueError(f"Duplicate values for {name}")
                data[name] = tuple(value)
        config = cls(**data)
        if config.default_registry_size not in config.registry_sizes:
            raise ValueError("default_registry_size must be in registry_sizes")
        if max(config.ring_sizes) > min(config.registry_sizes):
            raise ValueError("Ring cannot exceed registry size")
        return config

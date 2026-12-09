"""Algorithm-only timing hooks; serialization/disk logging are caller-controlled."""
from dataclasses import dataclass
from time import perf_counter_ns

@dataclass(frozen=True, slots=True)
class Measurement:
    value: object
    elapsed_ns: int

def measure(operation, *args, **kwargs):
    start = perf_counter_ns()
    value = operation(*args, **kwargs)
    elapsed = perf_counter_ns()-start
    return Measurement(value, elapsed)

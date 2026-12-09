"""Monotonic engineering timings; no freshness interpretation."""
from dataclasses import asdict
import math
import statistics

def stats(values):
    if not values:
        return None
    ordered = sorted(values)
    return dict(count=len(values), mean=statistics.mean(values),
                median=statistics.median(values),
                sample_stddev=statistics.stdev(values) if len(values)>1 else 0.0,
                p95=ordered[math.ceil(.95*len(values))-1], min=min(values), max=max(values))

def jsonable(value):
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if hasattr(value, "__dataclass_fields__"):
        return jsonable(asdict(value))
    if isinstance(value, dict):
        return {k: jsonable(v) for k,v in value.items()}
    if isinstance(value, (tuple, list)):
        return [jsonable(v) for v in value]
    return value

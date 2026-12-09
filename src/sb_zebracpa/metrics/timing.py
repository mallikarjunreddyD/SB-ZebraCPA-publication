from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from time import perf_counter_ns
from typing import Callable

@dataclass(frozen=True)
class Event:
    name: str
    monotonic_ns: int
    timestamp: str

class EventRecorder:
    """Per-trial clock domain. Wall clock labels never determine elapsed time."""
    def __init__(self, clock: Callable[[], int] = perf_counter_ns):
        self.clock = clock
        self.events: list[Event] = []

    def record(self, name: str) -> Event:
        event = Event(name, self.clock(), datetime.now(timezone.utc).isoformat())
        self.events.append(event)
        return event

    def elapsed_ms(self, start: Event, end: Event) -> float:
        if start not in self.events or end not in self.events:
            raise ValueError("Events must belong to this recorder")
        if end.monotonic_ns < start.monotonic_ns:
            raise ValueError("Events are out of order")
        return (end.monotonic_ns - start.monotonic_ns) / 1_000_000

    def serialize(self) -> list[dict]:
        return [asdict(event) for event in self.events]

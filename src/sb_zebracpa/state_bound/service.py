"""Explicit evidence acquisition wrapper; never falls back to base authentication."""
from dataclasses import replace
from time import perf_counter_ns
from sb_zebracpa.ledger.rpc import RpcError
from .models import StateBoundContext

class OnlineVerificationService:
    def __init__(self, verifier, finality_provider, latest_provider):
        self.verifier, self.finality_provider, self.latest_provider = verifier, finality_provider, latest_provider
    def verify_online(self, auth_input, anchor_receipt, state_evidence, delta, policy=None):
        start = perf_counter_ns()
        def acquire(function):
            begin = perf_counter_ns()
            try:
                value = function()
            except (RpcError, OSError, TimeoutError):
                value = None
            return value, perf_counter_ns()-begin
        finality, tf = acquire(lambda: None if anchor_receipt is None else
                               self.finality_provider.observe_finality(anchor_receipt))
        reference, tr = acquire(self.latest_provider.observe)
        context = StateBoundContext(anchor_receipt, finality, reference, state_evidence)
        result = self.verifier.verify(auth_input, context, delta, policy)
        timings = replace(result.timings, T_anchor_finality_observation_ns=tf,
                          T_latest_reference_observation_ns=tr, T_total_online_ns=perf_counter_ns()-start)
        return replace(result, timings=timings)

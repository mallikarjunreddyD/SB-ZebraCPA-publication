"""Native E0 executor registered with the Phase-1 harness."""
import csv
import hashlib
import json
import math
import statistics as st
from dataclasses import replace
from pathlib import Path
from sb_zebracpa.zebracpa.backend import ZebraCPA, SignMode
from sb_zebracpa.zebracpa.serialization import pack_signature, unpack_signature
from sb_zebracpa.zebracpa.backend import NativeSignature
from sb_zebracpa.common.models import VerificationDecision
from sb_zebracpa.metrics.results import TrialResult
from sb_zebracpa.experiments.harness import Component, Dependencies, TrialSpec, run_experiment, utc_now

def execute(trial,components,recorder):
    settings=components["authentication"]
    n=trial.parameters["ring_size"]
    seed=hashlib.sha256(f"ZebraCPA/E0/test-only/{trial.random_seed}".encode()).digest()
    message=hashlib.shake_256(b"ZebraCPA/E0/message/"+seed).digest(trial.parameters["message_size_bytes"])
    with ZebraCPA(n,settings["tau_a"],settings["tau_rs"],test_seed=seed) as c:
        single=c.keygen()
        keys,ring_ms=c.keygen_ring()
        ring=c.ring_array(keys)
        signer=(0,n//2,n-1)[trial.repetition%3]
        sig,attempts,sign_ms=c.sign_native(message,ring,signer,keys[signer],max_attempts=settings["safety_limit"], mode=SignMode.BENCHMARK)
        packed=pack_signature(sig,n,c.tau_a,c.tau_rs)
        decoded=unpack_signature(packed,n,c.tau_a,c.tau_rs,NativeSignature)
        valid,verify_ms=c.verify_native(message,ring,decoded)
        return TrialResult(experiment_id=trial.experiment_id,trial_id=trial.trial_id,
            timestamp=utc_now(),random_seed=trial.random_seed,ring_size=n,
            message_size_bytes=len(message),scheme="ZebraCPA",
            decision=VerificationDecision.ACCEPT if valid else VerificationDecision.REJECT,
            trial_status="SUCCESS" if valid else "FAILED",
            failure_reason=None if valid else "External TVer rejected the returned signature",
            tset_time_ms=c.setup_time_ms,tgen_single_time_ms=single.milliseconds,
            tgen_ring_time_ms=ring_ms,sign_time_ms=sign_ms,base_verify_time_ms=verify_ms,
            signing_attempts=attempts,signing_retries=attempts-1,
            public_key_bytes=len(single.public_key),secret_key_bytes=len(single.secret_key),
            signature_bytes=len(packed),signer_index=signer,parameter_set=c.parameter_id,
            test_only_seed=seed.hex())

def summarize(path,output):
    rows=[json.loads(line) for line in path.read_text().splitlines()]
    if any(r.get("trial_status") == "FAILED" for r in rows):
        raise ValueError("Cannot summarize a failed E0 run")
    result=[]
    for n in sorted({r["ring_size"] for r in rows}):
        group=[r for r in rows if r["ring_size"]==n]
        row=dict(N=n,trials=len(group))
        for label,key in (("tset","tset_time_ms"),("tgen_single","tgen_single_time_ms"),
                          ("tgen_ring","tgen_ring_time_ms"),("tsign","sign_time_ms"),
                          ("tver","base_verify_time_ms")):
            v=[r[key] for r in group]
            for suffix,value in (("mean",st.mean(v)),("median",st.median(v)),
                                 ("std",st.stdev(v) if len(v)>1 else 0),
                                 ("p95",sorted(v)[math.ceil(.95*len(v))-1])):
                row[f"{label}_{suffix}_ms"]=value
        attempts=[r["signing_attempts"] for r in group]
        sizes=[r["signature_bytes"] for r in group]
        row.update(mean_sign_attempts=st.mean(attempts),median_sign_attempts=st.median(attempts),
            p95_sign_attempts=sorted(attempts)[math.ceil(.95*len(attempts))-1],
            max_sign_attempts=max(attempts),mean_sign_retries=st.mean(attempts)-1,
            public_key_bytes=group[0]["public_key_bytes"],secret_key_bytes=group[0]["secret_key_bytes"],
            signature_bytes_mean=st.mean(sizes),signature_bytes_p95=sorted(sizes)[math.ceil(.95*len(sizes))-1])
        result.append(row)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=result[0]);writer.writeheader();writer.writerows(result)
    return result

def run_e0(config,output,repository):
    settings=json.loads((repository/"configs/zebracpa.json").read_text())
    calibration=json.loads((repository/settings["calibration_summary"]).read_text())
    if calibration["selected"] != [settings["tau_a"],settings["tau_rs"]]:
        raise ValueError("Parameters differ from calibrated selection")
    raw=repository/calibration["raw"]
    if hashlib.sha256(raw.read_bytes()).hexdigest()!=settings["calibration_raw_sha256"]:
        raise ValueError("Calibration evidence hash mismatch")
    final=calibration["results"][-1]
    if final["phase"]!="final" or not final["stable"] or final["successes"]<3000:
        raise ValueError("Required calibration has not passed")
    # Three excluded warmups per N, exercising first/middle/last signer.
    for n in config.ring_sizes:
        for j in range(3):
            warmup = execute(TrialSpec("E0",f"warmup-{n}-{j}",-(n*10+j),j,
                    {"ring_size":n,"message_size_bytes":config.message_size_bytes}),{"authentication":settings},None)
            if warmup.trial_status == "FAILED":
                raise RuntimeError("E0 warmup external verification failed")
    deps=Dependencies({"authentication":Component(settings,
        "ZebraCPA native Algorithms 1/3-8; docs/zebracpa_implementation_choices.md; correctness/calibration validated",True)},
        {"E0":execute})
    path=run_experiment("E0",config,deps,output,repository)
    # Keep the requested lower-case artifact prefix; update manifest to match.
    target=path.with_name(path.name.replace("E0-","e0_",1));path.rename(target)
    manifest_path=path.with_suffix(".manifest.json")
    manifest=json.loads(manifest_path.read_text())
    manifest.update(output=str(target),warmups_per_ring=3,
        timing="native CLOCK_MONOTONIC; excludes Python, packing, I/O; TSign signing only (BENCHMARK); one external timed TVer is correctness check",
        signing_mode="BENCHMARK",external_verification="one timed TVer per trial; no external retries",
        rng="explicit test-only SHAKE256 benchmark stream; OS getrandom is production default",
        parameters=settings,build=json.loads((repository/"build/libzebracpa.json").read_text()),
        raw_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
        statistics="sample std (ddof=1); nearest-rank p95")
    manifest_path.write_text(json.dumps(manifest,indent=2)+"\n")
    summarize(target,repository/"results/processed/e0_summary.csv")
    return target

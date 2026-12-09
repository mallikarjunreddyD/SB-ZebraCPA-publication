# SB-ZebraCPA reproducibility artifact

Code for the controlled evaluation of state-bound ZebraCPA authentication.
Includes implementation, tests, experiment configurations, a four-validator
Besu/QBFT network and scripts generating CSV tables, JSON summaries and PDF/PNG
figures. No precomputed results or development history are included.

## Install

Use Linux or WSL2 (tested with Python 3.12), Git, GCC, Python venv support,
Docker Engine or Docker Desktop with WSL integration, and Docker Compose v2
or newer. Allow at least 8 GB RAM. Docker must be accessible to your user.

~~~sh
git clone https://github.com/mallikarjunreddyD/SB-ZebraCPA-publication.git
cd SB-ZebraCPA-publication
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-phase6.txt
python -m pip install -e .
python scripts/build_native.py
PYTHONPATH=src python -m unittest discover -s tests -v
docker info
docker compose version
~~~

The dependencies pin the measurement environment. The native backend uses
Linux APIs and requires GCC. Run commands from the repository root.
A downloaded source ZIP needs a local commit before building, because build
and run metadata record Git provenance:

~~~sh
git init -b main
git add .
git commit -m "Initial research artifact"
~~~

Normal clones already have a source commit. The core regression suite contains
113 tests; it does not collect paper measurements.

## Generate tables and figures

Check the environment with the small smoke profile, then run the full profile:

~~~sh
python scripts/phase6_prepare.py --smoke
python scripts/phase6_prepare.py --paper
~~~

Each invocation starts the configured network, deploys experiment contracts,
executes E1–E6 sequentially, generates and validates summaries and figures,
then stops containers. Chain volumes are preserved. Ports 18545–18548 must be
available. The Compose project is sb-zebracpa-publication. Do not run another
network on these ports at the same time. The devnet reserves subnet
10.244.44.0/24; it must not overlap another local Docker network.

The full profile uses 5120-byte messages; ring sizes 6, 10 and 20; registry
sizes 1000, 10000 and 100000; 200 measured microbenchmark trials with 20 excluded
warmups; three registry builds per size; and 30 revocation/evidence-delay trials
per condition. Runtime is several minutes or more, depending on the machine.
Timing values vary with hardware, software and host load. Correctness and sample
completeness determine success.

The launcher prints a unique run ID and output path:

| Output | Directory |
| --- | --- |
| Raw measurements and environment | results/raw/phase6/<run-id>/ |
| CSV tables and JSON summaries | results/processed/phase6/<run-id>/ |
| PDF and PNG figures | results/figures/phase6/<run-id>/ |

Tables are phase6_e1_summary.csv through phase6_e6_summary.csv, with matching
JSON summaries, phase6_summary.json, phase6_communication_storage.json and a
hash manifest. CSV durations use nanoseconds; plots label their displayed units.
Eight plots are saved in both PDF and PNG: cached latency, proof generation,
proof size, proof verification, revocation, freshness, evidence delay and policy.

Smoke outputs, summaries and figures stay under results/smoke/phase6/<run-id>/
and are not paper measurements. Generated output is ignored by Git. Each run
creates new directories and preserves earlier results.

Validate the newest completed full run offline:

~~~sh
python scripts/validate_phase6_artifacts.py
~~~

Select another run by replacing RUN_PATH with its printed path:

~~~sh
python scripts/validate_phase6_artifacts.py --run RUN_PATH
~~~

The launcher already generates all tables and figures. Standalone
aggregate_phase6.py --run RUN_PATH and plot_phase6.py --run RUN_PATH work when
their destination directories do not yet exist. They refuse to overwrite
output. Failed runs retain diagnostics and partial measurements; investigate
the failure before collecting a new run.

## Experiments

| ID | Evaluation |
| --- | --- |
| E1 | Baseline verification versus cached state-bound verification |
| E2 | Registry construction and multiproof scalability |
| E3 | Observed first-safe-reject revocation latency |
| E4 | Freshness at lags 0–6 and windows 1, 2 and 5 |
| E5 | Latest-reference delay, unavailability and recovery |
| E6 | Authenticated domain-policy overhead |

E1's paired increment is total cached overhead; proof verification is measured
separately. E3 measures the executed first-safe-reject pipeline, not a universal
worst-case revocation bound. E4 reuses an established historical anchor and
finality observation as the reference advances. E5 injects delay only in
latest-reference acquisition. E6 retains negative differences and runtime
outliers; these do not establish negative policy cost or a speedup.

Finality uses three agreeing pinned RPC endpoints among four Besu validators.
Independent QBFT commit-seal verification is not implemented. Local host/network
and endpoint configuration are trusted. All bundled private keys are public,
deterministic devnet fixtures and must only be used for this experiment.
Application state roots, versions and ledger heights are distinct.
No separate freshness proof is added.

The cryptographic implementation resolves source ambiguities and uses explicit
experimental parameters, including finite-support Gaussian sampling. Tests
do not establish the security of these choices or validate the source paper's
proof. See [parameters](docs/parameters.md). Only the authentication-critical
path is implemented, not the entire ZebraCPA system or tracing functionality.

## Provenance and third-party code

publication_manifest.json hashes the released files. The launcher verifies
these hashes and records the actual publication commit, source/config hashes
and environment. No development tags or private history are required.
Keep the checkout clean before full evaluation. Intentional modifications
require updating the manifest and committing before measuring again.

This export adapts packaging, provenance checks and output publication.
Core implementation, experiment drivers, experiment parameters and test vectors
are unchanged. Devnet IP addresses are relocated to an isolated subnet. Original measurements are not bundled.

SHAKE code retains its license and provenance in third_party/dilithium_fips202.
No project-wide license has been selected; the third-party license applies
only to that component.

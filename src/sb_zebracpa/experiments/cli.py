import argparse
from pathlib import Path
import sys
from sb_zebracpa.common.config import ExperimentConfig
from sb_zebracpa.experiments.harness import Dependencies, MissingDependencies, run_experiment, trial_plan, REQUIREMENTS

def main(argv=None):
    parser = argparse.ArgumentParser(description="SB-ZebraCPA experimental harness")
    parser.add_argument("experiment", choices=REQUIREMENTS)
    parser.add_argument("--config", type=Path, default=Path("configs/default.json"))
    parser.add_argument("--output", type=Path, default=Path("results/raw"))
    parser.add_argument("--plan", action="store_true", help="Print configuration count; run no measurements")
    args = parser.parse_args(argv)
    try:
        config = ExperimentConfig.load(args.config)
        if args.plan:
            count = sum(1 for _ in trial_plan(args.experiment, config))
            print(f"{args.experiment}: {count} planned trials; no measurements executed")
            return 0
        if args.experiment == "E0":
            from sb_zebracpa.experiments.e0 import run_e0
            print(run_e0(config, args.output, Path.cwd()))
            return 0
        # Later phases remain unavailable until separately implemented.
        path = run_experiment(args.experiment, config, Dependencies({}, {}),
                              args.output, Path.cwd())
        print(path)
        return 0
    except (MissingDependencies, ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())

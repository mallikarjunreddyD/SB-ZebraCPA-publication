"""Build the ZebraCPA C backend; requires GCC or Clang on Linux."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "src/sb_zebracpa/zebracpa/native"

def build(portable=False, sanitize=False):
    destination = ROOT / "build"
    destination.mkdir(exist_ok=True)
    suffix = "_sanitized" if sanitize else "_portable" if portable else ""
    output = destination / ("libzebracpa" + suffix + ".so")
    flags = ["-std=c11", "-D_POSIX_C_SOURCE=200809L", "-fPIC", "-shared",
             "-Wall", "-Wextra", "-Werror", "-Wno-misleading-indentation"]
    flags += ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all"] if sanitize else ["-O3"]
    if not portable:
        flags += ["-march=native"]
    sources = sorted(NATIVE.glob("*.c")) + [ROOT / "third_party/dilithium_fips202/fips202.c"]
    command = ["gcc", *flags, "-I" + str(NATIVE),
               "-I" + str(ROOT / "third_party/dilithium_fips202"),
               *map(str, sources), "-lm", "-o", str(output)]
    subprocess.run(command, check=True)
    metadata = {
        "compiler": subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0],
        "flags": flags, "command": command,
        "build_type": "sanitized" if sanitize else "portable" if portable else "optimized",
        "platform": platform.platform(), "kernel": platform.release(),
        "cpu": subprocess.check_output(["lscpu"], text=True),
        "explicit_intrinsics": "none; no hand-written AVX2/AES; compiler auto-vectorization permitted",
        "commit": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
        "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in sources + sorted(NATIVE.glob("*.h")) +
                          [ROOT / "third_party/dilithium_fips202/fips202.h"]},
        "library_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    }
    (destination / (output.stem + ".json")).write_text(json.dumps(metadata, indent=2) + "\n")
    print(output)
    return output

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--portable", action="store_true")
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    build(args.portable, args.sanitize)

"""Reproduce arithmetic consequences of visually reviewed paper statements.

This is a source audit, NOT a ZebraCPA implementation, sampler, benchmark or test
vector generator. Inputs are transcribed from the identified PDF pages. The script
does not parse equations or automatically establish cryptographic correctness.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path

SOURCE_SHA256 = "cf27165832d0d83e634c09b1aad931754466db4d4d77ae59d199c3a025d69335"

def is_prime(value):
    if value < 2:
        return False
    return all(value % divisor for divisor in range(2, math.isqrt(value) + 1))

def build_audit():
    d, n, m, m_hat = 256, 4, 8, 10
    q, q_hat, q_evaluation = 8380417, 2013265921, 8380416
    bits = (q - 1).bit_length()
    coefficient_count = d * m
    # Smallest whole-byte encoding capable of distinguishing every ternary vector.
    ternary_states = 3 ** coefficient_count
    ternary_bytes = ((ternary_states - 1).bit_length() + 7) // 8
    # Large-sigma continuous approximation only, NOT an exact discrete result.
    one_sigma_probability = math.erf(1 / math.sqrt(2))
    return {
        "kind": "source_consistency_audit_not_benchmark",
        "source_sha256": SOURCE_SHA256,
        "source_pages": [3, 4, 7, 8, 9, 11, 12],
        "moduli": [
            {"location": location, "q": modulus, "prime": is_prime(modulus),
             "q_minus_1_mod_512": (modulus - 1) % 512}
            for location, modulus in [("V-A p7", q), ("VII-A p11", q_evaluation),
                                       ("V-A p7 and VII-A p11 q_hat", q_hat)]
        ],
        "public_key_size": {
            "location": "VII-C p12 versus V-A p7",
            "coefficient_count": n * d,
            "bits_per_coefficient": bits,
            "formula_bytes": n * d * bits // 8,
            "table_IV_bytes": 3584,
            "implied_bits_per_coefficient_in_table": 3584 * 8 // (n * d),
            "difference_bytes": 3584 - n * d * bits // 8,
            "note": "Formula evaluation only; no key serialization was implemented.",
        },
        "secret_key_size": {
            "location": "III-A p3 / Algorithm 6 p8 versus VII-C p12",
            "coefficient_count": coefficient_count,
            "binary_packing_bytes": coefficient_count // 8,
            "if_B_equals_1_ternary_minimum_bytes": ternary_bytes,
            "note": "B=1 is a conditional illustration, NOT an adopted parameter.",
        },
        "tmatg_dimensions": [
            {"N": ring_size, "input_columns": m_hat + 2 * ring_size,
             "T_columns": m_hat, "K_columns": ring_size,
             "product_length": m_hat + ring_size,
             "printed_error_length": m_hat + 2 * ring_size,
             "length_mismatch": ring_size}
            for ring_size in [6, 10, 20]
        ],
        "reject_boolean": {
            "location": "Algorithm 1 p4 versus Algorithm 7 p8",
            "conditional_example": "v=0, hence exponent=0",
            "algorithm_1_return_one_probability": "1/3",
            "literal_algorithm_7_continue_probability": "2/3",
            "note": "Algorithm 1 labels 1 as accept; Algorithm 7 restarts on 1.",
        },
        "gaussian_cutoff_diagnostic": {
            "location": "Algorithm 7 step 3 and Algorithm 8 step 3, p8",
            "assumption": "Independent unwrapped coefficients; large-sigma continuous approximation.",
            "per_coefficient_probability_within_one_sigma": one_sigma_probability,
            "rows": [
                {"N": ring_size, "f1_coefficient_count": (ring_size - 1) * d,
                 "approx_log10_probability_all_within_one_sigma":
                    (ring_size - 1) * d * math.log10(one_sigma_probability)}
                for ring_size in [6, 10, 20]
            ],
            "note": "Not measured or exact for unspecified discrete-Gaussian widths; "
                    "not an unconditional probability for the complete signer.",
        },
    }

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pdf", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_audit()
    if args.pdf:
        digest = hashlib.sha256(args.pdf.read_bytes()).hexdigest()
        if digest != SOURCE_SHA256:
            parser.error("PDF checksum differs from the visually reviewed author version")
        report["source_hash_verified"] = True
    encoded = json.dumps(report, indent=2, allow_nan=False) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    else:
        print(encoded, end="")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

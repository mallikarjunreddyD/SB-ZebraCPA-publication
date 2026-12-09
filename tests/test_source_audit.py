"""Audit calculations only. These do not test a signature implementation."""
import importlib.util
import math
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("source_audit", ROOT / "scripts/audit_zebracpa_source.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

class SourceAuditTests(unittest.TestCase):
    def test_modulus_requirements(self):
        values = audit.build_audit()["moduli"]
        self.assertTrue(values[0]["prime"])
        self.assertEqual(values[0]["q_minus_1_mod_512"], 0)
        self.assertFalse(values[1]["prime"])
        self.assertNotEqual(values[1]["q_minus_1_mod_512"], 0)
        self.assertTrue(values[2]["prime"])
        self.assertEqual(values[2]["q_minus_1_mod_512"], 0)

    def test_public_key_formula_discrepancy(self):
        result = audit.build_audit()["public_key_size"]
        self.assertEqual(result["formula_bytes"], 2944)
        self.assertEqual(result["difference_bytes"], 640)
        self.assertEqual(result["implied_bits_per_coefficient_in_table"], 28)

    def test_secret_key_capacity(self):
        result = audit.build_audit()["secret_key_size"]
        length = result["if_B_equals_1_ternary_minimum_bytes"]
        states = 3 ** result["coefficient_count"]
        self.assertLess(256 ** (length - 1), states)
        self.assertGreaterEqual(256 ** length, states)
        self.assertGreater(length, result["binary_packing_bytes"])

    def test_tracking_matrix_shapes(self):
        for row in audit.build_audit()["tmatg_dimensions"]:
            self.assertEqual(row["product_length"], row["T_columns"] + row["K_columns"])
            self.assertNotEqual(row["product_length"], row["printed_error_length"])

    def test_gaussian_diagnostic_is_explicitly_approximate(self):
        result = audit.build_audit()["gaussian_cutoff_diagnostic"]
        self.assertIn("approximation", result["assumption"])
        for row in result["rows"]:
            value = row["approx_log10_probability_all_within_one_sigma"]
            self.assertTrue(math.isfinite(value))
            self.assertLess(value, -200)

if __name__ == "__main__":
    unittest.main()

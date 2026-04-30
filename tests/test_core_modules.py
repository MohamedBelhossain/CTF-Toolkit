import argparse
import base64
import io
import importlib
import pkgutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import main
import modules
from modules.crypto_module import CryptoModule
from modules.ctf_patterns import describe_magic, find_encoded_flags, find_flags, is_binary_digit_text
from modules.encoding_module import EncodingModule
from modules.forensics_module import ForensicsModule
from modules.stego_module import StegoModule
from modules.web_module import WebModule


def args(**overrides):
    defaults = {
        "file": None,
        "text": None,
        "module": None,
        "wordlist": None,
        "verbose": False,
        "no_color": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


class EncodingModuleTests(unittest.TestCase):
    def setUp(self):
        self.module = EncodingModule(args())

    def test_base64_decode(self):
        self.assertEqual(self.module._base64_decode("ZmxhZ3t0ZXN0fQ=="), "flag{test}")

    def test_hex_decode(self):
        self.assertEqual(self.module._hex_decode("666c6167"), "flag")

    def test_binary_decode(self):
        self.assertEqual(self.module._binary_decode("01100110 01101100 01100001 01100111"), "flag")

    def test_decimal_decode(self):
        self.assertEqual(self.module._decimal_decode("102 108 97 103"), "flag")


class CryptoModuleTests(unittest.TestCase):
    def setUp(self):
        self.module = CryptoModule(args())

    def test_caesar_shift(self):
        self.assertEqual(self.module._caesar_shift("synt", 13), "flag")

    def test_layered_base64_python_bytes_literal(self):
        encoded = "YidkM0JxZGtwQlRYdHFhR3g2YUhsZmF6TnFlVGwzWVROclgyZzBOMm8yYXpZNWZRPT0nCg=="
        layers = self.module._collect_decode_layers(encoded)
        self.assertEqual(layers[-1][1], "wpjvJAM{jhlzhy_k3jy9wa3k_h47j6k69}")

    def test_caesar_on_decoded_layer_finds_flag(self):
        with redirect_stdout(io.StringIO()):
            self.module._caesar_brute(
                "wpjvJAM{jhlzhy_k3jy9wa3k_h47j6k69}",
                source="Layer 3 (Base64)",
                show_forced_rot13=False,
            )
        self.assertTrue(
            any(value == "picoCTF{caesar_d3cr9pt3d_a47c6d69}" for _, value, _ in self.module.findings)
        )

    def test_run_skips_xor_after_nested_flag_found(self):
        encoded = "YidkM0JxZGtwQlRYdHFhR3g2YUhsZmF6TnFlVGwzWVROclgyZzBOMm8yYXpZNWZRPT0nCg=="
        module = CryptoModule(args(text=encoded))

        with patch.object(module, "_xor_single_byte") as single_byte, patch.object(module, "_xor_repeating_key") as repeating_key:
            with redirect_stdout(io.StringIO()):
                module.run()

        single_byte.assert_not_called()
        repeating_key.assert_not_called()
        self.assertTrue(
            any(value == "picoCTF{caesar_d3cr9pt3d_a47c6d69}" for _, value, _ in module.findings)
        )

    def test_binary_png_file_is_rejected_before_xor(self):
        png_data = b"\x89PNG\r\n\x1a\n" + (b"\x00" * 64)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "image.png"
            path.write_bytes(png_data)
            module = CryptoModule(args(file=str(path)))

            with patch.object(module, "_xor_single_byte") as single_byte, patch.object(module, "_xor_repeating_key") as repeating_key:
                with redirect_stdout(io.StringIO()):
                    module.run()

        single_byte.assert_not_called()
        repeating_key.assert_not_called()

    def test_repeating_xor_key_display_handles_non_ascii_bytes(self):
        self.assertEqual(self.module._format_key_bytes([0x4F, 0x06, 0x55, 0x13, 0x58]), "O.U.X")


class ForensicsModuleTests(unittest.TestCase):
    def setUp(self):
        self.module = ForensicsModule(args())

    def test_entropy_empty_data(self):
        self.assertEqual(self.module._calc_entropy(b""), 0)

    def test_pdf_octal_escape_decoding(self):
        encoded = r"cGljb0NURntwdXp6bDNkX20zdGFkYXRhX2YwdW5kIV8zNTc4NzM5YX0\075"
        self.assertTrue(self.module._decode_pdf_literal_string(encoded).endswith("="))

    def test_forensics_run_state_resets(self):
        self.module._decoded_artifact_path = "/tmp/old.png"
        self.module._encoded_wrapper_detected = True
        self.module._reported_flag_values.add(("old", "value"))
        self.module._reset_run_state()
        self.assertIsNone(self.module._decoded_artifact_path)
        self.assertFalse(self.module._encoded_wrapper_detected)
        self.assertEqual(self.module._reported_flag_values, set())

    def test_nested_steghide_hint_decoding(self):
        self.module._report_encoded_hints_in_value("c3RlZ2hpZGU6Y0VGNmVuZHZjbVE9", "JPEG.Comment")
        self.assertIn(("DecodedHint", "pAzzword", 8), self.module.findings)


class SharedPatternTests(unittest.TestCase):
    def test_magic_detection(self):
        self.assertEqual(describe_magic(b"\xff\xd8\xff\xe0xxx"), "JPEG image")

    def test_flag_detection(self):
        self.assertEqual(find_flags("hello picoCTF{abc123}")[0][1], "picoCTF{abc123}")

    def test_flag_detection_ignores_non_ascii_binary_noise(self):
        self.assertEqual(find_flags("gc{VÄªj±XecU}"), [])

    def test_flag_detection_ignores_tiny_generic_noise(self):
        self.assertEqual(find_flags("rb{q}"), [])

    def test_base64_encoded_flag_detection(self):
        encoded = "cGljb0NURntwdXp6bDNkX20zdGFkYXRhX2YwdW5kIV8zNTc4NzM5YX0="
        self.assertEqual(find_encoded_flags(encoded)[0][2], "picoCTF{puzzl3d_m3tadata_f0und!_3578739a}")

    def test_base64_binary_flag_noise_is_ignored(self):
        encoded = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00rb{q}\x00").decode()
        self.assertEqual(find_encoded_flags(encoded), [])

    def test_hex_encoded_flag_detection_with_spaces(self):
        encoded = "7069636F4354467B666F72656E736963735F 616E616C797369735F69735F61 6D617A696E675F32346431363839357D"
        self.assertEqual(find_encoded_flags(encoded)[0][2], "picoCTF{forensics_analysis_is_amazing_24d16895}")

    def test_binary_digit_text_detection(self):
        self.assertTrue(is_binary_digit_text("01000001 01000010 01000011 01000100"))


class StegoModuleTests(unittest.TestCase):
    def test_bits_to_bytes(self):
        module = StegoModule(args())
        bits = [0, 1, 1, 0, 0, 1, 1, 0]
        self.assertEqual(module._bits_to_bytes(bits), b"f")


class WebModuleTests(unittest.TestCase):
    def test_b64url_json(self):
        module = WebModule(args())
        self.assertEqual(module._b64url_json("eyJhbGciOiJub25lIn0"), {"alg": "none"})


class MainInputTests(unittest.TestCase):
    def test_plain_existing_path_is_file_input(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "values.txt"
            path.write_text("ZmxhZ3t0ZXN0fQ==")

            self.assertEqual(main._parse_text_or_file_input(str(path)), ("file", str(path)))

    def test_file_prefix_is_file_input(self):
        self.assertEqual(main._parse_text_or_file_input("file:~/values.txt"), ("file", str(Path("~/values.txt").expanduser())))

    def test_non_path_stays_text_input(self):
        self.assertEqual(main._parse_text_or_file_input("ZmxhZ3t0ZXN0fQ=="), ("text", "ZmxhZ3t0ZXN0fQ=="))


class ImportTests(unittest.TestCase):
    def test_all_modules_import(self):
        for module_info in pkgutil.iter_modules(modules.__path__):
            importlib.import_module(f"modules.{module_info.name}")


if __name__ == "__main__":
    unittest.main()

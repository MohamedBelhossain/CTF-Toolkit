"""🔐 Crypto Module - Base64, ROT, XOR, Hash detection & cracking."""

import ast
import base64
import binascii
import hashlib
import string
import re
import os

from modules.base_module import BaseModule
from modules.ctf_patterns import describe_magic, find_flags, is_binary_digit_text, printable_ratio
from modules.display import Display


class CryptoModule(BaseModule):
    name = "Crypto"
    description = "Base64/32/Hex decode, ROT/Caesar, XOR brute force, Hash detect & crack"

    COMMON_WORDS = [
        "flag", "ctf", "password", "secret", "admin", "root", "key",
        "the", "and", "for", "are", "but", "not", "you", "all",
    ]

    def run(self):
        self.findings = []
        self._reported_flag_values = set()

        raw = self.get_bytes()
        binary_type = self._known_binary_file_type(raw)
        if binary_type:
            Display.warning(f"Input looks like {binary_type}, not text/ciphertext.")
            Display.info("Use Auto, Forensics, or Stego for binary files/images.")
            return

        text = self.get_text()
        if not text:
            Display.error("No input provided.")
            return
        if is_binary_digit_text(text):
            Display.warning("Input looks like an ASCII 0/1 bit stream; use encoding or forensics first")
            return

        Display.subsection("Base64 / Base32 / Hex Decoding")
        self._try_base64(text)
        self._try_base32(text)
        self._try_hex(text)
        decoded_layers = self._collect_decode_layers(text)
        if len(decoded_layers) > 1:
            Display.subsection("Nested Decode Follow-up")
            for label, value in decoded_layers:
                Display.result(label, value[:300], highlight=True)

        Display.subsection("ROT13 / Caesar Brute Force")
        if self._should_try_caesar_candidate(text):
            self._caesar_brute(text)
        elif decoded_layers:
            Display.info("Input looks encoded; checking decoded layers for Caesar/ROT")
        for label, value in decoded_layers:
            if value != text and self._should_try_caesar_candidate(value):
                self._caesar_brute(value, source=label, show_forced_rot13=False)

        if self._report_flag_findings():
            Display.info("Flag found; skipping XOR/hash brute-force noise")
            return

        Display.subsection("XOR Brute Force")
        if raw:
            self._xor_single_byte(raw)
            self._xor_repeating_key(raw)

        Display.subsection("Hash Detection & Cracking")
        self._detect_and_crack_hash(text)

    # ── Base Decoders ──────────────────────────────────────────

    def _known_binary_file_type(self, data):
        if not getattr(self.args, "file", None) or not data:
            return None

        detected = describe_magic(data[:32])
        if not detected:
            return None

        if printable_ratio(data[:4096]) >= 0.65:
            return None

        return detected

    def _try_base64(self, text):
        candidates = self._encoded_candidates(text)
        for candidate in candidates:
            try:
                # Add padding if needed
                padded = candidate + '=' * (-len(candidate) % 4)
                decoded = base64.b64decode(padded, validate=True)
                printable = decoded.decode('utf-8', errors='replace')
                if self._looks_interesting(printable):
                    Display.result("Base64 decoded", printable[:300], highlight=True)
                    self.add_finding("Base64", printable, score=8)
                    return
            except Exception:
                pass
        Display.info("Base64: no valid decode found")

    def _try_base32(self, text):
        try:
            candidate = self._encoded_candidates(text)[0].upper()
            padded = candidate + '=' * (-len(candidate) % 8)
            decoded = base64.b32decode(padded)
            result = decoded.decode('utf-8', errors='replace')
            if self._looks_interesting(result):
                Display.result("Base32 decoded", result[:300], highlight=True)
                self.add_finding("Base32", result, score=8)
        except Exception:
            Display.info("Base32: no valid decode found")

    def _try_hex(self, text):
        candidate = re.sub(r'[\s\-:]+', '', text.strip())
        if len(candidate) >= 32 and re.fullmatch(r'[01]+', candidate):
            Display.info("Hex: skipped because input looks like a binary digit stream")
            return
        if re.fullmatch(r'[0-9a-fA-F]+', candidate) and len(candidate) % 2 == 0:
            try:
                decoded = bytes.fromhex(candidate).decode('utf-8', errors='replace')
                Display.result("Hex decoded", decoded[:300], highlight=True)
                self.add_finding("Hex", decoded, score=7)
            except Exception:
                Display.info("Hex: decode failed")
        else:
            Display.info("Hex: input doesn't look like hex")

    def _collect_decode_layers(self, text, max_depth=8):
        layers = []
        current = text
        seen = {current.strip()}

        for _ in range(max_depth):
            unwrapped = self._unwrap_python_literal(current)
            if unwrapped and unwrapped != current:
                current = unwrapped
                layers.append(("Python bytes literal", current))
                if current.strip() in seen:
                    break
                seen.add(current.strip())
                continue

            decoded = self._decode_one_layer(current)
            if not decoded:
                break

            label, value = decoded
            if value.strip() in seen:
                break
            current = value
            seen.add(current.strip())
            layers.append((label, current))

        return [
            (f"Layer {index} ({label})", value)
            for index, (label, value) in enumerate(layers, start=1)
        ]

    def _decode_one_layer(self, text):
        decoders = [
            ("Base64", self._decode_base64_text),
            ("Base32", self._decode_base32_text),
            ("Hex", self._decode_hex_text),
        ]

        for label, decoder in decoders:
            result = decoder(text)
            if result and result != text and self._looks_interesting(result):
                return label, result
        return None

    def _decode_base64_text(self, text):
        for candidate in self._encoded_candidates(text):
            if len(candidate) < 4 or len(candidate) % 4 == 1:
                continue
            if not re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', candidate):
                continue
            try:
                padded = candidate + '=' * (-len(candidate) % 4)
                return base64.b64decode(padded, validate=True).decode('utf-8', errors='replace')
            except Exception:
                continue
        return None

    def _decode_base32_text(self, text):
        for candidate in self._encoded_candidates(text):
            candidate = candidate.upper()
            if len(candidate) < 8 or len(candidate) % 8 == 1:
                continue
            if not re.fullmatch(r'[A-Z2-7]*={0,7}', candidate):
                continue
            try:
                padded = candidate + '=' * (-len(candidate) % 8)
                return base64.b32decode(padded).decode('utf-8', errors='replace')
            except Exception:
                continue
        return None

    def _decode_hex_text(self, text):
        candidate = re.sub(r'[\s\-:]+', '', text.strip())
        if len(candidate) < 4 or len(candidate) % 2:
            return None
        if not re.fullmatch(r'[0-9a-fA-F]+', candidate):
            return None
        try:
            return bytes.fromhex(candidate).decode('utf-8', errors='replace')
        except Exception:
            return None

    def _encoded_candidates(self, text):
        candidates = []
        for candidate in (text.strip(), re.sub(r'\s+', '', text)):
            unwrapped = self._unwrap_python_literal(candidate)
            for value in (unwrapped, candidate):
                if value and value not in candidates:
                    candidates.append(value)
        return candidates

    def _unwrap_python_literal(self, text):
        stripped = text.strip()
        if not re.fullmatch(r'[bB]?[rR]?(["\']).*\1', stripped, re.DOTALL):
            return None
        try:
            value = ast.literal_eval(stripped)
        except Exception:
            return None
        if isinstance(value, bytes):
            return value.decode('utf-8', errors='replace')
        if isinstance(value, str):
            return value
        return None

    def _should_try_caesar_candidate(self, text):
        if self._unwrap_python_literal(text):
            return False
        return self._decode_one_layer(text) is None

    # ── Caesar / ROT ──────────────────────────────────────────

    def _caesar_shift(self, text, shift):
        result = []
        for ch in text:
            if ch.isupper():
                result.append(chr((ord(ch) - 65 + shift) % 26 + 65))
            elif ch.islower():
                result.append(chr((ord(ch) - 97 + shift) % 26 + 97))
            else:
                result.append(ch)
        return ''.join(result)

    def _caesar_brute(self, text, source=None, show_forced_rot13=True):
        best = None
        best_score = 0
        best_shift = 0

        for shift in range(26):
            candidate = self._caesar_shift(text, shift)
            score = self._english_score(candidate)
            if score > best_score:
                best_score = score
                best = candidate
                best_shift = shift

        label = "ROT13" if best_shift == 13 else f"Caesar shift={best_shift}"
        if best_score > 3:
            display_label = f"{source} {label}" if source else label
            Display.result(display_label, best[:200], highlight=True)
            self.add_finding(display_label, best, score=min(10, best_score + 4))
        else:
            if not source:
                Display.info("Caesar: no meaningful result (low English score)")

        # Always show ROT13
        rot13 = self._caesar_shift(text, 13)
        if show_forced_rot13 and best_shift != 13:
            Display.result("ROT13 (forced)", rot13[:200])

    def _report_flag_findings(self):
        found_any = False
        if not hasattr(self, "_reported_flag_values"):
            self._reported_flag_values = set()
        for finding_label, value, _ in list(self.findings):
            for flag_label, flag in find_flags(str(value)):
                if flag in self._reported_flag_values:
                    continue
                self._reported_flag_values.add(flag)
                Display.found(flag_label, flag)
                self.add_finding(f"{finding_label} {flag_label}", flag, score=10)
                found_any = True
        return found_any

    # ── XOR ──────────────────────────────────────────────────

    def _xor_single_byte(self, data):
        Display.info("Single-byte XOR brute force...")
        best_score = 0
        best_key = 0
        best_plain = b""

        for key in range(256):
            decrypted = bytes(b ^ key for b in data[:512])
            try:
                text = decrypted.decode('utf-8', errors='replace')
                score = self._english_score(text)
                if score > best_score:
                    best_score = score
                    best_key = key
                    best_plain = decrypted
            except Exception:
                pass

        if best_score > 2:
            result = best_plain.decode('utf-8', errors='replace')
            Display.result(f"XOR key=0x{best_key:02X} ({best_key})", result[:200], highlight=True)
            self.add_finding(f"XOR_0x{best_key:02X}", result, score=min(9, best_score + 3))
        else:
            Display.info("Single-byte XOR: no clear result")

    def _xor_repeating_key(self, data):
        Display.info("Repeating-key XOR (key len 2-16)...")
        # Use Index of Coincidence to find likely key length
        data = data[:2048]
        best_ic = 0
        likely_keylen = 2

        for keylen in range(2, 17):
            ic = self._index_of_coincidence_keylen(data, keylen)
            if ic > best_ic:
                best_ic = ic
                likely_keylen = keylen

        # Attempt decryption with likely key length
        key = []
        for i in range(likely_keylen):
            chunk = data[i::likely_keylen]
            best = max(range(256), key=lambda k: self._english_score(
                bytes(b ^ k for b in chunk).decode('utf-8', errors='replace')))
            key.append(best)

        decrypted = bytes(data[i] ^ key[i % likely_keylen] for i in range(len(data)))
        result = decrypted.decode('utf-8', errors='replace')
        key_hex = ''.join(f'{k:02X}' for k in key)
        key_text = self._format_key_bytes(key)
        Display.result(f"Repeating XOR key='{key_text}' (0x{key_hex})",
                       result[:200])
        if self._english_score(result) > 3:
            self.add_finding(f"RepeatingXOR_key={bytes(key)}", result, score=7)

    def _format_key_bytes(self, key):
        return ''.join(chr(value) if 32 <= value <= 126 else "." for value in key)

    def _index_of_coincidence_keylen(self, data, keylen):
        total_ic = 0
        for i in range(keylen):
            chunk = data[i::keylen]
            if len(chunk) < 2:
                continue
            freqs = [0] * 256
            for b in chunk:
                freqs[b] += 1
            n = len(chunk)
            ic = sum(f * (f - 1) for f in freqs) / (n * (n - 1)) if n > 1 else 0
            total_ic += ic
        return total_ic / keylen

    # ── Hash Detection & Cracking ─────────────────────────────

    HASH_PATTERNS = {
        r'^[a-f0-9]{32}$': ('MD5', hashlib.md5),
        r'^[a-f0-9]{40}$': ('SHA1', hashlib.sha1),
        r'^[a-f0-9]{64}$': ('SHA256', hashlib.sha256),
        r'^[a-f0-9]{128}$': ('SHA512', hashlib.sha512),
        r'^\$2[aby]\$': ('bcrypt', None),
        r'^\$6\$': ('SHA-512 crypt', None),
    }

    def _detect_and_crack_hash(self, text):
        candidate = text.strip().lower()
        detected = None
        hash_func = None

        for pattern, (name, func) in self.HASH_PATTERNS.items():
            if re.match(pattern, candidate, re.IGNORECASE):
                Display.result("Hash type detected", name, highlight=True)
                self.add_finding("HashType", name, score=6)
                detected = name
                hash_func = func
                break

        if not detected:
            Display.info("No common hash pattern matched")
            return

        # Wordlist cracking
        wordlist = getattr(self.args, 'wordlist', None)
        if wordlist and os.path.isfile(wordlist):
            Display.info(f"Cracking {detected} with wordlist: {wordlist}")
            self._crack_hash(candidate, hash_func, wordlist)
        else:
            Display.info("Trying built-in mini wordlist...")
            self._crack_hash_mini(candidate, hash_func)

    def _crack_hash(self, hash_str, hash_func, wordlist_path):
        if hash_func is None:
            Display.warning("Cannot crack this hash type (no supported function)")
            return
        try:
            with open(wordlist_path, 'r', errors='ignore') as f:
                for i, line in enumerate(f):
                    word = line.strip()
                    if hash_func(word.encode()).hexdigest() == hash_str:
                        Display.found("CRACKED", f"'{word}'")
                        self.add_finding("HashCracked", word, score=10)
                        return
                    if i > 10_000_000:  # Safety limit
                        break
            Display.info("Hash not found in wordlist")
        except Exception as e:
            Display.error(f"Wordlist error: {e}")

    def _crack_hash_mini(self, hash_str, hash_func):
        if hash_func is None:
            return
        mini_list = (self.COMMON_WORDS +
                     [str(i) for i in range(1000)] +
                     [f"flag{{{i}}}" for i in range(100)])
        for word in mini_list:
            try:
                if hash_func(word.encode()).hexdigest() == hash_str:
                    Display.found("CRACKED (mini wordlist)", f"'{word}'")
                    self.add_finding("HashCracked", word, score=10)
                    return
            except Exception:
                pass
        Display.info("Hash not cracked with mini wordlist. Provide --wordlist for full attack.")

    # ── Scoring Helpers ───────────────────────────────────────

    ENGLISH_FREQ = {
        'e': 12.7, 't': 9.1, 'a': 8.2, 'o': 7.5, 'i': 7.0,
        'n': 6.7, 's': 6.3, 'h': 6.1, 'r': 6.0, 'd': 4.3,
        'l': 4.0, 'c': 2.8, 'u': 2.8, 'm': 2.4, 'w': 2.3,
        'f': 2.2, 'g': 2.0, 'y': 2.0, 'p': 1.9, 'b': 1.5,
        'v': 1.0, 'k': 0.8, 'j': 0.15, 'x': 0.15, 'q': 0.10, 'z': 0.07
    }

    def _english_score(self, text):
        text = text.lower()
        score = 0
        total = sum(1 for c in text if c.isalpha())
        if total == 0:
            return 0
        for ch in text:
            if ch in self.ENGLISH_FREQ:
                score += self.ENGLISH_FREQ[ch]
        score = score / total

        # Short CTF strings often beat normal language statistics.
        for word in self.COMMON_WORDS:
            if word in text:
                score += 10
        if re.search(r'[a-z0-9_]{2,16}\{[^}]{1,100}\}', text):
            score += 20

        return score

    def _looks_interesting(self, text):
        printable_ratio = sum(1 for c in text if c in string.printable) / max(len(text), 1)
        return printable_ratio > 0.7 and len(text) > 2

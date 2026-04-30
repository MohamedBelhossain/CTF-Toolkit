"""🧾 Encoding/Decoding Module - Auto-detect, URL, HTML, multi-layer."""

import base64
import codecs
import re
import urllib.parse
import html
import quopri

from modules.base_module import BaseModule
from modules.ctf_patterns import find_flags, printable_ratio
from modules.display import Display


class EncodingModule(BaseModule):
    name = "Encoding"
    description = "Auto-detect encoding, URL/HTML decode, multi-layer peeling"

    def run(self):
        text = self.get_text()
        if not text:
            Display.error("No input provided.")
            return

        Display.subsection("Auto Encoding Detection")
        detected = self._detect_encoding(text)
        Display.result("Detected encoding(s)", ", ".join(detected) if detected else "Unknown")

        Display.subsection("Decode Attempts")
        self._try_all_decoders(text)

        Display.subsection("Multi-Layer Auto Peel")
        self._peel_layers(text)

    # ── Detection ─────────────────────────────────────────────

    def _detect_encoding(self, text):
        detected = []
        t = text.strip()

        if re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', t.replace('\n','').replace(' ','')):
            if len(t) % 4 == 0 or '=' in t:
                detected.append("Base64")

        if re.fullmatch(r'[!-u]+', t) and len(t.strip()) >= 8 and not re.fullmatch(r'[A-Za-z0-9+/=]+', t):
            detected.append("Base85/Ascii85 candidate")

        if re.fullmatch(r'[A-Z2-7]*={0,7}', t.replace('\n','').replace(' ','').upper()):
            detected.append("Base32")

        if re.fullmatch(r'[0-9a-fA-F]+', t.replace(' ','').replace(':','').replace('-','')):
            detected.append("Hex")

        if '%' in t and re.search(r'%[0-9a-fA-F]{2}', t):
            detected.append("URL-encoded")

        if '&' in t and re.search(r'&[a-z]+;|&#\d+;', t):
            detected.append("HTML-entities")

        if re.fullmatch(r'[01\s]+', t):
            detected.append("Binary")

        if re.fullmatch(r'[0-7\s]+', t):
            detected.append("Octal")

        if re.fullmatch(r'(?:\d{2,3}\s+){2,}\d{2,3}', t):
            detected.append("Decimal ASCII")

        if re.search(r'\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}', t):
            detected.append("Python/Unicode escapes")

        if re.search(r'&#x[0-9a-fA-F]+;', t):
            detected.append("HTML-hex-entities")

        if re.fullmatch(r'[-\s.]+', t):
            detected.append("Morse code")

        if re.fullmatch(r'[=!@#$%^&*()_+\[\]{}|;:,.<>?`~\\\/\'"A-Za-z0-9\s]+', t):
            # Could be many things, add brainfuck check
            if all(c in '><+-.,[]' for c in t if not c.isspace()):
                detected.append("Brainfuck")

        return detected

    # ── Individual Decoders ───────────────────────────────────

    def _try_all_decoders(self, text):
        decoders = [
            ("URL decode",          self._url_decode),
            ("HTML entities",       self._html_decode),
            ("Base64",              self._base64_decode),
            ("Base32",              self._base32_decode),
            ("Ascii85",             self._ascii85_decode),
            ("Base85",              self._base85_decode),
            ("Hex",                 self._hex_decode),
            ("Binary",              self._binary_decode),
            ("Octal",               self._octal_decode),
            ("Decimal ASCII",       self._decimal_decode),
            ("Quoted printable",    self._quoted_printable_decode),
            ("Unicode escapes",     self._unicode_escape_decode),
            ("Morse code",          self._morse_decode),
            ("Reverse",             self._reverse),
            ("Atbash cipher",       self._atbash),
        ]

        for label, func in decoders:
            try:
                result = func(text)
                if result and result != text and len(result) > 0:
                    if self._looks_useful(result):
                        Display.result(label, result[:200], highlight=True)
                        self.add_finding(label, result, score=7)
            except Exception:
                pass

    def _url_decode(self, text):
        return urllib.parse.unquote(text)

    def _html_decode(self, text):
        return html.unescape(text)

    def _base64_decode(self, text):
        t = re.sub(r'\s+', '', text)
        padded = t + '=' * (-len(t) % 4)
        return base64.b64decode(padded).decode('utf-8', errors='replace')

    def _base32_decode(self, text):
        t = re.sub(r'\s+', '', text).upper()
        padded = t + '=' * (-len(t) % 8)
        return base64.b32decode(padded).decode('utf-8', errors='replace')

    def _ascii85_decode(self, text):
        t = re.sub(r'\s+', '', text)
        return base64.a85decode(t, adobe=t.startswith("<~")).decode('utf-8', errors='replace')

    def _base85_decode(self, text):
        t = re.sub(r'\s+', '', text)
        return base64.b85decode(t).decode('utf-8', errors='replace')

    def _hex_decode(self, text):
        t = re.sub(r'[\s\-:]+', '', text)
        if len(t) % 2 == 0:
            return bytes.fromhex(t).decode('utf-8', errors='replace')
        return None

    def _binary_decode(self, text):
        bits = re.sub(r'\s+', '', text)
        if re.fullmatch(r'[01]+', bits) and len(bits) % 8 == 0:
            chars = [chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8)]
            return ''.join(chars)
        return None

    def _octal_decode(self, text):
        parts = text.strip().split()
        if all(re.fullmatch(r'[0-7]+', p) for p in parts):
            return ''.join(chr(int(p, 8)) for p in parts if int(p, 8) < 128)
        return None

    def _decimal_decode(self, text):
        parts = text.strip().split()
        if all(re.fullmatch(r'\d{1,3}', p) for p in parts):
            values = [int(p) for p in parts]
            if all(0 <= value <= 255 for value in values):
                return ''.join(chr(value) for value in values)
        return None

    def _quoted_printable_decode(self, text):
        return quopri.decodestring(text).decode('utf-8', errors='replace')

    def _unicode_escape_decode(self, text):
        return codecs.decode(text, 'unicode_escape')

    def _morse_decode(self, text):
        MORSE = {
            '.-':'A', '-...':'B', '-.-.':'C', '-..':'D', '.':'E',
            '..-.':'F', '--.':'G', '....':'H', '..':'I', '.---':'J',
            '-.-':'K', '.-..':'L', '--':'M', '-.':'N', '---':'O',
            '.--.':'P', '--.-':'Q', '.-.':'R', '...':'S', '-':'T',
            '..-':'U', '...-':'V', '.--':'W', '-..-':'X', '-.--':'Y',
            '--..':'Z', '-----':'0', '.----':'1', '..---':'2',
            '...--':'3', '....-':'4', '.....':'5', '-....':'6',
            '--...':'7', '---..':'8', '----.':'9'
        }
        words = text.strip().split('   ')
        result = []
        for word in words:
            letters = word.strip().split(' ')
            decoded_word = ''.join(MORSE.get(l, '?') for l in letters if l)
            result.append(decoded_word)
        decoded = ' '.join(result)
        return decoded if '?' not in decoded else None

    def _reverse(self, text):
        return text[::-1]

    def _atbash(self, text):
        result = []
        for c in text:
            if c.isupper():
                result.append(chr(90 - (ord(c) - 65)))
            elif c.islower():
                result.append(chr(122 - (ord(c) - 97)))
            else:
                result.append(c)
        return ''.join(result)

    # ── Multi-Layer Peeling ───────────────────────────────────

    def _peel_layers(self, text, depth=0, max_depth=5):
        if depth >= max_depth:
            Display.info(f"  Max depth {max_depth} reached")
            return

        decoders = [
            ("URL", self._url_decode),
            ("HTML", self._html_decode),
            ("Base64", self._base64_decode),
            ("Base32", self._base32_decode),
            ("Ascii85", self._ascii85_decode),
            ("Base85", self._base85_decode),
            ("Hex", self._hex_decode),
            ("Unicode", self._unicode_escape_decode),
        ]

        for label, func in decoders:
            try:
                result = func(text)
                if result and result != text:
                    if self._looks_useful(result, min_ratio=0.75):
                        Display.result(f"Layer {depth+1} ({label})", result[:200], highlight=True)
                        self.add_finding(f"Layer{depth+1}_{label}", result, score=8-depth)
                        # Check if further peeling is useful
                        if any(re.search(p, result.replace('\n','').replace(' ',''))
                               for p in [r'[A-Za-z0-9+/=]{20,}', r'%[0-9a-fA-F]{2}', r'&[a-z]+;']):
                            Display.info(f"  → Trying deeper layer...")
                            self._peel_layers(result, depth + 1, max_depth)
                        return
            except Exception:
                pass

        if depth == 0:
            Display.info("No additional encoding layers detected")
        else:
            Display.info(f"  Layer {depth+1}: reached base content")

    def _looks_useful(self, text, min_ratio=0.6):
        if not text:
            return False
        replacement_ratio = text.count('\ufffd') / max(len(text), 1)
        if replacement_ratio > 0.02:
            return False
        if find_flags(text):
            return True
        return printable_ratio(text) >= min_ratio

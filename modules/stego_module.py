"""🖼️ Steganography helpers for CTF image challenges."""

import os
import re
import zlib

from modules.base_module import BaseModule
from modules.ctf_patterns import find_flags, printable_ratio
from modules.display import Display


class StegoModule(BaseModule):
    name = "Stego"
    description = "Image chunks, trailing data, and LSB extraction"

    def run(self):
        path = self.get_file_path()
        if not path:
            Display.error("Stego requires an image file. Use -f <path>")
            return

        Display.subsection("Image Container Checks")
        self._png_chunks(path)
        self._trailing_data(path)

        Display.subsection("LSB Scan")
        self._lsb_scan(path)

        Display.subsection("External Tool Hints")
        self._tool_hints(path)

    def _png_chunks(self, path):
        try:
            data = open(path, "rb").read()
        except Exception as e:
            Display.warning(f"Could not read file: {e}")
            return

        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            Display.info("Not a PNG file")
            return

        pos = 8
        chunks = []
        text_chunks = []
        while pos + 8 <= len(data):
            length = int.from_bytes(data[pos:pos + 4], "big")
            ctype = data[pos + 4:pos + 8].decode("latin-1", errors="replace")
            payload = data[pos + 8:pos + 8 + length]
            chunks.append((ctype, length))

            if ctype == "tEXt":
                text_chunks.append(payload.decode("latin-1", errors="replace"))
            elif ctype == "zTXt":
                parts = payload.split(b"\x00", 2)
                if len(parts) == 3:
                    try:
                        text_chunks.append(zlib.decompress(parts[2]).decode("utf-8", errors="replace"))
                    except Exception:
                        pass
            elif ctype == "iTXt":
                text_chunks.append(payload.decode("utf-8", errors="replace"))

            pos += 12 + length
            if ctype == "IEND":
                break

        Display.result("PNG chunks", ", ".join(f"{name}:{size}" for name, size in chunks[:20]))
        for text in text_chunks[:5]:
            Display.found("PNG text chunk", text[:300])
            self.add_finding("PNGTextChunk", text, score=8)
            self._print_flags(text)

    def _trailing_data(self, path):
        try:
            data = open(path, "rb").read()
        except Exception:
            return

        end_offset = None
        if data.startswith(b"\xff\xd8"):
            idx = data.rfind(b"\xff\xd9")
            if idx != -1:
                end_offset = idx + 2
        elif data.startswith(b"\x89PNG\r\n\x1a\n"):
            idx = data.rfind(b"IEND")
            if idx != -1:
                end_offset = idx + 8

        if end_offset and end_offset < len(data):
            trailing = data[end_offset:]
            Display.warning(f"Trailing data after image end: {len(trailing)} bytes")
            preview = trailing[:160].decode("latin-1", errors="replace")
            Display.result("Trailing preview", preview)
            self.add_finding("TrailingData", f"{len(trailing)} bytes", score=8)
            self._print_flags(trailing.decode("latin-1", errors="ignore"))
        else:
            Display.info("No obvious trailing data after image end")

    def _lsb_scan(self, path, max_bits=262_144):
        try:
            from PIL import Image
        except ImportError:
            Display.warning("Pillow not installed; LSB scan unavailable")
            return

        try:
            image = Image.open(path).convert("RGBA")
        except Exception as e:
            Display.warning(f"Could not open image with Pillow: {e}")
            return

        Display.result("Image size", f"{image.width}x{image.height}")
        pixels = image.getdata()
        channel_sets = [
            ("R", (0,)),
            ("G", (1,)),
            ("B", (2,)),
            ("A", (3,)),
            ("RGB", (0, 1, 2)),
            ("RGBA", (0, 1, 2, 3)),
        ]

        seen = False
        for bit_plane in (0, 1):
            for label, channels in channel_sets:
                bits = []
                mask = 1 << bit_plane
                for pixel in pixels:
                    for channel in channels:
                        bits.append(1 if pixel[channel] & mask else 0)
                        if len(bits) >= max_bits:
                            break
                    if len(bits) >= max_bits:
                        break

                for reverse in (False, True):
                    decoded = self._bits_to_bytes(bits, reverse_bits=reverse)
                    text = decoded.decode("latin-1", errors="ignore")
                    flags = find_flags(text)
                    ratio = printable_ratio(text[:4096])
                    interesting = re.search(r'flag|ctf|pico|password|secret|key', text, re.I)
                    if flags or (ratio > 0.88 and interesting):
                        suffix = " reversed-bits" if reverse else ""
                        Display.found("LSB candidate", f"{label} bit{bit_plane}{suffix}")
                        Display.result("Preview", text[:240])
                        self.add_finding("LSB", f"{label} bit{bit_plane}{suffix}", score=9)
                        self._print_flags(text)
                        seen = True

        if not seen:
            Display.info("No obvious printable LSB payload found")

    def _bits_to_bytes(self, bits, reverse_bits=False):
        usable = len(bits) - (len(bits) % 8)
        output = bytearray()
        for idx in range(0, usable, 8):
            chunk = bits[idx:idx + 8]
            if reverse_bits:
                chunk = list(reversed(chunk))
            value = 0
            for bit in chunk:
                value = (value << 1) | bit
            output.append(value)
        return bytes(output)

    def _tool_hints(self, path):
        ext = os.path.splitext(path)[1].lower()
        hints = ["exiftool", "binwalk"]
        if ext in (".png", ".bmp"):
            hints.extend(["zsteg", "stegsolve"])
        if ext in (".jpg", ".jpeg", ".wav", ".au"):
            hints.append("steghide")
        Display.result("Try next", ", ".join(hints))

    def _print_flags(self, text):
        for label, value in find_flags(text):
            Display.found(label, value)
            self.add_finding(label, value, score=10)


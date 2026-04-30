"""🧪 Forensics Module - File type, strings, metadata, binwalk."""

import os
import re
import subprocess
from pathlib import Path

from modules.base_module import BaseModule
from modules.ctf_patterns import (
    INTERESTING_KEYWORDS,
    MAGIC_SIGNATURES,
    describe_magic,
    decode_base64_candidate_bytes,
    entropy,
    extension_for_magic,
    extract_ascii_strings,
    find_embedded_signatures,
    find_encoded_flags,
    find_flags,
    find_patterns,
    is_binary_digit_text,
    printable_ratio,
)
from modules.display import Display


class ForensicsModule(BaseModule):
    name = "Forensics"
    description = "File type detection, strings extraction, metadata, binwalk"

    def __init__(self, args):
        super().__init__(args)
        self._reset_run_state()

    def _reset_run_state(self):
        self._reported_flag_values = set()
        self._encoded_wrapper_detected = False
        self._decoded_artifact_path = None

    def run(self):
        path = self.get_file_path()
        if not path:
            Display.error("Forensics requires a file. Use -f <path>")
            return

        self._reset_run_state()

        Display.subsection("File Type Detection")
        self._detect_file_type(path)

        Display.subsection("File Statistics")
        self._file_stats(path)

        Display.subsection("Digit Stream Analysis")
        self._analyze_digit_stream(path)

        Display.subsection("Encoded File Analysis")
        self._analyze_encoded_file(path)

        Display.subsection("String Extraction")
        self._extract_strings(path)

        Display.subsection("Flag Pattern Search")
        self._search_flag_patterns(path)

        Display.subsection("Metadata Extraction")
        self._extract_metadata(path)

        Display.subsection("Embedded File Detection")
        embedded_path = self._decoded_artifact_path or path
        if self._decoded_artifact_path:
            Display.info("Using decoded artifact for embedded scan")
        self._detect_embedded(embedded_path)

        Display.subsection("Binwalk Analysis")
        binwalk_path = self._decoded_artifact_path or path
        if self._decoded_artifact_path:
            Display.info("Using decoded artifact for binwalk")
        self._run_binwalk(binwalk_path)

    # ── File Type ─────────────────────────────────────────────

    def _detect_file_type(self, path):
        try:
            with open(path, 'rb') as f:
                header = f.read(32)
        except Exception as e:
            Display.error(f"Cannot read file: {e}")
            return

        detected = describe_magic(header)

        # Check for text
        if not detected:
            try:
                header.decode('utf-8')
                detected = "UTF-8 text"
            except Exception:
                detected = "Unknown binary"

        Display.result("Magic bytes", f"0x{header[:8].hex()}")
        Display.result("File type", detected, highlight=True)
        self.add_finding("FileType", detected, score=5)

        # Also try system file command
        self._run_cmd_display("file", [path])

    def _describe_magic(self, data):
        return describe_magic(data)

    def _file_stats(self, path):
        stat = os.stat(path)
        Display.result("Size", f"{stat.st_size:,} bytes ({stat.st_size / 1024:.2f} KB)")
        import time
        Display.result("Modified", time.ctime(stat.st_mtime))

        # Entropy
        with open(path, 'rb') as f:
            data = f.read(65536)
        entropy = self._calc_entropy(data)
        Display.result("Entropy", f"{entropy:.4f} / 8.0")
        if entropy > 7.5:
            Display.warning("High entropy — possible encryption or compression!")
            self.add_finding("HighEntropy", f"{entropy:.4f}", score=6)

    def _calc_entropy(self, data):
        return entropy(data)

    # ── Digit Streams ─────────────────────────────────────────

    def _analyze_digit_stream(self, path):
        try:
            with open(path, 'rb') as f:
                data = f.read()
        except Exception as e:
            Display.warning(f"Digit stream analysis skipped: {e}")
            return

        compact = re.sub(rb'\s+', b'', data)
        if len(compact) < 32 or set(compact) - {ord('0'), ord('1')}:
            Display.info("Not a binary digit stream")
            return

        Display.warning("ASCII 0/1 bit stream detected")
        Display.result("Bit length", f"{len(compact):,}")
        if len(compact) % 8:
            Display.warning(f"Bit length is not byte-aligned ({len(compact) % 8} extra bit(s))")

        candidates = []
        for offset in range(8):
            usable = compact[offset:]
            usable = usable[:len(usable) - (len(usable) % 8)]
            if not usable:
                continue
            decoded = bytes(
                int(usable[i:i + 8], 2)
                for i in range(0, len(usable), 8)
            )
            magic = self._describe_magic(decoded)
            printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in decoded)
            score = (1000 if magic else 0) + printable / max(len(decoded), 1)
            candidates.append((score, offset, decoded, magic))

        if not candidates:
            Display.info("Could not decode bit stream into bytes")
            return

        _, offset, decoded, magic = max(candidates, key=lambda item: item[0])
        Display.result("Best bit offset", offset)
        Display.result("Decoded size", f"{len(decoded):,} bytes")

        if magic:
            Display.found("Decoded file type", magic)
            self.add_finding("DecodedBitstreamType", magic, score=9)
        else:
            preview = decoded[:120].decode('utf-8', errors='replace')
            Display.result("Decoded preview", preview)

        flag_matches = self._find_flag_patterns(decoded.decode('latin-1', errors='ignore'), include_hashes=False)
        for label, match in flag_matches[:5]:
            Display.found(f"Decoded {label}", match[:200])
            self.add_finding(f"Decoded_{label}", match, score=10)

        output_path = self._write_decoded_bitstream(path, decoded, magic)
        if output_path:
            Display.result("Decoded output", output_path, highlight=True)
            self.add_finding("DecodedOutput", output_path, score=8)
            if magic and any(kind in magic for kind in ("JPEG", "PNG", "GIF")):
                self._inspect_image_text(output_path)

    def _write_decoded_bitstream(self, path, decoded, magic):
        ext = extension_for_magic(magic)
        stem = Path(path).stem
        output = Path.cwd() / f"{stem}_decoded{ext}"
        try:
            output.write_bytes(decoded)
            return str(output)
        except Exception as e:
            Display.warning(f"Could not write decoded bit stream: {e}")
            return None

    # ── Encoded File Wrappers ─────────────────────────────────

    def _analyze_encoded_file(self, path):
        try:
            with open(path, 'rb') as f:
                data = f.read()
        except Exception as e:
            Display.warning(f"Encoded file analysis skipped: {e}")
            return

        compact = re.sub(rb'\s+', b'', data)
        if len(compact) < 64 or len(compact) % 4 == 1:
            Display.info("No base64-wrapped file detected")
            return
        if not re.fullmatch(rb'[A-Za-z0-9+/=_-]+', compact):
            Display.info("No base64-wrapped file detected")
            return

        try:
            candidate = compact.decode('ascii')
        except UnicodeDecodeError:
            Display.info("No base64-wrapped file detected")
            return

        decoded = decode_base64_candidate_bytes(candidate)
        if not decoded or len(decoded) < 8:
            Display.info("No base64-wrapped file detected")
            return

        magic = self._describe_magic(decoded)
        decoded_printable = printable_ratio(decoded)
        if not magic and decoded_printable < 0.7:
            Display.info("Base64 text found, but decoded bytes do not look like text or a known file")
            return

        if magic:
            self._encoded_wrapper_detected = True
            Display.found("Base64 decoded file type", magic)
            self.add_finding("Base64DecodedFileType", magic, score=9)
        else:
            self._encoded_wrapper_detected = True
            decoded_text = decoded.decode('utf-8', errors='replace')
            Display.result("Base64 decoded preview", decoded_text[:200], highlight=True)
            self.add_finding("Base64DecodedText", decoded_text[:500], score=8)
            self._report_flags_in_value(decoded_text, "Base64 decoded")

        output_path = self._write_decoded_artifact(path, decoded, magic, "base64")
        if not output_path:
            return

        Display.result("Base64 decoded output", output_path, highlight=True)
        self._decoded_artifact_path = output_path
        self.add_finding("Base64DecodedOutput", output_path, score=8)
        if magic and any(kind in magic for kind in ("JPEG", "PNG", "GIF")):
            self._image_metadata(output_path)
            self._inspect_image_text(output_path)

    def _write_decoded_artifact(self, path, decoded, magic, label):
        ext = extension_for_magic(magic) if magic else ".txt"
        stem = Path(path).stem
        output = Path.cwd() / f"{stem}_{label}_decoded{ext}"
        try:
            output.write_bytes(decoded)
            return str(output)
        except Exception as e:
            Display.warning(f"Could not write decoded {label} artifact: {e}")
            return None

    # ── String Extraction ─────────────────────────────────────

    def _extract_strings(self, path, min_len=4, max_results=50):
        try:
            with open(path, 'rb') as f:
                data = f.read()
        except Exception as e:
            Display.error(f"Cannot read: {e}")
            return

        interesting = []
        for text in extract_ascii_strings(data, min_len=min_len):
            if len(set(text)) > 2:
                interesting.append(text)

        Display.info(f"Found {len(interesting)} strings (min length {min_len})")

        # Show most interesting
        shown = 0
        for s in interesting:
            if shown >= max_results:
                break
            # Highlight flag-like strings
            if INTERESTING_KEYWORDS.search(s):
                Display.found("Interesting string", self._preview(s, limit=300))
                self.add_finding("InterestingString", s, score=8)
            elif len(s) > 20:
                Display.result(f"  String [{len(s)}]", s[:100])
            if not (self._encoded_wrapper_detected and len(s) > 100_000):
                self._report_flags_in_value(s, "String")
            shown += 1

        # Unicode strings
        try:
            utf16 = re.findall(r'(?:[\x20-\x7e]\x00){4,}', data.decode('latin-1'))
            if utf16:
                Display.info(f"Found {len(utf16)} potential Unicode strings")
        except Exception:
            pass

    def _search_flag_patterns(self, path):
        try:
            with open(path, 'rb') as f:
                data = f.read()
            text = data.decode('latin-1')
        except Exception:
            return

        if is_binary_digit_text(text):
            Display.info("Raw file is an ASCII bit stream; decoded content was checked above")
            return

        include_hashes = True
        matches = self._find_flag_patterns(text, include_hashes=include_hashes)

        if matches:
            for label, match in matches[:20]:
                Display.found(label, match[:200])
                self.add_finding(label, match, score=9)
        else:
            Display.info("No flag patterns found in file content")

    def _is_binary_digit_text(self, text):
        return is_binary_digit_text(text)

    def _find_flag_patterns(self, text, include_hashes=True):
        return find_patterns(text, include_hashes=include_hashes)

    # ── Metadata ──────────────────────────────────────────────

    def _extract_metadata(self, path):
        ext = os.path.splitext(path)[1].lower()

        if ext in ('.jpg', '.jpeg', '.png', '.gif', '.tiff', '.bmp', '.webp'):
            self._image_metadata(path)
            self._inspect_image_text(path)
        elif ext == '.pdf':
            self._pdf_metadata(path)
        else:
            Display.info("Metadata extraction: checking file headers...")
            self._generic_metadata(path)

        # Try exiftool if available
        self._run_cmd_display("exiftool", [path])

    def _image_metadata(self, path):
        try:
            from PIL import Image
            from PIL.ExifTags import TAGS

            img = Image.open(path)
            Display.result("Image format", img.format)
            Display.result("Image size", f"{img.width}x{img.height}")
            Display.result("Image mode", img.mode)

            exif_data = img._getexif() if hasattr(img, '_getexif') else None
            if exif_data:
                Display.info("EXIF data found:")
                for tag_id, value in exif_data.items():
                    tag = TAGS.get(tag_id, str(tag_id))
                    val_str = str(value)[:100]
                    Display.result(f"  EXIF.{tag}", val_str)
                    if any(k in tag.lower() for k in ['gps', 'comment', 'description', 'author']):
                        self.add_finding(f"EXIF_{tag}", val_str, score=7)
                        self._report_encoded_hints_in_value(val_str, f"EXIF.{tag}")
            else:
                Display.info("No EXIF data found in image")

            if img.format == "JPEG":
                self._jpeg_comments(path)
        except ImportError:
            Display.warning("Pillow not installed (pip install Pillow)")
        except Exception as e:
            Display.warning(f"Image metadata error: {e}")

    def _jpeg_comments(self, path):
        try:
            data = Path(path).read_bytes()
        except Exception:
            return

        comments = []
        pos = 2 if data.startswith(b"\xff\xd8") else 0
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue

            while pos < len(data) and data[pos] == 0xFF:
                pos += 1
            if pos >= len(data):
                break

            marker = data[pos]
            pos += 1
            if marker in (0x01,) or 0xD0 <= marker <= 0xD9:
                continue
            if pos + 2 > len(data):
                break

            length = int.from_bytes(data[pos:pos + 2], "big")
            if length < 2 or pos + length > len(data):
                break

            payload = data[pos + 2:pos + length]
            if marker == 0xFE:
                comments.append(payload.decode("latin-1", errors="replace"))
            pos += length

        for comment in comments[:5]:
            Display.result("  JPEG.Comment", self._preview(comment, limit=200))
            self.add_finding("JPEGComment", comment, score=7)
            self._report_flags_in_value(comment, "JPEG.Comment")
            self._report_encoded_hints_in_value(comment, "JPEG.Comment")

    def _pdf_metadata(self, path):
        Display.info("PDF metadata (reading raw headers)...")
        try:
            with open(path, 'rb') as f:
                data = f.read(4096).decode('latin-1')
            for match in re.finditer(r'/(\w+)\s*\(([^)]+)\)', data):
                key, val = match.group(1), match.group(2)
                if key in ('Title','Author','Subject','Creator','Producer','Keywords'):
                    val = self._decode_pdf_literal_string(val)
                    Display.result(f"  PDF.{key}", val)
                    self.add_finding(f"PDF_{key}", val, score=6)
                    self._report_flags_in_value(val, f"PDF.{key}")
        except Exception as e:
            Display.warning(f"PDF metadata error: {e}")

    def _decode_pdf_literal_string(self, value):
        value = re.sub(r'\\\r?\n', '', value)
        escapes = {
            'n': '\n',
            'r': '\r',
            't': '\t',
            'b': '\b',
            'f': '\f',
            '(': '(',
            ')': ')',
            '\\': '\\',
        }

        def replace_escape(match):
            escaped = match.group(1)
            if re.fullmatch(r'[0-7]{1,3}', escaped):
                return chr(int(escaped, 8))
            return escapes.get(escaped, escaped)

        return re.sub(r'\\([0-7]{1,3}|[nrtbf()\\])', replace_escape, value)

    def _report_flags_in_value(self, value, source):
        for label, match in find_flags(value):
            self._report_flag(f"{source} {label}", match, score=10)
        for label, _encoded, decoded in find_encoded_flags(value):
            self._report_flag(f"{source} {label}", decoded, score=10)

    def _report_encoded_hints_in_value(self, value, source, max_depth=3):
        seen = set()
        queue = [(str(value), 0)]
        while queue:
            current, depth = queue.pop(0)
            if current in seen or depth > max_depth:
                continue
            seen.add(current)

            lowered = current.lower()
            if "steghide:" in lowered:
                _, hint = current.split(":", 1)
                hint = hint.strip()
                Display.found(f"{source} steghide hint", self._preview(hint, limit=200))
                self.add_finding("SteghideHint", hint, score=8)
                queue.append((hint, depth + 1))
            elif depth > 0 and re.search(r'pass(?:word|phrase)?|key|secret|stego', lowered):
                Display.found(f"{source} decoded hint", self._preview(current, limit=200))
                self.add_finding("DecodedHint", current, score=7)

            decoded_bytes = decode_base64_candidate_bytes(current)
            if not decoded_bytes or printable_ratio(decoded_bytes) < 0.85:
                continue

            decoded = decoded_bytes.decode("latin-1", errors="ignore")
            if decoded in seen:
                continue
            Display.result(f"  {source} base64", self._preview(decoded, limit=200), highlight=True)
            self.add_finding("Base64Hint", decoded, score=7)
            if depth > 0 and re.fullmatch(r'[\w@#%+=:.,!/-]{4,80}', decoded):
                Display.found(f"{source} decoded hint", self._preview(decoded, limit=200))
                self.add_finding("DecodedHint", decoded, score=8)
            self._report_flags_in_value(decoded, f"{source} base64")
            queue.append((decoded, depth + 1))

    def _report_flag(self, label, value, score=10):
        key = (label, value)
        if key in self._reported_flag_values:
            return
        self._reported_flag_values.add(key)
        Display.found(label, self._preview(value, limit=200))
        self.add_finding(label.replace(".", "_").replace(" ", "_"), value, score=score)

    def _preview(self, value, limit=200):
        text = str(value)
        if len(text) <= limit:
            return text
        return text[:limit] + "..."

    def _generic_metadata(self, path):
        # Just show strings command output
        self._run_cmd_display("strings", ["-n", "8", path])

    # ── Visual Text / OCR ─────────────────────────────────────

    def _inspect_image_text(self, path):
        try:
            from PIL import Image
        except ImportError:
            return

        try:
            image = Image.open(path).convert("RGB")
        except Exception:
            return

        bbox = self._find_sparse_visual_text_bbox(image)
        crop_path = None
        ocr_source = path
        psm = "6"

        if bbox:
            crop_path = self._write_visual_text_crop(path, image, bbox)
            if crop_path:
                Display.result("Visual text crop", crop_path, highlight=True)
                self.add_finding("VisualTextCrop", crop_path, score=7)
                ocr_source = crop_path
                psm = "7"
        else:
            Display.info("Image text scan: no small visual text region found; trying whole-image OCR")

        ocr_text = self._run_ocr(ocr_source, psm=psm)
        if not ocr_text:
            Display.info("OCR unavailable/no text. Install tesseract for automatic image text reading.")
            return

        Display.result("OCR text", ocr_text[:300], highlight=True)
        self.add_finding("OCRText", ocr_text, score=8)
        self._report_flags_in_value(ocr_text, "OCR")

    def _find_sparse_visual_text_bbox(self, image):
        width, height = image.size
        points = []
        for y in range(height):
            for x in range(width):
                r, g, b = image.getpixel((x, y))
                near_white = r > 245 and g > 245 and b > 245
                colored = max(r, g, b) - min(r, g, b) > 35
                dark = r < 80 and g < 80 and b < 80
                if not near_white and (colored or dark):
                    points.append((x, y))

        if not points:
            return None

        left = min(x for x, _ in points)
        top = min(y for _, y in points)
        right = max(x for x, _ in points) + 1
        bottom = max(y for _, y in points) + 1
        area = (right - left) * (bottom - top)

        # This catches small rendered text on mostly blank images without
        # treating normal photos as OCR targets.
        if area > width * height * 0.25:
            return None

        pad = 8
        return (
            max(0, left - pad),
            max(0, top - pad),
            min(width, right + pad),
            min(height, bottom + pad),
        )

    def _write_visual_text_crop(self, path, image, bbox):
        try:
            crop = image.crop(bbox)
            scale = max(4, min(10, 900 // max(crop.width, 1)))
            crop = crop.resize((crop.width * scale, crop.height * scale))
            output = Path.cwd() / f"{Path(path).stem}_visual_text.png"
            crop.save(output)
            return str(output)
        except Exception as e:
            Display.warning(f"Could not write visual text crop: {e}")
            return None

    def _run_ocr(self, image_path, psm="7"):
        if not image_path:
            return None
        result = self._run_cmd("tesseract", [image_path, "stdout", "--psm", psm])
        if result and result.stdout.strip():
            return re.sub(r'\s+', ' ', result.stdout).strip()
        return None

    # ── Embedded Files ────────────────────────────────────────

    def _detect_embedded(self, path):
        try:
            with open(path, 'rb') as f:
                data = f.read()
        except Exception:
            return

        found = find_embedded_signatures(data, skip_first=True)

        if found:
            Display.warning(f"Found {len(found)} potential embedded file signature(s)!")
            for offset, desc in found[:10]:
                Display.found("Embedded", f"{desc} at offset 0x{offset:x} ({offset})")
                self.add_finding("EmbeddedFile", f"{desc} @ 0x{offset:x}", score=9)
        else:
            Display.info("No obvious embedded file signatures found")

    # ── External Tools ────────────────────────────────────────

    def _run_binwalk(self, path):
        result = self._run_cmd("binwalk", [path])
        if result:
            Display.info("Binwalk output:")
            lines = result.stdout.splitlines()
            for line in lines[:30]:
                if line.strip() and not line.startswith('DECIMAL'):
                    Display.result("  binwalk", line.strip())
                    if any(k in line.lower() for k in ['jpeg', 'png', 'zip', 'elf', 'gzip']):
                        self.add_finding("BinwalkEmbed", line.strip(), score=8)
        else:
            Display.info("binwalk not installed (try: sudo apt install binwalk)")

    def _run_cmd_display(self, cmd, args):
        result = self._run_cmd(cmd, args)
        if result and result.stdout:
            Display.info(f"{cmd} output:")
            for line in result.stdout.splitlines()[:20]:
                if line.strip():
                    if len(line) > 180:
                        line = line[:180] + "..."
                    print(f"    {line}")

    def _run_cmd(self, cmd, args):
        try:
            result = subprocess.run(
                [cmd] + args,
                capture_output=True, text=True, timeout=15
            )
            return result
        except FileNotFoundError:
            return None
        except subprocess.TimeoutExpired:
            Display.warning(f"{cmd} timed out")
            return None
        except Exception:
            return None

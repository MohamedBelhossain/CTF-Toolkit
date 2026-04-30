"""Shared CTF detection helpers."""

import base64
import binascii
import math
import re


MAGIC_SIGNATURES = [
    (b'\xff\xd8\xff',       "JPEG image", ".jpg"),
    (b'\x89PNG\r\n\x1a\n', "PNG image", ".png"),
    (b'GIF87a',             "GIF image (87a)", ".gif"),
    (b'GIF89a',             "GIF image (89a)", ".gif"),
    (b'%PDF-',              "PDF document", ".pdf"),
    (b'PK\x03\x04',         "ZIP archive (or DOCX/PPTX/XLSX/JAR)", ".zip"),
    (b'PK\x05\x06',         "ZIP archive (empty)", ".zip"),
    (b'\x1f\x8b',           "GZIP compressed data", ".gz"),
    (b'BZh',                "BZIP2 compressed data", ".bz2"),
    (b'\xfd7zXZ\x00',       "XZ compressed data", ".xz"),
    (b'7z\xbc\xaf\x27\x1c', "7-Zip archive", ".7z"),
    (b'Rar!\x1a\x07',       "RAR archive", ".rar"),
    (b'\x7fELF',            "ELF executable (Linux)", ".elf"),
    (b'MZ',                 "PE executable (Windows)", ".exe"),
    (b'\xca\xfe\xba\xbe',   "Java Class file", ".class"),
    (b'OggS',               "OGG audio", ".ogg"),
    (b'fLaC',               "FLAC audio", ".flac"),
    (b'ID3',                "MP3 audio (ID3 tag)", ".mp3"),
    (b'RIFF',               "RIFF container (WAV/AVI)", ".riff"),
    (b'\x00\x00\x01\xba',   "MPEG video stream", ".mpg"),
    (b'\x00\x00\x01\xb3',   "MPEG video", ".mpg"),
    (b'SQLite format 3',    "SQLite database", ".sqlite"),
    (b'\xd0\xcf\x11\xe0',   "MS Office (old format)", ".ole"),
    (b'\xd4\xc3\xb2\xa1',   "PCAP capture (little-endian)", ".pcap"),
    (b'\xa1\xb2\xc3\xd4',   "PCAP capture (big-endian)", ".pcap"),
    (b'\x0a\x0d\x0d\x0a',   "PCAPNG capture", ".pcapng"),
]

FLAG_PATTERNS = [
    (r'\bpicoCTF\{[\x20-\x7c\x7e]{1,120}\}', "picoCTF flag"),
    (r'\bflag\{[\x20-\x7c\x7e]{3,120}\}', "flag{} format"),
    (r'\bctf\{[\x20-\x7c\x7e]{3,120}\}', "ctf{} format"),
    (r'\b[A-Za-z0-9_]{2,32}\{[\x20-\x7c\x7e]{4,160}\}', "CTF flag format"),
]

HASH_PATTERNS = [
    (r'\b(?=[A-Fa-f0-9]*[A-Fa-f])[A-Fa-f0-9]{32}\b', "MD5-like hash"),
    (r'\b(?=[A-Fa-f0-9]*[A-Fa-f])[A-Fa-f0-9]{40}\b', "SHA1-like hash"),
    (r'\b(?=[A-Fa-f0-9]*[A-Fa-f])[A-Fa-f0-9]{64}\b', "SHA256-like hash"),
]

SECRET_PATTERNS = [
    (r'ssh-rsa\s+\S+', "SSH public key"),
    (r'-----BEGIN [A-Z ]+-----', "PEM header"),
    (r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "Email address"),
    (r'(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*\S+', "Secret-looking field"),
]

INTERESTING_KEYWORDS = re.compile(
    r'flag|ctf|pico|pass|passwd|password|key|secret|token|admin|root|'
    r'user|login|debug|hidden|stego|xor|base64|rot13',
    re.I,
)

BASE64_CANDIDATE_RE = re.compile(
    r'(?<![A-Za-z0-9+/_=-])'
    r'(?:[A-Za-z0-9+/_-]{12,}={0,2})'
    r'(?![A-Za-z0-9+/_=-])',
    re.ASCII,
)
HEX_CANDIDATE_RE = re.compile(
    r'(?<![A-Fa-f0-9])'
    r'(?:[A-Fa-f0-9]{2}\s*){8,}'
    r'(?![A-Fa-f0-9])',
    re.ASCII,
)


def describe_magic(data):
    for magic, desc, _ in MAGIC_SIGNATURES:
        if data.startswith(magic):
            return desc
    return None


def extension_for_magic(description):
    for _, desc, ext in MAGIC_SIGNATURES:
        if desc == description:
            return ext
    return ".bin"


def find_embedded_signatures(data, skip_first=True):
    found = []
    for magic, desc, _ in MAGIC_SIGNATURES:
        start = len(magic) if skip_first and data.startswith(magic) else 0
        idx = data.find(magic, start)
        while idx != -1:
            found.append((idx, desc))
            idx = data.find(magic, idx + 1)
    return sorted(found)


def _iter_pattern_matches(patterns, text, limit_per_pattern):
    seen = set()
    for pattern, label in patterns:
        for match in re.findall(pattern, text, re.I | re.ASCII)[:limit_per_pattern]:
            if match in seen:
                continue
            seen.add(match)
            yield label, match


def find_patterns(text, include_hashes=True):
    patterns = FLAG_PATTERNS + SECRET_PATTERNS
    if include_hashes:
        patterns += HASH_PATTERNS

    return list(_iter_pattern_matches(patterns, text, limit_per_pattern=5))


def find_flags(text):
    return list(_iter_pattern_matches(FLAG_PATTERNS, text, limit_per_pattern=10))


def decode_base64_candidate_bytes(candidate):
    clean = re.sub(r'\s+', '', candidate)
    if len(clean) < 12 or len(clean) % 4 == 1:
        return None

    padded = clean + '=' * (-len(clean) % 4)
    try:
        decoded = base64.b64decode(
            padded.encode('ascii'),
            altchars=b'-_',
            validate=True,
        )
    except (binascii.Error, ValueError):
        return None

    return decoded


def decode_base64_candidate(candidate):
    decoded = decode_base64_candidate_bytes(candidate)
    if decoded is None:
        return None
    return decoded.decode('latin-1', errors='ignore')


def decode_hex_candidate(candidate):
    clean = re.sub(r'\s+', '', candidate)
    if len(clean) < 16 or len(clean) % 2:
        return None
    try:
        decoded = bytes.fromhex(clean)
    except ValueError:
        return None
    return decoded.decode('latin-1', errors='ignore')


def find_encoded_flags(text):
    found = []
    seen = set()
    for candidate in BASE64_CANDIDATE_RE.findall(text):
        decoded_bytes = decode_base64_candidate_bytes(candidate)
        if not decoded_bytes or printable_ratio(decoded_bytes) < 0.85:
            continue
        decoded = decoded_bytes.decode('latin-1', errors='ignore')
        for label, flag in find_flags(decoded):
            key = ("base64", candidate, flag)
            if key in seen:
                continue
            seen.add(key)
            found.append((f"Base64 encoded {label}", candidate, flag))

    for match in HEX_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        decoded = decode_hex_candidate(candidate)
        if not decoded or printable_ratio(decoded) < 0.85:
            continue
        for label, flag in find_flags(decoded):
            key = ("hex", candidate, flag)
            if key in seen:
                continue
            seen.add(key)
            found.append((f"Hex encoded {label}", candidate, flag))

    return found


def extract_ascii_strings(data, min_len=4):
    pattern = re.compile(rb'[ -~]{' + str(min_len).encode() + rb',}')
    return [match.decode('ascii', errors='ignore') for match in pattern.findall(data)]


def printable_ratio(value):
    if isinstance(value, str):
        if not value:
            return 0
        return sum(32 <= ord(c) <= 126 or c in '\r\n\t' for c in value) / len(value)
    if not value:
        return 0
    return sum(32 <= b <= 126 or b in (9, 10, 13) for b in value) / len(value)


def entropy(data):
    if not data:
        return 0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    n = len(data)
    return -sum((count / n) * math.log2(count / n) for count in freq if count)


def is_binary_digit_text(text):
    compact = re.sub(r'\s+', '', text)
    return len(compact) >= 32 and set(compact) <= {'0', '1'}

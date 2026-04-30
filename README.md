# CTF Toolkit

A small modular Python toolkit for common CTF workflows.

## Current Modules

- `auto`: chooses likely modules for a file, text, or URL and summarizes findings.
- `crypto`: base decoding, Caesar/ROT, XOR attempts, hash detection/cracking.
- `encoding`: URL/HTML/Base64/Base32/Hex/Binary/Octal/Morse decoding and simple layer peeling.
- `forensics`: file magic, strings, flag patterns, metadata, embedded signatures, optional external tools.
- `stego`: image chunks, trailing data, LSB extraction, and stego tool hints.
- `web`: passive HTTP recon, common CTF paths, JWT decoding, and payload hints.
- `reverse`: ELF/PE triage, strings, and checksec-style hints.
- `network`: lightweight PCAP/PCAPNG triage and HTTP/string extraction.

## Usage

```bash
python3 main.py --help
python3 main.py -m auto -f suspicious.bin
python3 main.py -m encoding -t "ZmxhZ3t0ZXN0fQ=="
python3 main.py -m crypto -t "synt{uryyb}"
python3 main.py -m forensics -f suspicious.bin
python3 main.py -m web --url http://challenge.local
```

Run without `--module` for the interactive menu:

```bash
python3 main.py
```

## Optional Tools

The forensics module can use these tools when installed:

- `file`
- `strings`
- `exiftool`
- `binwalk`
- `readelf`
- `objdump`
- `zsteg`
- `steghide`
- `tesseract` for OCR on flags rendered inside images

Optional Python dependency:

- `Pillow` for image metadata.
- `requests` for passive web checks.

## Architecture

The CLI entrypoint is `main.py`. Shared helpers and challenge modules live in the `modules` package. Common flag patterns, magic bytes, entropy, and string helpers live in `modules/ctf_patterns.py`.

To add a new CTF module:

1. Create a module class that inherits from `BaseModule`.
2. Implement `run()`.
3. Register it in `AVAILABLE_MODULES` inside `main.py`.
4. Add a README usage example and tests for the module's core logic.

## Coverage Notes

No local tool can automatically solve every CTF challenge. This project now automates the repeatable first pass: identify formats, decode common encodings, look for flags/secrets, carve obvious embedded files, inspect images for stego clues, triage binaries, and do passive web checks. Harder pwn/reversing/web logic still needs human analysis, but the toolkit should now point you toward the right path faster.

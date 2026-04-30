"""🧠 Automatic CTF triage orchestrator."""

import os
import re

from modules.base_module import BaseModule
from modules.crypto_module import CryptoModule
from modules.ctf_patterns import describe_magic, is_binary_digit_text, printable_ratio
from modules.display import Display
from modules.encoding_module import EncodingModule
from modules.forensics_module import ForensicsModule
from modules.network_module import NetworkModule
from modules.reverse_module import ReverseModule
from modules.stego_module import StegoModule
from modules.web_module import WebModule


class AutoAnalyzer(BaseModule):
    name = "Auto"
    description = "Run relevant modules and rank findings"

    def run(self):
        modules = []

        if getattr(self.args, "url", None):
            modules.append(("web", WebModule))

        if self.args.file and os.path.isfile(self.args.file):
            modules.extend(self._modules_for_file(self.args.file))
        elif self.args.text:
            modules.extend(self._modules_for_text(self.args.text))

        if not modules:
            Display.error("Auto needs --file, --text, or --url")
            return

        findings = []
        seen = set()
        for key, module_cls in modules:
            if key in seen:
                continue
            seen.add(key)
            Display.section(f"Auto: {key}")
            module = module_cls(self.args)
            module.run()
            findings.extend((key, item) for item in module.findings)

        self._summary(findings)

    def _modules_for_file(self, path):
        data = open(path, "rb").read(4096)
        text = data.decode("latin-1", errors="ignore")
        magic = describe_magic(data)
        ext = os.path.splitext(path)[1].lower()

        modules = [("forensics", ForensicsModule)]
        if is_binary_digit_text(text):
            return modules
        if magic and any(word in magic for word in ("JPEG", "PNG", "GIF")) or ext in (".jpg", ".jpeg", ".png", ".gif", ".bmp"):
            modules.append(("stego", StegoModule))
        if magic and any(word in magic for word in ("ELF", "PE executable", "Java Class")):
            modules.append(("reverse", ReverseModule))
        if magic and "PCAP" in magic or ext in (".pcap", ".pcapng"):
            modules.append(("network", NetworkModule))
        if printable_ratio(text) > 0.75:
            modules.extend([("encoding", EncodingModule), ("crypto", CryptoModule)])
        return modules

    def _modules_for_text(self, text):
        modules = [("encoding", EncodingModule), ("crypto", CryptoModule)]
        if re.search(r'https?://|eyJ[A-Za-z0-9_-]+\.', text):
            modules.append(("web", WebModule))
        return modules

    def _summary(self, findings):
        Display.section("Auto Summary")
        if not findings:
            Display.info("No high-confidence findings yet. Check module hints above.")
            self._playbook()
            return

        rows = []
        for module_name, (label, value, score) in sorted(findings, key=lambda item: item[1][2], reverse=True)[:20]:
            rows.append((module_name, label, score, str(value)[:80]))
        Display.table(["Module", "Finding", "Score", "Value"], rows)
        self._playbook()

    def _playbook(self):
        Display.subsection("Next-Step Playbook")
        rows = [
            ("Forensics", "file type, strings, metadata, embedded signatures, bitstreams"),
            ("Stego", "image chunks, trailing data, LSB planes, zsteg/steghide hints"),
            ("Crypto", "base encodings, ROT/Caesar, XOR, hashes, known flag words"),
            ("Web", "robots/sitemap/.git, comments, JWT, SQLi/XSS/SSTI/LFI hints"),
            ("Reverse/Pwn", "strings, checksec-style ELF triage, dangerous APIs"),
            ("Network", "PCAP headers, packet count, HTTP strings, flags in streams"),
        ]
        Display.table(["Category", "Automated coverage"], rows)

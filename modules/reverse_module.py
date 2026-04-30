"""⚙️ Reverse-engineering triage for CTF binaries."""

import os

from modules.base_module import BaseModule
from modules.ctf_patterns import (
    INTERESTING_KEYWORDS,
    describe_magic,
    entropy,
    extract_ascii_strings,
    find_patterns,
)
from modules.display import Display


class ReverseModule(BaseModule):
    name = "Reverse"
    description = "Binary strings, ELF/PE triage, checksec-style hints"

    DANGEROUS_C_APIS = (
        "gets", "strcpy", "strcat", "sprintf", "scanf", "printf",
        "system", "execve", "popen", "/bin/sh",
    )

    def run(self):
        path = self.get_file_path()
        if not path:
            Display.error("Reverse module requires a file. Use -f <path>")
            return

        data = open(path, "rb").read()
        magic = describe_magic(data[:64]) or "Unknown"

        Display.subsection("Binary Triage")
        Display.result("Type", magic, highlight=magic != "Unknown")
        Display.result("Size", f"{len(data):,} bytes")
        Display.result("Entropy", f"{entropy(data[:65536]):.4f} / 8.0")

        if data.startswith(b"\x7fELF"):
            self._elf_triage(path, data)
        elif data.startswith(b"MZ"):
            self._pe_triage(path, data)
        else:
            Display.info("Not an ELF/PE binary; doing generic string triage")

        Display.subsection("Interesting Strings")
        self._strings_triage(data)

    def _elf_triage(self, path, data):
        elf_class = "64-bit" if data[4] == 2 else "32-bit" if data[4] == 1 else "unknown"
        endian = "little" if data[5] == 1 else "big" if data[5] == 2 else "unknown"
        Display.result("ELF class", elf_class)
        Display.result("Endian", endian)

        header = self._run_cmd("readelf", ["-h", path])
        if header and header.stdout:
            for line in header.stdout.splitlines():
                if any(key in line for key in ("Type:", "Machine:", "Entry point")):
                    Display.result("readelf", line.strip())

        program_headers = self._run_cmd("readelf", ["-W", "-l", path])
        dyn_symbols = self._run_cmd("readelf", ["-Ws", path])
        relro = bool(program_headers and "GNU_RELRO" in program_headers.stdout)
        nx = bool(program_headers and "GNU_STACK" in program_headers.stdout and "RWE" not in program_headers.stdout)
        canary = b"__stack_chk_fail" in data
        pie = bool(header and "DYN" in header.stdout)
        stripped = not bool(dyn_symbols and ".symtab" in dyn_symbols.stdout)

        rows = [
            ("RELRO", "present" if relro else "not obvious"),
            ("NX", "enabled" if nx else "unknown/disabled"),
            ("Canary", "present" if canary else "not found"),
            ("PIE", "likely" if pie else "no/unknown"),
            ("Symbols", "stripped/limited" if stripped else "available"),
        ]
        Display.table(["Check", "Result"], rows)

    def _pe_triage(self, path, data):
        Display.result("PE marker", "MZ header found")
        imports = [api for api in self.DANGEROUS_C_APIS if api.encode() in data]
        if imports:
            Display.warning("Interesting API/string imports found")
            Display.result("APIs", ", ".join(imports))
        self._run_cmd_display("objdump", ["-x", path])

    def _strings_triage(self, data):
        strings = extract_ascii_strings(data, min_len=4)
        shown = 0
        for value in strings:
            if INTERESTING_KEYWORDS.search(value) or any(api in value for api in self.DANGEROUS_C_APIS):
                Display.found("Interesting string", value[:220])
                self.add_finding("InterestingString", value, score=8)
                shown += 1
            for label, match in find_patterns(value, include_hashes=False):
                Display.found(label, match[:220])
                self.add_finding(label, match, score=10)
                shown += 1
            if shown >= 20:
                break
        if shown == 0:
            Display.info("No obvious flag/debug/vulnerable-function strings found")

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
        import subprocess

        try:
            return subprocess.run([cmd] + args, capture_output=True, text=True, timeout=15)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None


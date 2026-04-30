"""Base class for all CTF modules."""

import os
from modules.display import Display
from modules.logger import Logger


class BaseModule:
    """All modules inherit from this. Provides common helpers."""

    name = "BaseModule"
    description = "Base module"

    def __init__(self, args):
        self.args = args
        self.logger = Logger.get(self.name)
        self.findings = []  # [(label, value, score)]

    def run(self):
        raise NotImplementedError("Subclasses must implement run()")

    # ── Input helpers ──────────────────────────────────────────

    def get_text(self):
        """Return text input (from args.text or file)."""
        if self.args.text:
            return self.args.text
        if self.args.file and os.path.isfile(self.args.file):
            try:
                with open(self.args.file, "rb") as f:
                    return f.read().decode("utf-8", errors="replace")
            except Exception as e:
                Display.error(f"Cannot read file: {e}")
        return None

    def get_bytes(self):
        """Return raw bytes from file or text."""
        if self.args.file and os.path.isfile(self.args.file):
            try:
                with open(self.args.file, "rb") as f:
                    return f.read()
            except Exception as e:
                Display.error(f"Cannot read file: {e}")
                return None
        if self.args.text:
            return self.args.text.encode()
        return None

    def get_file_path(self):
        if self.args.file and os.path.isfile(self.args.file):
            return self.args.file
        return None

    # ── Finding helpers ────────────────────────────────────────

    def add_finding(self, label, value, score=5):
        self.findings.append((label, value, score))
        self.logger.info(f"FINDING [{label}]: {str(value)[:200]}")

    def print_finding(self, label, value, highlight=False):
        Display.found(label, value) if highlight else Display.result(label, value)

    def safe_run(self, func, label="operation"):
        """Run a function, catching and logging exceptions."""
        try:
            return func()
        except Exception as e:
            Display.warning(f"  {label} failed: {e}")
            self.logger.debug(f"{label} error", exc_info=True)
            return None

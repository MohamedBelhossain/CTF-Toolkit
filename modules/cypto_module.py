"""Backward-compatible wrapper for the old misspelled module name.

Use modules.crypto_module for new code.
"""

from modules.crypto_module import CryptoModule

__all__ = ["CryptoModule"]

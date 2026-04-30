"""Logging utility for CTF Toolkit."""

import logging
import os
from datetime import datetime


class Logger:
    _logger = None

    @classmethod
    def setup(cls, verbose=False):
        project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_dir = os.path.join(project_root, "logs")
        os.makedirs(log_dir, exist_ok=True)

        log_file = os.path.join(log_dir, f"ctf_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")

        level = logging.DEBUG if verbose else logging.INFO
        logging.basicConfig(
            level=level,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            handlers=[
                logging.FileHandler(log_file),
            ]
        )
        cls._logger = logging.getLogger("ctf_toolkit")
        cls._logger.info("CTF Toolkit session started")

    @classmethod
    def get(cls, name="ctf_toolkit"):
        return logging.getLogger(name)

    @classmethod
    def log_finding(cls, module, finding, value):
        logger = cls.get(module)
        logger.info(f"FINDING [{finding}]: {value}")

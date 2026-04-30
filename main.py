#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════╗
║          CTF TOOLKIT - Professional Edition           ║
║         Modular Cybersecurity Competition Tool        ║
╚═══════════════════════════════════════════════════════╝
"""

import argparse
import os
import sys

from modules.display import Display
from modules.logger import Logger
from modules.auto_analyzer import AutoAnalyzer
from modules.crypto_module import CryptoModule
from modules.encoding_module import EncodingModule
from modules.forensics_module import ForensicsModule
from modules.network_module import NetworkModule
from modules.reverse_module import ReverseModule
from modules.stego_module import StegoModule
from modules.web_module import WebModule

AVAILABLE_MODULES = {
    "auto": {
        "choice": "1",
        "title": "🧠 Auto Analyzer",
        "description": "Run relevant modules and rank findings",
        "class": AutoAnalyzer,
        "input": "auto",
    },
    "crypto": {
        "choice": "2",
        "title": "🔐 Crypto Module",
        "description": "Base64, ROT, XOR, Hashes",
        "class": CryptoModule,
        "input": "text",
    },
    "encoding": {
        "choice": "3",
        "title": "🧾 Encoding/Decoding",
        "description": "Auto-detect, URL, HTML, Multi-layer",
        "class": EncodingModule,
        "input": "text",
    },
    "forensics": {
        "choice": "4",
        "title": "🧪 Forensics",
        "description": "File type, Strings, Metadata, Binwalk",
        "class": ForensicsModule,
        "input": "file",
    },
    "stego": {
        "choice": "5",
        "title": "🖼️  Steganography",
        "description": "Image chunks, trailing data, LSB scan",
        "class": StegoModule,
        "input": "file",
    },
    "web": {
        "choice": "6",
        "title": "🌐 Web Module",
        "description": "Passive recon, JWT, payload hints",
        "class": WebModule,
        "input": "web",
    },
    "reverse": {
        "choice": "7",
        "title": "⚙️  Reverse Engineering",
        "description": "ELF/PE triage, strings, checksec hints",
        "class": ReverseModule,
        "input": "file",
    },
    "network": {
        "choice": "8",
        "title": "📡 Network/PCAP",
        "description": "PCAP headers, packet count, HTTP strings",
        "class": NetworkModule,
        "input": "file",
    },
}

BANNER = r"""
  ██████╗████████╗███████╗    ████████╗ ██████╗  ██████╗ ██╗     ██╗  ██╗██╗████████╗
 ██╔════╝╚══██╔══╝██╔════╝    ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██║ ██╔╝██║╚══██╔══╝
 ██║        ██║   █████╗         ██║   ██║   ██║██║   ██║██║     █████╔╝ ██║   ██║
 ██║        ██║   ██╔══╝         ██║   ██║   ██║██║   ██║██║     ██╔═██╗ ██║   ██║
 ╚██████╗   ██║   ██║            ██║   ╚██████╔╝╚██████╔╝███████╗██║  ██╗██║   ██║
  ╚═════╝   ╚═╝   ╚═╝            ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝   ╚═╝
"""


def build_menu():
    lines = [""]
    for config in AVAILABLE_MODULES.values():
        lines.append(f"  [{config['choice']}]  {config['title']:<24} ({config['description']})")
    lines.append("  [0]  ❌  Exit")
    return "\n".join(lines)


MENU = build_menu()
MODULE_CHOICES = tuple(AVAILABLE_MODULES)


def parse_args():
    parser = argparse.ArgumentParser(
        description="CTF Toolkit - Professional Cybersecurity Competition Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-f", "--file", help="Input file path")
    parser.add_argument("-t", "--text", help="Input text string")
    parser.add_argument("--url", help="Target URL for the web module")
    parser.add_argument(
        "-m",
        "--module",
        choices=MODULE_CHOICES,
        help="Run specific module directly",
    )
    parser.add_argument("--wordlist", help="Wordlist path (for hash cracking)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    return parser.parse_args()


def get_modules(args):
    return {key: config["class"](args) for key, config in AVAILABLE_MODULES.items()}


def run_module_by_choice(choice, modules, args):
    mapping = {
        config["choice"]: (key, config["title"])
        for key, config in AVAILABLE_MODULES.items()
    }

    if choice not in mapping:
        return

    key, title = mapping[choice]
    Display.section(title)
    mod = modules[key]

    if not args.file and not args.text and not args.url:
        input_kind = AVAILABLE_MODULES[key]["input"]
        if input_kind == "file":
            args.file = Display.prompt("Enter file path")
        elif input_kind == "web":
            user_in = Display.prompt("Enter target URL or text/JWT")
            if _looks_like_url(user_in):
                args.url = user_in
            else:
                args.text = user_in
        elif input_kind == "auto":
            user_in = Display.prompt("Enter file path, URL, or text")
            if os.path.exists(user_in):
                args.file = user_in
            elif _looks_like_url(user_in):
                args.url = user_in
            else:
                args.text = user_in
        else:
            user_in = Display.prompt("Enter text or file path")
            input_type, value = _parse_text_or_file_input(user_in)
            if input_type == "file":
                args.file = value
            else:
                args.text = value

    mod.run()


def interactive_menu(args):
    modules = get_modules(args)

    while True:
        Display.banner(BANNER)
        Display.info("  v1.0 | Use responsibly in CTF environments only")
        print(MENU)

        choice = Display.prompt("Select module").strip()

        valid_choices = tuple(config["choice"] for config in AVAILABLE_MODULES.values())

        if choice == "0":
            Display.success("Goodbye! Happy hacking 🏁")
            sys.exit(0)
        if choice in valid_choices:
            run_module_by_choice(choice, modules, args)
            Display.prompt("\nPress ENTER to return to menu")
            args.file = None
            args.text = None
            args.url = None
        else:
            Display.error("Invalid choice. Try again.")


def cli_mode(args):
    """Non-interactive CLI mode when --module is specified."""
    modules = get_modules(args)
    mod = modules[args.module]
    Display.section(f"Running: {args.module}")
    mod.run()


def main():
    args = parse_args()
    Logger.setup(args.verbose)
    Display.setup(no_color=args.no_color)

    if args.module:
        cli_mode(args)
    else:
        interactive_menu(args)


def _looks_like_url(value):
    value = value.strip()
    return value.startswith(("http://", "https://")) or (
        "." in value and " " not in value and "/" in value
    )


def _parse_text_or_file_input(value):
    stripped = value.strip()
    if stripped.startswith("file:"):
        return "file", os.path.expanduser(stripped[5:].strip())

    expanded = os.path.expanduser(stripped)
    if os.path.isfile(expanded):
        return "file", expanded

    return "text", value


if __name__ == "__main__":
    main()

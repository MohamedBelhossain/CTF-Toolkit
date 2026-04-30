"""Terminal display utilities with colored output."""

import os

try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False


class Display:
    _no_color = False

    @classmethod
    def setup(cls, no_color=False):
        cls._no_color = no_color or not HAS_COLOR

    @classmethod
    def _c(cls, color_code, text):
        if cls._no_color or not HAS_COLOR:
            return str(text)
        return color_code + str(text) + Style.RESET_ALL

    @classmethod
    def banner(cls, text):
        os.system("clear" if os.name == "posix" else "cls")
        print(cls._c(Fore.CYAN + Style.BRIGHT, text))

    @classmethod
    def section(cls, title):
        width = 60
        border = "═" * width
        print()
        print(cls._c(Fore.YELLOW + Style.BRIGHT, f"╔{border}╗"))
        print(cls._c(Fore.YELLOW + Style.BRIGHT, f"║  {title:<{width-2}}║"))
        print(cls._c(Fore.YELLOW + Style.BRIGHT, f"╚{border}╝"))
        print()

    @classmethod
    def subsection(cls, title):
        print(cls._c(Fore.CYAN, f"\n  ▶ {title}"))
        print(cls._c(Fore.CYAN, "  " + "─" * 50))

    @classmethod
    def info(cls, msg):
        print(cls._c(Fore.BLUE, f"  [i] {msg}"))

    @classmethod
    def success(cls, msg):
        print(cls._c(Fore.GREEN + Style.BRIGHT, f"  [✓] {msg}"))

    @classmethod
    def warning(cls, msg):
        print(cls._c(Fore.YELLOW, f"  [!] {msg}"))

    @classmethod
    def error(cls, msg):
        print(cls._c(Fore.RED, f"  [✗] {msg}"))

    @classmethod
    def result(cls, label, value, highlight=False):
        label_str = cls._c(Fore.CYAN, f"  {label:<25}")
        if highlight:
            val_str = cls._c(Fore.GREEN + Style.BRIGHT, str(value))
        else:
            val_str = cls._c(Fore.WHITE, str(value))
        print(f"{label_str}: {val_str}")

    @classmethod
    def found(cls, label, value):
        """Highlight an important finding."""
        print(cls._c(Fore.MAGENTA + Style.BRIGHT,
                     f"\n  ★ FOUND [{label}]: {value}"))

    @classmethod
    def score_bar(cls, label, score, max_score=10):
        filled = int((score / max_score) * 20)
        bar = "█" * filled + "░" * (20 - filled)
        color = Fore.GREEN if score >= 7 else (Fore.YELLOW if score >= 4 else Fore.RED)
        print(cls._c(color, f"  [{bar}] {score}/{max_score}  {label}"))

    @classmethod
    def table(cls, headers, rows):
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                if i < len(widths):
                    widths[i] = max(widths[i], len(str(cell)))

        fmt = "  " + " │ ".join(f"{{:<{w}}}" for w in widths)
        sep = "  " + "─┼─".join("─" * w for w in widths)

        print(cls._c(Fore.CYAN + Style.BRIGHT, fmt.format(*headers)))
        print(cls._c(Fore.CYAN, sep))
        for row in rows:
            padded = list(row) + [""] * (len(headers) - len(row))
            print(fmt.format(*[str(c)[:widths[i]] for i, c in enumerate(padded)]))

    @classmethod
    def prompt(cls, msg):
        return input(cls._c(Fore.YELLOW, f"\n  ❯ {msg}: "))

    @classmethod
    def divider(cls):
        print(cls._c(Fore.BLUE, "\n  " + "─" * 58 + "\n"))
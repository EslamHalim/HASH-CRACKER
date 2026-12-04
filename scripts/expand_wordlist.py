"""Rule-based wordlist expander for HashScope.

Takes a base wordlist you own or are authorized to use (your own list, or one
you have already lawfully obtained such as a SecLists file) and multiplies it
with common authorized-pentest mutation rules (case variants, leetspeak,
reversal, prefix/suffix insertion) so a small base list can reach into the
millions of dictionary-attack candidates. It never fetches, embeds or
reproduces any third-party password dump itself -- it only transforms a file
you already supply.

Output is written as a plain UTF-8 .txt file directly under wordlists/, so it
shows up in the CLI --wordlist option and the dashboard's wordlist dropdown
immediately. Duplicates across different base words are expected and left
to the engine's existing bounded-window deduplication at audit time.
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config import WORDLIST_DIR

LEET_TABLE = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})

# Compound suffixes: a numeric/year core with an optional trailing symbol,
# e.g. "2024", "2024!", "007", "007#" -- the pattern real people actually use.
_SUFFIX_CORE = (
    [""]
    + [str(number) for number in range(0, 1000)]
    + [str(year) for year in range(1950, 2031)]
)
_SUFFIX_TAIL = ["", "!", "@", "#", "$", "*", "."]
SUFFIXES = sorted({core + tail for core in _SUFFIX_CORE for tail in _SUFFIX_TAIL})

# Common prepended characters: a leading digit or symbol, or nothing.
PREFIXES = [""] + [str(digit) for digit in range(10)] + ["!", "@", "#", "$"]


def case_variants(word):
    variants = {word, word.lower(), word.upper(), word.capitalize()}
    return [variant for variant in variants if variant]


def rule_variants(word, *, leet, reverse):
    variants = [word]
    if leet:
        leeted = word.translate(LEET_TABLE)
        if leeted != word:
            variants.append(leeted)
    if reverse:
        reversed_word = word[::-1]
        if reversed_word != word:
            variants.append(reversed_word)
    return variants


def expand(base_words, *, leet, reverse, prefixes, suffixes, target_count):
    """Yield mutated candidates, stopping once target_count is reached."""
    produced = 0
    for word in base_words:
        if not word:
            continue
        for cased in case_variants(word):
            for mutated in rule_variants(cased, leet=leet, reverse=reverse):
                for prefix in prefixes:
                    for suffix in suffixes:
                        yield prefix + mutated + suffix
                        produced += 1
                        if produced >= target_count:
                            return


def positive_int(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use a positive integer.") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("Use a positive integer.")
    return number


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Expand an owned/authorized base wordlist with case, leetspeak, "
            "reversal and prefix/suffix mutations for an offline, authorized "
            "dictionary audit. Never downloads or embeds any third-party "
            "password list."
        )
    )
    parser.add_argument("--input", required=True, type=Path,
                        help="UTF-8 base wordlist you own or are authorized to use, one candidate per line.")
    parser.add_argument("--output", type=Path,
                        help="Destination .txt file. Default: wordlists/<input-stem>-expanded.txt")
    parser.add_argument("--target-count", type=positive_int, default=3_000_000,
                        help="Stop once this many candidates have been written (default 3,000,000).")
    parser.add_argument("--max-target-count", type=positive_int, default=10_000_000,
                        help="Hard ceiling for --target-count in this run (default 10,000,000).")
    parser.add_argument("--no-leet", dest="leet", action="store_false", help="Disable leetspeak substitution (a/e/i/o/s/t).")
    parser.add_argument("--no-reverse", dest="reverse", action="store_false", help="Disable reversed-word variants.")
    parser.add_argument("--no-prefixes", dest="prefixes", action="store_false",
                        help="Disable leading digit/symbol prefixes.")
    parser.add_argument("--no-suffixes", dest="suffixes", action="store_false",
                        help="Disable trailing digit/year/symbol suffixes.")
    parser.set_defaults(leet=True, reverse=True, prefixes=True, suffixes=True)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.target_count > args.max_target_count:
        print(f"Error: --target-count exceeds --max-target-count ({args.max_target_count:,}).", file=sys.stderr)
        return 2
    if not args.input.is_file():
        print(f"Error: input wordlist not found: {args.input}", file=sys.stderr)
        return 2
    output = args.output or (WORDLIST_DIR / f"{args.input.stem}-expanded.txt")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        print(f"Error: output already exists: {output}. Choose a new --output filename.", file=sys.stderr)
        return 2
    with args.input.open("r", encoding="utf-8") as stream:
        base_words = [line.rstrip("\r\n") for line in stream]
    if not base_words:
        print("Error: the input wordlist is empty.", file=sys.stderr)
        return 2
    prefixes = PREFIXES if args.prefixes else [""]
    suffixes = SUFFIXES if args.suffixes else [""]
    written = 0
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        for candidate in expand(base_words, leet=args.leet, reverse=args.reverse,
                                prefixes=prefixes, suffixes=suffixes, target_count=args.target_count):
            stream.write(candidate + "\n")
            written += 1
            if written % 500_000 == 0:
                print(f"{written:,} candidates written...", file=sys.stderr)
    if written < args.target_count:
        print(f"Note: the mutation space for this base list was exhausted at {written:,} "
              f"candidates, short of the {args.target_count:,} requested. Supply a larger "
              "base wordlist, or add more words to --input, to reach a higher count.",
              file=sys.stderr)
    print(f"Done: {written:,} candidates written to {output}")
    print("Reminder: use only against hashes you own or are explicitly authorized to audit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Tuple, Dict, NamedTuple

from . import runtime, scanner
from .detectors import DETECTORS, ALL_KEYS, Detector, HELPERS


LEVELS = {"low": "PROTECT_TIER_MEDIUM", "high": "PROTECT_TIER_HIGH"}
ACTIONS = ("terminate", "skip", "decoy")
ATTRIBUTES = ("level", "action", "decoy")
RECOVERY = {
    "never": "(void)(tier), 0",
    "medium": "(tier) == PROTECT_TIER_MEDIUM",
    "always": "(void)(tier), 1",
}
MAX_INTERVAL = 4_000_000

IDENTIFIER_RE = re.compile(r"[A-Za-z_]\w*", re.ASCII)


HARDENED_RE = re.compile(r"Injected by \w+ -- runtime dynamic-analysis detection layer")


WINSOCK2_RE = re.compile(r"^[ \t]*#[ \t]*include[ \t]*<winsock2\.h>", re.MULTILINE | re.IGNORECASE)


class HardenError(Exception):
    pass


@dataclass
class Config:
    indicators: List[str] = field(default_factory=lambda: list(ALL_KEYS))
    threshold_low: int = 5
    threshold_high: int = 10
    timing_threshold_ms: int = 60
    hook_target: List[str] = field(default_factory=lambda: ["CreateFileW"])
    on_high: str = "terminate"
    on_high_runtime: str = "same"
    on_medium: str = "log"
    on_change: str = ""
    scoring: str = "grouped"
    interval: int = 600
    fast_interval: int = 0
    recovery: str = "medium"
    recovery_cycles: int = 2
    verbose: bool = False



class Block(NamedTuple):
    start: int
    body_start: int
    body_end: int
    end: int
    level: str
    action: str
    decoy: str


def warn(message: str) -> None:
    print(f"warning: {message}", file=sys.stderr)


def validate(cfg: Config) -> List[Detector]:
    unknown = [k for k in cfg.indicators if k not in DETECTORS]
    if unknown:
        raise HardenError(f"unknown indicator(s): {', '.join(unknown)}; valid: {', '.join(ALL_KEYS)}")
    chosen = [DETECTORS[k] for k in dict.fromkeys(cfg.indicators)]
    if not chosen:
        raise HardenError("no indicators selected")
    for name, value, low, high in (
        ("threshold-low", cfg.threshold_low, 1, 1000),
        ("threshold-high", cfg.threshold_high, 1, 1000),
        ("timing-threshold-ms", cfg.timing_threshold_ms, 0, 3_600_000),
        ("interval", cfg.interval, 0, MAX_INTERVAL),
        ("fast-interval", cfg.fast_interval, 0, MAX_INTERVAL),
        ("recovery-cycles", cfg.recovery_cycles, 1, 1000),
    ):
        if not isinstance(value, int) or not low <= value <= high:
            raise HardenError(f"{name} must be a whole number from {low} to {high}")
    if cfg.threshold_high <= cfg.threshold_low:
        raise HardenError("threshold-high must be greater than threshold-low")
    if cfg.fast_interval and not cfg.interval:
        raise HardenError("fast-interval needs periodic monitoring (interval > 0)")
    if cfg.fast_interval and cfg.fast_interval >= cfg.interval:
        raise HardenError("fast-interval must be shorter than interval")
    if cfg.fast_interval and not any(d.schedule == "light" for d in chosen):
        raise HardenError("fast-interval needs at least one lightweight indicator")
    for name, value, allowed in (
        ("on-high", cfg.on_high, ("none", "log", "terminate")),
        ("on-high-runtime", cfg.on_high_runtime, ("same", "none", "log", "terminate")),
        ("on-medium", cfg.on_medium, ("none", "log")),
        ("scoring", cfg.scoring, ("grouped", "sum")),
        ("recovery", cfg.recovery, tuple(RECOVERY)),
    ):
        if value not in allowed:
            raise HardenError(f"{name} must be one of: {', '.join(allowed)}")
    if not cfg.hook_targets:
        raise HardenError("hook-target needs at least one function name")
    for name in cfg.hook_targets + ([cfg.on_change] if cfg.on_change else []):
        if not IDENTIFIER_RE.fullmatch(name):
            raise HardenError(f"'{name}' is not a valid C identifier")
    return chosen


def parse_attributes(text: str), where: str) -> Tuple[str, str, str]:
    values: Dict[str,str] = {}
    for part in text.split():
        key, equals, value = part.partition("=")
        if not equals or key not in ATTRIBUTES:
            raise HardenError(f"{where}: unknown attribute '{part}' (expected level=, action= or decoy=)")
        if key in values:
            raise HardenError(f"{where}: '{key}' is given twice")
        values[key] = value
    level = values.get("level", "high")
    decoy = values.get("decoy", "")
    action = values.get("action", "decoy" if decoy else "skip")
    if level not in LEVELS:
        raise HardenError(f"{where}: unknown level '{level}' (expected low or high)")
    if action not in ACTIONS:
        raise HardenError(f"{where}: unknown action '{action}' (expected {', '.join(ACTIONS)})")
    if decoy and action != "decoy":
        raise HardenError(f"{where}: decoy= cannot be combined with action={action}")
    if decoy and not IDENTIFIER_RE.fullmatch(decoy):
        raise HardenError(f"{where}: '{decoy}' is not a valid C identifier")
    return level, action, decoy or "protect_default_decoy"


def find_blocks(source: str) -> List[Block]:
    blocks, opened = [], None
    for m in scanner.markers(source):
        where = f"line {scanner.line_of(source, m.start)}"

        if m.closing:
            if opened is None:
                raise HardenError(f"{where}: PROTECT_END without a PROTECT")
            if m.attrs:
                raise HardenError(f"{where}: PROTECT_END takes no attributes")
            if not scanner.balanced(source, opened.end, m.start):
                raise HardenError(f"line {scanner.line_of(source, opened.start)}: PROTECT block has unbalanced brackets")
            level, action, decoy = parse_attributes(
                opened.attrs, f"line {scanner.line_of(source, opened.start)}")
            blocks.append(Block(opened.start, opened.end, m.start, m.end, level, action, decoy))
            opened = None
        elif m.attrs and "=" not in m.attrs and m.attrs.split()[0] not in ATTRIBUTES:
            warn(f"{where}: comment starts with PROTECT but has no attributes; treated as an ordinary comment")
        elif opened is not None:
            raise HardenError(f"{where}: PROTECT inside another PROTECT block")
        else:
            opened = m
    if opened is not None:
        raise HardenError(f"line {scanner.line_of(source, opened.start)}: PROTECT without a PROTECT_END")
    return blocks


def rewrite_blocks(source: str, blocks: List[Block]) -> str:
    out, last = [], 0
    for b in blocks:
        if b.action == "terminate":
            action = ('    fprintf(stderr, "Blocked under analysis conditions.\\n");\n'
                      "    exit(1);\n")
        elif b.action == "decoy":
            action = f"    {b.decoy}();\n"
        else:
            action = "    /* sensitive block skipped under analysis */\n"
        out.append(source[last:b.start])
        out.append(f"/* --- PROTECT(level={b.level}, action={b.action}) --- */\n"
                   f"if (protect_effective_tier() >= {LEVELS[b.level]}) {{\n{action}}} else {{"
                   f"{source[b.body_start:b.body_end]}\n}}\n"
                   "/* --- end PROTECT --- */")
        last = b.end
    out.append(source[last:])
    return "".join(out)


def detector_id(d: Detector) -> str:
    return "PROTECT_DET_" + d.key.upper()


def run_lines(chosen: List[Detector]) -> str:
    lines = []
    timing = [d for d in chosen if d.key == "timing"]
    if timing:
        lines.append("    if (full) QueryPerformanceCounter(&protect_scan_started);")
    for d in [d for d in chosen if d.key != "timing"] + timing:
        guard = {"light": "", "full": "if (full) ",
                 "startup": f"if (full && !protect_known[{detector_id(d)}]) "}[d.schedule]
        lines.append(f'    {guard}protect_record({detector_id(d)}, {d.call}, "{d.label}");')
    return "\n".join(lines)


def score_lines(chosen: List[Detector], scoring: str) -> str:
    groups: Dict[str, List[Detector]] = {}
    for d in chosen:
        groups.setdefault(d.group if d.group and scoring == "grouped" else d.key, []).append(d)
    lines = []
    for members in groups.values():
        members = sorted(members, key=lambda d: -d.weight)
        for i, d in enumerate(members):
            lines.append(f"    {'else ' if i else ''}if (protect_fired[{detector_id(d)}]) score += {d.weight};")
    return "\n".join(lines)


def response(kind: str, notice: str) -> str:
    return {
        "none": "            (void)0;",
        "log": f'            fprintf(stderr, "{notice}\\n");',
        "terminate": "            protect_terminate();",
    }[kind]


def build_harness(cfg: Config, chosen: List[Detector], winsock2: bool = False) -> str:
    helpers = [name for name in HELPERS if any(name in d.helpers for d in chosen)]
    includes = (["winsock2.h"] if winsock2 else []) + [
        "windows.h", "tlhelp32.h", "process.h", "stdarg.h", "stdint.h",
        "stdio.h", "stdlib.h", "string.h", "wchar.h"]
    high = "Notice: running under analysis conditions."
    runtime_high = cfg.on_high if cfg.on_high_runtime == "same" else cfg.on_high_runtime
    values = {
        "VERBOSE": int(cfg.verbose),
        "INTERVAL_MS": cfg.interval * 1000,
        "FAST_INTERVAL_MS": cfg.fast_interval * 1000,
        "THRESHOLD_LOW": cfg.threshold_low,
        "THRESHOLD_HIGH": cfg.threshold_high,
        "TIMING_THRESHOLD_MS": cfg.timing_threshold_ms,
        "HOOK_TARGETS": ", ".join(f'"{t}"' for t in cfg.hook_targets),
        "RECOVERY_CYCLES": cfg.recovery_cycles,
        "CAN_RECOVER": RECOVERY[cfg.recovery],
        "DETECTOR_IDS": ", ".join(detector_id(d) for d in chosen),
        "CALLBACK_DECLARATION": f"void {cfg.on_change}(int from_tier, int to_tier);\n" if cfg.on_change else "",
        "CALLBACK_CALL": f"    {cfg.on_change}(from, to);" if cfg.on_change else "",
        "RUN_DETECTORS": run_lines(chosen),
        "SCORE": score_lines(chosen, cfg.scoring),
        "ON_HIGH": response(cfg.on_high, high),
        "ON_HIGH_RUNTIME": response(runtime_high, high),
        "ON_MEDIUM": response(cfg.on_medium, "Notice: elevated analysis-risk indicators observed."),
    }
    text = (runtime.BANNER + "\n".join(f"#include <{i}>" for i in includes) + runtime.PREAMBLE
            + "".join(HELPERS[h] for h in helpers) + "".join(d.code for d in chosen) + runtime.ENGINE)
    # @NAME@ placeholders in the C templates.
    return re.sub(r"@([A-Z_]+)@", lambda m: str(values[m.group(1)]), text) + "\n"


def max_score(chosen: List[Detector], scoring: str) -> int:
    best: Dict[str, int] = {}
    for d in chosen:
        key = d.group if d.group and scoring == "grouped" else d.key
        best[key] = max(best.get(key, 0), d.weight)
    return sum(best.values())


def harden_source(source: str, cfg: Config) -> str:
    chosen = validate(cfg)
    if HARDENED_RE.search(source):
        raise HardenError("this file is already hardened; run the tool on the original source")
    blocks = find_blocks(source)
    if not scanner.entry_bodies(source):
        raise HardenError("no entry function found (main, wmain, WinMain, wWinMain, _tmain or _tWinMain)")
    reachable = max_score(chosen, cfg.scoring)
    if reachable < cfg.threshold_high:
        warn(f"the selected indicators can score at most {reachable}, so HIGH ({cfg.threshold_high}) is unreachable")
    runtime_high = cfg.on_high if cfg.on_high_runtime == "same" else cfg.on_high_runtime
    if runtime_high == "terminate" and any(b.level == "high" and b.action != "terminate" for b in blocks):
        warn("HIGH terminates the program, so level=high blocks never skip or run a decoy; "
             "use --on-high log to let them act")

    newline = "\r\n" if source.count("\r\n") * 2 > source.count("\n") else "\n"
    source = rewrite_blocks(source, blocks) if blocks else source
    for offset in reversed(scanner.entry_bodies(source)):
        source = source[:offset] + "\n    protect_start();\n" + source[offset:]
    harness = build_harness(cfg, chosen, winsock2=bool(WINSOCK2_RE.search(scanner.scan(source)[0])))
    at = scanner.insertion_point(source)
    source = source[:at] + harness + source[at:]
    if newline == "\r\n":
        source = re.sub(r"(?<!\r)\n", "\r\n", source)
    return source


def read_source(path: Path) -> Tuple[str, bytes]:
    data = path.read_bytes()
    bom = b"\xef\xbb\xbf" if data.startswith(b"\xef\xbb\xbf") else b""
    data = data[len(bom):]
    if b"\0" in data:
        raise HardenError(f"{path} looks like UTF-16 or binary; save it as UTF-8 first")
    return data.decode("utf-8", "surrogateescape"), bom


def key_list(text: str) -> List[str]:
    return [s.strip() for s in text.split(",") if s.strip()]



def argument_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="winprotect",
        description="Harden a C program against dynamic reverse engineering "
                     "(debugging/instrumentation) following Sabri, ETASR 16(3), 2026.",
    )
    p.add_argument("input", nargs="?", help="Path to the C source file to harden")
    p.add_argument("-o", "--output", help="Output path (default: <input>.hardened.c)")
    p.add_argument("--indicators", default="all",
                    help=f"Comma-separated indicator keys, or 'all'. Keys: {', '.join(ALL_KEYS)}")
    p.add_argument("--disable", default="",
                    help="Comma-separated indicator keys to exclude from 'all'")
    p.add_argument("--threshold-low", type=int, default=5)
    p.add_argument("--threshold-high", type=int, default=10)
    p.add_argument("--timing-threshold-ms", type=int, default=60)
    p.add_argument("--hook-target", default="CreateFileW",
                    help="comma-separated kernel32/kernelbase functions")
    p.add_argument("--on-high", choices=["none", "log", "terminate"], default="terminate")
    p.add_argument("--on-high-runtime", default="same", choices=["same", "none", "log", "terminate"],
                   help="response when HIGH is reached after startup (default: same as --on-high)")
    p.add_argument("--on-medium", choices=["none", "log"], default="log")

    p.add_argument("--on-change", default="", metavar="FUNCTION",
                   help="your void FUNCTION(int from_tier, int to_tier), called on every change")
    p.add_argument("--scoring", default="grouped", choices=["grouped", "sum"])
    p.add_argument("--interval", type=int, default=600, metavar="SECONDS",
                   help="time between detection cycles (default 600; 0 = startup only)")
    p.add_argument("--fast-interval", type=int, default=0, metavar="SECONDS",
                   help="extra cycles for the lightweight indicators (default 0 = off)")
    p.add_argument("--recovery", default="medium", choices=list(RECOVERY),
                   help="which restrictions may be lifted when the risk falls (default medium)")
    p.add_argument("--recovery-cycles", type=int, default=2, metavar="N",
                   help="lower-risk full cycles needed before lifting (default 2)")
    p.add_argument("--verbose", action="store_true", help="Compile detectors with debug logging on")
    p.add_argument("--list-indicators", action="store_true", help="Print the indicator table and exit")
    return p


def print_indicator_table() -> None:
    print(f"{'key':<24}{'label':<29}{'category':<17}{'weight':<8}{'schedule':<10}group")
    for d in DETECTORS.values():
        print(f"{d.key:<24}{d.label:<29}{d.category:<17}{d.weight:<8}{d.schedule:<10}{d.group}")
    


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.list_indicators:
        print_indicator_table()
        return 0

    if not args.input:
        print("error: input C file is required (or pass --list-indicators)", file=sys.stderr)
        return 2

    source_path = Path(args.input)
    output_path = Path(args.output) if args.output else source_path.with_suffix(".hardened.c")
    try:
        if output_path.resolve() == source_path.resolve():
            raise HardenError("the output would overwrite the input")
        disabled = key_list(args.disable)
        unknown = [k for k in disabled if k not in DETECTORS]
        if unknown:
            raise HardenError(f"unknown indicator(s) in --disable: {', '.join(unknown)}")
        selected = ALL_KEYS if args.indicators.strip().lower() == "all" else key_list(args.indicators)
        cfg = Config(
            indicators=[k for k in selected if k not in disabled],
            threshold_low=args.threshold_low, threshold_high=args.threshold_high,
            timing_threshold_ms=args.timing_threshold_ms, hook_targets=key_list(args.hook_target),
            on_high=args.on_high, on_high_runtime=args.on_high_runtime, on_medium=args.on_medium,
            on_change=args.on_change, scoring=args.scoring, interval=args.interval,
            fast_interval=args.fast_interval, recovery=args.recovery,
            recovery_cycles=args.recovery_cycles, verbose=args.verbose)
        source, bom = read_source(source_path)
        result = harden_source(source, cfg)
        output_path.write_bytes(bom + result.encode("utf-8", "surrogateescape"))
    except (HardenError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {output_path} ({len(cfg.indicators)} indicators, "
          + (f"checked every {cfg.interval} s)" if cfg.interval else "checked at startup only)"))
    return 0



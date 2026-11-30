#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

from .detectors import DETECTORS, ALL_KEYS, Detector, DAD_LOG_HELPER

MAIN_RE = re.compile(
    r"(?P<prefix>(?:^|[\s;}])(?:int|void|DWORD)\s+main\s*\([^)]*\)\s*)\{",
    re.MULTILINE,
)

INCLUDE_RE = re.compile(r'^\s*#include\s*[<"][^">]+[">]\s*$', re.MULTILINE)

PROTECT_RE = re.compile(
    r"/\*\s*DAD_PROTECT(?P<attrs>[^*]*)\*/(?P<body>.*?)/\*\s*DAD_PROTECT_END\s*\*/",
    re.DOTALL,
)

VALID_LEVELS = {"low", "high"}
VALID_ACTIONS = {"terminate", "skip", "decoy"}


class HardenError(Exception):
    pass


@dataclass
class Config:
    indicators: List[str]
    threshold_low: int = 5
    threshold_high: int = 10
    timing_threshold_ms: int = 60
    hook_target: str = "CreateFileW"
    on_high: str = "terminate"
    on_medium: str = "log"
    verbose: bool = False


def parse_protect_attrs(attrs: str) -> Tuple[str, str, str]:
    level, action, decoy_fn = "high", "skip", "dad_default_decoy"
    for part in attrs.split():
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        key = key.strip().lower()
        val = val.strip()
        if key == "level":
            if val not in VALID_LEVELS:
                raise HardenError(f"DAD_PROTECT: unknown level '{val}' (expected low|high)")
            level = val
        elif key == "action":
            if val not in VALID_ACTIONS:
                raise HardenError(f"DAD_PROTECT: unknown action '{val}' (expected terminate|skip|decoy)")
            action = val
        elif key == "decoy":
            decoy_fn = val
    return level, action, decoy_fn


def collect_detectors(cfg: Config) -> List[Detector]:
    unknown = [k for k in cfg.indicators if k not in DETECTORS]
    if unknown:
        raise HardenError(f"Unknown indicator(s): {', '.join(unknown)}. "
                           f"Valid: {', '.join(ALL_KEYS)}")
    return [DETECTORS[k] for k in cfg.indicators]


def build_harness(cfg: Config, chosen: List[Detector]) -> Tuple[str, List[str]]:
    includes: List[str] = ["<stdio.h>"]
    for d in chosen:
        for inc in d.includes:
            if inc not in includes:
                includes.append(inc)

    globals_blocks, func_blocks, call_lines = [], [], []
    for d in chosen:
        if d.globals_code.strip() and d.globals_code not in globals_blocks:
            globals_blocks.append(d.globals_code)
        func_blocks.append(d.function_code)
        call_lines.append(
            f'    if ({d.call_expr}) {{ score += {d.weight}; '
            f'dad_log("[DAD] +%d  {d.label}\\n", {d.weight}); }}'
        )

    has_timing = any(d.key == "timing" for d in chosen)
    start_timer_line = "    GetSystemTimeAsFileTime(&dad_start_time);\n" if has_timing else ""

    harness = f"""
/* =====================================================================
 * Injected by dad_hardener -- runtime dynamic-analysis detection layer.
 * Implements: K. E. Sabri, ETASR 16(3), 35999-36005, 2026.
 *             https://doi.org/10.48084/etasr.18160
 * Do not edit below by hand; regenerate with dad_hardener instead.
 * =====================================================================*/
#ifndef DAD_VERBOSE
#define DAD_VERBOSE {1 if cfg.verbose else 0}
#endif
#include <stdarg.h>
#include <stdlib.h>

#define DAD_THRESHOLD_LOW  {cfg.threshold_low}
#define DAD_THRESHOLD_HIGH {cfg.threshold_high}
#define DAD_TIMING_THRESHOLD_MS {cfg.timing_threshold_ms}
#define DAD_HOOK_TARGET_API "{cfg.hook_target}"

static int g_dad_confidence_score = -1; /* -1 == not yet computed */
{DAD_LOG_HELPER}
{"".join(globals_blocks)}
{"".join(func_blocks)}

static void dad_default_decoy(void) {{
    dad_log("[DAD] decoy path engaged\\n");
}}

static int dad_compute_confidence_score(void) {{
    int score = 0;
{start_timer_line}{chr(10).join(call_lines)}
    dad_log("[DAD] confidence score = %d\\n", score);
    return score;
}}

/* Call once, early in main(), before any DAD_PROTECT-marked region runs. */
static int dad_init_and_score(void) {{
    g_dad_confidence_score = dad_compute_confidence_score();
    if (g_dad_confidence_score >= DAD_THRESHOLD_HIGH) {{
        dad_log("[DAD] risk tier: HIGH\\n");
{{on_high_body}}
    }} else if (g_dad_confidence_score >= DAD_THRESHOLD_LOW) {{
        dad_log("[DAD] risk tier: MEDIUM\\n");
{{on_medium_body}}
    }} else {{
        dad_log("[DAD] risk tier: LOW\\n");
    }}
    return g_dad_confidence_score;
}}
/* ================== end injected detection layer ====================*/
"""

    on_high_body = {
        "none": "        /* no-op */",
        "log": '        printf("Notice: this session is running under analysis conditions.\\n");',
        "terminate": ('        fprintf(stderr, "Anomalous runtime environment detected; terminating.\\n");\n'
                       "        exit(1);"),
    }[cfg.on_high]
    on_medium_body = {
        "none": "        /* no-op */",
        "log": '        printf("Notice: elevated analysis-risk indicators observed.\\n");',
    }[cfg.on_medium]

    harness = harness.replace("{on_high_body}", on_high_body).replace("{on_medium_body}", on_medium_body)

    return harness, [i for i in includes]


def merge_includes(source: str, needed: List[str]) -> Tuple[str, int]:
    existing = set(m.group(0).strip() for m in INCLUDE_RE.finditer(source))
    missing = [inc for inc in needed if f"#include {inc}" not in existing]

    matches = list(INCLUDE_RE.finditer(source))
    if matches:
        insert_at = matches[-1].end()
    else:
        insert_at = 0

    if missing:
        block = "\n" + "\n".join(f"#include {inc}" for inc in missing) + "\n"
        source = source[:insert_at] + block + source[insert_at:]
        insert_at += len(block)

    return source, insert_at


def inject_harness(source: str, harness: str, needed_includes: List[str]) -> str:
    source, insert_at = merge_includes(source, needed_includes)
    return source[:insert_at] + "\n" + harness + "\n" + source[insert_at:]


def inject_main_call(source: str) -> str:
    m = MAIN_RE.search(source)
    if not m:
        raise HardenError(
            "Could not locate a main() definition to instrument "
            "(expected a pattern like 'int main(...) {'). "
            "Instrument manually by calling dad_init_and_score() yourself."
        )
    brace_end = m.end()
    call = "\n    dad_init_and_score();\n"
    return source[:brace_end] + call + source[brace_end:]


def rewrite_protect_blocks(source: str) -> str:
    def _replace(m: re.Match) -> str:
        level, action, decoy_fn = parse_protect_attrs(m.group("attrs"))
        body = m.group("body")
        threshold_macro = "DAD_THRESHOLD_HIGH" if level == "high" else "DAD_THRESHOLD_LOW"

        if action == "terminate":
            action_code = (
                '        fprintf(stderr, "Blocked under analysis conditions.\\n");\n'
                "        exit(1);\n"
            )
        elif action == "decoy":
            action_code = f"        {decoy_fn}();\n"
        else:
            action_code = "        /* sensitive block skipped under analysis */\n"

        return (
            f"/* --- DAD_PROTECT(level={level}, action={action}) --- */\n"
            f"if (g_dad_confidence_score >= {threshold_macro}) {{\n"
            f"{action_code}"
            f"}} else {{{body}}}\n"
            f"/* --- end DAD_PROTECT --- */\n"
        )

    return PROTECT_RE.sub(_replace, source)


def harden_source(source: str, cfg: Config) -> str:
    chosen = collect_detectors(cfg)
    if not chosen:
        raise HardenError("No indicators selected.")

    source = rewrite_protect_blocks(source)
    harness, needed_includes = build_harness(cfg, chosen)
    source = inject_harness(source, harness, needed_includes)
    source = inject_main_call(source)
    return source


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dad_hardener",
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
                    help="Imported API whose prologue the inline-hook check inspects")
    p.add_argument("--on-high", choices=["none", "log", "terminate"], default="terminate")
    p.add_argument("--on-medium", choices=["none", "log"], default="log")
    p.add_argument("--verbose", action="store_true", help="Compile detectors with debug logging on")
    p.add_argument("--list-indicators", action="store_true", help="Print the indicator table and exit")
    return p


def print_indicator_table() -> None:
    print(f"{'key':<18}{'label':<28}{'category':<17}{'weight'}")
    print("-" * 70)
    for key in ALL_KEYS:
        d = DETECTORS[key]
        print(f"{d.key:<18}{d.label:<28}{d.category:<17}{d.weight}")


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.list_indicators:
        print_indicator_table()
        return 0

    if not args.input:
        print("error: input C file is required (or pass --list-indicators)", file=sys.stderr)
        return 2

    in_path = Path(args.input)
    if not in_path.exists():
        print(f"error: input file not found: {in_path}", file=sys.stderr)
        return 2

    if args.indicators.strip().lower() == "all":
        indicators = list(ALL_KEYS)
    else:
        indicators = [s.strip() for s in args.indicators.split(",") if s.strip()]
    disabled = {s.strip() for s in args.disable.split(",") if s.strip()}
    indicators = [k for k in indicators if k not in disabled]

    cfg = Config(
        indicators=indicators,
        threshold_low=args.threshold_low,
        threshold_high=args.threshold_high,
        timing_threshold_ms=args.timing_threshold_ms,
        hook_target=args.hook_target,
        on_high=args.on_high,
        on_medium=args.on_medium,
        verbose=args.verbose,
    )

    source = in_path.read_text()
    try:
        hardened = harden_source(source, cfg)
    except HardenError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    out_path = Path(args.output) if args.output else in_path.with_suffix(".hardened.c")
    out_path.write_text(hardened)
    print(f"Wrote hardened source: {out_path}")
    print(f"Indicators applied ({len(indicators)}): {', '.join(indicators)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

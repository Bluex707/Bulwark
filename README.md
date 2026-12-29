# Bulwark

**Dear professor, this read me is written based on the new indicators found in prof-review branch, also the example and the demo is quite outdated since I changed a lot of stuff. Will make a new demo after we dicuss the new indicators and you approve them.**


Bulwark hardens Windows C programs against debugging and instrumentation. It
reads a `.c` file, adds a detection layer, and writes a new `.c` file that you
compile as usual. It implements the adaptive framework from:

> K. E. Sabri, "Advanced Adaptive Techniques for Securing Applications Against
> Dynamic Reverse Engineering Attacks," *Engineering, Technology & Applied
> Science Research*, vol. 16, no. 3, pp. 35999-36005, 2026.
> https://doi.org/10.48084/etasr.18160
>
> Reference C implementation (Apache License 2.0):
> https://github.com/sabrikm/Dynamic_Analysis_Detection

Parts of the detection code are derived from that implementation. Its license is
in `third_party/`.

## Quick start

```bash
python -m winprotect examples/license_check.c -o out.c
x86_64-w64-mingw32-gcc out.c -o out.exe
```

## Marking sensitive code

```c
int valid = 0;
/* PROTECT level=high action=terminate */
valid = validate_license(key);
/* PROTECT_END */
```

| Attribute | Values | Default |
| --- | --- | --- |
| `level` | `low` (restrict from MEDIUM up), `high` (restrict at HIGH only) | `high` |
| `action` | `skip`, `terminate`, `decoy` | `skip` |
| `decoy` | name of a function to call instead; implies `action=decoy` | built-in stub |

Declare variables before the marker, because the block becomes a new `{ }`
scope. `//` comments work too. Missing ends, nesting, unknown attributes and
unbalanced brackets are errors.

## Indicators

| Key | Weight | Runs | Group |
| --- | --- | --- | --- |
| `api_debugger` | 5 | light | debugger_attached |
| `remote_debugger` | 5 | light | debugger_attached |
| `debug_registers` | 4 | full | |
| `debugger_process` | 4 | full | |
| `parent_process` | 4 | startup | unusual_parent |
| `debugger_fingerprints` | 5 | startup | unusual_parent |
| `inline_hook` | 5 | light | |
| `frida_process` | 4 | full | frida_on_machine |
| `frida_module` | 5 | full | frida_in_process |
| `frida_dbi_fingerprints` | 5 | full | frida_in_process |
| `frida_port` | 2 | full | frida_on_machine |
| `timing` | 2 | full | |

`remote_debugger`, `debugger_fingerprints`, `frida_dbi_fingerprints` and
`frida_port` extend the paper's eight indicators. Indicators in one group
describe the same event and count once, at the highest weight. Use
`--scoring sum` to add all of them.

A score below 5 is LOW, 5 to 9 is MEDIUM, and 10 or more is HIGH.

**light** cycle means it can run as a fast check the developer can set, like every 30 seconds for example.
**full** cycle means it's the main cycle it happens at startup and periodically (explained below).

## Periodic monitoring

Detection runs when `main` starts and then every 600 seconds on one background
thread (I just came up with that number, ,might need to change it later, it depends on my discussion with you prof.) . The thread sleeps between cycles and uses a monotonic clock.

The program tracks two levels:

- **Current:** what the latest cycle found.
- **Effective:** what protected blocks obey. It rises at once and falls only as
  `--recovery` allows.

**Recovery**: means assuming in one cycle the program hit "MEDIUM" level alert and it blocked some of its functions, how many "calm" cycles should happen for it to recover and unblock these functions.

| `--recovery` | MEDIUM can be lifted | HIGH can be lifted |
| --- | --- | --- |
| `never` | no | no |
| `medium` (default) | after 2 lower full cycles | no, until restart |
| `always` | after 2 lower full cycles | after 2 lower full cycles |

HIGH stays by default because a debugger can detach once it has what it needs,
so a clean scan does not prove the process is untouched.

A response runs only when the effective level changes, never once per cycle.

- `--on-high-runtime` sets a different response for HIGH found after startup.
- `--on-change FUNCTION` calls your `void FUNCTION(int from_tier, int to_tier)`
  first (0 LOW, 1 MEDIUM, 2 HIGH). It usually runs on the monitor thread, so it
  must be thread-safe. 
- When the monitor terminates the program, `atexit` handlers do not run and
  unsaved buffered output may be lost.

`--fast-interval SECONDS` adds cycles that run only the light indicators. It is
off by default; 15 to 30 seconds is a sensible value.

If a check fails, its last result is kept. If the monitor cannot start or falls
behind by two intervals, protected blocks run a full cycle themselves.

## Options

```
-o, --output FILE           default: <input>.hardened.c
--indicators KEYS           comma-separated keys, or all (default)
--disable KEYS              keys to leave out
--threshold-low N           default 5
--threshold-high N          default 10
--timing-threshold-ms N     default 60
--hook-target NAMES         kernel32/kernelbase functions (default CreateFileW)
--on-high RESPONSE          none, log or terminate (default)
--on-high-runtime RESPONSE  same (default), none, log or terminate
--on-medium RESPONSE        none or log (default)
--on-change FUNCTION        your callback
--scoring MODE              grouped (default) or sum
--interval SECONDS          default 600; 0 checks at startup only
--fast-interval SECONDS     default 0 (off)
--recovery POLICY           never, medium (default) or always
--recovery-cycles N         default 2
--verbose                   log details to stderr
--list-indicators
```

## Limitations

- An event that starts and ends between two cycles is missed.
- An attacker who controls the process can patch the checks or suspend the
  monitor. This raises effort; it is not a guarantee.
- User mode only: kernel debuggers are not detected.
- Checking debug registers briefly suspends each of the program's threads.
- Monitoring ends if the main thread exits while others continue.
- Each hardened file has its own detection layer and needs an entry function.
- An entry function hidden behind a macro is not found; the tool reports it.

## Project layout

```
Bluwark/
  dad_hardener/
    detectors.py   # the 8 indicator definitions (Table I)
    harden.py       # injection engine + CLI
  examples/
    calc.c            # sample target program with a DAD_PROTECT block
```

## Note

Some parts of this ReadMe file were written with the help of AI.

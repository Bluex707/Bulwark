# Bulwark demo

Jan 2, 2027 · @Angelina

## Setup

I added four indicators to the framework: Frida agent fingerprints, debugger modules in the parent process, the Frida port check, and `CheckRemoteDebuggerPresent`. I tested against Frida 17.32.3, the [newest version](https://frida.re/news/) as of 2 January 2027.

The test program is a calculator, hardened and compiled like this:

```
python -m bulwark calc.c -o calc.hardened.c --verbose --on-high log --interval 15 --fast-interval 10
gcc calc.hardened.c -o test-log.exe
test-log.exe
```

To save the detection log to a file instead of showing it in the terminal, run `test-log.exe 2> log.txt`.

- `--verbose` prints every scan and every change.
- `--on-high log` keeps the program running at HIGH risk so all the output can be seen. The default is to terminate.

### Why the terminal keeps printing

A background thread repeats the checks while the program runs, and `--verbose` prints one line per scan. The short intervals are for this demo only. By default, a full scan runs every 10 minutes and fast scans are off.

- **Full scan (`--interval 15`):** every 15 seconds, runs the full set of checks.
- **Fast scan (`--fast-interval 10`):** 10 seconds after each full scan, runs only the three quick checks: `IsDebuggerPresent`, `CheckRemoteDebuggerPresent` and Inline hook.

### How to read a line

```
[PROTECT] full scan: score=6 current=1 effective=2
```

- **score:** the total weight of the indicators that are active now.
- **current:** the risk level for that score. 0 is LOW (below 5), 1 is MEDIUM (5 to 9), 2 is HIGH (10 or more).
- **effective:** the level the program acts on. It rises immediately. MEDIUM drops only after two calmer full scans in a row, and HIGH stays until the program restarts. This stops an analyst from detaching a tool and getting normal behaviour back straight away.
- **triggered** and **cleared:** printed only when a result changes. An indicator shows `cleared` when a later scan no longer finds it. Parent process and Debugger modules in parent are checked once at startup, so they never clear.

### Normal run

With no analysis tools, only Time fires and the score is 2, so the risk is LOW. Time fires when a full scan takes longer than 60 ms, which can happen without a debugger. It has the lowest weight and cannot raise the risk level by itself.

![Normal run: only Time fires, score 2](images/image-7394072895245588.png)

## x64dbg

### Starting the program from x64dbg

Six indicators fired in the first scan. The score was 16, and the risk went straight from LOW to HIGH.

![Program started from x64dbg: six indicators fire, score 16](images/image-b645f11fee677547.png)

| Indicator | Why it fired |
| --- | --- |
| IsDebuggerPresent | x64dbg is attached to the program |
| CheckRemoteDebuggerPresent | Windows confirms that a debugger is attached |
| Debugger process detected | A process named `x64dbg.exe` is running |
| Debugger modules in parent | The process that started the program has x64dbg’s own DLLs loaded |
| Parent process | The program was started by x64dbg, not by Explorer, cmd or PowerShell |
| Time | The scan took longer than 60 ms |

The total is 5 + 4 + 5 + 2 = 16. The two attached-debugger checks count once, and so do the two parent checks, because each pair detects the same thing.

### Renamed x64dbg

I renamed `x64dbg.exe` to `notes.exe` and started the program from it. Debugger process detected no longer fired, because it looks for the process name. Debugger modules in parent still fired, because x64dbg loads its own DLLs under the same names. The score was 12, which is still HIGH.

![Program started from x64dbg renamed to notes.exe: Debugger modules in parent fires, Debugger process detected does not, score 12](images/image-5e853caa7cc9d742.png)

### x64dbg open, but not used on the program

Here x64dbg is open with nothing loaded. It did not start the program and is not attached to it, so only Debugger process detected fired. The score rose from 2 to 6, which is MEDIUM.

![x64dbg open with nothing loaded: only Debugger process detected is added, score 6](images/image-dd85eb4605337390.png)

### Hardware breakpoint

While the program was running under x64dbg, I set a hardware breakpoint on the calculator’s `add` function. The next full scan reported `Debug registers: triggered`, and the score rose from 16 to 20.

![Hardware breakpoint set while running: Debug registers fires, score 16 to 20](images/image-bddc95648ab593d0.png)

Hardware breakpoints are stored in the CPU’s debug registers, which this check reads. The breakpoint was set after startup, so a single scan at startup would have missed it.

After I removed the breakpoint, the indicator showed `cleared` and the score went down.

## Frida

### Attaching Frida 17.32.3 and hooking CreateFileW

I attached Frida to the running program and hooked `CreateFileW`:

```
frida -p 1932 -e "Interceptor.attach(Process.getModuleByName('kernel32.dll').getExportByName('CreateFileW'), { onEnter(args) {} })"
```

![Frida 17.32.3 attached with CreateFileW hooked: three Frida-related indicators fire](images/image-5f8f090a949b9599.png)

The score was already 6 because x64dbg was still open. Three indicators then fired:

| Indicator | Score | Why it fired |
| --- | --- | --- |
| Frida process detected | 6 to 10 | A Frida process is running on the computer |
| Inline hook | 10 to 15 | The start of `CreateFileW` was changed |
| Frida agent fingerprints | 15 to 20 | Function names from Frida’s agent were found in the program’s memory |

**“CreateFileW is redirected outside the system modules”** means that calls to `CreateFileW` no longer stay inside Windows’ own code. A jump from `kernel32.dll` to `kernelbase.dll` is normal. Frida replaces the start of the function with a jump to its own code, which belongs to neither DLL, so the check reports a hook. The line repeats on every scan while the hook is in place.

### Closing Frida, then running frida-server

After I closed Frida, its three indicators showed `cleared` and the score returned to 6. The line then read `current=1 effective=2`: the current risk was MEDIUM, but the program kept treating it as HIGH.

I then ran frida-server 17.26.1 without attaching it to the program. Two indicators fired:

- **Frida process detected:** the process name starts with `frida-`.
- **Frida listening port:** a program is listening on one of Frida’s default ports, 27042 or 27052. This can still catch the server if its `.exe` is renamed.

![Frida closed and its indicators cleared, then frida-server started](images/image-1454ff59849c89d0.png)

Both detect Frida on the computer, so only the higher weight counts and the score rose from 6 to 10. When I closed the server, both cleared and the score returned to 6.

![frida-server closed: both indicators cleared, score back to 6](images/image-abc347ede5fffd71.png)

### Frida module check on an older version

Frida module loaded did not fire with Frida 17.32.3. It looks for a Frida DLL in the program’s list of loaded modules, and [since version 17.25.0](https://frida.re/news/2026/10/30/frida-17-25-0-released/) Frida on Windows maps its agent directly into memory instead of loading it as a normal DLL.

To confirm that the check itself works, I attached Frida 17.24.2, a version from before that change. Frida module loaded and Frida agent fingerprints both fired, and the score rose from 10 to 15.

![Frida 17.24.2 attached: Frida module loaded and Frida agent fingerprints fire](images/image-2a49770994263366.png)

Frida agent fingerprints fired on both versions, so it covers the case that the module check now misses.

## Indicators and weights

This is the information shown by `python -m bulwark --list-indicators`. Within a group, only the highest weight counts.

| Indicator | Weight | When it runs | Group | New |
| --- | --- | --- | --- | --- |
| IsDebuggerPresent | 5 | Every scan | Debugger attached |  |
| CheckRemoteDebuggerPresent | 5 | Every scan | Debugger attached | Yes |
| Debug registers | 4 | Full scans |  |  |
| Debugger process detected | 4 | Full scans |  |  |
| Parent process | 4 | Startup | Unusual parent |  |
| Debugger modules in parent | 5 | Startup | Unusual parent | Yes |
| Inline hook | 5 | Every scan |  |  |
| Frida process detected | 4 | Full scans | Frida on the computer |  |
| Frida listening port | 2 | Full scans | Frida on the computer | Yes |
| Frida module loaded | 5 | Full scans | Frida in the program |  |
| Frida agent fingerprints | 5 | Full scans | Frida in the program | Yes |
| Time | 2 | Full scans |  |  |

For example, Frida process detected (4) and Frida listening port (2) are in the same group. If both fire under `--scoring grouped`, only the higher weight is added, so the score rises by 4. Under `--scoring sum`, both are added, so it rises by 6.

## Changes from Main\_Framework.c

The eight original indicators, their weights, and the thresholds of 5 and 10 are unchanged. These parts work differently:

| Part | Main\_Framework.c | Bulwark | Reason |
| --- | --- | --- | --- |
| Scanning | Once, at startup | At startup, then repeatedly on a background thread | Catches tools attached later |
| Return values | 0 or 1 | 1 found, 0 clean, -1 check failed | Easier to debug, and a failed check keeps the last result instead of looking clean |
| Debug registers | The calling thread only | Every thread in the program | Each thread has its own debug registers. |
| Frida process | Three exact names | `frida.exe` or any name starting with `frida-` | Catches names such as `frida-helper-x86_64.exe` |
| Frida module | `frida`, `gadget` or `gum` in the name or path | `frida` in the file name only, in any letter case | `gum` also matches “argument”, and a folder name could cause a false alarm |
| Parent process | Explorer and cmd are normal | PowerShell is also normal, and a parent that has already closed adds no points | Both happen in ordinary use |
| Inline hook | Two jump types | More jump types, with safe memory reads | Catches more hooks and avoids a crash on a bad address |
| Time | System clock | Performance counter using (`QueryPerformanceCounter`) | Not affected by changes to the system clock |
| Score | Every indicator is added | Depends on `--scoring {grouped,sum}`: **grouped** (default): each indicator family counts once, using its highest weight. **sum**: every indicator that fires is counted, as in the framework. | Grouped stops one debugger from being counted twice  and stops padding the score by one debugger or indicator type. |

## Sources for the new indicators

**CheckRemoteDebuggerPresent**

- Microsoft Learn: [CheckRemoteDebuggerPresent function](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-checkremotedebuggerpresent). Asks Windows whether this process is being debugged.

**Debugger modules in parent**

- Microsoft Learn: [Debugger Engine overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/debugger-engine-overview). `dbgeng.dll` is the engine behind WinDbg, CDB, NTSD and KD.
- x64dbg project: [Architecture of x64dbg](https://x64dbg.com/blog/2016/10/04/architecture-of-x64dbg.html). x64dbg loads `x64dbg.dll` and `x64gui.dll` at startup, so these DLL names appear in the parent process when x64dbg starts the program. They stay the same even if `x64dbg.exe` is renamed.

**Frida agent fingerprints**

- Frida docs: [Modes of operation](https://frida.re/docs/modes/). Frida works by loading a shared library (its agent) into the target, which is what this check fingerprints.
- The function names it searches for are declared as exports in Frida’s source code: `frida_agent_main` in [frida-agent.def](https://github.com/frida/frida-core/blob/17.32.3/lib/agent/frida-agent.def) and `frida_gadget_wait_for_permission_to_resume` in [frida-gadget.def](https://github.com/frida/frida-core/blob/17.32.3/lib/gadget/frida-gadget.def). Both were confirmed in the export tables of the [official 17.32.3 Windows release](https://github.com/frida/frida/releases/tag/17.32.3).

**Frida listening port**

- Frida docs: [Gadget](https://frida.re/docs/gadget/) and [Modes of operation](https://frida.re/docs/modes/). Frida exposes a frida-server-compatible interface on `127.0.0.1:27042` by default.
- Microsoft Learn: [GetExtendedTcpTable function](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable). Used to list which process is listening on each TCP port.

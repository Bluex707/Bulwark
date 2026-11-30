#Every indicator here is a direct reference of the C implementation published alongside:

#K. E. Sabri, "Advanced Adaptive Techniques for Securing Applications Against Dynamic Reverse Engineering Attacks," Engineering, Technology & Applied Science Research, vol. 16, no. 3, pp. 35999-36005, 2026. 

#https://doi.org/10.48084/etasr.18160
#Reference code: https://github.com/sabrikm/Dynamic_Analysis_Detection

#licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0).




from dataclasses import dataclass, field
from typing import List


@dataclass
class Detector:
    key: str
    label: str
    category: str
    weight: int
    includes: List[str]
    globals_code: str
    function_code: str
    call_expr: str


DAD_LOG_HELPER = r"""
static void dad_log(const char *fmt, ...) {
#if DAD_VERBOSE
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
#else
    (void)fmt;
#endif
}
"""

_PARENT_HELPER = r"""
static DWORD dad_get_parent_pid(DWORD pid) {
    DWORD parent = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                parent = pe.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snapshot, &pe));
    }
    CloseHandle(snapshot);
    return parent;
}
"""

_HOOK_HELPERS = r"""
static int dad_addr_in_module(void *addr, HMODULE mod) {
    MODULEINFO mi;
    if (!mod || !GetModuleInformation(GetCurrentProcess(), mod, &mi, sizeof(mi)))
        return 0;
    BYTE *b = (BYTE *)mi.lpBaseOfDll;
    return ((BYTE *)addr >= b && (BYTE *)addr < b + mi.SizeOfImage);
}

static void *dad_resolve_jump(void *func) {
    BYTE *p = (BYTE *)func;
    /* JMP rel32 */
    if (p[0] == 0xE9) {
        int32_t off = *(int32_t *)(p + 1);
        return p + 5 + off;
    }
    /* JMP [RIP+imm32] */
    if (p[0] == 0xFF && p[1] == 0x25) {
        int32_t off = *(int32_t *)(p + 2);
        void **ptr = (void **)(p + 6 + off);
        return *ptr;
    }
    return NULL;
}

static int dad_check_function(const char *name, HMODULE mod, HMODULE trusted1, HMODULE trusted2) {
    FARPROC f = GetProcAddress(mod, name);
    if (!f) return 0;

    BYTE *p = (BYTE *)f;
    void *target = dad_resolve_jump(p);
    if (!target) return 0; /* no redirection -> not hooked */

    if (!dad_addr_in_module(target, trusted1) && !dad_addr_in_module(target, trusted2)) {
        dad_log("[DAD] inline hook detected on %s\n", name);
        return 1; /* target lies outside trusted system modules -> hook */
    }
    return 0;
}
"""


DETECTORS = {

    "api_debugger": Detector(
        key="api_debugger",
        label="IsDebuggerPresent",
        category="debug",
        weight=5,
        includes=["<windows.h>"],
        globals_code="",
        function_code=r"""
static int dad_api_debugger_present(void) {
    return IsDebuggerPresent() ? 1 : 0;
}
""",
        call_expr="dad_api_debugger_present()",
    ),

    "debug_registers": Detector(
        key="debug_registers",
        label="Debug registers",
        category="debug",
        weight=4,
        includes=["<windows.h>"],
        globals_code="",
        function_code=r"""
static int dad_check_debug_registers(void) {
    CONTEXT ctx;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) {
        return 0;
    }
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) {
        return 1;
    }
    return 0;
}
""",
        call_expr="dad_check_debug_registers()",
    ),

    "debugger_process": Detector(
        key="debugger_process",
        label="Debugger process detected",
        category="debug",
        weight=4,
        includes=["<windows.h>", "<tlhelp32.h>", "<string.h>"],
        globals_code="",
        function_code=r"""
static int dad_is_debugger_process_running(void) {
    static const char *debuggers[] = {
        "x64dbg.exe", "x32dbg.exe", "windbg.exe", "ollydbg.exe"
    };
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            for (size_t i = 0; i < sizeof(debuggers) / sizeof(debuggers[0]); i++) {
                if (_stricmp(pe.szExeFile, debuggers[i]) == 0) {
                    CloseHandle(snapshot);
                    return 1;
                }
            }
        } while (Process32Next(snapshot, &pe));
    }
    CloseHandle(snapshot);
    return 0;
}
""",
        call_expr="dad_is_debugger_process_running()",
    ),

    "parent_process": Detector(
        key="parent_process",
        label="Parent process",
        category="debug",
        weight=4,
        includes=["<windows.h>", "<tlhelp32.h>", "<string.h>"],
        globals_code=_PARENT_HELPER,
        function_code=r"""
static int dad_is_suspicious_parent(void) {
    DWORD pid = GetCurrentProcessId();
    DWORD ppid = dad_get_parent_pid(pid);

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 1;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(snapshot, &pe)) {
        do {
            if (pe.th32ProcessID == ppid) {
                int normal = (_stricmp(pe.szExeFile, "explorer.exe") == 0 ||
                              _stricmp(pe.szExeFile, "cmd.exe") == 0);
                CloseHandle(snapshot);
                return normal ? 0 : 1;
            }
        } while (Process32Next(snapshot, &pe));
    }
    CloseHandle(snapshot);
    return 1;
}
""",
        call_expr="dad_is_suspicious_parent()",
    ),

    "timing": Detector(
        key="timing",
        label="Time",
        category="debug",
        weight=2,
        includes=["<windows.h>"],
        globals_code=r"""
static FILETIME dad_start_time, dad_end_time;
""",
        function_code=r"""
static int dad_timing_check(void) {
    GetSystemTimeAsFileTime(&dad_end_time);
    ULONGLONG start = ((ULONGLONG)dad_start_time.dwHighDateTime << 32) | dad_start_time.dwLowDateTime;
    ULONGLONG end   = ((ULONGLONG)dad_end_time.dwHighDateTime   << 32) | dad_end_time.dwLowDateTime;
    ULONGLONG elapsed_ms = (end - start) / 10000; /* 100ns -> ms */
    return elapsed_ms > DAD_TIMING_THRESHOLD_MS;
}
""",
        call_expr="dad_timing_check()",
    ),

    "inline_hook": Detector(
        key="inline_hook",
        label="Inline hook",
        category="instrumentation",
        weight=5,
        includes=["<windows.h>", "<psapi.h>", "<stdint.h>"],
        globals_code=_HOOK_HELPERS,
        function_code=r"""
static int dad_is_api_hooked(void) {
    HMODULE k32   = GetModuleHandleA("kernel32.dll");
    HMODULE kbase = GetModuleHandleA("kernelbase.dll");
    int hooked = 0;
    hooked |= dad_check_function(DAD_HOOK_TARGET_API, k32, k32, kbase);
    hooked |= dad_check_function(DAD_HOOK_TARGET_API, kbase, kbase, k32);
    return hooked ? 1 : 0;
}
""",
        call_expr="dad_is_api_hooked()",
    ),

    "frida_process": Detector(
        key="frida_process",
        label="Frida process detected",
        category="instrumentation",
        weight=4,
        includes=["<windows.h>", "<tlhelp32.h>", "<string.h>"],
        globals_code="",
        function_code=r"""
static int dad_is_frida_running(void) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(hSnapshot, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, "frida-server.exe") == 0 ||
                _stricmp(pe.szExeFile, "frida.exe") == 0 ||
                _stricmp(pe.szExeFile, "frida-helper.exe") == 0) {
                CloseHandle(hSnapshot);
                return 1;
            }
        } while (Process32Next(hSnapshot, &pe));
    }
    CloseHandle(hSnapshot);
    return 0;
}
""",
        call_expr="dad_is_frida_running()",
    ),

    "frida_module": Detector(
        key="frida_module",
        label="Frida module loaded",
        category="instrumentation",
        weight=5,
        includes=["<windows.h>", "<tlhelp32.h>", "<string.h>"],
        globals_code=r"""
static const char *dad_frida_indicators[] = { "frida", "gadget", "gum", "frida-agent" };
static const int dad_frida_indicator_count =
    sizeof(dad_frida_indicators) / sizeof(dad_frida_indicators[0]);

static int dad_contains_frida_indicator(const char *text) {
    for (int i = 0; i < dad_frida_indicator_count; i++) {
        if (strstr(text, dad_frida_indicators[i]) != NULL) return 1;
    }
    return 0;
}
""",
        function_code=r"""
static int dad_detect_frida_modules(void) {
    DWORD pid = GetCurrentProcessId();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    MODULEENTRY32 me;
    me.dwSize = sizeof(me);
    int found = 0;

    if (Module32First(snapshot, &me)) {
        do {
            if (dad_contains_frida_indicator(me.szModule) ||
                dad_contains_frida_indicator(me.szExePath)) {
                found = 1;
                break;
            }
        } while (Module32Next(snapshot, &me));
    }
    CloseHandle(snapshot);
    return found;
}
""",
        call_expr="dad_detect_frida_modules()",
    ),
}

ALL_KEYS = list(DETECTORS.keys())
DEBUG_KEYS = [k for k, d in DETECTORS.items() if d.category == "debug"]
INSTRUMENTATION_KEYS = [k for k, d in DETECTORS.items() if d.category == "instrumentation"]

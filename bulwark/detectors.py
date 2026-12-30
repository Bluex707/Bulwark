#Every indicator here is a direct reference of the C implementation published alongside:

#K. E. Sabri, "Advanced Adaptive Techniques for Securing Applications Against Dynamic Reverse Engineering Attacks," Engineering, Technology & Applied Science Research, vol. 16, no. 3, pp. 35999-36005, 2026. 

#https://doi.org/10.48084/etasr.18160
#Reference code: https://github.com/sabrikm/Dynamic_Analysis_Detection

#licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0).




from dataclasses import dataclass, field
from typing import Tuple


@dataclass(frozen=True)
class Detector:
    key: str
    label: str
    category: str
    weight: int
    call: str
    code: str
    helpers: Tuple[str,...]=()
    group: str =""
    schedule: str ="full"

HELPERS ={}


HELPERS["processes"] = r"""
static int protect_name_matches(const wchar_t *name, const wchar_t *const *list, int count) {
    for (int i = 0; i < count; i++) {
        size_t n = wcslen(list[i]);
        if (n && list[i][n - 1] == L'*') {
            if (_wcsnicmp(name, list[i], n - 1) == 0) return 1;
        } else if (_wcsicmp(name, list[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int protect_process_running(const wchar_t *const *list, int count) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    int result = Process32FirstW(snap, &pe) ? 0 : -1;
    if (result == 0) {
        do {
            if (protect_name_matches(pe.szExeFile, list, count)) result = 1;
        } while (result == 0 && Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return result;
}
"""



HELPERS["parent"] = r"""
static int protect_parent(DWORD *pid, wchar_t *name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    PROCESSENTRY32W pe;
    DWORD self = GetCurrentProcessId();
    int found = 0;
    *pid = 0;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == self) { *pid = pe.th32ParentProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    pe.dwSize = sizeof(pe);
    if (*pid && Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == *pid) {
                lstrcpynW(name, pe.szExeFile, MAX_PATH);
                found = 1;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}
"""


HELPERS["modules"] = r"""
static HANDLE protect_module_snapshot(DWORD pid) {
    for (int attempt = 0; attempt < 8; attempt++) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) return snap;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(1);
    }
    return INVALID_HANDLE_VALUE;
}
"""



HELPERS["memory"] = r"""
static int protect_read(const void *address, void *out, size_t size) {
    SIZE_T got = 0;
    return ReadProcessMemory(GetCurrentProcess(), address, out, size, &got) && got == size;
}
"""


HELPERS["hooks"] = r"""
static int protect_jump_target(const unsigned char *function, void **target) {
    unsigned char p[16];
    int32_t rel;
    if (!protect_read(function, p, sizeof(p))) return -1;
    if (p[0] == 0xE9 || p[0] == 0xE8) {
        memcpy(&rel, p + 1, sizeof(rel));
        *target = (void *)(function + 5 + rel);
        return 1;
    }
#if defined(_M_X64) || defined(__x86_64__)
    int prefix = p[0] == 0x48 ? 1 : 0;
    if (p[prefix] == 0xFF && p[prefix + 1] == 0x25) {
        memcpy(&rel, p + prefix + 2, sizeof(rel));
        return protect_read(function + prefix + 6 + rel, target, sizeof(*target)) ? 1 : -1;
    }
    if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) {
        memcpy(target, p + 2, sizeof(*target));
        return 1;
    }
    return 0;
#elif defined(_M_IX86) || defined(__i386__)
    if (p[0] == 0xFF && p[1] == 0x25) {
        void *slot;
        memcpy(&slot, p + 2, sizeof(slot));
        return protect_read(slot, target, sizeof(*target)) ? 1 : -1;
    }
    if ((p[0] == 0xB8 && p[5] == 0xFF && p[6] == 0xE0) || (p[0] == 0x68 && p[5] == 0xC3)) {
        memcpy(target, p + 1, sizeof(*target));
        return 1;
    }
    return 0;
#else
    return -1;
#endif
}

static int protect_function_hooked(HMODULE module, const char *name) {
    FARPROC function = GetProcAddress(module, name);
    void *target = NULL;
    HMODULE owner = NULL;
    if (!function) return -1;
    int jump = protect_jump_target((const unsigned char *)(uintptr_t)function, &target);
    if (jump <= 0) return jump;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)target, &owner) &&
        (owner == GetModuleHandleW(L"kernel32.dll") || owner == GetModuleHandleW(L"kernelbase.dll")))
        return 0;
    protect_log("[PROTECT] %s is redirected outside the system modules\n", name);
    return 1;
}
"""


DETECTORS = {d.key: d for d in (
    Detector(
        key="api_debugger",
        label="IsDebuggerPresent",
        category="debug",
        weight=5,
        group="debugger_attached",
        schedule="light",
        call="protect_check_api_debugger()",
        code=r"""
static int protect_check_api_debugger(void) {
    return IsDebuggerPresent() ? 1 : 0;
}
"""),



    Detector(
        key="remote_debugger",
        label="CheckRemoteDebuggerPresent",
        category="debug",
        weight=5,
        group="debugger_attached",
        schedule="light",
        call="protect_check_remote_debugger()",
        code=r"""
static int protect_check_remote_debugger(void) {
    BOOL present = FALSE;
    if (!CheckRemoteDebuggerPresent(GetCurrentProcess(), &present)) return -1;
    return present ? 1 : 0;
}
"""),




    Detector(
        key="debug_registers",
        label="Debug registers",
        category="debug",
        weight=4,
        call="protect_check_debug_registers()",
        code=r"""
static int protect_check_debug_registers(void) {
    DWORD self = GetCurrentThreadId(), process = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    THREADENTRY32 te;
    int inspected = 0, found = 0;
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            CONTEXT context;
            BOOL ok;
            if (te.th32OwnerProcessID != process) continue;
            ZeroMemory(&context, sizeof(context));
            context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (te.th32ThreadID == self) {
                ok = GetThreadContext(GetCurrentThread(), &context);
            } else {
                HANDLE thread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (!thread) continue;
                ok = FALSE;
                if (SuspendThread(thread) != (DWORD)-1) {
                    ok = GetThreadContext(thread, &context);
                    ResumeThread(thread);
                }
                CloseHandle(thread);
            }
            if (!ok) continue;
            inspected++;
            if (context.Dr0 || context.Dr1 || context.Dr2 || context.Dr3) found = 1;
        } while (!found && Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return found ? 1 : (inspected ? 0 : -1);
}
"""),



    Detector(
        key="debugger_process",
        label="Debugger process detected",
        category="debug",
        weight=4,
        helpers=("processes",),
        call="protect_check_debugger_process()",
        code=r"""
static int protect_check_debugger_process(void) {
    static const wchar_t *const names[] = {
        L"x64dbg.exe", L"x32dbg.exe", L"windbg.exe", L"ollydbg.exe"
    };
    return protect_process_running(names, (int)(sizeof(names) / sizeof(names[0])));
}
"""),



    Detector(
        key="parent_process",
        label="Parent process",
        category="debug",
        weight=4,
        group="unusual_parent",
        schedule="startup",
        helpers=("processes", "parent"),
        call="protect_check_parent_process()",
        code=r"""
static int protect_check_parent_process(void) {
     static const wchar_t *const expected[] = {
        L"explorer.exe", L"cmd.exe", L"powershell.exe", L"pwsh.exe"
    };
    wchar_t name[MAX_PATH];
    DWORD pid;
    int found = protect_parent(&pid, name);
    if (found <= 0) return found;
    return protect_name_matches(name, expected, (int)(sizeof(expected) / sizeof(expected[0]))) ? 0 : 1;
}
"""),
    
    

    Detector(
        key="inline_hook",
        label="Inline hook",
        category="instrumentation",
        weight=5,
        schedule="light",
        helpers=("memory", "hooks"),
        call="protect_check_inline_hook()",
        code=r"""
static int protect_check_inline_hook(void) {
    static const char *const names[] = PROTECT_HOOK_TARGETS;
    HMODULE modules[2];
    int resolved = 0;
    modules[0] = GetModuleHandleW(L"kernel32.dll");
    modules[1] = GetModuleHandleW(L"kernelbase.dll");
    for (int i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
        int known = 0;
        for (int m = 0; m < 2; m++) {
            int result = modules[m] ? protect_function_hooked(modules[m], names[i]) : -1;
            if (result > 0) return 1;
            if (result == 0) known = 1;
        }
        if (!known) protect_log("[PROTECT] cannot inspect %s\n", names[i]);
        resolved += known;
    }
    return resolved ? 0 : -1;
}
"""),


    
    Detector(
        key="frida_process",
        label="Frida process detected",
        category="instrumentation",
        weight=4,
        group="frida_on_machine",
        helpers=("processes",),
        call="protect_check_frida_process()",
        code=r"""
static int protect_check_frida_process(void) {
    static const wchar_t *const names[] = { L"frida.exe", L"frida-*" };
    return protect_process_running(names, 2);
}
"""),



    Detector(
        key="frida_module",
        label="Frida module loaded",
        category="instrumentation",
        weight=5,
        group="frida_in_process",
        helpers=("modules",),
        call="protect_check_frida_module()",
        code=r"""
static int protect_check_frida_module(void) {
    HANDLE snap = protect_module_snapshot(GetCurrentProcessId());
    HMODULE self = GetModuleHandleW(NULL);
    MODULEENTRY32W me;
    int found = 0;
    if (snap == INVALID_HANDLE_VALUE) return -1;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (me.hModule == self) continue;
            CharLowerW(me.szModule);
            if (wcsstr(me.szModule, L"frida")) found = 1;
        } while (!found && Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}
"""),

   Detector(
        key="timing",
        label="Time",
        category="debug",
        weight=2,
        call="protect_check_timing()",
        code=r"""
static LARGE_INTEGER protect_scan_started;

static int protect_check_timing(void) {
    LARGE_INTEGER now, frequency;
    if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&now)) return -1;
    return (now.QuadPart - protect_scan_started.QuadPart) * 1000 / frequency.QuadPart > PROTECT_TIMING_THRESHOLD_MS;
}
"""),
)}

ALL_KEYS = list(DETECTORS)


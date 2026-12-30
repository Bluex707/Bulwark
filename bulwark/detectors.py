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
        key="debugger_fingerprints",
        label="Debugger modules in parent",
        category="debug", weight=5,
        group="unusual_parent", schedule="startup", helpers=("processes", "parent", "modules"),
        call="protect_check_debugger_fingerprints()",
        code=r"""
static int protect_check_debugger_fingerprints(void) {
    static const wchar_t *const names[] = {
        L"x64dbg.dll", L"x64gui.dll", L"x32dbg.dll", L"x32gui.dll", L"dbgeng.dll"
    };
    wchar_t parent[MAX_PATH];
    DWORD pid;
    MODULEENTRY32W me;
    int found = protect_parent(&pid, parent);
    if (found <= 0) return found;
    HANDLE snap = protect_module_snapshot(pid);
    if (snap == INVALID_HANDLE_VALUE) return -1;
    me.dwSize = sizeof(me);
    found = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            found = protect_name_matches(me.szModule, names, (int)(sizeof(names) / sizeof(names[0])));
        } while (!found && Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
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
        key="frida_dbi_fingerprints",
        label="Frida agent fingerprints",
        category="instrumentation",
        weight=5, #i'm not sure about the weight
        group="frida_in_process",
        helpers=("modules", "memory"),
        call="protect_check_frida_dbi_fingerprints()",
        code=r"""
static const char *const protect_frida_exports[] = {
    "frida_agent_main", "frida_gadget_wait_for_permission_to_resume"
};

static int protect_find_text(const unsigned char *data, size_t size, const char *text) {
    size_t length = strlen(text);
    const unsigned char *end = data + size;
    while ((size_t)(end - data) >= length) {
        data = (const unsigned char *)memchr(data, text[0], (size_t)(end - data) - length + 1);
        if (!data) return 0;
        if (memcmp(data, text, length) == 0) return 1;
        data++;
    }
    return 0;
}

static int protect_scan_allocation(unsigned char *allocation, unsigned char *buffer, size_t capacity) {
    MEMORY_BASIC_INFORMATION info;
    unsigned char *at = allocation;
    while (VirtualQuery(at, &info, sizeof(info)) && info.AllocationBase == allocation) {
        unsigned char *base = (unsigned char *)info.BaseAddress;
        if (info.State == MEM_COMMIT && !(info.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
            size_t offset = 0;
            while (offset < info.RegionSize) {
                size_t size = info.RegionSize - offset;
                if (size > capacity) size = capacity;
                if (protect_read(base + offset, buffer, size)) {
                    if (protect_find_text(buffer, size, protect_frida_exports[0]) ||
                        protect_find_text(buffer, size, protect_frida_exports[1])) return 1;
                }
                if (size < capacity) break;
                offset += size - 64;
            }
        }
        at = base + info.RegionSize;
    }
    return 0;
}

static int protect_check_frida_dbi_fingerprints(void) {
    enum { CAPACITY = 65536 };
    HANDLE snap = protect_module_snapshot(GetCurrentProcessId());
    MODULEENTRY32W me;
    MEMORY_BASIC_INFORMATION info;
    unsigned char *at = NULL, *scanned = NULL, *buffer;
    int found = 0;
    if (snap == INVALID_HANDLE_VALUE) return -1;
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            HMODULE module = NULL;
            if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                    (LPCWSTR)(void *)me.modBaseAddr, &module)) continue;
            if (GetProcAddress(module, protect_frida_exports[0]) ||
                GetProcAddress(module, protect_frida_exports[1])) found = 1;
            FreeLibrary(module);
        } while (!found && Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    if (found) return 1;

    buffer = (unsigned char *)malloc(CAPACITY);
    if (!buffer) return -1;
    while (!found && VirtualQuery(at, &info, sizeof(info))) {
        unsigned char *next = (unsigned char *)info.BaseAddress + info.RegionSize;
        HMODULE owner = NULL;
        if (info.State == MEM_COMMIT && info.AllocationBase != scanned &&
            (info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
            !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCWSTR)info.BaseAddress, &owner)) {
            scanned = (unsigned char *)info.AllocationBase;
            found = protect_scan_allocation(scanned, buffer, CAPACITY);
        }
        if (next <= at) break;
        at = next;
    }
    free(buffer);
    return found;
}
"""),

    
    Detector(
        key="frida_port",
        label="Frida listening port",
        category="instrumentation",
        weight=2,
        group="frida_on_machine",
        call="protect_check_frida_port()",
        code=r"""
typedef struct {
    DWORD state, local_address, local_port, remote_address, remote_port, process;
} protect_tcp_row_t;

typedef struct {
    DWORD count;
    protect_tcp_row_t rows[1];
} protect_tcp_table_t;

typedef DWORD (WINAPI *protect_get_tcp_table_t)(void *, DWORD *, BOOL, ULONG, int, ULONG);

static int protect_check_frida_port(void) {
    static protect_get_tcp_table_t get_table;
    protect_tcp_table_t *table = NULL;
    DWORD size = 0, status = ERROR_INSUFFICIENT_BUFFER;
    int found = 0;
    if (!get_table) {
        HMODULE library = LoadLibraryExW(L"iphlpapi.dll", NULL, 0x00000800);
        if (library) get_table = (protect_get_tcp_table_t)(void *)GetProcAddress(library, "GetExtendedTcpTable");
        if (!get_table) return -1;
    }
    for (int attempt = 0; attempt < 5 && status == ERROR_INSUFFICIENT_BUFFER; attempt++) {
        free(table);
        table = NULL;
        if (size) {
            size += 1024;
            table = (protect_tcp_table_t *)malloc(size);
            if (!table) return -1;
        }
        status = get_table(table, &size, FALSE, 2, 3, 0);
    }
    if (status != NO_ERROR || !table) {
        free(table);
        return -1;
    }
    for (DWORD i = 0; i < table->count && !found; i++) {
        DWORD raw = table->rows[i].local_port;
        DWORD port = ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);
        if (port == 27042 || port == 27052) found = 1;
    }
    free(table);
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


BANNER = r"""
/* =====================================================================
 * Injected by winprotect -- runtime dynamic-analysis detection layer.
 * Implements: K. E. Sabri, ETASR 16(3), 35999-36005, 2026.
 *             https://doi.org/10.48084/etasr.18160
 * Portions derived from github.com/sabrikm/Dynamic_Analysis_Detection
 * (Apache License 2.0), modified.
 * Do not edit below by hand; regenerate with winprotect instead.
 * =====================================================================*/
"""

PREAMBLE = r"""
#if defined(_WIN32_WINNT) && _WIN32_WINNT < 0x0600
#error "winprotect needs _WIN32_WINNT >= 0x0600 (Windows Vista or later)"
#endif
#ifndef PROTECT_VERBOSE
#define PROTECT_VERBOSE @VERBOSE@
#endif
#ifndef PROTECT_INTERVAL_MS
#define PROTECT_INTERVAL_MS @INTERVAL_MS@
#endif
#ifndef PROTECT_FAST_INTERVAL_MS
#define PROTECT_FAST_INTERVAL_MS @FAST_INTERVAL_MS@
#endif
#define PROTECT_THRESHOLD_LOW @THRESHOLD_LOW@
#define PROTECT_THRESHOLD_HIGH @THRESHOLD_HIGH@
#define PROTECT_TIMING_THRESHOLD_MS @TIMING_THRESHOLD_MS@
#define PROTECT_HOOK_TARGETS { @HOOK_TARGETS@ }
#define PROTECT_RECOVERY_CYCLES @RECOVERY_CYCLES@
#define PROTECT_CAN_RECOVER(tier) (@CAN_RECOVER@)
#if defined(__GNUC__)
#define PROTECT_UNUSED __attribute__((unused))
#else
#define PROTECT_UNUSED
#endif

enum { PROTECT_TIER_LOW, PROTECT_TIER_MEDIUM, PROTECT_TIER_HIGH };
enum { PROTECT_SCAN_FULL, PROTECT_SCAN_FAST, PROTECT_SCAN_IF_STALE };
enum { @DETECTOR_IDS@, PROTECT_DETECTOR_COUNT };

typedef struct {
    int score;
    int current_tier;
    int effective_tier;
    unsigned calm_cycles;
    unsigned full_cycles;
    ULONGLONG last_full_scan;
} protect_state_t;

static SRWLOCK protect_scan_lock = SRWLOCK_INIT;
static SRWLOCK protect_state_lock = SRWLOCK_INIT;
static protect_state_t protect_state;
static int protect_fired[PROTECT_DETECTOR_COUNT];
static int protect_known[PROTECT_DETECTOR_COUNT];
static HANDLE protect_stop_event;
static HANDLE protect_main_thread;
static HANDLE protect_monitor_thread;
static volatile LONG protect_monitor_id;
static volatile LONG protect_monitoring;
static volatile LONG protect_started;
@CALLBACK_DECLARATION@
static void protect_log(const char *format, ...) {
#if PROTECT_VERBOSE
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fflush(stderr);
#else
    (void)format;
#endif
}
"""

ENGINE = r"""
static PROTECT_UNUSED void protect_default_decoy(void) {
    protect_log("[PROTECT] decoy path engaged\n");
}

static void protect_record(int id, int result, const char *label) {
    if (result < 0) {
        protect_log("[PROTECT] %s: check failed, keeping last result (%d)\n", label, protect_fired[id]);
        return;
    }
    if (result != protect_fired[id]) protect_log("[PROTECT] %s: %s\n", label, result ? "triggered" : "cleared");
    protect_fired[id] = result;
    protect_known[id] = 1;
}

static void protect_run_detectors(int full) {
    (void)full;
@RUN_DETECTORS@
}

static int protect_score(void) {
    int score = 0;
@SCORE@
    return score;
}

static PROTECT_UNUSED void protect_terminate(void) {
    fprintf(stderr, "Anomalous runtime environment detected; terminating.\n");
    fflush(stderr);
    if ((LONG)GetCurrentThreadId() == protect_monitor_id) ExitProcess(1);
    exit(1);
}

static void protect_respond(int from, int to) {
    if ((LONG)GetCurrentThreadId() == protect_monitor_id &&
        WaitForSingleObject(protect_stop_event, 0) == WAIT_OBJECT_0) return;
    protect_log("[PROTECT] effective tier %d -> %d\n", from, to);
@CALLBACK_CALL@
    if (to < from) return;
    if (to == PROTECT_TIER_HIGH) {
        if (protect_monitoring) {
@ON_HIGH_RUNTIME@
        } else {
@ON_HIGH@
        }
    } else {
@ON_MEDIUM@
    }
}

static int protect_is_stale(const protect_state_t *state) {
    if (state->full_cycles == 0) return 1;
    return PROTECT_INTERVAL_MS > 0 && protect_started &&
           GetTickCount64() - state->last_full_scan > 2ULL * PROTECT_INTERVAL_MS;
}

static void protect_scan(int mode) {
    int before, after, score, tier;
    AcquireSRWLockExclusive(&protect_scan_lock);
    if (mode == PROTECT_SCAN_IF_STALE && !protect_is_stale(&protect_state)) {
        ReleaseSRWLockExclusive(&protect_scan_lock);
        return;
    }
    protect_run_detectors(mode != PROTECT_SCAN_FAST);
    score = protect_score();
    tier = score >= PROTECT_THRESHOLD_HIGH ? PROTECT_TIER_HIGH
         : score >= PROTECT_THRESHOLD_LOW ? PROTECT_TIER_MEDIUM : PROTECT_TIER_LOW;

    AcquireSRWLockExclusive(&protect_state_lock);
    before = protect_state.effective_tier;
    protect_state.score = score;
    protect_state.current_tier = tier;
    if (tier >= before) {
        protect_state.effective_tier = tier;
        protect_state.calm_cycles = 0;
    } else if (mode != PROTECT_SCAN_FAST && PROTECT_CAN_RECOVER(before) &&
               ++protect_state.calm_cycles >= PROTECT_RECOVERY_CYCLES) {
        protect_state.effective_tier = tier;
        protect_state.calm_cycles = 0;
    }
    if (mode != PROTECT_SCAN_FAST) {
        protect_state.last_full_scan = GetTickCount64();
        protect_state.full_cycles++;
    }
    after = protect_state.effective_tier;
    ReleaseSRWLockExclusive(&protect_state_lock);
    protect_log("[PROTECT] %s scan: score=%d current=%d effective=%d\n",
                mode == PROTECT_SCAN_FAST ? "fast" : "full", score, tier, after);
    ReleaseSRWLockExclusive(&protect_scan_lock);

    if (after != before) protect_respond(before, after);
}

static protect_state_t protect_read_state(void) {
    protect_state_t copy;
    AcquireSRWLockShared(&protect_state_lock);
    copy = protect_state;
    ReleaseSRWLockShared(&protect_state_lock);
    return copy;
}

static PROTECT_UNUSED int protect_effective_tier(void) {
    protect_state_t state = protect_read_state();
    if (protect_is_stale(&state)) {
        protect_scan(PROTECT_SCAN_IF_STALE);
        state = protect_read_state();
    }
    return state.effective_tier;
}

static unsigned __stdcall protect_monitor(void *unused) {
    HANDLE handles[2];
    const ULONGLONG full = PROTECT_INTERVAL_MS;
    const ULONGLONG fast = PROTECT_FAST_INTERVAL_MS;
    ULONGLONG now = GetTickCount64();
    ULONGLONG next_full = now + full, next_fast = now + fast;
    (void)unused;
    protect_monitor_id = (LONG)GetCurrentThreadId();
    handles[0] = protect_stop_event;
    handles[1] = protect_main_thread;
    for (;;) {
        ULONGLONG due = fast && next_fast < next_full ? next_fast : next_full;
        now = GetTickCount64();
        if (WaitForMultipleObjects(2, handles, FALSE, due > now ? (DWORD)(due - now) : 0) != WAIT_TIMEOUT) break;
        now = GetTickCount64();
        if (now >= next_full) {
            protect_scan(PROTECT_SCAN_FULL);
            now = GetTickCount64();
            next_full += full;
            if (next_full <= now) next_full = now + full;
            next_fast = now + fast;
        } else if (fast && now >= next_fast) {
            protect_scan(PROTECT_SCAN_FAST);
            next_fast = GetTickCount64() + fast;
        }
    }
    protect_log("[PROTECT] monitor stopped\n");
    return 0;
}

static void protect_stop(void) {
    HANDLE thread = protect_monitor_thread;
    if (!thread || (LONG)GetCurrentThreadId() == protect_monitor_id) return;
    SetEvent(protect_stop_event);
    if (WaitForSingleObject(thread, 2000) == WAIT_OBJECT_0) {
        protect_monitor_thread = NULL;
        CloseHandle(thread);
        CloseHandle(protect_main_thread);
        CloseHandle(protect_stop_event);
    }
}

static PROTECT_UNUSED void protect_start(void) {
    if (InterlockedExchange(&protect_started, 1)) return;
    protect_scan(PROTECT_SCAN_FULL);
    if (PROTECT_INTERVAL_MS == 0) return;
    protect_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (protect_stop_event &&
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                        &protect_main_thread, SYNCHRONIZE, FALSE, 0)) {
        InterlockedExchange(&protect_monitoring, 1);
        protect_monitor_thread = (HANDLE)_beginthreadex(NULL, 0, protect_monitor, NULL, 0, NULL);
        if (protect_monitor_thread) {
            atexit(protect_stop);
            return;
        }
    }
    protect_log("[PROTECT] monitor unavailable; protected blocks will rescan when stale\n");
    InterlockedExchange(&protect_monitoring, 1);
    if (protect_main_thread) CloseHandle(protect_main_thread);
    if (protect_stop_event) CloseHandle(protect_stop_event);
    protect_main_thread = NULL;
    protect_stop_event = NULL;
}
/* ================== end injected detection layer ====================*/
"""

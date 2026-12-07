#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/mman.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <malloc.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xelis_v3_kernel.h"

enum {
    SLAB_KIND_MMAP          = 0,
    SLAB_KIND_POSIX_ALIGNED = 1,
    SLAB_KIND_WIN_VIRTUAL   = 2,
    SLAB_KIND_WIN_ALIGNED   = 3
};

struct xelis_slab {
    uint8_t* base;
    size_t   alloc_size;
    size_t   num_pads;
    int      kind;
};

static void set_mode_str(char* mode_out, size_t mode_out_len, const char* mode) {
    if (mode_out && mode_out_len > 0) {
        snprintf(mode_out, mode_out_len, "%s", mode);
    }
}

#ifndef _WIN32

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif
#ifndef MAP_HUGETLB
#define MAP_HUGETLB 0x40000
#endif
#ifndef MAP_HUGE_SHIFT
#define MAP_HUGE_SHIFT 26
#endif
#ifndef MAP_HUGE_2MB
#define MAP_HUGE_2MB (21U << MAP_HUGE_SHIFT)
#endif
#ifndef MAP_HUGE_1GB
#define MAP_HUGE_1GB (30U << MAP_HUGE_SHIFT)
#endif
#ifndef MADV_HUGEPAGE
#define MADV_HUGEPAGE 14
#endif

xelis_slab_t* xelis_slab_alloc(size_t num_scratchpads, char* mode_out, size_t mode_out_len) {
    if (num_scratchpads == 0) {
        set_mode_str(mode_out, mode_out_len, "Invalid");
        return NULL;
    }

    size_t total_bytes = num_scratchpads * (size_t)XELIS_V3_PAD_STRIDE_BYTES;
    const size_t two_mb = (size_t)2ULL << 20;
    const size_t one_gb = (size_t)1ULL << 30;

    xelis_slab_t* slab = (xelis_slab_t*)calloc(1, sizeof(xelis_slab_t));
    if (!slab) {
        set_mode_str(mode_out, mode_out_len, "OOM");
        return NULL;
    }
    slab->num_pads = num_scratchpads;

    /* Tier 1: Linux 1GB HugeTLB (use for >= 4 pads so 8T x 1-lane gets 1GB pages) */
    if (num_scratchpads >= 4) {
        size_t len_1gb = ((total_bytes + one_gb - 1) / one_gb) * one_gb;
        void* p = mmap(NULL, len_1gb, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_HUGE_1GB, -1, 0);
        if (p != MAP_FAILED) {
            slab->base = (uint8_t*)p;
            slab->alloc_size = len_1gb;
            slab->kind = SLAB_KIND_MMAP;
            set_mode_str(mode_out, mode_out_len, "1GB-HugeTLB");
            return slab;
        }
    }

    /* Tier 2: Linux 2MB HugeTLB (pack up to 3 pads per 2 MiB page) */
    {
        size_t num_2mb = (num_scratchpads + 2) / 3;
        size_t len_2mb = num_2mb * two_mb;
        if (len_2mb < total_bytes) {
            len_2mb = ((total_bytes + two_mb - 1) / two_mb) * two_mb;
        }
        void* p = mmap(NULL, len_2mb, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | MAP_HUGE_2MB, -1, 0);
        if (p != MAP_FAILED) {
            slab->base = (uint8_t*)p;
            slab->alloc_size = len_2mb;
            slab->kind = SLAB_KIND_MMAP;
            set_mode_str(mode_out, mode_out_len, "2MB-HugeTLB");
            return slab;
        }
    }

    /* Tier 3: Linux 2MB-aligned mmap + MADV_HUGEPAGE (THP) */
    {
        size_t num_2mb = (num_scratchpads + 2) / 3;
        size_t aligned_len = num_2mb * two_mb;
        if (aligned_len < total_bytes) {
            aligned_len = ((total_bytes + two_mb - 1) / two_mb) * two_mb;
        }
        size_t over_len = aligned_len + two_mb;
        void* raw = mmap(NULL, over_len, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (raw != MAP_FAILED) {
            uintptr_t raw_addr = (uintptr_t)raw;
            uintptr_t aligned_addr = (raw_addr + two_mb - 1) & ~((uintptr_t)two_mb - 1);
            size_t head = (size_t)(aligned_addr - raw_addr);
            size_t tail = over_len - head - aligned_len;
            if (head > 0) {
                munmap(raw, head);
            }
            if (tail > 0) {
                munmap((void*)(aligned_addr + aligned_len), tail);
            }
            madvise((void*)aligned_addr, aligned_len, MADV_HUGEPAGE);
            /* Fault in 1 byte per 2 MiB region so kernel promotes THP eagerly */
            volatile uint8_t* vbase = (volatile uint8_t*)aligned_addr;
            for (size_t off = 0; off < aligned_len; off += two_mb) {
                vbase[off] = 0;
            }
            slab->base = (uint8_t*)aligned_addr;
            slab->alloc_size = aligned_len;
            slab->kind = SLAB_KIND_MMAP;
            set_mode_str(mode_out, mode_out_len, "2MB-THP");
            return slab;
        }
    }

    /* Tier 4: Fallback 4KB/64B aligned heap allocation */
    {
        void* p = NULL;
        if (posix_memalign(&p, 4096, total_bytes) == 0 && p != NULL) {
            memset(p, 0, total_bytes);
            slab->base = (uint8_t*)p;
            slab->alloc_size = total_bytes;
            slab->kind = SLAB_KIND_POSIX_ALIGNED;
            set_mode_str(mode_out, mode_out_len, "4KB-Aligned");
            return slab;
        }
    }

    free(slab);
    set_mode_str(mode_out, mode_out_len, "Failed");
    return NULL;
}

#else /* _WIN32 */

typedef BOOL (WINAPI *pfn_OpenProcessToken)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *pfn_LookupPrivilegeValueA)(LPCSTR, LPCSTR, PLUID);
typedef BOOL (WINAPI *pfn_AdjustTokenPrivileges)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);

static void try_enable_lock_memory_privilege(void) {
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (!adv) return;

    pfn_OpenProcessToken pOpenProcessToken =
        (pfn_OpenProcessToken)(void*)GetProcAddress(adv, "OpenProcessToken");
    pfn_LookupPrivilegeValueA pLookupPrivilegeValueA =
        (pfn_LookupPrivilegeValueA)(void*)GetProcAddress(adv, "LookupPrivilegeValueA");
    pfn_AdjustTokenPrivileges pAdjustTokenPrivileges =
        (pfn_AdjustTokenPrivileges)(void*)GetProcAddress(adv, "AdjustTokenPrivileges");

    if (pOpenProcessToken && pLookupPrivilegeValueA && pAdjustTokenPrivileges) {
        HANDLE token = NULL;
        if (pOpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
            TOKEN_PRIVILEGES tp;
            memset(&tp, 0, sizeof(tp));
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            if (pLookupPrivilegeValueA(NULL, "SeLockMemoryPrivilege", &tp.Privileges[0].Luid)) {
                pAdjustTokenPrivileges(token, FALSE, &tp, 0, NULL, NULL);
            }
            CloseHandle(token);
        }
    }
    FreeLibrary(adv);
}

xelis_slab_t* xelis_slab_alloc(size_t num_scratchpads, char* mode_out, size_t mode_out_len) {
    if (num_scratchpads == 0) {
        set_mode_str(mode_out, mode_out_len, "Invalid");
        return NULL;
    }

    size_t total_bytes = num_scratchpads * (size_t)XELIS_V3_PAD_STRIDE_BYTES;

    xelis_slab_t* slab = (xelis_slab_t*)calloc(1, sizeof(xelis_slab_t));
    if (!slab) {
        set_mode_str(mode_out, mode_out_len, "OOM");
        return NULL;
    }
    slab->num_pads = num_scratchpads;

    try_enable_lock_memory_privilege();
    SIZE_T lp_min = GetLargePageMinimum();
    if (lp_min > 0) {
        SIZE_T lp_size = ((total_bytes + lp_min - 1) / lp_min) * lp_min;
        void* p = VirtualAlloc(NULL, lp_size, MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES, PAGE_READWRITE);
        if (p != NULL) {
            slab->base = (uint8_t*)p;
            slab->alloc_size = (size_t)lp_size;
            slab->kind = SLAB_KIND_WIN_VIRTUAL;
            set_mode_str(mode_out, mode_out_len, "WinLargePage");
            return slab;
        }
    }

    void* p = _aligned_malloc(total_bytes, 4096);
    if (p != NULL) {
        memset(p, 0, total_bytes);
        slab->base = (uint8_t*)p;
        slab->alloc_size = total_bytes;
        slab->kind = SLAB_KIND_WIN_ALIGNED;
        set_mode_str(mode_out, mode_out_len, "4KB-Aligned");
        return slab;
    }

    free(slab);
    set_mode_str(mode_out, mode_out_len, "Failed");
    return NULL;
}

#endif /* _WIN32 */

uint64_t* xelis_slab_pad(xelis_slab_t* slab, size_t pad_index) {
    if (!slab || pad_index >= slab->num_pads) {
        return NULL;
    }
    return (uint64_t*)(slab->base + pad_index * (size_t)XELIS_V3_PAD_STRIDE_BYTES);
}

void xelis_slab_free(xelis_slab_t* slab) {
    if (!slab) return;
#ifndef _WIN32
    if (slab->base) {
        if (slab->kind == SLAB_KIND_MMAP) {
            munmap(slab->base, slab->alloc_size);
        } else {
            free(slab->base);
        }
    }
#else
    if (slab->base) {
        if (slab->kind == SLAB_KIND_WIN_VIRTUAL) {
            VirtualFree(slab->base, 0, MEM_RELEASE);
        } else {
            _aligned_free(slab->base);
        }
    }
#endif
    free(slab);
}

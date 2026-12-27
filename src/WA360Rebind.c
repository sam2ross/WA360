#include "WA360Rebind.h"

#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <stdint.h>
#include <string.h>

#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

typedef void (*WA360MSHookFn)(void *symbol, void *replace, void **result);

static WA360MSHookFn WA360ResolveMSHookFunction(void) {
    static WA360MSHookFn fn = NULL;
    static bool searched = false;
    if (!searched) {
        searched = true;
        fn = (WA360MSHookFn)dlsym(RTLD_DEFAULT, "MSHookFunction");
        if (!fn) {
            void *h = dlopen("/var/jb/usr/lib/libellekit.dylib", RTLD_LAZY | RTLD_NOLOAD);
            if (!h) h = dlopen("/usr/lib/libsubstrate.dylib", RTLD_LAZY | RTLD_NOLOAD);
            if (h) fn = (WA360MSHookFn)dlsym(h, "MSHookFunction");
        }
    }
    return fn;
}

static bool WA360HasSuffix(const char *str, const char *suffix) {
    if (!str || !suffix) return false;
    size_t slen = strlen(str), flen = strlen(suffix);
    return slen >= flen && strcmp(str + slen - flen, suffix) == 0;
}

static const char *WA360StripPrivateVar(const char *p) {
    return (p && strncmp(p, "/private/var/", 13) == 0) ? p + 8 : p;
}

static bool WA360ImageMatches(const char *imagePath, const char *appPrefix, const char *suffix) {
    if (!imagePath) return false;
    if (suffix && suffix[0] != '\0') {
        return WA360HasSuffix(imagePath, suffix);
    }
    if (!appPrefix || appPrefix[0] == '\0') return false;
    const char *norm = WA360StripPrivateVar(imagePath);
    size_t plen = strlen(appPrefix);
    return strncmp(norm, appPrefix, plen) == 0 && (norm[plen] == '/' || norm[plen] == '\0');
}

static bool WA360WriteSlot(void **slot, void *newPtr, bool isAuthPtr) {
    vm_address_t page = (vm_address_t)slot & ~(vm_address_t)(vm_page_size - 1);
    kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, false,
                                  VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), page, vm_page_size, false,
                        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        if (kr != KERN_SUCCESS) return false;
    }
#if __has_feature(ptrauth_calls)
    if (isAuthPtr) {
        void *stripped = ptrauth_strip(newPtr, ptrauth_key_function_pointer);
        *slot = ptrauth_sign_unauthenticated(stripped, ptrauth_key_function_pointer, (uintptr_t)slot);
    } else {
        *slot = newPtr;
    }
#else
    (void)isAuthPtr;
    *slot = newPtr;
#endif
    return true;
}

static int WA360RebindSection(const struct section_64 *sec,
                              intptr_t slide,
                              const struct nlist_64 *symtab,
                              uint32_t nSyms,
                              const char *strtab,
                              uint32_t strSize,
                              const uint32_t *indirectSymtab,
                              uint32_t nIndirectSyms,
                              const WA360Rebinding *rebindings,
                              size_t count,
                              const char *imagePath,
                              const char *appPrefix) {
    if (!sec || sec->size == 0) return 0;
    uint32_t startIdx = sec->reserved1;
    size_t ptrCount = (size_t)(sec->size / sizeof(void *));
    if ((uint64_t)startIdx + ptrCount > nIndirectSyms) return 0;

    void **bindings = (void **)((uintptr_t)slide + (uintptr_t)sec->addr);
    bool isAuth = (strncmp(sec->sectname, "__auth_got", 10) == 0 ||
                   strncmp(sec->sectname, "__auth_ptr", 10) == 0);
    int rebound = 0;

    for (size_t i = 0; i < ptrCount; i++) {
        uint32_t symIdx = indirectSymtab[startIdx + i];
        if (symIdx == INDIRECT_SYMBOL_ABS || symIdx == INDIRECT_SYMBOL_LOCAL ||
            symIdx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) {
            continue;
        }
        if (symIdx >= nSyms) continue;
        uint32_t strOff = symtab[symIdx].n_un.n_strx;
        if (strOff >= strSize) continue;
        const char *symName = strtab + strOff;
        if (!symName || symName[0] == '\0') continue;
        // Mach-O C symbols carry a leading underscore.
        const char *plain = (symName[0] == '_') ? symName + 1 : symName;

        for (size_t r = 0; r < count; r++) {
            if (!rebindings[r].name || !rebindings[r].replacement) continue;
            if (!WA360ImageMatches(imagePath, appPrefix, rebindings[r].imageSuffix)) continue;
            if (strcmp(plain, rebindings[r].name) != 0) continue;

            if (rebindings[r].replaced && !(*rebindings[r].replaced)) {
                void *cur = bindings[i];
#if __has_feature(ptrauth_calls)
                if (isAuth && cur) {
                    cur = ptrauth_auth_and_resign(cur, ptrauth_key_function_pointer, (uintptr_t)&bindings[i],
                                                  ptrauth_key_function_pointer, 0);
                }
#endif
                *rebindings[r].replaced = cur;
            }
            if (WA360WriteSlot(&bindings[i], rebindings[r].replacement, isAuth)) {
                rebound++;
            }
            break;
        }
    }
    return rebound;
}

static int WA360RebindImage(const struct mach_header_64 *mh,
                            intptr_t slide,
                            const char *imagePath,
                            const WA360Rebinding *rebindings,
                            size_t count,
                            const char *appPrefix) {
    if (!mh || mh->magic != MH_MAGIC_64) return 0;

    const struct segment_command_64 *linkedit = NULL;
    const struct symtab_command *symtabCmd = NULL;
    const struct dysymtab_command *dysymtabCmd = NULL;

    const uint8_t *lcPtr = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lcPtr;
        if (lc->cmdsize < sizeof(struct load_command)) return 0;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            symtabCmd = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtabCmd = (const struct dysymtab_command *)lc;
        }
        lcPtr += lc->cmdsize;
    }

    if (!linkedit || !symtabCmd || !dysymtabCmd || dysymtabCmd->nindirectsyms == 0) return 0;
    uintptr_t linkeditBase = (uintptr_t)slide + (uintptr_t)linkedit->vmaddr - (uintptr_t)linkedit->fileoff;
    const struct nlist_64 *symtab = (const struct nlist_64 *)(linkeditBase + symtabCmd->symoff);
    const char *strtab = (const char *)(linkeditBase + symtabCmd->stroff);
    const uint32_t *indirectSyms = (const uint32_t *)(linkeditBase + dysymtabCmd->indirectsymoff);

    int total = 0;
    lcPtr = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lcPtr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_DATA) == 0 ||
                strcmp(seg->segname, "__DATA_CONST") == 0 ||
                strcmp(seg->segname, "__AUTH_CONST") == 0 ||
                strcmp(seg->segname, "__AUTH") == 0) {
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    uint32_t stype = secs[s].flags & SECTION_TYPE;
                    if (stype == S_LAZY_SYMBOL_POINTERS || stype == S_NON_LAZY_SYMBOL_POINTERS) {
                        total += WA360RebindSection(&secs[s], slide, symtab, symtabCmd->nsyms,
                                                    strtab, symtabCmd->strsize, indirectSyms,
                                                    dysymtabCmd->nindirectsyms, rebindings, count,
                                                    imagePath, appPrefix);
                    }
                }
            }
        }
        lcPtr += lc->cmdsize;
    }
    return total;
}

int WA360RebindSymbols(const WA360Rebinding *rebindings, size_t count, const char *appBundlePrefix) {
    if (!rebindings || count == 0) return 0;
    int total = 0;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        // Skip system images completely unless a rebinding explicitly targets them.
        bool anyMatch = false;
        for (size_t r = 0; r < count; r++) {
            if (WA360ImageMatches(name, appBundlePrefix, rebindings[r].imageSuffix)) {
                anyMatch = true;
                break;
            }
        }
        if (!anyMatch) continue;
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        total += WA360RebindImage(mh, slide, name, rebindings, count, appBundlePrefix);
    }
    return total;
}

bool WA360HookCFunction(void *target, void *replacement, void **original, bool allowForwardB4) {
    if (!target || !replacement) return false;
    WA360MSHookFn hookFn = WA360ResolveMSHookFunction();
    if (!hookFn) return false;

#if defined(__aarch64__) || defined(__arm64__)
    void *codePtr = target;
#if __has_feature(ptrauth_calls)
    codePtr = ptrauth_strip(target, ptrauth_key_function_pointer);
#endif
    uint32_t insn = *(const uint32_t *)codePtr;
    // Unconditional ARM64 branch `b imm26`: 0x14000000 mask 0xFC000000.
    // Folded shared stubs are single `b <other>` veneers — never inline-patch them unless it's a verified `b +4`.
    if ((insn & 0xFC000000u) == 0x14000000u) {
        if (allowForwardB4 && insn == 0x14000001u) {
            void *nextTarget = (uint8_t *)codePtr + 4;
#if __has_feature(ptrauth_calls)
            nextTarget = ptrauth_sign_unauthenticated(nextTarget, ptrauth_key_function_pointer, 0);
#endif
            target = nextTarget;
        } else {
            return false;
        }
    }
#else
    (void)allowForwardB4;
#endif

    hookFn(target, replacement, original);
    return true;
}

bool WA360HookExportedSymbol(const char *symbolName, void *replacement, void **original,
                             const char *requiredImageSuffix, bool allowForwardB4) {
    if (!symbolName || !replacement) return false;
    void *sym = dlsym(RTLD_DEFAULT, symbolName);
    if (!sym) return false;
    if (requiredImageSuffix && requiredImageSuffix[0] != '\0') {
        Dl_info info = {0};
        if (!dladdr(sym, &info) || !info.dli_fname || !WA360HasSuffix(info.dli_fname, requiredImageSuffix)) {
            return false;
        }
    }
    return WA360HookCFunction(sym, replacement, original, allowForwardB4);
}

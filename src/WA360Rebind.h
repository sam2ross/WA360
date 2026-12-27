#pragma once
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *name;           // C symbol name without leading underscore (e.g. "WASystemVersion")
    void *replacement;
    void **replaced;            // optional: receives previous pointer if found
    const char *imageSuffix;    // optional: restrict rebinding to images whose path ends with this (NULL = any app/SharedModules image)
} WA360Rebinding;

// Rebinds lazy/non-lazy GOT symbol pointers in loaded Mach-O images belonging to the app bundle
// (or matching imageSuffix). Returns number of pointer slots rebound.
int WA360RebindSymbols(const WA360Rebinding *rebindings, size_t count, const char *appBundlePrefix);

// Safe runtime inline hook using dlsym(RTLD_DEFAULT, "MSHookFunction").
// Refuses 1-instruction `b <shared_stub>` folded veneers unless allowForwardB4 is true (for B +4 veneers).
bool WA360HookCFunction(void *target, void *replacement, void **original, bool allowForwardB4);

// Resolves a C export by name and hooks it via WA360HookCFunction.
bool WA360HookExportedSymbol(const char *symbolName, void *replacement, void **original,
                             const char *requiredImageSuffix, bool allowForwardB4);

#ifdef __cplusplus
}
#endif

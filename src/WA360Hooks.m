#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <dlfcn.h>
#import <errno.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <stdatomic.h>
#import <os/lock.h>
#if __has_feature(ptrauth_calls)
#import <ptrauth.h>
#endif

#import "WA360Config.h"
#import "WA360Rebind.h"
#import "WA360Text.h"

#pragma mark - Caller Address Filtering

enum {
    WA360CallerApp       = 1 << 0,
    WA360CallerCFNetwork = 1 << 1,
};

typedef struct {
    uintptr_t lo;
    uintptr_t hi;
    int kind;
} WA360ImageRange;

#define WA360_MAX_RANGES 256
static WA360ImageRange gRanges[WA360_MAX_RANGES];
static _Atomic int gRangeCount = 0;
static os_unfair_lock gRangesLock = OS_UNFAIR_LOCK_INIT;
static char gBundleDir[PATH_MAX];
static size_t gBundleDirLen = 0;
static __thread int gTruthDepth = 0;

static const char *WA360NormPath(const char *p) {
    return (p && strncmp(p, "/private/var/", 13) == 0) ? p + 8 : p;
}

static void WA360ImageAdded(const struct mach_header *mh, intptr_t slide) {
    Dl_info info = {0};
    if (!dladdr(mh, &info) || !info.dli_fname) return;
    // Never treat our own tweak image as an app caller.
    Dl_info selfInfo = {0};
    if (dladdr((const void *)&WA360ImageAdded, &selfInfo) && selfInfo.dli_fbase == (const void *)mh) return;

    const char *norm = WA360NormPath(info.dli_fname);
    int kind = 0;
    if (gBundleDirLen && strncmp(norm, gBundleDir, gBundleDirLen) == 0 && norm[gBundleDirLen] == '/') {
        kind = WA360CallerApp;
    } else if (strstr(info.dli_fname, "/CFNetwork.framework/CFNetwork")) {
        kind = WA360CallerCFNetwork;
    }
    if (!kind) return;

    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    if (mh64->magic != MH_MAGIC_64) return;
    const uint8_t *lcPtr = (const uint8_t *)(mh64 + 1);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lcPtr;
        if (lc->cmdsize < sizeof(struct load_command)) return;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_TEXT) == 0) {
                os_unfair_lock_lock(&gRangesLock);
                int idx = atomic_load_explicit(&gRangeCount, memory_order_relaxed);
                if (idx < WA360_MAX_RANGES) {
                    gRanges[idx].lo = (uintptr_t)seg->vmaddr + (uintptr_t)slide;
                    gRanges[idx].hi = gRanges[idx].lo + (uintptr_t)seg->vmsize;
                    gRanges[idx].kind = kind;
                    atomic_store_explicit(&gRangeCount, idx + 1, memory_order_release);
                }
                os_unfair_lock_unlock(&gRangesLock);
                return;
            }
        }
        lcPtr += lc->cmdsize;
    }
}

static inline int WA360CallerKind(void *ra) {
#if __has_feature(ptrauth_calls)
    ra = ptrauth_strip(ra, ptrauth_key_return_address);
#endif
    uintptr_t addr = (uintptr_t)ra;
    int count = atomic_load_explicit(&gRangeCount, memory_order_acquire);
    for (int i = 0; i < count; i++) {
        if (addr >= gRanges[i].lo && addr < gRanges[i].hi) return gRanges[i].kind;
    }
    return 0;
}

#define WA360_FROM(mask) (gWA360.spoofActive && gTruthDepth == 0 && (WA360CallerKind(__builtin_return_address(0)) & (mask)))
#define WA360_FROM_APP() WA360_FROM(WA360CallerApp)

#pragma mark - Objective-C Runtime Helpers

static BOOL WA360IsBoolEncoding(char c) {
    return c == 'B' || c == 'c';
}

// Walks method lists without messaging the class (does not trigger +initialize).
static Method WA360FindMethodNoInit(Class cls, SEL sel) {
    for (Class c = cls; c; c = class_getSuperclass(c)) {
        unsigned int n = 0;
        Method *list = class_copyMethodList(c, &n);
        Method found = NULL;
        for (unsigned int i = 0; i < n; i++) {
            if (method_getName(list[i]) == sel) { found = list[i]; break; }
        }
        free(list);
        if (found) return found;
    }
    return NULL;
}

static Method WA360ResolveMethod(Class cls, SEL sel, BOOL classMethod, BOOL allowResolve) {
    if (!cls) return NULL;
    Class target = classMethod ? object_getClass((id)cls) : cls;
    Method m = WA360FindMethodNoInit(target, sel);
    if (m || !allowResolve) return m;
    m = class_getInstanceMethod(target, sel);
    if (m) return m;
    SEL resolver = classMethod ? @selector(resolveClassMethod:) : @selector(resolveInstanceMethod:);
    if (class_respondsToSelector(object_getClass((id)cls), resolver)) {
        @try {
            if (classMethod) [cls resolveClassMethod:sel];
            else [cls resolveInstanceMethod:sel];
        } @catch (NSException *e) { return NULL; }
        m = class_getInstanceMethod(target, sel);
    }
    return m;
}

static BOOL WA360ReplaceRawIMP(Class cls, SEL sel, BOOL classMethod, IMP newIMP, IMP *outOrig) {
    if (!cls || !newIMP) return NO;
    Class target = classMethod ? object_getClass((id)cls) : cls;
    Method m = class_getInstanceMethod(target, sel);
    if (!m) return NO;
    IMP orig = method_getImplementation(m);
    if (outOrig) *outOrig = orig;
    if (!class_addMethod(target, sel, newIMP, method_getTypeEncoding(m))) {
        method_setImplementation(m, newIMP);
    }
    return YES;
}

static BOOL WA360SwapBlock(const char *className, const char *selName, BOOL classMethod, BOOL allowResolve,
                           id (^makeBlock)(IMP orig, SEL sel)) {
    Class cls = objc_getClass(className);
    if (!cls) return NO;
    SEL sel = sel_registerName(selName);
    Method m = WA360ResolveMethod(cls, sel, classMethod, allowResolve);
    if (!m) return NO;
    Class target = classMethod ? object_getClass((id)cls) : cls;
    IMP orig = method_getImplementation(m);
    IMP repl = imp_implementationWithBlock(makeBlock(orig, sel));
    if (!class_addMethod(target, sel, repl, method_getTypeEncoding(m))) {
        method_setImplementation(m, repl);
    }
    return YES;
}

static char WA360ReturnTypeChar(Class cls, SEL sel, BOOL classMethod, BOOL allowResolve) {
    Method m = WA360ResolveMethod(cls, sel, classMethod, allowResolve);
    if (!m) return 0;
    char buf[16] = {0};
    method_getReturnType(m, buf, sizeof(buf));
    return buf[0];
}

static BOOL WA360IsProxyObject(id obj) {
    if (!obj) return YES;
    Class cls = object_getClass(obj);
    if (!cls || class_isMetaClass(cls)) return YES;
    Class proxyCls = [NSProxy class];
    while (cls) {
        if (cls == proxyCls) return YES;
        cls = class_getSuperclass(cls);
    }
    return NO;
}

static NSString *WA360RewriteUA(NSString *ua) {
    if (!gWA360.spoofActive) return ua;
    return WA360RewriteUserAgent(ua, gWA360RealVersion, gWA360RealMajorMinor,
                                 gWA360RealUnderscored, gWA360FakeVersion, gWA360FakeUnderscored);
}

#pragma mark - Layer 1: Caller-Filtered C & ObjC OS Primitives + CFNetwork + gTruth

static int WA360WriteCString(const char *src, void *oldp, size_t *oldlenp) {
    size_t need = strlen(src) + 1;
    if (!oldlenp) return 0;
    if (!oldp) { *oldlenp = need; return 0; }
    if (*oldlenp < need) {
        memcpy(oldp, src, *oldlenp);
        errno = ENOMEM;
        return -1;
    }
    memcpy(oldp, src, need);
    *oldlenp = need;
    return 0;
}

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (name && !newp && gWA360.spoofActive && gTruthDepth == 0) {
        int kind = WA360CallerKind(__builtin_return_address(0));
        if (kind & WA360CallerApp) {
            // Note: kern.osproductversion is intentionally kept truthful for availability probes.
            if (strcmp(name, "kern.osversion") == 0) return WA360WriteCString(gWA360FakeBuildC, oldp, oldlenp);
            if (strcmp(name, "kern.osrelease") == 0) return WA360WriteCString(gWA360FakeDarwinC, oldp, oldlenp);
            if (strcmp(name, "kern.version") == 0) {
                char buf[512] = {0};
                size_t len = sizeof(buf) - 1;
                if (orig_sysctlbyname(name, buf, &len, NULL, 0) == 0) {
                    WA360RewriteKernelVersionBuffer(buf, sizeof(buf), gWA360FakeDarwinC);
                    return WA360WriteCString(buf, oldp, oldlenp);
                }
            }
        } else if ((kind & WA360CallerCFNetwork) && strcmp(name, "kern.osrelease") == 0) {
            return WA360WriteCString(gWA360FakeDarwinC, oldp, oldlenp);
        }
    }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (name && namelen == 2 && name[0] == CTL_KERN && !newp && gWA360.spoofActive && gTruthDepth == 0) {
        int kind = WA360CallerKind(__builtin_return_address(0));
        if (kind & WA360CallerApp) {
            if (name[1] == KERN_OSVERSION) return WA360WriteCString(gWA360FakeBuildC, oldp, oldlenp);
            if (name[1] == KERN_OSRELEASE) return WA360WriteCString(gWA360FakeDarwinC, oldp, oldlenp);
            if (name[1] == KERN_VERSION) {
                char buf[512] = {0};
                size_t len = sizeof(buf) - 1;
                if (orig_sysctl(name, namelen, buf, &len, NULL, 0) == 0) {
                    WA360RewriteKernelVersionBuffer(buf, sizeof(buf), gWA360FakeDarwinC);
                    return WA360WriteCString(buf, oldp, oldlenp);
                }
            }
        } else if ((kind & WA360CallerCFNetwork) && name[1] == KERN_OSRELEASE) {
            return WA360WriteCString(gWA360FakeDarwinC, oldp, oldlenp);
        }
    }
    return orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

static int (*orig_uname)(struct utsname *);
static int hook_uname(struct utsname *u) {
    int r = orig_uname(u);
    if (r == 0 && u && WA360_FROM(WA360CallerApp | WA360CallerCFNetwork)) {
        strlcpy(u->release, gWA360FakeDarwinC, sizeof(u->release));
        WA360RewriteKernelVersionBuffer(u->version, sizeof(u->version), gWA360FakeDarwinC);
    }
    return r;
}

static CFPropertyListRef (*orig_CFPropertyListCreateWithData)(CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *);
static CFPropertyListRef hook_CFPropertyListCreateWithData(CFAllocatorRef alloc, CFDataRef data, CFOptionFlags opts,
                                                           CFPropertyListFormat *fmt, CFErrorRef *err) {
    CFPropertyListRef r = orig_CFPropertyListCreateWithData(alloc, data, opts, fmt, err);
    if (r && WA360_FROM_APP() && WA360IsSystemVersionDict(r)) {
        CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(alloc, 0, (CFDictionaryRef)r);
        if (m) {
            CFDictionarySetValue(m, CFSTR("ProductVersion"), (__bridge CFStringRef)gWA360FakeVersion);
            CFDictionarySetValue(m, CFSTR("ProductBuildVersion"), (__bridge CFStringRef)gWA360FakeBuild);
            CFRelease(r);
            return m;
        }
    }
    return r;
}

static CFTypeRef (*orig_CFBundleGetValueForInfoDictionaryKey)(CFBundleRef, CFStringRef);
static CFTypeRef hook_CFBundleGetValueForInfoDictionaryKey(CFBundleRef bundle, CFStringRef key) {
    if (bundle && key && gWA360FakeCFNetworkCF && WA360_FROM(WA360CallerCFNetwork) && CFEqual(key, kCFBundleVersionKey)) {
        CFStringRef ident = CFBundleGetIdentifier(bundle);
        if (ident && CFEqual(ident, CFSTR("com.apple.CFNetwork"))) {
            return gWA360FakeCFNetworkCF;
        }
    }
    return orig_CFBundleGetValueForInfoDictionaryKey(bundle, key);
}

// Truth guard around Meta availability probes so feature-gating sees real OS.
typedef long (*WA360GenericFn)(long, long, long, long, long, long, long, long);
static WA360GenericFn orig_METAAvailability = NULL;
static long hook_METAAvailability(long a, long b, long c, long d, long e, long f, long g, long h) {
    gTruthDepth++;
    long r = orig_METAAvailability(a, b, c, d, e, f, g, h);
    gTruthDepth--;
    return r;
}
static WA360GenericFn orig_METAOSBuildIsAtLeast = NULL;
static long hook_METAOSBuildIsAtLeast(long a, long b, long c, long d, long e, long f, long g, long h) {
    gTruthDepth++;
    long r = orig_METAOSBuildIsAtLeast(a, b, c, d, e, f, g, h);
    gTruthDepth--;
    return r;
}

// Plain C-function IMPs so __builtin_return_address(0) captures the exact caller (no block trampoline).
static IMP orig_PI_osVersion = NULL;
static NSOperatingSystemVersion hook_PI_osVersion(id self, SEL _cmd) {
    if (WA360_FROM_APP()) return gWA360.targetOS;
    return ((NSOperatingSystemVersion (*)(id, SEL))orig_PI_osVersion)(self, _cmd);
}

static IMP orig_PI_osVersionString = NULL;
static NSString *hook_PI_osVersionString(id self, SEL _cmd) {
    if (WA360_FROM_APP()) return [NSString stringWithFormat:@"Version %@ (Build %@)", gWA360FakeVersion, gWA360FakeBuild];
    return ((NSString *(*)(id, SEL))orig_PI_osVersionString)(self, _cmd);
}

static IMP orig_PI_isAtLeast = NULL;
static BOOL hook_PI_isAtLeast(id self, SEL _cmd, NSOperatingSystemVersion ver) {
    if (WA360_FROM_APP()) return WA360CompareOS(gWA360.targetOS, ver) != NSOrderedAscending;
    return ((BOOL (*)(id, SEL, NSOperatingSystemVersion))orig_PI_isAtLeast)(self, _cmd, ver);
}

static IMP orig_UIDevice_systemVersion = NULL;
static NSString *hook_UIDevice_systemVersion(id self, SEL _cmd) {
    if (WA360_FROM_APP()) return gWA360FakeVersion;
    return ((NSString *(*)(id, SEL))orig_UIDevice_systemVersion)(self, _cmd);
}

#pragma mark - Layer 2: Complete SystemVersion.plist Interception

static const unsigned char *gPatchedSysVerBytes = NULL;
static size_t gPatchedSysVerLen = 0;
static FILE *(*orig_fopen)(const char *, const char *) = NULL;
static CFReadStreamRef (*orig_CFReadStreamCreateWithFile)(CFAllocatorRef, CFURLRef) = NULL;
static CFURLRef gSysVerURL = NULL;

static int WA360MemRead(void *ctx, char *out, int count) {
    size_t *off = (size_t *)ctx;
    if (count <= 0 || *off >= gPatchedSysVerLen) return 0;
    size_t n = (size_t)count;
    if (n > gPatchedSysVerLen - *off) n = gPatchedSysVerLen - *off;
    memcpy(out, gPatchedSysVerBytes + *off, n);
    *off += n;
    return (int)n;
}

static fpos_t WA360MemSeek(void *ctx, fpos_t delta, int origin) {
    size_t *off = (size_t *)ctx;
    fpos_t base = 0;
    if (origin == SEEK_SET) base = 0;
    else if (origin == SEEK_CUR) base = (fpos_t)*off;
    else if (origin == SEEK_END) base = (fpos_t)gPatchedSysVerLen;
    else { errno = EINVAL; return -1; }
    fpos_t pos = 0;
    if (__builtin_add_overflow(base, delta, &pos) || pos < 0) { errno = EINVAL; return -1; }
    *off = (size_t)pos;
    return pos;
}

static int WA360MemClose(void *ctx) { free(ctx); return 0; }

static FILE *hook_fopen(const char *path, const char *mode) {
    if (gWA360.spoofActive && gTruthDepth == 0 && gPatchedSysVerBytes && path && mode &&
        (strcmp(mode, "r") == 0 || strcmp(mode, "rb") == 0) &&
        (strcmp(path, "/System/Library/CoreServices/SystemVersion.plist") == 0 ||
         strcmp(path, "/System/Library/CoreServices//SystemVersion.plist") == 0)) {
        size_t *cursor = (size_t *)calloc(1, sizeof(size_t));
        if (cursor) {
            FILE *fp = funopen(cursor, WA360MemRead, NULL, WA360MemSeek, WA360MemClose);
            if (fp) return fp;
            free(cursor);
        }
    }
    return orig_fopen(path, mode);
}

static CFReadStreamRef hook_CFReadStreamCreateWithFile(CFAllocatorRef alloc, CFURLRef url) {
    if (gWA360.spoofActive && gTruthDepth == 0 && url && gSysVerURL && gPatchedSysVerBytes && CFEqual(url, gSysVerURL)) {
        CFReadStreamRef stream = CFReadStreamCreateWithBytesNoCopy(alloc, gPatchedSysVerBytes,
                                                                   (CFIndex)gPatchedSysVerLen, kCFAllocatorNull);
        if (stream) return stream;
    }
    return orig_CFReadStreamCreateWithFile(alloc, url);
}

// ARC-safe plain C IMP pools for Foundation class-cluster init* methods.
// Foundation clusters (NSDictionary / __NSPlaceholderDictionary, NSData / _NSPlaceholderData)
// may override initWithContentsOf* on placeholder or mutable subclasses, so we hook every
// class in the cluster hierarchy that directly defines the selector using its own orig slot.
typedef id __attribute__((ns_returns_retained)) (*WA360Init1Fn)(__attribute__((ns_consumed)) id, SEL, id);
typedef id __attribute__((ns_returns_retained)) (*WA360Init2ErrFn)(__attribute__((ns_consumed)) id, SEL, id, NSError * __autoreleasing *);
typedef id __attribute__((ns_returns_retained)) (*WA360Init3DataFn)(__attribute__((ns_consumed)) id, SEL, id, NSDataReadingOptions, NSError * __autoreleasing *);

#define WA360_INIT1_SLOT(PREFIX, IDX, REWRITER) \
    static id __attribute__((ns_returns_retained)) PREFIX##_##IDX(__attribute__((ns_consumed)) id self, SEL _cmd, id a0) { \
        id res = ((WA360Init1Fn)PREFIX##_orig[IDX])(self, _cmd, a0); \
        if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(a0)) { \
            return REWRITER(res, gWA360FakeVersion, gWA360FakeBuild); \
        } \
        return res; \
    }

#define WA360_DEF_INIT1_POOL(PREFIX, REWRITER) \
    static IMP PREFIX##_orig[4]; \
    WA360_INIT1_SLOT(PREFIX, 0, REWRITER) \
    WA360_INIT1_SLOT(PREFIX, 1, REWRITER) \
    WA360_INIT1_SLOT(PREFIX, 2, REWRITER) \
    WA360_INIT1_SLOT(PREFIX, 3, REWRITER) \
    static const IMP PREFIX##_hooks[4] = {(IMP)PREFIX##_0, (IMP)PREFIX##_1, (IMP)PREFIX##_2, (IMP)PREFIX##_3}

#define WA360_INIT2ERR_SLOT(PREFIX, IDX, REWRITER) \
    static id __attribute__((ns_returns_retained)) PREFIX##_##IDX(__attribute__((ns_consumed)) id self, SEL _cmd, id a0, NSError * __autoreleasing *err) { \
        id res = ((WA360Init2ErrFn)PREFIX##_orig[IDX])(self, _cmd, a0, err); \
        if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(a0)) { \
            return REWRITER(res, gWA360FakeVersion, gWA360FakeBuild); \
        } \
        return res; \
    }

#define WA360_DEF_INIT2ERR_POOL(PREFIX, REWRITER) \
    static IMP PREFIX##_orig[4]; \
    WA360_INIT2ERR_SLOT(PREFIX, 0, REWRITER) \
    WA360_INIT2ERR_SLOT(PREFIX, 1, REWRITER) \
    WA360_INIT2ERR_SLOT(PREFIX, 2, REWRITER) \
    WA360_INIT2ERR_SLOT(PREFIX, 3, REWRITER) \
    static const IMP PREFIX##_hooks[4] = {(IMP)PREFIX##_0, (IMP)PREFIX##_1, (IMP)PREFIX##_2, (IMP)PREFIX##_3}

#define WA360_INIT3DATA_SLOT(PREFIX, IDX, REWRITER) \
    static id __attribute__((ns_returns_retained)) PREFIX##_##IDX(__attribute__((ns_consumed)) id self, SEL _cmd, id a0, NSDataReadingOptions opts, NSError * __autoreleasing *err) { \
        id res = ((WA360Init3DataFn)PREFIX##_orig[IDX])(self, _cmd, a0, opts, err); \
        if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(a0)) { \
            return REWRITER(res, gWA360FakeVersion, gWA360FakeBuild); \
        } \
        return res; \
    }

#define WA360_DEF_INIT3DATA_POOL(PREFIX, REWRITER) \
    static IMP PREFIX##_orig[4]; \
    WA360_INIT3DATA_SLOT(PREFIX, 0, REWRITER) \
    WA360_INIT3DATA_SLOT(PREFIX, 1, REWRITER) \
    WA360_INIT3DATA_SLOT(PREFIX, 2, REWRITER) \
    WA360_INIT3DATA_SLOT(PREFIX, 3, REWRITER) \
    static const IMP PREFIX##_hooks[4] = {(IMP)PREFIX##_0, (IMP)PREFIX##_1, (IMP)PREFIX##_2, (IMP)PREFIX##_3}

WA360_DEF_INIT1_POOL(hook_NSDict_initFile, WA360RewriteSystemVersionDict);
WA360_DEF_INIT1_POOL(hook_NSDict_initURL, WA360RewriteSystemVersionDict);
WA360_DEF_INIT2ERR_POOL(hook_NSDict_initURLErr, WA360RewriteSystemVersionDict);
WA360_DEF_INIT1_POOL(hook_NSData_initFile, WA360RewriteSystemVersionData);
WA360_DEF_INIT3DATA_POOL(hook_NSData_initFileOpts, WA360RewriteSystemVersionData);
WA360_DEF_INIT1_POOL(hook_NSData_initURL, WA360RewriteSystemVersionData);
WA360_DEF_INIT3DATA_POOL(hook_NSData_initURLOpts, WA360RewriteSystemVersionData);

static Method WA360FindOwnMethod(Class cls, SEL sel) {
    if (!cls) return NULL;
    unsigned int n = 0;
    Method *list = class_copyMethodList(cls, &n);
    Method found = NULL;
    for (unsigned int i = 0; i < n; i++) {
        if (method_getName(list[i]) == sel) { found = list[i]; break; }
    }
    free(list);
    return found;
}

static BOOL WA360HookClusterInit(Class rootCls, Class mutCls, SEL sel, IMP origPool[4], const IMP hookPool[4]) {
    Class seeds[4] = {rootCls, mutCls, Nil, Nil};
    id a0 = [rootCls alloc];
    seeds[2] = object_getClass(a0);
    (void)[a0 init];
    id a1 = [mutCls alloc];
    seeds[3] = object_getClass(a1);
    (void)[a1 init];

    Class visited[16];
    int visitedCount = 0;
    int slot = 0;
    Class nsObj = [NSObject class];

    for (int s = 0; s < 4 && slot < 4; s++) {
        for (Class c = seeds[s]; c && c != nsObj && slot < 4; c = class_getSuperclass(c)) {
            BOOL seen = NO;
            for (int v = 0; v < visitedCount; v++) {
                if (visited[v] == c) { seen = YES; break; }
            }
            if (seen) continue;
            if (visitedCount < 16) visited[visitedCount++] = c;
            Method own = WA360FindOwnMethod(c, sel);
            if (!own) continue;
            origPool[slot] = method_setImplementation(own, hookPool[slot]);
            slot++;
        }
    }
    return slot > 0;
}

static void WA360InstallSystemVersionHooks(void) {
    // Prepare immutable in-memory SystemVersion.plist copy before installing file/stream hooks.
    NSData *raw = [NSData dataWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    NSData *patched = WA360RewriteSystemVersionData(raw, gWA360FakeVersion, gWA360FakeBuild);
    if (patched.length && patched != raw) {
        unsigned char *buf = (unsigned char *)malloc(patched.length);
        if (buf) {
            memcpy(buf, patched.bytes, patched.length);
            gPatchedSysVerBytes = buf;
            gPatchedSysVerLen = patched.length;
        }
    }

    // NSDictionary factory methods (+0 ARC) + cluster-wide init* methods (+1 ns_consumed/ns_returns_retained)
    BOOL (^hookDictClass1)(const char *) = ^BOOL(const char *selName) {
        return WA360SwapBlock("NSDictionary", selName, YES, NO, ^id(IMP orig, SEL sel) {
            return ^id(id self, id pathOrURL) {
                id res = ((id (*)(id, SEL, id))orig)(self, sel, pathOrURL);
                if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(pathOrURL)) {
                    return WA360RewriteSystemVersionDict(res, gWA360FakeVersion, gWA360FakeBuild);
                }
                return res;
            };
        });
    };
    BOOL (^hookDictClass2)(const char *) = ^BOOL(const char *selName) {
        return WA360SwapBlock("NSDictionary", selName, YES, NO, ^id(IMP orig, SEL sel) {
            return ^id(id self, id url, NSError * __autoreleasing *err) {
                id res = ((id (*)(id, SEL, id, NSError * __autoreleasing *))orig)(self, sel, url, err);
                if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(url)) {
                    return WA360RewriteSystemVersionDict(res, gWA360FakeVersion, gWA360FakeBuild);
                }
                return res;
            };
        });
    };

    BOOL ok = NO;
    ok |= hookDictClass1("dictionaryWithContentsOfFile:");
    ok |= hookDictClass1("dictionaryWithContentsOfURL:");
    ok |= hookDictClass2("dictionaryWithContentsOfURL:error:");
    ok |= WA360HookClusterInit([NSDictionary class], [NSMutableDictionary class], @selector(initWithContentsOfFile:),
                               hook_NSDict_initFile_orig, hook_NSDict_initFile_hooks);
    ok |= WA360HookClusterInit([NSDictionary class], [NSMutableDictionary class], @selector(initWithContentsOfURL:),
                               hook_NSDict_initURL_orig, hook_NSDict_initURL_hooks);
    ok |= WA360HookClusterInit([NSDictionary class], [NSMutableDictionary class], @selector(initWithContentsOfURL:error:),
                               hook_NSDict_initURLErr_orig, hook_NSDict_initURLErr_hooks);

    // NSData factory methods (+0 ARC) + cluster-wide init* methods (+1 ns_consumed/ns_returns_retained)
    BOOL (^hookDataClass1)(const char *) = ^BOOL(const char *selName) {
        return WA360SwapBlock("NSData", selName, YES, NO, ^id(IMP orig, SEL sel) {
            return ^id(id self, id pathOrURL) {
                id res = ((id (*)(id, SEL, id))orig)(self, sel, pathOrURL);
                if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(pathOrURL)) {
                    return WA360RewriteSystemVersionData(res, gWA360FakeVersion, gWA360FakeBuild);
                }
                return res;
            };
        });
    };
    BOOL (^hookDataClass3)(const char *) = ^BOOL(const char *selName) {
        return WA360SwapBlock("NSData", selName, YES, NO, ^id(IMP orig, SEL sel) {
            return ^id(id self, id pathOrURL, NSDataReadingOptions opts, NSError * __autoreleasing *err) {
                id res = ((id (*)(id, SEL, id, NSDataReadingOptions, NSError * __autoreleasing *))orig)(self, sel, pathOrURL, opts, err);
                if (gWA360.spoofActive && gTruthDepth == 0 && res && WA360IsSystemVersionPath(pathOrURL)) {
                    return WA360RewriteSystemVersionData(res, gWA360FakeVersion, gWA360FakeBuild);
                }
                return res;
            };
        });
    };
    ok |= hookDataClass1("dataWithContentsOfFile:");
    ok |= hookDataClass3("dataWithContentsOfFile:options:error:");
    ok |= hookDataClass1("dataWithContentsOfURL:");
    ok |= hookDataClass3("dataWithContentsOfURL:options:error:");
    ok |= WA360HookClusterInit([NSData class], [NSMutableData class], @selector(initWithContentsOfFile:),
                               hook_NSData_initFile_orig, hook_NSData_initFile_hooks);
    ok |= WA360HookClusterInit([NSData class], [NSMutableData class], @selector(initWithContentsOfFile:options:error:),
                               hook_NSData_initFileOpts_orig, hook_NSData_initFileOpts_hooks);
    ok |= WA360HookClusterInit([NSData class], [NSMutableData class], @selector(initWithContentsOfURL:),
                               hook_NSData_initURL_orig, hook_NSData_initURL_hooks);
    ok |= WA360HookClusterInit([NSData class], [NSMutableData class], @selector(initWithContentsOfURL:options:error:),
                               hook_NSData_initURLOpts_orig, hook_NSData_initURLOpts_hooks);
    WA360RecordHook(@"OSPrimitives", @"SystemVersion.plist (ObjC)", ok);

    if (gPatchedSysVerBytes) {
        orig_fopen = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
        if (!orig_fopen) orig_fopen = (FILE *(*)(const char *, const char *))dlsym(RTLD_DEFAULT, "fopen");
        orig_CFReadStreamCreateWithFile = (CFReadStreamRef (*)(CFAllocatorRef, CFURLRef))dlsym(RTLD_NEXT, "CFReadStreamCreateWithFile");
        if (!orig_CFReadStreamCreateWithFile) orig_CFReadStreamCreateWithFile = (CFReadStreamRef (*)(CFAllocatorRef, CFURLRef))dlsym(RTLD_DEFAULT, "CFReadStreamCreateWithFile");
        gSysVerURL = CFURLCreateWithFileSystemPath(NULL, CFSTR("/System/Library/CoreServices/SystemVersion.plist"),
                                                   kCFURLPOSIXPathStyle, false);
        WA360Rebinding rebinds[3];
        size_t n = 0;
        if (orig_fopen && orig_fopen != hook_fopen) {
            rebinds[n++] = (WA360Rebinding){"fopen", (void *)hook_fopen, NULL, NULL};
            rebinds[n++] = (WA360Rebinding){"fopen$DARWIN_EXTSN", (void *)hook_fopen, NULL, NULL};
        }
        if (orig_CFReadStreamCreateWithFile && orig_CFReadStreamCreateWithFile != hook_CFReadStreamCreateWithFile && gSysVerURL) {
            rebinds[n++] = (WA360Rebinding){"CFReadStreamCreateWithFile", (void *)hook_CFReadStreamCreateWithFile, NULL, NULL};
        }
        int slots = n ? WA360RebindSymbols(rebinds, n, gBundleDir) : 0;
        WA360RecordHook(@"OSPrimitives", @"SystemVersion.plist (C/CFStream)", slots > 0);
    }
}

#pragma mark - Layer 3: WKWebView In-App Browser User-Agent

static NSString *WA360DefaultWebUserAgent(id configuration) {
    NSString *app = nil;
    @try { app = [configuration valueForKey:@"applicationNameForUserAgent"]; } @catch (id ex) {}
    if (![app isKindOfClass:[NSString class]] || !app.length) app = @"Mobile/15E148";
    BOOL pad = UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPad;
    return [NSString stringWithFormat:@"Mozilla/5.0 (%@ %@ like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) %@",
                                      pad ? @"iPad; CPU OS" : @"iPhone; CPU iPhone OS", gWA360FakeUnderscored, app];
}

static void WA360ApplyWebUserAgent(id webView, id configuration) {
    if (!webView || !gWA360.spoofActive) return;
    @try {
        NSString *current = [webView valueForKey:@"customUserAgent"];
        if (![current isKindOfClass:[NSString class]] || !current.length) {
            [webView setValue:WA360DefaultWebUserAgent(configuration) forKey:@"customUserAgent"];
        }
    } @catch (id ex) {}
}

static IMP orig_WKWebView_initFrameConfig = NULL;
static id __attribute__((ns_returns_retained)) hook_WKWebView_initFrameConfig(
    __attribute__((ns_consumed)) id self, SEL _cmd, CGRect frame, id configuration) {
    typedef id __attribute__((ns_returns_retained)) (*Fn)(__attribute__((ns_consumed)) id, SEL, CGRect, id);
    id view = ((Fn)orig_WKWebView_initFrameConfig)(self, _cmd, frame, configuration);
    WA360ApplyWebUserAgent(view, configuration);
    return view;
}

static IMP orig_WKWebView_initCoder = NULL;
static id __attribute__((ns_returns_retained)) hook_WKWebView_initCoder(
    __attribute__((ns_consumed)) id self, SEL _cmd, id coder) {
    id view = ((WA360Init1Fn)orig_WKWebView_initCoder)(self, _cmd, coder);
    id configuration = nil;
    @try { configuration = [view valueForKey:@"configuration"]; } @catch (id ex) {}
    WA360ApplyWebUserAgent(view, configuration);
    return view;
}

static void WA360InstallWebViewHooks(void) {
    static BOOL done[3];
    Class wkCls = objc_getClass("WKWebView");
    if (!wkCls) return;
    if (!done[0]) {
        done[0] = WA360ReplaceRawIMP(wkCls, sel_registerName("initWithFrame:configuration:"), NO,
                                     (IMP)hook_WKWebView_initFrameConfig, &orig_WKWebView_initFrameConfig);
    }
    if (!done[1]) {
        done[1] = WA360ReplaceRawIMP(wkCls, sel_registerName("initWithCoder:"), NO,
                                     (IMP)hook_WKWebView_initCoder, &orig_WKWebView_initCoder);
    }
    if (!done[2]) {
        done[2] = WA360SwapBlock("WKWebView", "setCustomUserAgent:", NO, NO, ^id(IMP orig, SEL sel) {
            return ^(id self, NSString *ua) {
                NSString *fixed = ua;
                if (gWA360.spoofActive) {
                    if ([ua isKindOfClass:[NSString class]] && ua.length) {
                        fixed = WA360RewriteUA(ua);
                    } else {
                        id configuration = nil;
                        @try { configuration = [self valueForKey:@"configuration"]; } @catch (id ex) {}
                        fixed = WA360DefaultWebUserAgent(configuration);
                    }
                }
                ((void (*)(id, SEL, id))orig)(self, sel, fixed);
            };
        });
    }
    WA360RecordHook(@"OSPrimitives", @"WKWebView User-Agent", done[0] || done[1] || done[2]);
}

#pragma mark - Layer 4: SharedModules, Protobuf, Tigon/FOA/GraphQL, & Telemetry

static NSString *(*orig_WASystemVersion)(void) = NULL;
static NSString *hook_WASystemVersion(void) {
    if (gWA360.spoofActive && gWA360FakeVersion.length) return gWA360FakeVersion;
    return orig_WASystemVersion ? orig_WASystemVersion() : gWA360RealVersion;
}

static NSString *(*orig_WASystemVersionFromOSVersion)(NSOperatingSystemVersion) = NULL;
static NSString *hook_WASystemVersionFromOSVersion(NSOperatingSystemVersion ver) {
    if (gWA360.spoofActive && gWA360FakeVersion.length &&
        ver.majorVersion == gWA360.realOS.majorVersion &&
        ver.minorVersion == gWA360.realOS.minorVersion &&
        ver.patchVersion == gWA360.realOS.patchVersion) {
        return gWA360FakeVersion;
    }
    if (orig_WASystemVersionFromOSVersion) return orig_WASystemVersionFromOSVersion(ver);
    return ver.patchVersion
        ? [NSString stringWithFormat:@"%ld.%ld.%ld", (long)ver.majorVersion, (long)ver.minorVersion, (long)ver.patchVersion]
        : [NSString stringWithFormat:@"%ld.%ld", (long)ver.majorVersion, (long)ver.minorVersion];
}

static NSString *(*orig_WABuildHTTPUserAgentString)(void) = NULL;
static NSString *hook_WABuildHTTPUserAgentString(void) {
    NSString *ua = orig_WABuildHTTPUserAgentString ? orig_WABuildHTTPUserAgentString() : nil;
    return (gWA360.spoofActive && ua) ? WA360RewriteUA(ua) : ua;
}

static NSString *(*orig_METAOSGetVersionString)(void) = NULL;
static NSString *hook_METAOSGetVersionString(void) {
    if (gWA360.spoofActive && gWA360FakeVersion.length) return gWA360FakeVersion;
    return orig_METAOSGetVersionString ? orig_METAOSGetVersionString() : gWA360RealVersion;
}

static BOOL WA360HookUAMethod0(const char *className, const char *selName, BOOL classMethod) {
    Class cls = objc_getClass(className);
    if (!cls) return NO;
    SEL sel = sel_registerName(selName);
    Method m = WA360ResolveMethod(cls, sel, classMethod, YES);
    if (!m || method_getNumberOfArguments(m) != 2 || WA360ReturnTypeChar(cls, sel, classMethod, YES) != '@') return NO;
    return WA360SwapBlock(className, selName, classMethod, YES, ^id(IMP orig, SEL s) {
        return ^id(id self) {
            id res = ((id (*)(id, SEL))orig)(self, s);
            return [res isKindOfClass:[NSString class]] ? WA360RewriteUA((NSString *)res) : res;
        };
    });
}

static BOOL WA360HookUAMethod1(const char *className, const char *selName, BOOL classMethod) {
    Class cls = objc_getClass(className);
    if (!cls) return NO;
    SEL sel = sel_registerName(selName);
    Method m = WA360ResolveMethod(cls, sel, classMethod, YES);
    if (!m || method_getNumberOfArguments(m) != 3 || WA360ReturnTypeChar(cls, sel, classMethod, YES) != '@') return NO;
    char argType[16] = {0};
    method_getArgumentType(m, 2, argType, sizeof(argType));
    if (argType[0] != '@') return NO;
    return WA360SwapBlock(className, selName, classMethod, YES, ^id(IMP orig, SEL s) {
        return ^id(id self, id arg) {
            id res = ((id (*)(id, SEL, id))orig)(self, s, arg);
            return [res isKindOfClass:[NSString class]] ? WA360RewriteUA((NSString *)res) : res;
        };
    });
}

static void WA360InstallNetworkPayloadHooks(BOOL allowResolve) {
    static BOOL sharedDone = NO;
    if (!sharedDone) {
        sharedDone = YES;
        const char *sm = "/SharedModules.framework/SharedModules";
        void *pSysVer = dlsym(RTLD_DEFAULT, "WASystemVersion");
        void *pFromVer = dlsym(RTLD_DEFAULT, "WASystemVersionFromOSVersion");
        void *pHttpUA = dlsym(RTLD_DEFAULT, "WABuildHTTPUserAgentString");
        void *pMetaVer = dlsym(RTLD_DEFAULT, "METAOSGetVersionString");

        if (pSysVer) orig_WASystemVersion = (NSString *(*)(void))pSysVer;
        if (pFromVer) orig_WASystemVersionFromOSVersion = (NSString *(*)(NSOperatingSystemVersion))pFromVer;
        if (pHttpUA) orig_WABuildHTTPUserAgentString = (NSString *(*)(void))pHttpUA;
        if (pMetaVer) orig_METAOSGetVersionString = (NSString *(*)(void))pMetaVer;

        // Rebind imports across app + frameworks first (safe even for veneers).
        WA360Rebinding rebinds[] = {
            {"WASystemVersion", (void *)hook_WASystemVersion, NULL, NULL},
            {"WASystemVersionFromOSVersion", (void *)hook_WASystemVersionFromOSVersion, NULL, NULL},
            {"WABuildHTTPUserAgentString", (void *)hook_WABuildHTTPUserAgentString, NULL, NULL},
            {"METAOSGetVersionString", (void *)hook_METAOSGetVersionString, NULL, NULL},
        };
        int rCount = WA360RebindSymbols(rebinds, 4, gBundleDir);

        // Also inline-hook the SharedModules exports themselves (for intra-SharedModules calls).
        BOOL h1 = WA360HookExportedSymbol("WASystemVersion", (void *)hook_WASystemVersion, (void **)&orig_WASystemVersion, sm, false);
        BOOL h2 = WA360HookExportedSymbol("WASystemVersionFromOSVersion", (void *)hook_WASystemVersionFromOSVersion, (void **)&orig_WASystemVersionFromOSVersion, sm, false);
        BOOL h3 = WA360HookExportedSymbol("WABuildHTTPUserAgentString", (void *)hook_WABuildHTTPUserAgentString, (void **)&orig_WABuildHTTPUserAgentString, sm, false);
        BOOL h4 = WA360HookExportedSymbol("METAOSGetVersionString", (void *)hook_METAOSGetVersionString, (void **)&orig_METAOSGetVersionString, sm, false);
        WA360RecordHook(@"NetworkPayloads", @"SharedModules Version/UA", (rCount > 0) || h1 || h2 || h3 || h4);
    }

    // XMPP ClientPayload.UserAgent protobuf (both getter and setter, resolving GPB dynamic properties).
    static BOOL pbDone[4];
    if (!pbDone[0]) {
        pbDone[0] = WA360SwapBlock("WAPBClientPayload_UserAgent", "setOsVersion:", NO, allowResolve, ^id(IMP orig, SEL sel) {
            return ^(id self, id val) {
                ((void (*)(id, SEL, id))orig)(self, sel, gWA360.spoofActive ? gWA360FakeVersion : val);
            };
        });
    }
    if (!pbDone[1]) {
        pbDone[1] = WA360SwapBlock("WAPBClientPayload_UserAgent", "osVersion", NO, allowResolve, ^id(IMP orig, SEL sel) {
            return ^id(id self) {
                id val = ((id (*)(id, SEL))orig)(self, sel);
                return (gWA360.spoofActive && [val isKindOfClass:[NSString class]] && [val length]) ? gWA360FakeVersion : val;
            };
        });
    }
    if (!pbDone[2]) {
        pbDone[2] = WA360SwapBlock("WAPBClientPayload_UserAgent", "setOsBuildNumber:", NO, allowResolve, ^id(IMP orig, SEL sel) {
            return ^(id self, id val) {
                ((void (*)(id, SEL, id))orig)(self, sel, gWA360.spoofActive ? gWA360FakeBuild : val);
            };
        });
    }
    if (!pbDone[3]) {
        pbDone[3] = WA360SwapBlock("WAPBClientPayload_UserAgent", "osBuildNumber", NO, allowResolve, ^id(IMP orig, SEL sel) {
            return ^id(id self) {
                id val = ((id (*)(id, SEL))orig)(self, sel);
                return (gWA360.spoofActive && [val isKindOfClass:[NSString class]] && [val length]) ? gWA360FakeBuild : val;
            };
        });
    }
    WA360RecordHook(@"NetworkPayloads", @"XMPP ClientPayload.UserAgent", pbDone[0] || pbDone[2]);

    // Daily telemetry os_build_number
    static BOOL wamBuildDone[2];
    if (!wamBuildDone[0]) {
        wamBuildDone[0] = WA360SwapBlock("WamEventDaily", "setOs_build_number:", NO, allowResolve, ^id(IMP orig, SEL sel) {
            return ^(id self, id val) {
                ((void (*)(id, SEL, id))orig)(self, sel, gWA360.spoofActive ? gWA360FakeBuild : val);
            };
        });
    }
    if (!wamBuildDone[1]) {
        wamBuildDone[1] = WA360SwapBlock("WamEventDaily", "os_build_number", NO, allowResolve, ^id(IMP orig, SEL sel) {
            return ^id(id self) {
                id val = ((id (*)(id, SEL))orig)(self, sel);
                return gWA360.spoofActive ? gWA360FakeBuild : val;
            };
        });
    }
    WA360RecordHook(@"NetworkPayloads", @"WamEventDaily os_build_number", wamBuildDone[0] || wamBuildDone[1]);

    // Tigon / FOA / GraphQL User-Agents
    static BOOL uaClassesDone = NO;
    if (!uaClassesDone) {
        BOOL anyUA = NO;
        anyUA |= WA360HookUAMethod0("WAFOASessionStatelessAdapterImpl", "httpLoggedOutUserAgent", NO);
        anyUA |= WA360HookUAMethod1("WAFOASessionStatelessAdapterImpl", "httpUserAgentForABProperties:", NO);

        const char *gqlHelpers[] = {
            "facebookStyleUserAgent:",
            "facebookStyleUserAgentWithUnprocessedLanguage:",
            "waffleStyleUserAgent:",
            "inAppSupportStyleUserAgent:",
            "pitaStyleUserAgent:",
        };
        for (size_t i = 0; i < sizeof(gqlHelpers) / sizeof(gqlHelpers[0]); i++) {
            anyUA |= WA360HookUAMethod1("WAGraphQLHelpers", gqlHelpers[i], YES);
        }

        const char *gqlUA[] = {
            "facebookStyleUserAgentWithAbProperties:",
            "facebookStyleUserAgentWithUnprocessedLanguageWithAbProperties:",
            "waffleStyleUserAgentWithAbProperties:",
            "inAppSupportStyleUserAgentWithAbProperties:",
            "pitaStyleUserAgentWithAbProperties:",
            "wamoSubStyleUserAgentWithAbProperties:",
        };
        for (size_t i = 0; i < sizeof(gqlUA) / sizeof(gqlUA[0]); i++) {
            anyUA |= WA360HookUAMethod1("WAGraphQLHTTPUserAgent", gqlUA[i], YES);
        }
        if (anyUA) uaClassesDone = YES;
        WA360RecordHook(@"NetworkPayloads", @"Tigon/FOA/GraphQL UAs", anyUA);
    }

    // Termination reporter OS version metrics
    static BOOL termDone = NO;
    if (!termDone) {
        BOOL ok = NO;
        ok |= WA360SwapBlock("METATerminationReporterTerminationReportMetricData", "osVersion", NO, YES, ^id(IMP orig, SEL sel) {
            return ^id(id self) {
                id v = ((id (*)(id, SEL))orig)(self, sel);
                return (gWA360.spoofActive && gWA360FakeVersion.length) ? gWA360FakeVersion : v;
            };
        });
        ok |= WA360SwapBlock("METATerminationReporterTerminationReportMetricData", "nextOSVersion", NO, YES, ^id(IMP orig, SEL sel) {
            return ^id(id self) {
                id v = ((id (*)(id, SEL))orig)(self, sel);
                return (gWA360.spoofActive && v != nil && gWA360FakeVersion.length) ? gWA360FakeVersion : v;
            };
        });
        ok |= WA360SwapBlock("METATerminationReporterTerminationReportMetricData", "setNextOSVersion:", NO, YES, ^id(IMP orig, SEL sel) {
            return ^(id self, id nextVer) {
                id rep = (gWA360.spoofActive && nextVer != nil && gWA360FakeVersion.length) ? gWA360FakeVersion : nextVer;
                ((void (*)(id, SEL, id))orig)(self, sel, rep);
            };
        });
        if (ok) termDone = YES;
        WA360RecordHook(@"NetworkPayloads", @"TerminationReporter OS", ok);
    }

    // Surgical HTTP User-Agent header catch-all (future-proof against new Swift HTTP UA builders)
    static BOOL httpCatchAllDone = NO;
    if (!httpCatchAllDone) {
        httpCatchAllDone = YES;
        NSDictionary *(^rewriteHeaders)(NSDictionary *) = ^NSDictionary *(NSDictionary *hdrs) {
            if (!gWA360.spoofActive || ![hdrs isKindOfClass:[NSDictionary class]] || !hdrs.count) return hdrs;
            NSMutableDictionary *mut = nil;
            for (id key in hdrs) {
                if ([key isKindOfClass:[NSString class]] && [(NSString *)key caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame) {
                    id val = hdrs[key];
                    if ([val isKindOfClass:[NSString class]]) {
                        NSString *rewritten = WA360RewriteUA((NSString *)val);
                        if (rewritten != val && ![rewritten isEqualToString:(NSString *)val]) {
                            if (!mut) mut = [hdrs mutableCopy];
                            mut[key] = rewritten;
                        }
                    }
                }
            }
            return mut ?: hdrs;
        };

        BOOL hReq = NO;
        hReq |= WA360SwapBlock("NSMutableURLRequest", "setValue:forHTTPHeaderField:", NO, NO, ^id(IMP orig, SEL sel) {
            return ^(id self, NSString *value, NSString *field) {
                NSString *v = value;
                if (gWA360.spoofActive && [field isKindOfClass:[NSString class]] &&
                    [field caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame &&
                    [value isKindOfClass:[NSString class]]) {
                    v = WA360RewriteUA(value);
                }
                ((void (*)(id, SEL, id, id))orig)(self, sel, v, field);
            };
        });
        hReq |= WA360SwapBlock("NSMutableURLRequest", "addValue:forHTTPHeaderField:", NO, NO, ^id(IMP orig, SEL sel) {
            return ^(id self, NSString *value, NSString *field) {
                NSString *v = value;
                if (gWA360.spoofActive && [field isKindOfClass:[NSString class]] &&
                    [field caseInsensitiveCompare:@"User-Agent"] == NSOrderedSame &&
                    [value isKindOfClass:[NSString class]]) {
                    v = WA360RewriteUA(value);
                }
                ((void (*)(id, SEL, id, id))orig)(self, sel, v, field);
            };
        });
        hReq |= WA360SwapBlock("NSMutableURLRequest", "setAllHTTPHeaderFields:", NO, NO, ^id(IMP orig, SEL sel) {
            return ^(id self, NSDictionary *hdrs) {
                ((void (*)(id, SEL, id))orig)(self, sel, rewriteHeaders(hdrs));
            };
        });
        hReq |= WA360SwapBlock("NSURLSessionConfiguration", "setHTTPAdditionalHeaders:", NO, NO, ^id(IMP orig, SEL sel) {
            return ^(id self, NSDictionary *hdrs) {
                ((void (*)(id, SEL, id))orig)(self, sel, rewriteHeaders(hdrs));
            };
        });
        hReq |= WA360SwapBlock("__NSCFURLSessionConfiguration", "setHTTPAdditionalHeaders:", NO, NO, ^id(IMP orig, SEL sel) {
            return ^(id self, NSDictionary *hdrs) {
                ((void (*)(id, SEL, id))orig)(self, sel, rewriteHeaders(hdrs));
            };
        });
        WA360RecordHook(@"NetworkPayloads", @"HTTP User-Agent Catch-All", hReq);
    }
}

#pragma mark - Layer 5 & 6: App Attest Suppression + Registration /v2/code + Jailbreak Checks

static void WA360InvokeZeroArgVoid(id obj, SEL sel) {
    if (!obj || !sel || ![obj respondsToSelector:sel]) return;
    ((void (*)(id, SEL))objc_msgSend)(obj, sel);
}

static BOOL WA360HookZeroArgBoolNO(const char *className, const char *selName, BOOL onlyWhenSpoofing) {
    Class cls = objc_getClass(className);
    if (!cls) return NO;
    SEL sel = sel_registerName(selName);
    Method m = WA360ResolveMethod(cls, sel, NO, YES);
    if (!m || method_getNumberOfArguments(m) != 2) return NO;
    if (!WA360IsBoolEncoding(WA360ReturnTypeChar(cls, sel, NO, YES))) return NO;
    return WA360SwapBlock(className, selName, NO, YES, ^id(IMP orig, SEL s) {
        return ^BOOL(id self) {
            if (!onlyWhenSpoofing || gWA360.spoofActive) return NO;
            return ((BOOL (*)(id, SEL))orig)(self, s);
        };
    });
}

static IMP orig_SafeModeLogDeps_init = NULL;
static id __attribute__((ns_returns_retained)) hook_SafeModeLogDeps_init(
    __attribute__((ns_consumed)) id receiver, SEL _cmd, id prefs, id curPrefs, id nc, id url,
    BOOL primary, BOOL multi, BOOL jb) {
    typedef id __attribute__((ns_returns_retained)) (*Fn)(
        __attribute__((ns_consumed)) id, SEL, id, id, id, id, BOOL, BOOL, BOOL);
    return orig_SafeModeLogDeps_init ? ((Fn)orig_SafeModeLogDeps_init)(receiver, _cmd, prefs, curPrefs, nc, url, primary, multi, NO) : nil;
}

static long hook_ReturnZero(long a, long b, long c, long d, long e, long f, long g, long h) { return 0; }
static WA360GenericFn orig_METADeviceAppearsJailbroken = NULL;
static WA360GenericFn orig_WAJailbreakFastCheck = NULL;

static void WA360InstallAttestAndJailbreakHooks(void) {
    // 1. Apple App Attest suppression (SEP-signed X.509 certificate embeds real kernel OS version)
    BOOL attestOK = NO;
    attestOK |= WA360HookZeroArgBoolNO("DCAppAttestService", "isSupported", YES);
    attestOK |= WA360HookZeroArgBoolNO("WAABProperties", "ios_attestation_enabled", YES);
    attestOK |= WA360HookZeroArgBoolNO("WAABProperties", "ban_appeals_app_attest_collection", YES);
    attestOK |= WA360HookZeroArgBoolNO("WAABProperties", "ban_appeals_app_attest_collection_online", YES);

    Class abCls = objc_getClass("WAABProperties");
    if (abCls) {
        SEL rolloutSel = sel_registerName("ios_key_attestation_at_reg_rollout");
        Method rm = WA360ResolveMethod(abCls, rolloutSel, NO, YES);
        if (rm && method_getNumberOfArguments(rm) == 2) {
            char ret = WA360ReturnTypeChar(abCls, rolloutSel, NO, YES);
            if (ret == 'q' || ret == 'Q' || ret == 'l' || ret == 'L') {
                attestOK |= WA360SwapBlock("WAABProperties", "ios_key_attestation_at_reg_rollout", NO, YES, ^id(IMP orig, SEL s) {
                    return ^long long(id self) {
                        return gWA360.spoofActive ? 0LL : ((long long (*)(id, SEL))orig)(self, s);
                    };
                });
            } else if (ret == 'i' || ret == 'I' || ret == 's' || ret == 'S' || WA360IsBoolEncoding(ret)) {
                attestOK |= WA360SwapBlock("WAABProperties", "ios_key_attestation_at_reg_rollout", NO, YES, ^id(IMP orig, SEL s) {
                    return ^int(id self) {
                        return gWA360.spoofActive ? 0 : ((int (*)(id, SEL))orig)(self, s);
                    };
                });
            }
        }
    }

    const char *regAttestNames[] = {
        "_TtC13WAAttestation34RegistrationAttestationManagerImpl",
        "WARegistrationAttestationManager",
    };
    SEL clearCacheSel = sel_registerName("clearCache");
    for (size_t i = 0; i < 2; i++) {
        const char *cn = regAttestNames[i];
        if (!objc_getClass(cn)) continue;
        attestOK |= WA360SwapBlock(cn, "prepare", NO, YES, ^id(IMP orig, SEL s) {
            return ^(id self) {
                if (gWA360.spoofActive) WA360InvokeZeroArgVoid(self, clearCacheSel);
                ((void (*)(id, SEL))orig)(self, s);
            };
        });
        attestOK |= WA360SwapBlock(cn, "prepareWithCompletion:", NO, YES, ^id(IMP orig, SEL s) {
            return ^(id self, id completion) {
                if (gWA360.spoofActive) WA360InvokeZeroArgVoid(self, clearCacheSel);
                ((void (*)(id, SEL, id))orig)(self, s, completion);
            };
        });
        attestOK |= WA360SwapBlock(cn, "attestationPayloadForRegistrationFor:", NO, YES, ^id(IMP orig, SEL s) {
            return ^id(id self, id endpoint) {
                if (gWA360.spoofActive) { WA360InvokeZeroArgVoid(self, clearCacheSel); return nil; }
                return ((id (*)(id, SEL, id))orig)(self, s, endpoint);
            };
        });
        attestOK |= WA360SwapBlock(cn, "assertionFor:path:", NO, YES, ^id(IMP orig, SEL s) {
            return ^id(id self, id a0, id a1) {
                if (gWA360.spoofActive) { WA360InvokeZeroArgVoid(self, clearCacheSel); return nil; }
                return ((id (*)(id, SEL, id, id))orig)(self, s, a0, a1);
            };
        });
    }

    SEL clearSel = sel_registerName("clear");
    attestOK |= WA360SwapBlock("WAAttestationManager", "observeConnectionStateChanges", NO, YES, ^id(IMP orig, SEL s) {
        return ^(id self) {
            if (gWA360.spoofActive) WA360InvokeZeroArgVoid(self, clearSel);
            ((void (*)(id, SEL))orig)(self, s);
        };
    });
    WA360RecordHook(@"AttestAndJB", @"App Attest Suppression", attestOK);

    // 2. Registration /v2/code jailbroken=NO
    BOOL regOK = NO;
    const char *regBuilders[] = {
        "_TtC14WARegistration24WARegistrationURLBuilder",
        "WARegistrationURLBuilder",
    };
    const char *prefix = "verificationCodeRequestURLWithBaseURL:method:jailbroken:";
    size_t prefixLen = strlen(prefix);
    for (size_t cIdx = 0; cIdx < 2; cIdx++) {
        Class cls = objc_getClass(regBuilders[cIdx]);
        if (!cls) continue;
        unsigned int mCount = 0;
        Method *methods = class_copyMethodList(cls, &mCount);
        for (unsigned int mi = 0; mi < mCount; mi++) {
            Method cm = methods[mi];
            SEL codeSel = method_getName(cm);
            const char *selName = codeSel ? sel_getName(codeSel) : NULL;
            if (!selName || strncmp(selName, prefix, prefixLen) != 0) continue;
            unsigned int nArgs = method_getNumberOfArguments(cm);
            if (nArgs < 10 || nArgs > 16) continue;
            char ret[16] = {0}, a4[16] = {0};
            method_getReturnType(cm, ret, sizeof(ret));
            method_getArgumentType(cm, 4, a4, sizeof(a4));
            BOOL valid = (ret[0] == '@' && WA360IsBoolEncoding(a4[0]));
            for (unsigned int k = 2; valid && k < nArgs; k++) {
                if (k == 4) continue;
                char at[16] = {0};
                method_getArgumentType(cm, k, at, sizeof(at));
                if (at[0] != '@') valid = NO;
            }
            if (!valid) continue;
            IMP orig = method_getImplementation(cm);
            IMP repl = NULL;
            if (nArgs == 10) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4);
                });
            } else if (nArgs == 11) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4, id x5) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4, x5);
                });
            } else if (nArgs == 12) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4, id x5, id x6) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4, x5, x6);
                });
            } else if (nArgs == 13) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4, id x5, id x6, id x7) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4, x5, x6, x7);
                });
            } else if (nArgs == 14) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4, id x5, id x6, id x7, id x8) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4, x5, x6, x7, x8);
                });
            } else if (nArgs == 15) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4, id x5, id x6, id x7, id x8, id x9) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
                });
            } else if (nArgs == 16) {
                repl = imp_implementationWithBlock(^id(id r, id b, id m, BOOL jb, id x0, id x1, id x2, id x3, id x4, id x5, id x6, id x7, id x8, id x9, id x10) {
                    return ((id (*)(id, SEL, id, id, BOOL, id, id, id, id, id, id, id, id, id, id, id))orig)(r, codeSel, b, m, NO, x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10);
                });
            }
            if (repl) {
                class_replaceMethod(cls, codeSel, repl, method_getTypeEncoding(cm));
                regOK = YES;
            }
        }
        free(methods);
    }
    WA360RecordHook(@"AttestAndJB", @"Registration /v2/code JB Flag", regOK);

    // 3. Jailbreak telemetry, log uploaders, and C checks
    BOOL jbOK = NO;
    Class daily = objc_getClass("WamEventDaily");
    if (daily) {
        if (WA360ReturnTypeChar(daily, sel_registerName("iphone_jailbroken"), NO, NO) == 'd') {
            jbOK |= WA360SwapBlock("WamEventDaily", "iphone_jailbroken", NO, NO, ^id(IMP orig, SEL s) {
                return ^double(id self) { return 0.0; };
            });
        }
        Method setJB = WA360FindMethodNoInit(daily, sel_registerName("setIphone_jailbroken:"));
        if (setJB) {
            char *arg = method_copyArgumentType(setJB, 2);
            if (arg && arg[0] == 'd') {
                jbOK |= WA360SwapBlock("WamEventDaily", "setIphone_jailbroken:", NO, NO, ^id(IMP orig, SEL s) {
                    return ^(id self, double v) { ((void (*)(id, SEL, double))orig)(self, s, 0.0); };
                });
            }
            free(arg);
        }
    }
    jbOK |= WA360HookZeroArgBoolNO("WALogUploaderContextDependencies", "isDeviceJailbroken", NO);
    jbOK |= WA360HookZeroArgBoolNO("WAABProperties", "wa_ios_jailbreak_detection_enabled", NO);

    Class safeLogCls = objc_getClass("WASafeModeLogUploaderDependencies");
    if (safeLogCls) {
        SEL setJbSel = sel_registerName("setDeviceJailbroken:");
        Method sjm = WA360ResolveMethod(safeLogCls, setJbSel, NO, YES);
        if (sjm && method_getNumberOfArguments(sjm) == 3) {
            char ret[16] = {0}, a2[16] = {0};
            method_getReturnType(sjm, ret, sizeof(ret));
            method_getArgumentType(sjm, 2, a2, sizeof(a2));
            if (ret[0] == 'v' && WA360IsBoolEncoding(a2[0])) {
                jbOK |= WA360SwapBlock("WASafeModeLogUploaderDependencies", "setDeviceJailbroken:", NO, YES, ^id(IMP orig, SEL s) {
                    return ^(id self, BOOL jb) { ((void (*)(id, SEL, BOOL))orig)(self, s, NO); };
                });
            }
        }
        SEL initSel = sel_registerName("initWithPreferences:currentProcessPreferences:notificationCenter:userLibraryDirectoryURL:primaryAccount:multiAccountEnabled:deviceJailbroken:");
        Method ijm = WA360ResolveMethod(safeLogCls, initSel, NO, YES);
        if (ijm && method_getNumberOfArguments(ijm) == 9) {
            char ret[16] = {0};
            method_getReturnType(ijm, ret, sizeof(ret));
            BOOL valid = (ret[0] == '@');
            for (unsigned int idx = 2; valid && idx < 6; idx++) {
                char at[16] = {0}; method_getArgumentType(ijm, idx, at, sizeof(at));
                if (at[0] != '@') valid = NO;
            }
            for (unsigned int idx = 6; valid && idx < 9; idx++) {
                char at[16] = {0}; method_getArgumentType(ijm, idx, at, sizeof(at));
                if (!WA360IsBoolEncoding(at[0])) valid = NO;
            }
            if (valid) {
                orig_SafeModeLogDeps_init = method_getImplementation(ijm);
                class_replaceMethod(safeLogCls, initSel, (IMP)&hook_SafeModeLogDeps_init, method_getTypeEncoding(ijm));
                jbOK = YES;
            }
        }
    }

    jbOK |= WA360HookExportedSymbol("METADeviceAppearsJailbroken", (void *)hook_ReturnZero,
                                    (void **)&orig_METADeviceAppearsJailbroken, NULL, false);
    jbOK |= WA360HookExportedSymbol("WADeferredCheckMethodExistsInClassFastCheck", (void *)hook_ReturnZero,
                                    (void **)&orig_WAJailbreakFastCheck, NULL, false);
    WA360RecordHook(@"AttestAndJB", @"Jailbreak Checks & Telemetry", jbOK);
}

#pragma mark - Layer 7: Platform Deprecation & Build Expiry State Machine

static BOOL hook_DeprecationFalse(void) { return NO; }
static NSDate *hook_DeprecationFutureDate(void) { return [NSDate distantFuture]; }

static void WA360InstallExpiryAndDeprecationHooks(void) {
    // 1. SharedModules C deprecation exports (rebound safely + B+4 veneer-safe inline hook)
    const char *sm = "/SharedModules.framework/SharedModules";
    WA360Rebinding depRebinds[] = {
        {"WAIsPlatformDeprecated", (void *)hook_DeprecationFalse, NULL, NULL},
        {"WAShouldShowPlatformDeprecationNags", (void *)hook_DeprecationFalse, NULL, NULL},
        {"WAIsAfterDeprecatedPlatformCutoffDate", (void *)hook_DeprecationFalse, NULL, NULL},
        {"WADeprecatedPlatformCutOffDate", (void *)hook_DeprecationFutureDate, NULL, NULL},
    };
    int depSlots = WA360RebindSymbols(depRebinds, 4, gBundleDir);
    void *dummy = NULL;
    BOOL depInline = NO;
    depInline |= WA360HookExportedSymbol("WAIsPlatformDeprecated", (void *)hook_DeprecationFalse, &dummy, sm, true);
    depInline |= WA360HookExportedSymbol("WAShouldShowPlatformDeprecationNags", (void *)hook_DeprecationFalse, &dummy, sm, true);
    depInline |= WA360HookExportedSymbol("WAIsAfterDeprecatedPlatformCutoffDate", (void *)hook_DeprecationFalse, &dummy, sm, false);
    depInline |= WA360HookExportedSymbol("WADeprecatedPlatformCutOffDate", (void *)hook_DeprecationFutureDate, &dummy, sm, false);
    WA360RecordHook(@"ExpiryAndDeprecation", @"SharedModules Deprecation APIs", (depSlots > 0) || depInline);

    // 2. Server-pushed expiration date in NSUserDefaults
    BOOL udOK = WA360SwapBlock("NSUserDefaults", "objectForKey:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^id(id self, NSString *key) {
            if ([key isKindOfClass:[NSString class]] && key.length == 33 &&
                [key isEqualToString:@"appExpirationDeviceDateFromServer"]) {
                return nil;
            }
            return ((id (*)(id, SEL, id))orig)(self, sel, key);
        };
    });
    WA360RecordHook(@"ExpiryAndDeprecation", @"NSUserDefaults Expiry Suppression", udOK);

    // 3. Build expiry flags, lockout state 12, and expiry warning sheets
    id (^retNO)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^BOOL(id self) { return NO; }; };
    id (^noop0)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^(id self) {}; };
    id (^noop1)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^(id self, id a) {}; };
    id (^noop2)(IMP, SEL) = ^id(IMP orig, SEL sel) { return ^(id self, id a, id b) {}; };

    BOOL expOK = NO;
    expOK |= WA360SwapBlock("WARootViewControllerInitializationManager", "isBuildExpired", NO, NO, retNO);
    expOK |= WA360SwapBlock("WARootViewControllerInitializationManager", "setBuildExpiredByServer", NO, NO, noop0);
    expOK |= WA360SwapBlock("WARootViewController", "isBuildExpired", NO, NO, retNO);
    expOK |= WA360SwapBlock("WARootViewController", "expireBuild", NO, NO, noop0);
    expOK |= WA360SwapBlock("WhatsAppAppDelegate", "isBuildExpired", NO, NO, retNO);
    expOK |= WA360SwapBlock("WhatsAppAppDelegate", "setBuildExpiredByServer", NO, NO, noop0);

    expOK |= WA360SwapBlock("WARootViewController", "transitionToExpiredBuildStateIfNeeded", NO, NO, noop0);
    expOK |= WA360SwapBlock("WARootViewController", "transitionToState:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^(id self, NSInteger state) {
            if (state == 12) return; // WAExpiredBuildViewController
            ((void (*)(id, SEL, NSInteger))orig)(self, sel, state);
        };
    });
    expOK |= WA360SwapBlock("WARootViewController", "transitionToState:onLogoutTransitionCompletion:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^(id self, NSInteger state, id completion) {
            if (state == 12) return;
            ((void (*)(id, SEL, NSInteger, id))orig)(self, sel, state, completion);
        };
    });
    expOK |= WA360SwapBlock("WARootViewController", "showWarningIfBuildExpiredFrom:", NO, NO, noop1);
    expOK |= WA360SwapBlock("WARootViewController", "showWarningIfBuildExpiredFrom:appExpirationDate:", NO, NO, noop2);
    WA360RecordHook(@"ExpiryAndDeprecation", @"Expiry State Machine", expOK);
}

#pragma mark - Layer 8: OS Update Banners, Quick Promotions, & Modal/Alert Suppression

static BOOL WA360ViewContainsOSUpdateWarning(UIView *view, int depth) {
    if (!view || depth > 8) return NO;
    if ([view isKindOfClass:[UILabel class]]) {
        UILabel *lbl = (UILabel *)view;
        if (WA360TextIsOSUpdateWarning(lbl.text) || WA360TextIsOSUpdateWarning(lbl.attributedText.string)) return YES;
    } else if ([view isKindOfClass:[UITextView class]]) {
        UITextView *tv = (UITextView *)view;
        if (WA360TextIsOSUpdateWarning(tv.text)) return YES;
    } else if ([view isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)view;
        if (WA360TextIsOSUpdateWarning(btn.currentTitle)) return YES;
    }
    if (WA360TextIsOSUpdateWarning(view.accessibilityLabel)) return YES;
    for (UIView *sub in view.subviews) {
        if (WA360ViewContainsOSUpdateWarning(sub, depth + 1)) return YES;
    }
    return NO;
}

static BOOL WA360PromoIsOSUpdate(id promo) {
    if (!promo || WA360IsProxyObject(promo)) return NO;
    @try {
        NSString *desc = [promo description];
        if (WA360TextIsOSUpdateWarning(desc)) return YES;
        for (NSString *key in @[@"title", @"content", @"text", @"body", @"primaryActionTitle"]) {
            if ([promo respondsToSelector:NSSelectorFromString(key)]) {
                id v = ((id (*)(id, SEL))objc_msgSend)(promo, NSSelectorFromString(key));
                if ([v isKindOfClass:[NSString class]] && WA360TextIsOSUpdateWarning((NSString *)v)) return YES;
            }
        }
    } @catch (id ex) {}
    return NO;
}

static NSArray *WA360FilterPromotions(NSArray *promos) {
    if (![promos isKindOfClass:[NSArray class]] || !promos.count) return promos;
    NSMutableArray *kept = nil;
    for (NSUInteger i = 0; i < promos.count; i++) {
        id p = promos[i];
        if (WA360PromoIsOSUpdate(p)) {
            if (!kept) kept = [[promos subarrayWithRange:NSMakeRange(0, i)] mutableCopy];
        } else if (kept) {
            [kept addObject:p];
        }
    }
    return kept ?: promos;
}

static void WA360CollapseBannerView(UIView *v) {
    if (!v) return;
    v.hidden = YES;
    v.alpha = 0.0;
    CGRect f = v.frame;
    if (f.size.height > 0.5) {
        f.size.height = 0.0;
        v.frame = f;
    }
}

static void WA360InstallBannerAndAlertHooks(void) {
    BOOL ok = NO;

    ok |= WA360SwapBlock("QPWhatsAppOSVersionFilter", "version:isSmallerThanOrEqualTo:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^BOOL(id self, NSString *minVer, NSString *curVer) {
            if (gWA360.spoofActive && [curVer isKindOfClass:[NSString class]]) {
                if ([curVer isEqualToString:gWA360RealVersion] || [curVer isEqualToString:gWA360RealMajorMinor]) {
                    return ((BOOL (*)(id, SEL, id, id))orig)(self, sel, minVer, gWA360FakeVersion);
                }
            }
            return ((BOOL (*)(id, SEL, id, id))orig)(self, sel, minVer, curVer);
        };
    });

    ok |= WA360SwapBlock("WADeprecationBanner", "isEligible", NO, NO, ^id(IMP orig, SEL sel) {
        return ^BOOL(id self) { return NO; };
    });

    ok |= WA360SwapBlock("WAQuickPromotionsManager", "getPromotionsOrderedByPriorityForSurfaceID:triggerID:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^id(id self, id sID, id tID) {
            return WA360FilterPromotions(((id (*)(id, SEL, id, id))orig)(self, sel, sID, tID));
        };
    });
    ok |= WA360SwapBlock("WAQuickPromotionsManager", "getAllEligiblePromotionsForSurfaceID:triggerID:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^id(id self, id sID, id tID) {
            return WA360FilterPromotions(((id (*)(id, SEL, id, id))orig)(self, sel, sID, tID));
        };
    });
    ok |= WA360SwapBlock("WAQuickPromotionsManager", "chooseBestPromotionForSurfaceID:triggerID:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^id(id self, id sID, id tID) {
            id p = ((id (*)(id, SEL, id, id))orig)(self, sel, sID, tID);
            return (p && WA360PromoIsOSUpdate(p)) ? nil : p;
        };
    });
    ok |= WA360SwapBlock("WAQuickPromotionsManager", "chooseBestPromotionForSurfaceID:triggerID:orderedPromotions:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^id(id self, id sID, id tID, NSArray *ordered) {
            id p = ((id (*)(id, SEL, id, id, id))orig)(self, sel, sID, tID, WA360FilterPromotions(ordered));
            return (p && WA360PromoIsOSUpdate(p)) ? nil : p;
        };
    });

    for (NSString *sName in @[@"eligibleBannerCell", @"eligibleBannerCellCopy"]) {
        ok |= WA360SwapBlock("WABannersManager", sName.UTF8String, NO, NO, ^id(IMP orig, SEL sel) {
            return ^id(id self) {
                id cell = ((id (*)(id, SEL))orig)(self, sel);
                if (cell && !WA360IsProxyObject(cell) && [cell isKindOfClass:[UIView class]] &&
                    WA360ViewContainsOSUpdateWarning((UIView *)cell, 0)) {
                    return nil;
                }
                return cell;
            };
        });
    }

    ok |= WA360SwapBlock("WDSBanner", "layoutSubviews", NO, NO, ^id(IMP orig, SEL sel) {
        return ^(UIView *self) {
            ((void (*)(id, SEL))orig)(self, sel);
            if (WA360ViewContainsOSUpdateWarning(self, 0)) WA360CollapseBannerView(self);
        };
    });

    // Block expiry/deprecation/jailbreak-unsupported view controllers and OS-update alerts.
    ok |= WA360SwapBlock("UIViewController", "presentViewController:animated:completion:", NO, NO, ^id(IMP orig, SEL sel) {
        return ^(UIViewController *self, UIViewController *vc, BOOL animated, void (^completion)(void)) {
            if (vc) {
                NSString *clsName = NSStringFromClass([vc class]);
                if (WA360IsBlockedLockoutVCClassName(clsName)) {
                    if (completion) completion();
                    return;
                }
                if ([vc isKindOfClass:[UIAlertController class]]) {
                    UIAlertController *alert = (UIAlertController *)vc;
                    NSString *combined = [NSString stringWithFormat:@"%@ %@", alert.title ?: @"", alert.message ?: @""];
                    if (WA360TextIsOSUpdateWarning(combined)) {
                        if (completion) completion();
                        return;
                    }
                }
            }
            ((void (*)(id, SEL, id, BOOL, id))orig)(self, sel, vc, animated, completion);
        };
    });

    WA360RecordHook(@"BannersAndAlerts", @"Banners, QuickPromotions & Modals", ok);
}

#pragma mark - Layer 9: Pre-iOS 17 Camera Pipeline Safety Guard

static void WA360InstallLegacyCameraGuard(void) {
    if (gWA360.realOS.majorVersion < 15 || gWA360.realOS.majorVersion >= 17) return;
    BOOL ok = WA360HookZeroArgBoolNO("WAABProperties", "enable_calling_optic_camera_ios", YES);
    WA360RecordHook(@"Compatibility", @"Legacy Camera Guard (<iOS 17)", ok);
}

#pragma mark - Constructor Entrypoint

__attribute__((constructor))
static void WA360Initialize(void) {
    @autoreleasepool {
        NSString *bundleID = NSBundle.mainBundle.bundleIdentifier;
        BOOL isMain = [bundleID isEqualToString:@"net.whatsapp.WhatsApp"];
        BOOL isBiz  = [bundleID isEqualToString:@"net.whatsapp.WhatsAppSMB"];
        if (!isMain && !isBiz) return;

        // Capture containing .app bundle directory for caller-address filtering.
        char exeBuf[PATH_MAX];
        uint32_t exeLen = sizeof(exeBuf);
        const char *exe = (_NSGetExecutablePath(exeBuf, &exeLen) == 0)
            ? exeBuf
            : NSBundle.mainBundle.executablePath.fileSystemRepresentation;
        if (exe) {
            strlcpy(gBundleDir, exe, sizeof(gBundleDir));
            char *app = strstr(gBundleDir, ".app/");
            if (app) app[4] = '\0';
            else {
                char *slash = strrchr(gBundleDir, '/');
                if (slash) *slash = '\0';
            }
            const char *norm = WA360NormPath(gBundleDir);
            if (norm != gBundleDir) memmove(gBundleDir, norm, strlen(norm) + 1);
            gBundleDirLen = strlen(gBundleDir);
        }

        WA360LoadConfiguration();
        if (!gWA360.enabled || (isBiz && !gWA360.includeBusiness)) {
            WA360WriteStatusSnapshot();
            return;
        }

        _dyld_register_func_for_add_image(WA360ImageAdded);

        if (gWA360.spoofActive && gWA360.spoofOSPrimitives) {
            BOOL hSysctl = WA360HookCFunction((void *)sysctlbyname, (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname, false);
            hSysctl |= WA360HookCFunction((void *)sysctl, (void *)hook_sysctl, (void **)&orig_sysctl, false);
            BOOL hUname = WA360HookCFunction((void *)uname, (void *)hook_uname, (void **)&orig_uname, false);
            BOOL hPlist = WA360HookCFunction((void *)CFPropertyListCreateWithData, (void *)hook_CFPropertyListCreateWithData,
                                             (void **)&orig_CFPropertyListCreateWithData, false);
            BOOL hCFNet = WA360HookCFunction((void *)CFBundleGetValueForInfoDictionaryKey,
                                             (void *)hook_CFBundleGetValueForInfoDictionaryKey,
                                             (void **)&orig_CFBundleGetValueForInfoDictionaryKey, false);

            BOOL hTruth = WA360HookExportedSymbol("METAAvailabilityIsIOSVersionEquivalentAvailable",
                                                  (void *)hook_METAAvailability, (void **)&orig_METAAvailability, NULL, false);
            hTruth |= WA360HookExportedSymbol("METAOSBuildIsAtLeastiOSMajorVersion",
                                              (void *)hook_METAOSBuildIsAtLeast, (void **)&orig_METAOSBuildIsAtLeast, NULL, false);

            BOOL hObjC = NO;
            hObjC |= WA360ReplaceRawIMP([NSProcessInfo class], @selector(operatingSystemVersion), NO,
                                        (IMP)hook_PI_osVersion, &orig_PI_osVersion);
            hObjC |= WA360ReplaceRawIMP([NSProcessInfo class], @selector(operatingSystemVersionString), NO,
                                        (IMP)hook_PI_osVersionString, &orig_PI_osVersionString);
            hObjC |= WA360ReplaceRawIMP([NSProcessInfo class], @selector(isOperatingSystemAtLeastVersion:), NO,
                                        (IMP)hook_PI_isAtLeast, &orig_PI_isAtLeast);
            hObjC |= WA360ReplaceRawIMP([UIDevice class], @selector(systemVersion), NO,
                                        (IMP)hook_UIDevice_systemVersion, &orig_UIDevice_systemVersion);

            WA360RecordHook(@"OSPrimitives", @"sysctl / sysctlbyname", hSysctl);
            WA360RecordHook(@"OSPrimitives", @"uname (Darwin)", hUname);
            WA360RecordHook(@"OSPrimitives", @"CFPropertyListCreateWithData", hPlist);
            WA360RecordHook(@"OSPrimitives", @"CFNetwork Bundle Version", hCFNet);
            WA360RecordHook(@"OSPrimitives", @"META Availability Truth Guard", hTruth);
            WA360RecordHook(@"OSPrimitives", @"NSProcessInfo & UIDevice", hObjC);

            WA360InstallSystemVersionHooks();
            WA360InstallWebViewHooks();
        }

        if (gWA360.spoofActive && gWA360.spoofNetworkPayloads) {
            WA360InstallNetworkPayloadHooks(YES);
        }
        if (gWA360.suppressAttestAndJB) {
            WA360InstallAttestAndJailbreakHooks();
        }
        if (gWA360.bypassExpiry) {
            WA360InstallExpiryAndDeprecationHooks();
        }
        if (gWA360.hideBannersAndAlerts) {
            WA360InstallBannerAndAlertHooks();
        }
        WA360InstallLegacyCameraGuard();

        WA360WriteStatusSnapshot();

        // Second pass on main queue catches lazily-loaded classes (GPB protobuf accessors, WebKit, etc.).
        dispatch_async(dispatch_get_main_queue(), ^{
            if (gWA360.spoofActive && gWA360.spoofOSPrimitives) WA360InstallWebViewHooks();
            if (gWA360.spoofActive && gWA360.spoofNetworkPayloads) WA360InstallNetworkPayloadHooks(YES);
            WA360WriteStatusSnapshot();
        });
    }
}

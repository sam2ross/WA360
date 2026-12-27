#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <stdio.h>
#import <string.h>
#import "../src/WA360Config.h"
#import "../src/WA360Text.h"

static int gFailures = 0;
static int gChecks = 0;

#define ASSERT_TRUE(expr, msg) do { \
    gChecks++; \
    if (!(expr)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        gFailures++; \
    } \
} while (0)

#define ASSERT_STR_EQ(actual, expected, msg) do { \
    gChecks++; \
    NSString *_a = (actual); \
    NSString *_e = (expected); \
    if (![_a isEqualToString:_e]) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (got '%s', want '%s')\n", __FILE__, __LINE__, (msg), \
                _a ? _a.UTF8String : "(null)", _e ? _e.UTF8String : "(null)"); \
        gFailures++; \
    } \
} while (0)

static void testDeviceProfiles(void) {
    NSString *ver = nil, *build = nil, *darwin = nil, *cfnet = nil;

    // iPhone 15 Pro (iPhone16,1) -> iOS 27.3.1 / 24C101 / Darwin 27.3.0 / CFNetwork 3896.300.71.2.4
    WA360LookupDefaultProfileForModel(@"iPhone16,1", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"27.3.1", "iPhone16,1 version");
    ASSERT_STR_EQ(build, @"24C101", "iPhone16,1 build");
    ASSERT_STR_EQ(darwin, @"27.3.0", "iPhone16,1 darwin");
    ASSERT_STR_EQ(cfnet, @"3896.300.71.2.4", "iPhone16,1 cfnetwork");

    // iPhone 12 (iPhone13,2) -> iOS 27.3.1
    WA360LookupDefaultProfileForModel(@"iPhone13,2", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"27.3.1", "iPhone13,2 version");

    // iPhone XS (iPhone11,2) -> iOS 18.7.13
    WA360LookupDefaultProfileForModel(@"iPhone11,2", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"18.7.13", "iPhone11,2 version");
    ASSERT_STR_EQ(build, @"22H401", "iPhone11,2 build");

    // iPhone X (iPhone10,3) -> iOS 16.7.16
    WA360LookupDefaultProfileForModel(@"iPhone10,3", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"16.7.16", "iPhone10,3 version");

    // iPhone 7 (iPhone9,1) -> iOS 15.8.8
    WA360LookupDefaultProfileForModel(@"iPhone9,1", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"15.8.8", "iPhone9,1 version");

    // iPad Pro 2018 (iPad8,1) -> iPadOS 26.7.5
    WA360LookupDefaultProfileForModel(@"iPad8,1", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"26.7.5", "iPad8,1 version");

    // iPod touch 7 (iPod9,1) -> iOS 15.8.8
    WA360LookupDefaultProfileForModel(@"iPod9,1", &ver, &build, &darwin, &cfnet);
    ASSERT_STR_EQ(ver, @"15.8.8", "iPod9,1 version");
}

static void testValidatorsAndCompare(void) {
    ASSERT_TRUE(WA360ValidVersionString(@"27.3.1"), "valid 3-part version");
    ASSERT_TRUE(WA360ValidVersionString(@"27.3"), "valid 2-part version");
    ASSERT_TRUE(!WA360ValidVersionString(@"0.1.0"), "reject leading zero");
    ASSERT_TRUE(!WA360ValidVersionString(@"27.3.1;rm"), "reject injection");
    ASSERT_TRUE(!WA360ValidVersionString(@""), "reject empty version");

    ASSERT_TRUE(WA360ValidBuildString(@"24C101"), "valid 24C101 build");
    ASSERT_TRUE(WA360ValidBuildString(@"22H401a"), "valid beta/point suffix build");
    ASSERT_TRUE(!WA360ValidBuildString(@"24c101"), "reject lowercase letter in build");
    ASSERT_TRUE(!WA360ValidBuildString(@"invalid"), "reject invalid build");

    ASSERT_TRUE(WA360ValidNumericTuple(@"27.3.0"), "valid darwin tuple");
    ASSERT_TRUE(WA360ValidNumericTuple(@"3896.300.71.2.4"), "valid cfnetwork tuple");
    ASSERT_TRUE(!WA360ValidNumericTuple(@"3896"), "reject single integer tuple");

    NSOperatingSystemVersion v17 = {17, 3, 1};
    NSOperatingSystemVersion v27 = {27, 3, 1};
    NSOperatingSystemVersion v27_0 = {27, 3, 0};
    ASSERT_TRUE(WA360CompareOS(v17, v27) == NSOrderedAscending, "17.3.1 < 27.3.1");
    ASSERT_TRUE(WA360CompareOS(v27, v17) == NSOrderedDescending, "27.3.1 > 17.3.1");
    ASSERT_TRUE(WA360CompareOS(v27, v27) == NSOrderedSame, "27.3.1 == 27.3.1");
    ASSERT_TRUE(WA360CompareOS(v27_0, v27) == NSOrderedAscending, "27.3.0 < 27.3.1");
}

static void testKernelVersionRewrite(void) {
    char buf[256];
    strlcpy(buf, "Darwin Kernel Version 23.3.0: Wed Dec 20 21:30:27 PST 2023; root:xnu-10002.82.1~2/RELEASE_ARM64_T8130", sizeof(buf));
    WA360RewriteKernelVersionBuffer(buf, sizeof(buf), "27.3.0");
    ASSERT_TRUE(strncmp(buf, "Darwin Kernel Version 27.3.0: Wed Dec 20", 40) == 0, "darwin kernel rewrite");

    char untouched[64];
    strlcpy(untouched, "Not a Darwin string", sizeof(untouched));
    WA360RewriteKernelVersionBuffer(untouched, sizeof(untouched), "27.3.0");
    ASSERT_TRUE(strcmp(untouched, "Not a Darwin string") == 0, "unrelated string untouched");
}

static void testUserAgentRewrite(void) {
    NSString *waHTTP = @"WhatsApp/26.25.80 iOS/17.3.1 Device/iPhone16,1";
    ASSERT_STR_EQ(WA360RewriteUserAgent(waHTTP, @"17.3.1", @"17.3", @"17_3_1", @"27.3.1", @"27_3_1"),
                  @"WhatsApp/26.25.80 iOS/27.3.1 Device/iPhone16,1", "WhatsApp HTTP UA");

    NSString *fbTigon = @"[FBAN/WhatsApp;FBAV/26.25.80;FBBV/123456;FBDV/iPhone16,1;FBSV/17.3.1;FBLC/he_IL]";
    ASSERT_STR_EQ(WA360RewriteUserAgent(fbTigon, @"17.3.1", @"17.3", @"17_3_1", @"27.3.1", @"27_3_1"),
                  @"[FBAN/WhatsApp;FBAV/26.25.80;FBBV/123456;FBDV/iPhone16,1;FBSV/27.3.1;FBLC/he_IL]", "Facebook/Tigon FBSV UA");

    NSString *genericDev = @"WhatsApp/26.25.80 Darwin/17.3.1 Device/iPhone16,1";
    ASSERT_STR_EQ(WA360RewriteUserAgent(genericDev, @"17.3.1", @"17.3", @"17_3_1", @"27.3.1", @"27_3_1"),
                  @"WhatsApp/26.25.80 Darwin/27.3.1 Device/iPhone16,1", "Generic /ver Device/ UA");

    NSString *webkit = @"Mozilla/5.0 (iPhone; CPU iPhone OS 17_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";
    ASSERT_STR_EQ(WA360RewriteUserAgent(webkit, @"17.3.1", @"17.3", @"17_3_1", @"27.3.1", @"27_3_1"),
                  @"Mozilla/5.0 (iPhone; CPU iPhone OS 27_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
                  "WebKit underscored UA");

    NSString *webkitMM = @"Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15";
    ASSERT_STR_EQ(WA360RewriteUserAgent(webkitMM, @"17.3.1", @"17.3", @"17_3_1", @"27.3.1", @"27_3_1"),
                  @"Mozilla/5.0 (iPhone; CPU iPhone OS 27_3_1 like Mac OS X) AppleWebKit/605.1.15",
                  "WebKit major_minor UA");

    // Must NOT mangle WhatsApp app version or other version tokens
    NSString *otherVer = @"WhatsApp/17.3.1 iOS/18.0 Device/iPhone16,1";
    ASSERT_STR_EQ(WA360RewriteUserAgent(otherVer, @"17.3.1", @"17.3", @"17_3_1", @"27.3.1", @"27_3_1"),
                  otherVer, "Do not rewrite non-OS app version or non-real iOS version");
}

static void testSystemVersionPlistRewrite(void) {
    ASSERT_TRUE(WA360IsSystemVersionPath(@"/System/Library/CoreServices/SystemVersion.plist"), "exact path match");
    ASSERT_TRUE(WA360IsSystemVersionPath([NSURL fileURLWithPath:@"/System/Library/CoreServices/SystemVersion.plist"]), "file URL match");
    ASSERT_TRUE(!WA360IsSystemVersionPath([NSURL URLWithString:@"https://example.com/System/Library/CoreServices/SystemVersion.plist"]), "reject non-file URL");
    ASSERT_TRUE(!WA360IsSystemVersionPath(@"/var/mobile/foo.plist"), "reject unrelated path");

    NSDictionary *orig = @{
        @"ProductName": @"iPhone OS",
        @"ProductVersion": @"17.3.1",
        @"ProductBuildVersion": @"21D61",
    };
    ASSERT_TRUE(WA360IsSystemVersionDict((__bridge CFTypeRef)orig), "detect SystemVersion dict");
    NSDictionary *patched = WA360RewriteSystemVersionDict(orig, @"27.3.1", @"24C101");
    ASSERT_STR_EQ(patched[@"ProductVersion"], @"27.3.1", "patched dict ProductVersion");
    ASSERT_STR_EQ(patched[@"ProductBuildVersion"], @"24C101", "patched dict ProductBuildVersion");
    ASSERT_STR_EQ(patched[@"ProductName"], @"iPhone OS", "preserve other keys");
    ASSERT_TRUE(![patched isKindOfClass:[NSMutableDictionary class]], "preserve immutable NSDictionary");

    NSMutableDictionary *mutOrig = [orig mutableCopy];
    NSDictionary *mutPatched = WA360RewriteSystemVersionDict(mutOrig, @"27.3.1", @"24C101");
    ASSERT_TRUE([mutPatched isKindOfClass:[NSMutableDictionary class]], "preserve NSMutableDictionary");

    // XML plist round-trip
    NSData *xmlData = [NSPropertyListSerialization dataWithPropertyList:orig format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    NSData *patchedXML = WA360RewriteSystemVersionData(xmlData, @"27.3.1", @"24C101");
    NSDictionary *parsedXML = [NSPropertyListSerialization propertyListWithData:patchedXML options:0 format:NULL error:nil];
    ASSERT_STR_EQ(parsedXML[@"ProductVersion"], @"27.3.1", "XML plist ProductVersion");
    ASSERT_STR_EQ(parsedXML[@"ProductBuildVersion"], @"24C101", "XML plist ProductBuildVersion");

    // Binary plist + NSMutableData round-trip
    NSData *binData = [NSPropertyListSerialization dataWithPropertyList:orig format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    NSMutableData *mutBin = [binData mutableCopy];
    NSData *patchedBin = WA360RewriteSystemVersionData(mutBin, @"27.3.1", @"24C101");
    ASSERT_TRUE([patchedBin isKindOfClass:[NSMutableData class]], "preserve NSMutableData");
    NSDictionary *parsedBin = [NSPropertyListSerialization propertyListWithData:patchedBin options:0 format:NULL error:nil];
    ASSERT_STR_EQ(parsedBin[@"ProductVersion"], @"27.3.1", "Binary plist ProductVersion");
    ASSERT_STR_EQ(parsedBin[@"ProductBuildVersion"], @"24C101", "Binary plist ProductBuildVersion");
}

static void testMultilingualWarningsAndClassNames(void) {
    // Positive warning strings across locales + Unicode NBSP / bidi marks / smart quotes
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"iOS\u00A0update required"), "English NBSP");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"Update your phone\u2019s software to continue using WhatsApp"), "English smart quote");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"Update your software to protect your account"), "Dec 2026 Coruna logout prompt");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"New registrations are no longer allowed on this device"), "Registration block alert");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"\u200Fנדרש עדכון iOS כדי להמשיך להשתמש בוואטסאפ"), "Hebrew with RTL mark");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"עדכנו את התוכנה בהגדרות > כללי > עדכון תוכנה"), "Hebrew settings prompt");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"يرجى تحديث نظام iOS للاستمرار"), "Arabic");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"Se requiere una actualización de iOS"), "Spanish");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"WhatsApp unterstützt diese iOS-Version nicht mehr"), "German");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"Требуется обновление iOS"), "Russian");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"WhatsApp 需要更新 iOS 才能继续使用"), "Chinese");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"iOSのアップデートが必要です"), "Japanese");
    ASSERT_TRUE(WA360TextIsOSUpdateWarning(@"iOS 업데이트 필요"), "Korean");

    // Negative normal messages (must NOT be suppressed!)
    ASSERT_TRUE(!WA360TextIsOSUpdateWarning(@"Backup complete"), "Normal English alert");
    ASSERT_TRUE(!WA360TextIsOSUpdateWarning(@"Update your profile photo"), "Normal English update text");
    ASSERT_TRUE(!WA360TextIsOSUpdateWarning(@"הגיבוי הושלם בהצלחה"), "Normal Hebrew alert");
    ASSERT_TRUE(!WA360TextIsOSUpdateWarning(@"Enter the 6-digit code sent via SMS"), "Normal SMS verification alert");

    // Class name matchers
    ASSERT_TRUE(WA360IsBlockedLockoutVCClassName(@"WAExpiredBuildViewController"), "WAExpiredBuildViewController");
    ASSERT_TRUE(WA360IsBlockedLockoutVCClassName(@"WAJailbrokenDeviceNotSupportedViewController"), "Jailbreak VC");
    ASSERT_TRUE(!WA360IsBlockedLockoutVCClassName(@"WAChatViewController"), "Normal chat VC");
    ASSERT_TRUE(WA360IsBannerLikeClassName(@"WDSBanner"), "WDSBanner");
    ASSERT_TRUE(!WA360IsBannerLikeClassName(@"UITableViewCell"), "Normal cell");
}

// Verify our ARC ns_consumed / ns_returns_retained class-cluster init* swizzle pattern on live NSDictionary & NSData.
static IMP gOrigInitFile[4];
static Method gHookedInitMethods[4];
static int gHookedInitCount = 0;
static NSString *gTestPlistPath = nil;

typedef id __attribute__((ns_returns_retained)) (*TestInit1Fn)(__attribute__((ns_consumed)) id, SEL, id);

#define TEST_INIT_SLOT(IDX) \
    static id __attribute__((ns_returns_retained)) test_initFile_##IDX(__attribute__((ns_consumed)) id self, SEL _cmd, id path) { \
        id res = ((TestInit1Fn)gOrigInitFile[IDX])(self, _cmd, path); \
        if (res && [path isEqualToString:gTestPlistPath]) { \
            if ([res isKindOfClass:[NSDictionary class]]) return WA360RewriteSystemVersionDict(res, @"27.3.1", @"24C101"); \
            if ([res isKindOfClass:[NSData class]]) return WA360RewriteSystemVersionData(res, @"27.3.1", @"24C101"); \
        } \
        return res; \
    }

TEST_INIT_SLOT(0)
TEST_INIT_SLOT(1)
TEST_INIT_SLOT(2)
TEST_INIT_SLOT(3)

static Method testFindOwnMethod(Class cls, SEL sel) {
    unsigned int n = 0;
    Method *list = class_copyMethodList(cls, &n);
    Method found = NULL;
    for (unsigned int i = 0; i < n; i++) {
        if (method_getName(list[i]) == sel) { found = list[i]; break; }
    }
    free(list);
    return found;
}

static void testARCInitSwizzleSafety(void) {
    NSString *tmp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"wa360_test_sysver.plist"];
    gTestPlistPath = tmp;
    NSDictionary *seed = @{@"ProductVersion": @"17.3.1", @"ProductBuildVersion": @"21D61"};
    [seed writeToFile:tmp atomically:YES];

    const IMP hooks[4] = {(IMP)test_initFile_0, (IMP)test_initFile_1, (IMP)test_initFile_2, (IMP)test_initFile_3};
    SEL sel = @selector(initWithContentsOfFile:);

    // Hook NSDictionary class cluster (root, mutable, and alloc placeholders)
    id a0 = [NSDictionary alloc]; Class ph0 = object_getClass(a0); (void)[a0 init];
    id a1 = [NSMutableDictionary alloc]; Class ph1 = object_getClass(a1); (void)[a1 init];
    Class seeds[4] = {[NSDictionary class], [NSMutableDictionary class], ph0, ph1};
    Class visited[16]; int vCount = 0;
    gHookedInitCount = 0;
    for (int s = 0; s < 4 && gHookedInitCount < 4; s++) {
        for (Class c = seeds[s]; c && c != [NSObject class] && gHookedInitCount < 4; c = class_getSuperclass(c)) {
            BOOL seen = NO;
            for (int v = 0; v < vCount; v++) if (visited[v] == c) { seen = YES; break; }
            if (seen) continue;
            if (vCount < 16) visited[vCount++] = c;
            Method own = testFindOwnMethod(c, sel);
            if (!own) continue;
            printf("  Hooked initWithContentsOfFile: on %s\n", class_getName(c));
            gHookedInitMethods[gHookedInitCount] = own;
            gOrigInitFile[gHookedInitCount] = method_setImplementation(own, hooks[gHookedInitCount]);
            gHookedInitCount++;
        }
    }
    ASSERT_TRUE(gHookedInitCount > 0, "Hooked at least one NSDictionary cluster class");

    @autoreleasepool {
        for (int i = 0; i < 20; i++) {
            NSDictionary *d = [[NSDictionary alloc] initWithContentsOfFile:tmp];
            ASSERT_STR_EQ(d[@"ProductVersion"], @"27.3.1", "ARC swizzled NSDictionary initWithContentsOfFile ProductVersion");
            ASSERT_STR_EQ(d[@"ProductBuildVersion"], @"24C101", "ARC swizzled NSDictionary initWithContentsOfFile ProductBuildVersion");

            NSMutableDictionary *md = [[NSMutableDictionary alloc] initWithContentsOfFile:tmp];
            ASSERT_STR_EQ(md[@"ProductVersion"], @"27.3.1", "ARC swizzled NSMutableDictionary initWithContentsOfFile ProductVersion");
            ASSERT_TRUE([md isKindOfClass:[NSMutableDictionary class]], "Mutable dictionary remains mutable");
        }
    }

    for (int i = 0; i < gHookedInitCount; i++) {
        method_setImplementation(gHookedInitMethods[i], gOrigInitFile[i]);
    }
    [[NSFileManager defaultManager] removeItemAtPath:tmp error:nil];
}

int main(void) {
    @autoreleasepool {
        testDeviceProfiles();
        testValidatorsAndCompare();
        testKernelVersionRewrite();
        testUserAgentRewrite();
        testSystemVersionPlistRewrite();
        testMultilingualWarningsAndClassNames();
        testARCInitSwizzleSafety();

        printf("WA360 tests finished: %d checks, %d failures\n", gChecks, gFailures);
        return gFailures == 0 ? 0 : 1;
    }
}

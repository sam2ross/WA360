#import "WA360Config.h"
#include <sys/sysctl.h>
#include <unistd.h>
#include <os/lock.h>

WA360Settings gWA360;
NSString *gWA360RealVersion = @"";
NSString *gWA360RealMajorMinor = @"";
NSString *gWA360RealUnderscored = @"";
NSString *gWA360FakeVersion = @"27.3.1";
NSString *gWA360FakeUnderscored = @"27_3_1";
NSString *gWA360FakeBuild = @"24C101";
NSString *gWA360FakeDarwin = @"27.3.0";
NSString *gWA360FakeCFNetwork = @"3896.300.71.2.4";
NSString *gWA360DeviceModel = @"";

char gWA360FakeVersionC[32];
char gWA360FakeBuildC[32];
char gWA360FakeDarwinC[32];
CFStringRef gWA360FakeCFNetworkCF = NULL;

static os_unfair_lock gWA360StatusLock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, NSMutableDictionary<NSString *, NSNumber *> *> *gWA360HookStatus;

NSComparisonResult WA360CompareOS(NSOperatingSystemVersion a, NSOperatingSystemVersion b) {
    if (a.majorVersion != b.majorVersion) return a.majorVersion < b.majorVersion ? NSOrderedAscending : NSOrderedDescending;
    if (a.minorVersion != b.minorVersion) return a.minorVersion < b.minorVersion ? NSOrderedAscending : NSOrderedDescending;
    if (a.patchVersion != b.patchVersion) return a.patchVersion < b.patchVersion ? NSOrderedAscending : NSOrderedDescending;
    return NSOrderedSame;
}

static BOOL WA360MatchesRegex(NSString *s, NSString *pattern) {
    if (![s isKindOfClass:[NSString class]] || !s.length || s.length > 31) return NO;
    return [s rangeOfString:pattern options:NSRegularExpressionSearch].location != NSNotFound;
}

BOOL WA360ValidVersionString(NSString *s) {
    return WA360MatchesRegex(s, @"^[1-9][0-9]{0,2}\\.[0-9]{1,3}(\\.[0-9]{1,3})?\\z");
}

BOOL WA360ValidBuildString(NSString *s) {
    return WA360MatchesRegex(s, @"^[0-9]{2}[A-Z][0-9]{1,5}[a-z]?\\z");
}

BOOL WA360ValidNumericTuple(NSString *s) {
    return WA360MatchesRegex(s, @"^[1-9][0-9]{0,4}(\\.[0-9]{1,4}){1,5}\\z");
}

static NSOperatingSystemVersion WA360ParseVersion(NSString *s) {
    NSArray<NSString *> *parts = [s componentsSeparatedByString:@"."];
    NSOperatingSystemVersion v = {0, 0, 0};
    if (parts.count > 0) v.majorVersion = parts[0].integerValue;
    if (parts.count > 1) v.minorVersion = parts[1].integerValue;
    if (parts.count > 2) v.patchVersion = parts[2].integerValue;
    return v;
}

static BOOL WA360ParseModelNumbers(NSString *model, NSString *prefix, NSInteger *outMajor, NSInteger *outMinor) {
    if (![model hasPrefix:prefix]) return NO;
    NSString *rest = [model substringFromIndex:prefix.length];
    NSArray<NSString *> *parts = [rest componentsSeparatedByString:@","];
    if (parts.count != 2) return NO;
    *outMajor = parts[0].integerValue;
    *outMinor = parts[1].integerValue;
    return *outMajor > 0;
}

// Verified latest Apple-patched releases per hardware family (as of Dec 2026).
void WA360LookupDefaultProfileForModel(NSString *model,
                                       NSString **outVer,
                                       NSString **outBuild,
                                       NSString **outDarwin,
                                       NSString **outCFNetwork) {
    // Default: modern iPhones (iPhone 11 through 15/16/17+) and 2020+ iPads -> iOS 27.3.1 (24C101)
    NSString *ver = @"27.3.1";
    NSString *build = @"24C101";
    NSString *darwin = @"27.3.0";
    NSString *cfnet = @"3896.300.71.2.4";

    NSInteger maj = 0, min = 0;
    if (WA360ParseModelNumbers(model, @"iPhone", &maj, &min)) {
        if (maj <= 9) {
            ver = @"15.8.8"; build = @"19H422"; darwin = @"21.6.0"; cfnet = @"1335.5";
        } else if (maj == 10) {
            ver = @"16.7.16"; build = @"20H392"; darwin = @"22.6.0"; cfnet = @"1410.1";
        } else if (maj == 11) {
            ver = @"18.7.13"; build = @"22H401"; darwin = @"24.6.0"; cfnet = @"3826.600.41";
        }
    } else if (WA360ParseModelNumbers(model, @"iPod", &maj, &min)) {
        ver = @"15.8.8"; build = @"19H422"; darwin = @"21.6.0"; cfnet = @"1335.5";
    } else if (WA360ParseModelNumbers(model, @"iPad", &maj, &min)) {
        if (maj <= 5) {
            ver = @"15.8.8"; build = @"19H422"; darwin = @"21.6.0"; cfnet = @"1335.5";
        } else if (maj == 6) {
            ver = @"16.7.16"; build = @"20H392"; darwin = @"22.6.0"; cfnet = @"1410.1";
        } else if (maj == 7 && min <= 6) {
            ver = @"17.7.12"; build = @"21H472"; darwin = @"23.6.0"; cfnet = @"1498.700.2";
        } else if (maj == 7) {
            ver = @"18.7.13"; build = @"22H401"; darwin = @"24.6.0"; cfnet = @"3826.600.41";
        } else if ((maj == 8 && min <= 8) || maj == 11) {
            ver = @"26.7.5"; build = @"23H250"; darwin = @"26.7.0"; cfnet = @"3865.300.1";
        }
    }

    *outVer = ver;
    *outBuild = build;
    *outDarwin = darwin;
    *outCFNetwork = cfnet;
}

static BOOL WA360BoolPref(NSDictionary *prefs, NSString *key, BOOL fallback) {
    id v = prefs[key];
    return [v isKindOfClass:[NSNumber class]] ? [v boolValue] : fallback;
}

static NSString *WA360ReadMachine(void) {
    char buf[64] = {0};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname("hw.machine", buf, &len, NULL, 0) == 0 && buf[0] != '\0') {
        return [NSString stringWithUTF8String:buf] ?: @"";
    }
    return @"";
}

static NSString *WA360DocumentsDir(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return paths.firstObject ?: @"";
}

void WA360LoadConfiguration(void) {
    memset(&gWA360, 0, sizeof(gWA360));

    // Read real OS before any hooks exist.
    NSOperatingSystemVersion real = [[NSProcessInfo processInfo] operatingSystemVersion];
    gWA360.realOS = real;
    gWA360RealMajorMinor = [NSString stringWithFormat:@"%ld.%ld", (long)real.majorVersion, (long)real.minorVersion];
    gWA360RealVersion = real.patchVersion > 0
        ? [NSString stringWithFormat:@"%ld.%ld.%ld", (long)real.majorVersion, (long)real.minorVersion, (long)real.patchVersion]
        : gWA360RealMajorMinor;
    gWA360RealUnderscored = [gWA360RealVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"];
    gWA360DeviceModel = WA360ReadMachine();

    // Emergency per-container disable file: Documents/WA360.disabled
    NSString *docs = WA360DocumentsDir();
    if (docs.length && access([docs stringByAppendingPathComponent:@"WA360.disabled"].fileSystemRepresentation, F_OK) == 0) {
        gWA360.enabled = NO;
        gWA360.spoofActive = NO;
        return;
    }

    // Read preferences (rootless path first, then standard path, then CFPreferences fallback).
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:WA360_PREFS_PATH];
    if (!prefs) {
        prefs = [NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/dev.sam2ross.wa360.plist"];
    }
    if (!prefs) {
        CFDictionaryRef cfPrefs = CFPreferencesCopyMultiple(NULL, (__bridge CFStringRef)WA360_PREFS_DOMAIN,
                                                            kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
        if (cfPrefs) {
            prefs = CFBridgingRelease(cfPrefs);
        }
    }
    if (![prefs isKindOfClass:[NSDictionary class]]) prefs = @{};

    gWA360.enabled              = WA360BoolPref(prefs, @"Enabled", YES);
    gWA360.includeBusiness      = WA360BoolPref(prefs, @"IncludeBusiness", YES);
    gWA360.useCustomProfile     = WA360BoolPref(prefs, @"UseCustomProfile", NO);
    gWA360.spoofOSPrimitives    = WA360BoolPref(prefs, @"SpoofOSPrimitives", YES);
    gWA360.spoofNetworkPayloads = WA360BoolPref(prefs, @"SpoofNetworkPayloads", YES);
    gWA360.suppressAttestAndJB  = WA360BoolPref(prefs, @"SuppressAttestAndJB", YES);
    gWA360.bypassExpiry         = WA360BoolPref(prefs, @"BypassExpiry", YES);
    gWA360.hideBannersAndAlerts = WA360BoolPref(prefs, @"HideBannersAndAlerts", YES);

    NSString *ver = nil, *build = nil, *darwin = nil, *cfnet = nil;
    WA360LookupDefaultProfileForModel(gWA360DeviceModel, &ver, &build, &darwin, &cfnet);

    if (gWA360.useCustomProfile) {
        NSString *cVer = [prefs[@"CustomVersion"] isKindOfClass:[NSString class]] ? [prefs[@"CustomVersion"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
        NSString *cBld = [prefs[@"CustomBuild"] isKindOfClass:[NSString class]] ? [prefs[@"CustomBuild"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
        NSString *cDar = [prefs[@"CustomDarwin"] isKindOfClass:[NSString class]] ? [prefs[@"CustomDarwin"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
        NSString *cCfn = [prefs[@"CustomCFNetwork"] isKindOfClass:[NSString class]] ? [prefs[@"CustomCFNetwork"] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
        if (WA360ValidVersionString(cVer)) ver = cVer;
        if (WA360ValidBuildString(cBld)) build = cBld;
        if (WA360ValidNumericTuple(cDar)) darwin = cDar;
        if (WA360ValidNumericTuple(cCfn)) cfnet = cCfn;
    }

    // Optional quick text override in container: Documents/WA360.spoof ("<version> <build> [darwin] [cfnetwork]")
    if (docs.length) {
        NSString *overrideText = [NSString stringWithContentsOfFile:[docs stringByAppendingPathComponent:@"WA360.spoof"]
                                                           encoding:NSUTF8StringEncoding error:nil];
        if (overrideText.length) {
            NSArray<NSString *> *toks = [[overrideText stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                                         componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            NSMutableArray<NSString *> *clean = [NSMutableArray array];
            for (NSString *t in toks) if (t.length) [clean addObject:t];
            if (clean.count >= 1 && WA360ValidVersionString(clean[0])) ver = clean[0];
            if (clean.count >= 2 && WA360ValidBuildString(clean[1])) build = clean[1];
            if (clean.count >= 3 && WA360ValidNumericTuple(clean[2])) darwin = clean[2];
            if (clean.count >= 4 && WA360ValidNumericTuple(clean[3])) cfnet = clean[3];
        }
    }

    gWA360FakeVersion = [ver copy];
    gWA360FakeUnderscored = [gWA360FakeVersion stringByReplacingOccurrencesOfString:@"." withString:@"_"];
    gWA360FakeBuild = [build copy];
    gWA360FakeDarwin = [darwin copy];
    gWA360FakeCFNetwork = [cfnet copy];
    gWA360.targetOS = WA360ParseVersion(gWA360FakeVersion);

    strlcpy(gWA360FakeVersionC, gWA360FakeVersion.UTF8String, sizeof(gWA360FakeVersionC));
    strlcpy(gWA360FakeBuildC, gWA360FakeBuild.UTF8String, sizeof(gWA360FakeBuildC));
    strlcpy(gWA360FakeDarwinC, gWA360FakeDarwin.UTF8String, sizeof(gWA360FakeDarwinC));
    if (gWA360FakeCFNetworkCF) { CFRelease(gWA360FakeCFNetworkCF); gWA360FakeCFNetworkCF = NULL; }
    if (gWA360FakeCFNetwork.length) gWA360FakeCFNetworkCF = (CFStringRef)CFBridgingRetain(gWA360FakeCFNetwork);

    // Never downgrade reported OS on a device already running a newer iOS.
    gWA360.spoofActive = gWA360.enabled && gWA360.targetOS.majorVersion > 0 &&
                         WA360CompareOS(gWA360.realOS, gWA360.targetOS) == NSOrderedAscending;
}

void WA360RecordHook(NSString *category, NSString *name, BOOL installed) {
    if (!category.length || !name.length) return;
    os_unfair_lock_lock(&gWA360StatusLock);
    if (!gWA360HookStatus) gWA360HookStatus = [NSMutableDictionary dictionary];
    NSMutableDictionary *cat = gWA360HookStatus[category];
    if (!cat) { cat = [NSMutableDictionary dictionary]; gWA360HookStatus[category] = cat; }
    cat[name] = @(installed);
    os_unfair_lock_unlock(&gWA360StatusLock);
}

void WA360WriteStatusSnapshot(void) {
    NSMutableDictionary *hooksCopy = [NSMutableDictionary dictionary];
    NSInteger installedCount = 0, totalCount = 0;
    os_unfair_lock_lock(&gWA360StatusLock);
    for (NSString *cat in gWA360HookStatus) {
        NSDictionary *items = [gWA360HookStatus[cat] copy];
        hooksCopy[cat] = items;
        for (NSNumber *v in items.allValues) {
            totalCount++;
            if (v.boolValue) installedCount++;
        }
    }
    os_unfair_lock_unlock(&gWA360StatusLock);

    NSString *appVer = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    if (![appVer isKindOfClass:[NSString class]]) appVer = @"Unknown";
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier ?: @"Unknown";

    NSDictionary *snapshot = @{
        @"timestamp": [NSDate date],
        @"bundleID": bundleID,
        @"appVersion": appVer,
        @"deviceModel": gWA360DeviceModel ?: @"",
        @"realVersion": gWA360RealVersion ?: @"",
        @"spoofActive": @(gWA360.spoofActive),
        @"fakeVersion": gWA360FakeVersion ?: @"",
        @"fakeBuild": gWA360FakeBuild ?: @"",
        @"fakeDarwin": gWA360FakeDarwin ?: @"",
        @"fakeCFNetwork": gWA360FakeCFNetwork ?: @"",
        @"hooksInstalled": @(installedCount),
        @"hooksTotal": @(totalCount),
        @"hooks": hooksCopy,
    };

    // Write to rootless shared preferences folder (accessible from Settings.app) and app Documents.
    [snapshot writeToFile:WA360_STATUS_PATH atomically:YES];
    NSString *docs = WA360DocumentsDir();
    if (docs.length) {
        NSString *dir = [docs stringByAppendingPathComponent:@"WA360"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        [snapshot writeToFile:[dir stringByAppendingPathComponent:@"status.plist"] atomically:YES];
    }
}

#import "WA360Text.h"
#include <string.h>
#include <stdio.h>

void WA360RewriteKernelVersionBuffer(char *buf, size_t cap, const char *newDarwin) {
    if (!buf || !newDarwin || newDarwin[0] == '\0' || cap == 0) return;
    static const char prefix[] = "Darwin Kernel Version ";
    char *p = strstr(buf, prefix);
    if (!p) return;
    p += sizeof(prefix) - 1;
    char *end = p;
    while (*end && *end != ':' && *end != ' ') end++;
    char tail[512];
    strlcpy(tail, end, sizeof(tail));
    size_t room = cap - (size_t)(p - buf);
    snprintf(p, room, "%s%s", newDarwin, tail);
}

static BOOL WA360MatchesRealVersion(NSString *candidate, NSString *realFull, NSString *realMajorMinor) {
    if (!candidate.length) return NO;
    return (realFull.length && [candidate isEqualToString:realFull]) ||
           (realMajorMinor.length && [candidate isEqualToString:realMajorMinor]);
}

static NSString *WA360ReplaceRegexMatchIfReal(NSString *input,
                                              NSString *pattern,
                                              NSString *realFull,
                                              NSString *realMajorMinor,
                                              NSString *fakeFull) {
    if (!input.length || !fakeFull.length) return input;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:pattern options:0 error:nil];
    if (!re) return input;
    NSArray<NSTextCheckingResult *> *matches = [re matchesInString:input options:0 range:NSMakeRange(0, input.length)];
    if (!matches.count) return input;
    NSMutableString *out = nil;
    for (NSInteger i = (NSInteger)matches.count - 1; i >= 0; i--) {
        NSRange r = matches[i].range;
        if (r.location == NSNotFound || r.length == 0) continue;
        NSString *cur = [input substringWithRange:r];
        if (WA360MatchesRealVersion(cur, realFull, realMajorMinor) && ![cur isEqualToString:fakeFull]) {
            if (!out) out = [input mutableCopy];
            [out replaceCharactersInRange:r withString:fakeFull];
        }
    }
    return out ?: input;
}

NSString *WA360RewriteUserAgent(NSString *ua,
                                NSString *realFull,
                                NSString *realMajorMinor,
                                NSString *realUnderscored,
                                NSString *fakeFull,
                                NSString *fakeUnderscored) {
    if (![ua isKindOfClass:[NSString class]] || !ua.length || ua.length > 8192) return ua;
    if (!fakeFull.length) return ua;

    NSString *out = ua;

    // 1. WebKit style: "CPU iPhone OS 17_3_1" / "CPU OS 17_3_1" / "OS 17_3"
    if (realUnderscored.length && fakeUnderscored.length) {
        out = [out stringByReplacingOccurrencesOfString:[@"OS " stringByAppendingString:realUnderscored]
                                             withString:[@"OS " stringByAppendingString:fakeUnderscored]];
        NSString *realMMUnderscored = [realMajorMinor stringByReplacingOccurrencesOfString:@"." withString:@"_"];
        if (realMMUnderscored.length && ![realMMUnderscored isEqualToString:realUnderscored]) {
            out = [out stringByReplacingOccurrencesOfString:[NSString stringWithFormat:@"OS %@ ", realMMUnderscored]
                                                 withString:[NSString stringWithFormat:@"OS %@ ", fakeUnderscored]];
        }
    }

    // 2. Dotted "OS 17.3.1" or "iOS/17.3.1" or "iOS 17.3.1" (WhatsApp HTTP UA: "WhatsApp/26.x iOS/17.3.1 Device/iPhone16,1")
    out = WA360ReplaceRegexMatchIfReal(out, @"(?<=iOS[/ ])[0-9]+\\.[0-9]+(?:\\.[0-9]+)?", realFull, realMajorMinor, fakeFull);
    out = WA360ReplaceRegexMatchIfReal(out, @"(?<=\\bOS )[0-9]+\\.[0-9]+(?:\\.[0-9]+)?", realFull, realMajorMinor, fakeFull);

    // 3. Facebook / Tigon / GraphQL style: ";FBSV/17.3.1;" or ";FBSV/17.3.1]"
    out = WA360ReplaceRegexMatchIfReal(out, @"(?<=;FBSV/)[0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?=;|\\])", realFull, realMajorMinor, fakeFull);

    // 4. Generic WhatsApp "/17.3.1 Device/" pattern
    out = WA360ReplaceRegexMatchIfReal(out, @"(?<=/)[0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?= Device/)", realFull, realMajorMinor, fakeFull);

    return out;
}

BOOL WA360IsSystemVersionPath(id pathOrURL) {
    NSString *path = nil;
    if ([pathOrURL isKindOfClass:[NSURL class]]) {
        NSURL *u = (NSURL *)pathOrURL;
        if (!u.isFileURL || u.host.length > 0) return NO;
        path = u.path;
    } else if ([pathOrURL isKindOfClass:[NSString class]]) {
        path = (NSString *)pathOrURL;
    }
    if (!path.length) return NO;
    return [path isEqualToString:@"/System/Library/CoreServices/SystemVersion.plist"] ||
           [path isEqualToString:@"/System/Library/CoreServices//SystemVersion.plist"];
}

BOOL WA360IsSystemVersionDict(CFTypeRef obj) {
    if (!obj || CFGetTypeID(obj) != CFDictionaryGetTypeID()) return NO;
    CFDictionaryRef d = (CFDictionaryRef)obj;
    return CFDictionaryContainsKey(d, CFSTR("ProductVersion")) &&
           CFDictionaryContainsKey(d, CFSTR("ProductBuildVersion"));
}

NSDictionary *WA360RewriteSystemVersionDict(NSDictionary *dict, NSString *fakeVersion, NSString *fakeBuild) {
    if (![dict isKindOfClass:[NSDictionary class]] || !fakeVersion.length || !fakeBuild.length) return dict;
    if (![dict[@"ProductVersion"] isKindOfClass:[NSString class]] ||
        ![dict[@"ProductBuildVersion"] isKindOfClass:[NSString class]]) {
        return dict;
    }
    NSMutableDictionary *copy = [dict mutableCopy];
    copy[@"ProductVersion"] = fakeVersion;
    copy[@"ProductBuildVersion"] = fakeBuild;
    return [dict isKindOfClass:[NSMutableDictionary class]] ? copy : [NSDictionary dictionaryWithDictionary:copy];
}

NSData *WA360RewriteSystemVersionData(NSData *data, NSString *fakeVersion, NSString *fakeBuild) {
    if (![data isKindOfClass:[NSData class]] || !data.length || data.length > (1 << 20)) return data;
    NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
    id parsed = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:&fmt error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) return data;
    NSDictionary *rewritten = WA360RewriteSystemVersionDict((NSDictionary *)parsed, fakeVersion, fakeBuild);
    if (rewritten == parsed) return data;
    if (fmt != NSPropertyListXMLFormat_v1_0 && fmt != NSPropertyListBinaryFormat_v1_0) {
        fmt = NSPropertyListXMLFormat_v1_0;
    }
    NSData *out = [NSPropertyListSerialization dataWithPropertyList:rewritten format:fmt options:0 error:nil];
    if (!out) return data;
    return [data isKindOfClass:[NSMutableData class]] ? [out mutableCopy] : out;
}

NSString *WA360NormalizeText(NSString *rawText) {
    if (![rawText isKindOfClass:[NSString class]] || !rawText.length) return @"";
    NSString *text = rawText.precomposedStringWithCanonicalMapping ?: rawText;
    static NSCharacterSet *special = nil;
    static NSArray<NSString *> *stripList = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        special = [NSCharacterSet characterSetWithCharactersInString:
                   @"\u00A0\u202F\u2018\u2019\u200B\u200C\u200D\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069"];
        stripList = @[
            @"\u200B", @"\u200C", @"\u200D", @"\u200E", @"\u200F",
            @"\u202A", @"\u202B", @"\u202C", @"\u202D", @"\u202E",
            @"\u2066", @"\u2067", @"\u2068", @"\u2069"
        ];
    });
    if ([text rangeOfCharacterFromSet:special].location == NSNotFound) return text;
    NSMutableString *clean = [text mutableCopy];
    [clean replaceOccurrencesOfString:@"\u00A0" withString:@" " options:0 range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"\u202F" withString:@" " options:0 range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"\u2019" withString:@"'" options:0 range:NSMakeRange(0, clean.length)];
    [clean replaceOccurrencesOfString:@"\u2018" withString:@"'" options:0 range:NSMakeRange(0, clean.length)];
    for (NSString *ch in stripList) {
        [clean replaceOccurrencesOfString:ch withString:@"" options:0 range:NSMakeRange(0, clean.length)];
    }
    return clean;
}

BOOL WA360TextIsOSUpdateWarning(NSString *rawText) {
    if (![rawText isKindOfClass:[NSString class]] || !rawText.length) return NO;
    NSString *norm = WA360NormalizeText(rawText);

    static const char *const kPhrases[] = {
        // English
        "iOS update required",
        "Update your software to protect your account",
        "software to log back in",
        "Update your phone's software",
        "Update your phone to a newer version of iOS",
        "stop supporting this version of iOS",
        "Update to the latest version of iOS",
        "unsupported version of iOS",
        "WhatsApp will stop supporting",
        "no longer supports older versions of iOS",
        "no longer supports your phone",
        "New registrations are no longer allowed on this device",
        "Settings > General > Software Update",
        // Hebrew
        "נדרש עדכון iOS",
        "עדכנו את התוכנה",
        "עדכן את התוכנה",
        "עדכנו את גרסת ה-iOS",
        "עדכן לגרסת iOS",
        "יפסיק לתמוך בגרסה זו של iOS",
        "אינה נתמכת עוד",
        "הגדרות > כללי > עדכון תוכנה",
        // Arabic
        "تحديث نظام iOS",
        "الإصدارات القديمة من iOS",
        "آخر إصدار من iOS",
        "سوف يتوقف واتساب عن دعم هذا الإصدار من iOS",
        "تحديث برنامج هاتفك",
        "الإعدادات > عام > تحديث البرنامج",
        // Spanish
        "actualización de iOS",
        "versiones anteriores de iOS",
        "dejará de ser compatible con esta versión de iOS",
        "actualiza el software de tu teléfono",
        // Portuguese
        "atualização do iOS",
        "deixará de ser compatível com esta versão do iOS",
        "atualize o software do seu aparelho",
        // French
        "mise à jour iOS",
        "ne prendra plus en charge cette version d'iOS",
        "mettez à jour le logiciel de votre téléphone",
        // German
        "iOS-Update erforderlich",
        "unterstützt diese iOS-Version nicht mehr",
        "aktualisiere die Software deines Telefons",
        // Italian
        "aggiornamento di iOS",
        "non supporterà più questa versione di iOS",
        "aggiorna il software del telefono",
        // Russian
        "обновление iOS",
        "прекратит поддержку этой версии iOS",
        "Обновите iOS до последней версии",
        // Turkish
        "iOS güncellemesi gerekli",
        "telefonunuzun yazılımını güncelleyin",
        "bu iOS sürümünü desteklemeye son verecek",
        // Chinese / Japanese / Korean
        "需要更新 iOS",
        "更新 iOS",
        "停止支持此版本的 iOS",
        "不再支持旧版 iOS",
        "iOSのアップデートが必要",
        "このバージョンのiOSのサポートを終了",
        "iOS 업데이트 필요",
        "이 버전의 iOS 지원을 중단",
    };

    for (size_t i = 0; i < sizeof(kPhrases) / sizeof(kPhrases[0]); i++) {
        NSString *needle = [NSString stringWithUTF8String:kPhrases[i]];
        if (needle.length && [norm rangeOfString:needle options:(NSCaseInsensitiveSearch | NSLiteralSearch)].location != NSNotFound) {
            return YES;
        }
    }
    return NO;
}

BOOL WA360IsBlockedLockoutVCClassName(NSString *className) {
    if (![className isKindOfClass:[NSString class]] || !className.length) return NO;
    return [className containsString:@"WAExpired"] ||
           [className containsString:@"BuildExpired"] ||
           [className containsString:@"OSDeprecated"] ||
           [className containsString:@"PlatformDeprecated"] ||
           [className containsString:@"UnsupportedOS"] ||
           [className containsString:@"DeviceNotSupported"] ||
           [className containsString:@"JailbrokenDeviceNotSupported"];
}

BOOL WA360IsBannerLikeClassName(NSString *className) {
    if (![className isKindOfClass:[NSString class]] || !className.length) return NO;
    return [className containsString:@"Banner"] ||
           [className containsString:@"Notice"] ||
           [className containsString:@"Promotion"];
}

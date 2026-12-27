#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Rewrites "Darwin Kernel Version XX.Y.Z: ..." in-place with newDarwin.
void WA360RewriteKernelVersionBuffer(char *buf, size_t cap, const char *newDarwin);

// Rewrites OS versions inside WhatsApp HTTP, Tigon, FOA, GraphQL, Facebook ("FBSV/"),
// and WebKit ("CPU iPhone OS 17_3_1") User-Agent strings.
NSString *WA360RewriteUserAgent(NSString *ua,
                                NSString *realFull,
                                NSString *realMajorMinor,
                                NSString *realUnderscored,
                                NSString *fakeFull,
                                NSString *fakeUnderscored);

// Checks whether a path or NSURL points to /System/Library/CoreServices/SystemVersion.plist.
BOOL WA360IsSystemVersionPath(id _Nullable pathOrURL);

// Checks whether a dictionary looks like SystemVersion.plist (ProductVersion + ProductBuildVersion).
BOOL WA360IsSystemVersionDict(CFTypeRef _Nullable obj);

// Returns a copy of SystemVersion.plist dictionary with ProductVersion and ProductBuildVersion replaced.
NSDictionary * _Nullable WA360RewriteSystemVersionDict(NSDictionary * _Nullable dict,
                                                       NSString *fakeVersion,
                                                       NSString *fakeBuild);

// Rewrites raw XML/binary plist NSData of SystemVersion.plist.
NSData * _Nullable WA360RewriteSystemVersionData(NSData * _Nullable data,
                                                 NSString *fakeVersion,
                                                 NSString *fakeBuild);

// Normalizes Unicode spaces, smart quotes, and zero-width/bidi formatting marks.
NSString *WA360NormalizeText(NSString *rawText);

// Returns YES if text matches known WhatsApp OS-update / deprecation warnings across major locales.
BOOL WA360TextIsOSUpdateWarning(NSString * _Nullable rawText);

// Returns YES if a UIViewController class name is a known WhatsApp expiry/deprecation/JB lockout screen.
BOOL WA360IsBlockedLockoutVCClassName(NSString * _Nullable className);

// Returns YES if a UIView class name looks like a banner/notice/promotion container.
BOOL WA360IsBannerLikeClassName(NSString * _Nullable className);

NS_ASSUME_NONNULL_END

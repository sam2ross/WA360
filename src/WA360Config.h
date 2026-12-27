#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Rootless Dopamine grants every sandboxed app read-write access to /var/jb/var/mobile,
// and cfprefsd redirects non-Apple preference plists to /var/jb/var/mobile/Library/Preferences.
#define WA360_PREFS_DOMAIN   @"dev.sam2ross.wa360"
#define WA360_PREFS_PATH     @"/var/jb/var/mobile/Library/Preferences/dev.sam2ross.wa360.plist"
#define WA360_STATUS_PATH    @"/var/jb/var/mobile/Library/Preferences/dev.sam2ross.wa360.status.plist"

typedef struct {
    BOOL enabled;
    BOOL includeBusiness;
    BOOL spoofActive;           // YES only when enabled && realOS < targetOS
    BOOL useCustomProfile;

    BOOL spoofOSPrimitives;     // UIDevice, NSProcessInfo, sysctl, uname, SystemVersion.plist, CFNetwork, WKWebView
    BOOL spoofNetworkPayloads;  // WASystemVersion, HTTP/FOA/GraphQL UAs, XMPP ClientPayload, TerminationReporter, WamEventDaily
    BOOL suppressAttestAndJB;   // DCAppAttestService, WAAttestation, /v2/code jailbroken, WAGetIsDeviceJailbroken, log uploaders
    BOOL bypassExpiry;          // NSUserDefaults, WARootVC state 12 / expireBuild / isBuildExpired, SharedModules deprecation
    BOOL hideBannersAndAlerts;  // QP filter, WADeprecationBanner, QuickPromotions, WABannersManager, WDSBanner, UIVC alerts/modals

    NSOperatingSystemVersion realOS;
    NSOperatingSystemVersion targetOS;
} WA360Settings;

// Singleton runtime config loaded once at process launch (no disk I/O inside hooks).
extern WA360Settings gWA360;
extern NSString *gWA360RealVersion;       // e.g. "17.3.1"
extern NSString *gWA360RealMajorMinor;    // e.g. "17.3"
extern NSString *gWA360RealUnderscored;   // e.g. "17_3_1"
extern NSString *gWA360FakeVersion;       // e.g. "27.3.1"
extern NSString *gWA360FakeUnderscored;   // e.g. "27_3_1"
extern NSString *gWA360FakeBuild;         // e.g. "24C101"
extern NSString *gWA360FakeDarwin;        // e.g. "27.3.0"
extern NSString *gWA360FakeCFNetwork;     // e.g. "3896.300.71.2.4"
extern NSString *gWA360DeviceModel;       // e.g. "iPhone16,1"

extern char gWA360FakeVersionC[32];
extern char gWA360FakeBuildC[32];
extern char gWA360FakeDarwinC[32];
extern CFStringRef _Nullable gWA360FakeCFNetworkCF;

void WA360LoadConfiguration(void);
NSComparisonResult WA360CompareOS(NSOperatingSystemVersion a, NSOperatingSystemVersion b);
BOOL WA360ValidVersionString(NSString * _Nullable s);
BOOL WA360ValidBuildString(NSString * _Nullable s);
BOOL WA360ValidNumericTuple(NSString * _Nullable s);
void WA360LookupDefaultProfileForModel(NSString *model,
                                       NSString * _Nonnull * _Nonnull outVer,
                                       NSString * _Nonnull * _Nonnull outBuild,
                                       NSString * _Nonnull * _Nonnull outDarwin,
                                       NSString * _Nonnull * _Nonnull outCFNetwork);

// Diagnostics: thread-safe hook registry persisted to WA360_STATUS_PATH.
void WA360RecordHook(NSString *category, NSString *name, BOOL installed);
void WA360WriteStatusSnapshot(void);

NS_ASSUME_NONNULL_END

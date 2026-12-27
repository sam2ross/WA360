#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import "../src/WA360Config.h"

// Minimal forward declarations for Apple's Preferences.framework (loaded in Settings.app).
// Linked with -Wl,-undefined,dynamic_lookup so no private SDK headers or TBDs are needed,
// and we intentionally avoid direct ivar access (_specifiers) so no _OBJC_IVAR_$_ symbols are imported.
@interface PSSpecifier : NSObject
- (id)propertyForKey:(NSString *)key;
- (void)setProperty:(id)value forKey:(NSString *)key;
@end

@interface PSListController : UIViewController
- (NSArray *)loadSpecifiersFromPlistName:(NSString *)name target:(id)target;
- (void)reloadSpecifiers;
- (void)viewDidLoad;
@end

@interface WA360RootListController : PSListController
@property (nonatomic, strong) NSArray *wa360CachedSpecifiers;
@end

@implementation WA360RootListController

static NSString *WA360ActivePrefsPath(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:@"/var/jb"]) {
        return WA360_PREFS_PATH;
    }
    return @"/var/mobile/Library/Preferences/dev.sam2ross.wa360.plist";
}

static NSString *WA360ActiveStatusPath(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:@"/var/jb"]) {
        return WA360_STATUS_PATH;
    }
    return @"/var/mobile/Library/Preferences/dev.sam2ross.wa360.status.plist";
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"WA360";
}

- (NSArray *)specifiers {
    Ivar ivar = class_getInstanceVariable(objc_getClass("PSListController"), "_specifiers");
    NSArray *existing = ivar ? object_getIvar(self, ivar) : self.wa360CachedSpecifiers;
    if (!existing) {
        NSArray *loaded = [self loadSpecifiersFromPlistName:@"Root" target:self];
        self.wa360CachedSpecifiers = loaded;
        if (ivar) {
            object_setIvar(self, ivar, loaded);
        }
        existing = loaded;
    }
    return existing;
}

- (NSMutableDictionary *)wa360ReadPrefsDict {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:WA360ActivePrefsPath()];
    if ([d isKindOfClass:[NSDictionary class]]) {
        return [d mutableCopy];
    }
    return [NSMutableDictionary dictionary];
}

- (void)wa360WritePrefsDict:(NSDictionary *)dict {
    NSString *path = WA360ActivePrefsPath();
    NSString *dir = [path stringByDeletingLastPathComponent];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    [dict writeToFile:path atomically:YES];
    for (NSString *key in dict) {
        CFPreferencesSetAppValue((__bridge CFStringRef)key,
                                 (__bridge CFPropertyListRef)dict[key],
                                 (__bridge CFStringRef)WA360_PREFS_DOMAIN);
    }
    CFPreferencesAppSynchronize((__bridge CFStringRef)WA360_PREFS_DOMAIN);
}

- (id)readPreferenceValue:(PSSpecifier *)specifier {
    NSString *key = [specifier propertyForKey:@"key"];
    if (!key.length) return [specifier propertyForKey:@"default"];
    NSDictionary *prefs = [self wa360ReadPrefsDict];
    id val = prefs[key];
    return val ?: [specifier propertyForKey:@"default"];
}

- (void)setPreferenceValue:(id)value specifier:(PSSpecifier *)specifier {
    NSString *key = [specifier propertyForKey:@"key"];
    if (!key.length) return;
    NSMutableDictionary *prefs = [self wa360ReadPrefsDict];
    id stored = value;
    if ([stored isKindOfClass:[NSString class]]) {
        NSString *trimmed = [(NSString *)stored stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        stored = trimmed.length ? trimmed : nil;
    }
    if (stored) {
        prefs[key] = stored;
    } else {
        [prefs removeObjectForKey:key];
    }
    [self wa360WritePrefsDict:prefs];
}

- (void)showLiveStatus:(PSSpecifier *)specifier {
    (void)specifier;
    NSDictionary *status = [NSDictionary dictionaryWithContentsOfFile:WA360ActiveStatusPath()];
    NSString *title = @"WA360 Hook Status";
    NSString *message = nil;

    if (![status isKindOfClass:[NSDictionary class]] || !status.count) {
        message = @"No status snapshot yet.\n\nOpen WhatsApp once after installing WA360, then tap View Live Hook Status again.";
    } else {
        BOOL active = [status[@"spoofActive"] boolValue];
        NSString *realVer = status[@"realVersion"] ?: @"?";
        NSString *fakeVer = status[@"fakeVersion"] ?: @"?";
        NSString *fakeBuild = status[@"fakeBuild"] ?: @"?";
        NSString *fakeDarwin = status[@"fakeDarwin"] ?: @"?";
        NSString *fakeCFNet = status[@"fakeCFNetwork"] ?: @"?";
        NSString *model = status[@"deviceModel"] ?: @"?";
        NSString *appVer = status[@"appVersion"] ?: @"?";
        NSNumber *installed = status[@"hooksInstalled"] ?: @0;
        NSNumber *total = status[@"hooksTotal"] ?: @0;

        NSMutableString *buf = [NSMutableString string];
        [buf appendFormat:@"State: %@\n", active ? @"ACTIVE" : @"INACTIVE"];
        [buf appendFormat:@"Device: %@ (Real iOS %@)\n", model, realVer];
        [buf appendFormat:@"Spoofed: iOS %@ (%@)\n", fakeVer, fakeBuild];
        [buf appendFormat:@"Darwin: %@ | CFNet: %@\n", fakeDarwin, fakeCFNet];
        [buf appendFormat:@"WhatsApp: v%@\n", appVer];
        [buf appendFormat:@"Hooks: %@ / %@ active\n", installed, total];

        NSDictionary *hooks = status[@"hooks"];
        if ([hooks isKindOfClass:[NSDictionary class]] && hooks.count) {
            [buf appendString:@"\nLayers:\n"];
            NSArray<NSString *> *cats = [[hooks allKeys] sortedArrayUsingSelector:@selector(compare:)];
            for (NSString *cat in cats) {
                NSDictionary *items = hooks[cat];
                if (![items isKindOfClass:[NSDictionary class]]) continue;
                NSInteger okCount = 0;
                for (NSNumber *v in items.allValues) if (v.boolValue) okCount++;
                [buf appendFormat:@"• %@: %ld/%lu\n", cat, (long)okCount, (unsigned long)items.count];
            }
        }
        message = buf;
    }

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)resetDefaults:(PSSpecifier *)specifier {
    (void)specifier;
    UIAlertController *confirm = [UIAlertController alertControllerWithTitle:@"Reset WA360 Settings?"
                                                                     message:@"This restores Auto device profile (iOS 27.3.1 / 24C101 on iPhone 15) and enables all 360° protection layers."
                                                              preferredStyle:UIAlertControllerStyleAlert];
    [confirm addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [confirm addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        (void)action;
        [[NSFileManager defaultManager] removeItemAtPath:WA360ActivePrefsPath() error:nil];
        CFPreferencesSetMultiple(NULL,
                                   (__bridge CFArrayRef)@[
                                       @"Enabled", @"IncludeBusiness", @"UseCustomProfile",
                                       @"CustomVersion", @"CustomBuild", @"CustomDarwin", @"CustomCFNetwork",
                                       @"SpoofOSPrimitives", @"SpoofNetworkPayloads", @"SuppressAttestAndJB",
                                       @"BypassExpiry", @"HideBannersAndAlerts"
                                   ],
                                   (__bridge CFStringRef)WA360_PREFS_DOMAIN,
                                   kCFPreferencesCurrentUser,
                                   kCFPreferencesAnyHost);
        CFPreferencesAppSynchronize((__bridge CFStringRef)WA360_PREFS_DOMAIN);
        [self reloadSpecifiers];
    }]];
    [self presentViewController:confirm animated:YES completion:nil];
}

@end

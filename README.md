# WA360

360-degree rootless iOS jailbreak tweak (`iphoneos-arm64`, universal `arm64` + `arm64e`) protecting WhatsApp & WhatsApp Business on older iOS versions (such as iOS 17.3.1 on Dopamine) from iOS-version lockouts, forced re-login blocks, App Attest mismatches, jailbreak flags, expiry screens, and OS update banners.

## Coverage Layers
1. **Caller-Filtered OS & Kernel Primitives**: `UIDevice`, `NSProcessInfo`, `sysctl`/`sysctlbyname` (`kern.osversion`, `kern.osrelease`, `kern.version`), `uname`, `CFPropertyListCreateWithData`, `CFNetwork` bundle version, plus a `gTruthDepth` guard around Meta availability checks so UIKit/SwiftUI never crash.
2. **Complete `SystemVersion.plist` Interception**: `NSDictionary`, `NSData`, `CFPropertyListCreateWithData`, Mach-O rebound `fopen` (`funopen`) and `CFReadStreamCreateWithFile`.
3. **In-App `WKWebView` User-Agent**: Spoofs `CPU iPhone OS XX_Y_Z` without leaking real iOS version.
4. **Network Payloads & Telemetry**: `SharedModules` (`WASystemVersion`, `WASystemVersionFromOSVersion`, `WABuildHTTPUserAgentString`, `METAOSGetVersionString`), XMPP `WAPBClientPayload_UserAgent`, `WamEventDaily` `os_build_number`, Tigon/FOA/GraphQL User-Agents, `METATerminationReporterTerminationReportMetricData`, and an `NSMutableURLRequest` / `NSURLSessionConfiguration` User-Agent catch-all.
5. **Apple App Attest Suppression**: Disables `DCAppAttestService`, `WAABProperties` attestation flags, `RegistrationAttestationManagerImpl`, and `WAAttestationManager` so Apple's SEP-signed attestation certificate never exposes the real kernel OS version.
6. **Registration `/v2/code` & Jailbreak Suppression**: Forces `jailbroken=NO` on `/v2/code`, zeroes `WamEventDaily.iphone_jailbroken`, suppresses log-uploader jailbreak flags, and hooks `METADeviceAppearsJailbroken` / `WADeferredCheckMethodExistsInClassFastCheck`.
7. **Platform Deprecation & Expiry State Machine**: Rebinds/hooks `SharedModules` deprecation APIs, hides `appExpirationDeviceDateFromServer` in `NSUserDefaults`, and blocks `WARootViewController` expired state 12 and expiry sheets.
8. **Multi-Language Banners, Quick Promotions & Modal Alerts**: Blocks OS update banners and prompts in English, Hebrew, Arabic, Spanish, Portuguese, French, German, Italian, Russian, Turkish, Chinese, Japanese, and Korean.
9. **Pre-iOS 17 Camera Safety Guard**: Disables `enable_calling_optic_camera_ios` on real iOS < 17.

## Default Auto Profile
On iPhone 15 (`iPhone16,1`) and other modern iPhones, WA360 automatically reports:
- **iOS**: `27.3.1`
- **Build**: `24C101`
- **Darwin**: `27.3.0`
- **CFNetwork**: `3896.300.71.2.4`

## Configuration
- **Settings.app → WA360** (PreferenceLoader bundle): toggle layers, set custom version/build/Darwin/CFNetwork when future updates are needed, or tap **View Live Hook Status**.
- Optional per-container overrides (also compatible with Crane):
  - `Documents/WA360.spoof`: `<version> <build> [darwin] [cfnetwork]`
  - `Documents/WA360.disabled`: empty file to disable WA360 in that container.

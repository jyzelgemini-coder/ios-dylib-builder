// RosRyuLoginHook.m
// Custom ARM64 iOS library for ROS RYU (rosryu.com).
// Features:
//   1) Content Gate (RosRyuContentVC): checks ros_content.json, downloads missing
//      res/*.npk packs from https://cdn.rosryu.com/ios/ with HTTP Range resume & SHA-256
//      verification BEFORE starting the NeoX engine.
//   2) Login UI (RosRyuLoginVC): displays ros_ryu_logo.png, authenticates via
//      https://api.rosryu.com, stores only opaque session token in Keychain.
//   3) 120 FPS ProMotion CADisplayLink boost + client tamper screenshot reporting.
//
// Compile on macOS:
//   xcrun -sdk iphoneos clang -arch arm64 -dynamiclib -fobjc-arc \
//     -framework UIKit -framework Foundation -framework QuartzCore -framework CoreGraphics \
//     -framework Security -framework SafariServices \
//     -install_name @executable_path/rosauthhook.dylib \
//     -o rosauthhook.dylib RosRyuLoginHook.m

#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <SafariServices/SafariServices.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/vm_prot.h>
#import <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <netdb.h>
#include <netinet/in.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#include <unistd.h>

#define ROS_RYU_TITLE        @"ROS RYU"
#define ROS_RYU_SUBTITLE     @"RULES OF SURVIVAL • CLASSIC 1.X"
#define ROS_RYU_API_BASE     @"https://api.rosryu.com"
#define ROS_RYU_CDN_BASE     @"https://cdn.rosryu.com/ios"
#define ROS_RYU_REGISTER_URL @"https://rosryu.com/api/lregister"
#define ROS_RYU_GAME_HOST_IP "31.56.176.62"
#define ROS_RYU_GAME_PORT    24001

static NSString *const kKeychainService = @"com.ryu.ros.auth";
static NSString *const kKeychainSession = @"session_token";
static NSString *const kKeychainUser    = @"session_user";

static UIWindow *gContentWindow = nil;
static UIWindow *gLoginWindow = nil;
static __weak UIWindow *gPrevKeyWindow = nil;
static NSString *gActiveUser = nil;
static NSString *gActiveToken = nil;
static BOOL gIsAuthenticating = NO;
static BOOL gAntiCheatReported = NO;
static BOOL gDelegateHooked = NO;
static BOOL gEngineStarted = NO;

static id gAppDelegate = nil;
static UIApplication *gAppInstance = nil;
static NSDictionary *gLaunchOptions = nil;

static void (*gOrigSetFPS)(id, SEL, NSInteger) = NULL;
static void (*gOrigSetDelegate)(id, SEL, id) = NULL;
static BOOL (*gOrigDidFinish)(id, SEL, id, id) = NULL;
static void (*gOrigDidBecomeActive)(id, SEL, id) = NULL;
static void (*gOrigWillResignActive)(id, SEL, id) = NULL;
static void (*gOrigDidEnterBg)(id, SEL, id) = NULL;
static void (*gOrigWillEnterFg)(id, SEL, id) = NULL;
static UIInterfaceOrientationMask (*gOrigSupportedOrient)(id, SEL, id, id) = NULL;

static NSString *SafeStr(id v) {
    return [v isKindOfClass:[NSString class]] ? (NSString *)v : nil;
}

// --- Keychain Helpers ---
static void KeychainSet(NSString *account, NSString *value) {
    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kKeychainService,
        (__bridge id)kSecAttrAccount: account
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
    if (!data) return;
    NSMutableDictionary *item = [query mutableCopy];
    item[(__bridge id)kSecValueData] = data;
    item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    SecItemAdd((__bridge CFDictionaryRef)item, NULL);
}

static NSString *KeychainGet(NSString *account) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kKeychainService,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) != errSecSuccess || !result) return nil;
    NSData *data = (__bridge_transfer NSData *)result;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

// --- Device Info & Anti-Cheat ---
static NSString *RosRyuDeviceID(void) {
    return [UIDevice currentDevice].identifierForVendor.UUIDString ?: @"unknown-device";
}

static NSString *RosRyuDeviceModel(void) {
    struct utsname sysInfo;
    uname(&sysInfo);
    return [NSString stringWithCString:sysInfo.machine encoding:NSUTF8StringEncoding] ?: @"iOS";
}

static NSString *RosRyuIOSVersion(void) {
    return [UIDevice currentDevice].systemVersion ?: @"16.0";
}

static NSString *DetectTamperReason(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, sizeof(info));
    if (sysctl(mib, 4, &info, &size, NULL, 0) == 0 && (info.kp_proc.p_flag & P_TRACED) != 0) {
        return @"Debugger attached (P_TRACED)";
    }
    const char *badLibs[] = { "frida", "cycript", "igamegod", "flex", "ssl_kill", "dlgg", "memorypatch" };
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *lower = [[NSString stringWithUTF8String:name] lowercaseString];
        for (size_t j = 0; j < sizeof(badLibs) / sizeof(badLibs[0]); j++) {
            if ([lower containsString:[NSString stringWithUTF8String:badLibs[j]]]) {
                return [NSString stringWithFormat:@"Suspicious injected library: %@", [lower lastPathComponent]];
            }
        }
    }
    return nil;
}

static void CaptureAndReportCheat(NSString *reason) {
    if (gAntiCheatReported || !reason.length) return;
    gAntiCheatReported = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *win = nil;
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (w.isKeyWindow) { win = w; break; }
        }
        if (!win) win = [UIApplication sharedApplication].windows.firstObject;

        NSString *shotB64 = @"";
        if (win && win.bounds.size.width > 0) {
            UIGraphicsImageRendererFormat *fmt = [UIGraphicsImageRendererFormat defaultFormat];
            fmt.scale = 1.0;
            UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithSize:win.bounds.size format:fmt];
            UIImage *img = [renderer imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
                [win drawViewHierarchyInRect:win.bounds afterScreenUpdates:NO];
            }];
            NSData *jpg = UIImageJPEGRepresentation(img, 0.55);
            if (jpg.length > 0 && jpg.length < 1800000) {
                shotB64 = [jpg base64EncodedStringWithOptions:0];
            }
        }
        NSDictionary *payload = @{
            @"session": KeychainGet(kKeychainSession) ?: @"",
            @"username": gActiveUser ?: KeychainGet(kKeychainUser) ?: @"unknown",
            @"device_id": RosRyuDeviceID(),
            @"device_model": RosRyuDeviceModel(),
            @"reason": reason,
            @"screenshot_b64": shotB64
        };
        NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/v2/ros/anticheat/report", ROS_RYU_API_BASE]];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
        req.HTTPMethod = @"POST";
        [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        req.HTTPBody = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
        [[[NSURLSession sharedSession] dataTaskWithRequest:req] resume];
    });
}

// --- UniSDK Handoff & 120 FPS ---
static void RosRyuStampUniSDK(NSString *username, NSString *token) {
    if (!username.length || !token.length) return;
    gActiveUser = [username copy];
    gActiveToken = [token copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        Class mgrCls = NSClassFromString(@"NtSdkMgr");
        SEL getInstSel = NSSelectorFromString(@"getInst");
        id mgr = (mgrCls && [mgrCls respondsToSelector:getInstSel])
            ? ((id (*)(id, SEL))objc_msgSend)(mgrCls, getInstSel)
            : nil;
        SEL setPropStr = NSSelectorFromString(@"setPropStr:as:");
        SEL setPropInt = NSSelectorFromString(@"setPropInt:as:");
        if (mgr && [mgr respondsToSelector:setPropStr]) {
            ((void (*)(id, SEL, NSString *, NSString *))objc_msgSend)(mgr, setPropStr, @"NT_UID", username);
            ((void (*)(id, SEL, NSString *, NSString *))objc_msgSend)(mgr, setPropStr, @"SESSION", token);
            ((void (*)(id, SEL, NSString *, NSString *))objc_msgSend)(mgr, setPropStr, @"LOGIN_STAT", @"1");
        }
        if (mgr && [mgr respondsToSelector:setPropInt]) {
            ((void (*)(id, SEL, NSString *, int))objc_msgSend)(mgr, setPropInt, @"login_state", 1);
        }
        [[NSNotificationCenter defaultCenter] postNotificationName:@"NT_NOTIFICATION_LOGIN" object:nil userInfo:@{@"LOGIN_STAT": @1}];
    });
}

static void hooked_setPreferredFramesPerSecond(id self, SEL _cmd, NSInteger fps) {
    NSInteger maxFPS = [UIScreen mainScreen].maximumFramesPerSecond;
    NSInteger target = (maxFPS >= 120) ? 120 : MAX(fps, maxFPS);
    if (gOrigSetFPS) gOrigSetFPS(self, _cmd, target);
    if (@available(iOS 15.0, *)) {
        if ([self respondsToSelector:@selector(setPreferredFrameRateRange:)] && maxFPS >= 120) {
            ((CADisplayLink *)self).preferredFrameRateRange = CAFrameRateRangeMake(60, 120, 120);
        }
    }
}

// --- Content Manifest & CDN Downloader ---
@interface RosRyuPack : NSObject
@property (nonatomic, copy) NSString *path;
@property (nonatomic, assign) long long size;
@property (nonatomic, copy) NSString *sha256;
@property (nonatomic, assign) BOOL optional;
@end
@implementation RosRyuPack
@end

static NSString *RosRyuDocsPath(void) {
    return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
}

static NSString *RosRyuStoreDir(void) {
    NSString *appSup = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject;
    return [appSup stringByAppendingPathComponent:@"ros_content"];
}

static NSString *RosRyuSHA256File(NSString *path) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return nil;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    while (1) {
        @autoreleasepool {
            NSData *chunk = [fh readDataOfLength:262144];
            if (chunk.length == 0) break;
            CC_SHA256_Update(&ctx, chunk.bytes, (CC_LONG)chunk.length);
        }
    }
    [fh closeFile];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSArray<RosRyuPack *> *RosRyuLoadManifest(void) {
    NSString *manifestPath = [[NSBundle mainBundle] pathForResource:@"ros_content" ofType:@"json"];
    if (!manifestPath) return @[];
    NSData *data = [NSData dataWithContentsOfFile:manifestPath];
    if (!data) return @[];
    NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    NSArray *items = json[@"files"];
    if (![items isKindOfClass:[NSArray class]]) return @[];
    NSMutableArray<RosRyuPack *> *packs = [NSMutableArray array];
    for (NSDictionary *d in items) {
        if (![d isKindOfClass:[NSDictionary class]]) continue;
        RosRyuPack *p = [[RosRyuPack alloc] init];
        p.path = d[@"path"] ?: @"";
        p.size = [d[@"size"] longLongValue];
        p.sha256 = [(d[@"sha256"] ?: @"") lowercaseString];
        p.optional = [d[@"optional"] boolValue];
        if (p.path.length && p.size > 0) [packs addObject:p];
    }
    return packs;
}

static BOOL RosRyuLinkLivePack(RosRyuPack *pack, NSString *verifiedStorePath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *livePath = [RosRyuDocsPath() stringByAppendingPathComponent:pack.path];
    [fm createDirectoryAtPath:[livePath stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
    if ([fm fileExistsAtPath:livePath]) {
        NSDictionary *attrs = [fm attributesOfItemAtPath:livePath error:nil];
        if ([attrs fileSize] == (unsigned long long)pack.size) return YES;
        [fm removeItemAtPath:livePath error:nil];
    }
    NSError *err = nil;
    if ([fm linkItemAtPath:verifiedStorePath toPath:livePath error:&err]) return YES;
    if ([fm createSymbolicLinkAtPath:livePath withDestinationPath:verifiedStorePath error:&err]) return YES;
    return [fm copyItemAtPath:verifiedStorePath toPath:livePath error:&err];
}

static BOOL RosRyuIsPackReady(RosRyuPack *pack) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *bundlePath = [[NSBundle mainBundle].bundlePath stringByAppendingPathComponent:pack.path];
    if ([fm fileExistsAtPath:bundlePath]) {
        NSDictionary *attrs = [fm attributesOfItemAtPath:bundlePath error:nil];
        if ([attrs fileSize] == (unsigned long long)pack.size) return YES;
    }
    NSString *livePath = [RosRyuDocsPath() stringByAppendingPathComponent:pack.path];
    if ([fm fileExistsAtPath:livePath]) {
        NSDictionary *attrs = [fm attributesOfItemAtPath:livePath error:nil];
        if ([attrs fileSize] == (unsigned long long)pack.size) return YES;
    }
    NSString *storePath = [RosRyuStoreDir() stringByAppendingPathComponent:pack.path];
    NSString *okPath = [storePath stringByAppendingString:@".ok"];
    if ([fm fileExistsAtPath:storePath] && [fm fileExistsAtPath:okPath]) {
        NSDictionary *attrs = [fm attributesOfItemAtPath:storePath error:nil];
        if ([attrs fileSize] == (unsigned long long)pack.size) {
            return RosRyuLinkLivePack(pack, storePath);
        }
    }
    return NO;
}

static NSArray<RosRyuPack *> *RosRyuMissingPacks(void) {
    NSArray<RosRyuPack *> *all = RosRyuLoadManifest();
    NSMutableArray<RosRyuPack *> *missing = [NSMutableArray array];
    for (RosRyuPack *p in all) {
        if (!RosRyuIsPackReady(p)) [missing addObject:p];
    }
    return missing;
}

static BOOL RosRyuHasMissingRequiredContent(void) {
    for (RosRyuPack *p in RosRyuMissingPacks()) {
        if (!p.optional) return YES;
    }
    return NO;
}

static void StartEngineAndShowLogin(void);

@interface RosRyuContentVC : UIViewController <NSURLSessionDataDelegate>
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) UIProgressView *progressBar;
@property (nonatomic, strong) UIButton *retryButton;
@property (nonatomic, strong) NSArray<RosRyuPack *> *queue;
@property (nonatomic, assign) NSUInteger currentIndex;
@property (nonatomic, strong) NSURLSession *session;
@property (nonatomic, strong) NSFileHandle *outHandle;
@property (nonatomic, assign) long long haveBytes;
@property (nonatomic, copy) NSString *currentPartPath;
@property (nonatomic, copy) NSString *currentStorePath;
@property (nonatomic, assign) NSInteger lastStatusCode;
@end

@implementation RosRyuContentVC

- (BOOL)prefersStatusBarHidden { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskLandscape; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.04 green:0.05 blue:0.07 alpha:1.0];

    UIView *card = [[UIView alloc] init];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [UIColor colorWithRed:0.07 green:0.08 blue:0.10 alpha:0.98];
    card.layer.cornerRadius = 12.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;
    [self.view addSubview:card];

    UIView *headerView = nil;
    UIImage *logoImg = [UIImage imageNamed:@"ros_ryu_logo.png"];
    if (logoImg) {
        UIImageView *iv = [[UIImageView alloc] initWithImage:logoImg];
        iv.contentMode = UIViewContentModeScaleAspectFit;
        [iv.heightAnchor constraintEqualToConstant:58.0].active = YES;
        headerView = iv;
    } else {
        UILabel *t = [[UILabel alloc] init];
        t.text = ROS_RYU_TITLE;
        t.font = [UIFont systemFontOfSize:26.0 weight:UIFontWeightBlack];
        t.textColor = [UIColor whiteColor];
        t.textAlignment = NSTextAlignmentCenter;
        headerView = t;
    }

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightBold];
    self.statusLabel.textColor = [UIColor whiteColor];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.text = @"Preparing game resources...";

    self.detailLabel = [[UILabel alloc] init];
    self.detailLabel.font = [UIFont monospacedDigitSystemFontOfSize:12.5 weight:UIFontWeightMedium];
    self.detailLabel.textColor = [UIColor colorWithWhite:0.70 alpha:1.0];
    self.detailLabel.textAlignment = NSTextAlignmentCenter;
    self.detailLabel.numberOfLines = 0;
    self.detailLabel.text = @"Connecting to cdn.rosryu.com";

    self.progressBar = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.progressBar.progressTintColor = [UIColor whiteColor];
    self.progressBar.trackTintColor = [UIColor colorWithWhite:1.0 alpha:0.14];

    self.retryButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.retryButton setTitle:@"RETRY DOWNLOAD" forState:UIControlStateNormal];
    [self.retryButton setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    self.retryButton.titleLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightBold];
    self.retryButton.backgroundColor = [UIColor whiteColor];
    self.retryButton.layer.cornerRadius = 6.0;
    self.retryButton.hidden = YES;
    [self.retryButton addTarget:self action:@selector(startDownloads) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[headerView, self.statusLabel, self.progressBar, self.detailLabel, self.retryButton]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12.0;
    [card addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:400.0],
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:22.0],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-22.0],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:22.0],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-22.0],
        [self.retryButton.heightAnchor constraintEqualToConstant:40.0],
    ]];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration defaultSessionConfiguration];
    cfg.timeoutIntervalForRequest = 30.0;
    self.session = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:nil];
    [self startDownloads];
}

- (void)startDownloads {
    self.retryButton.hidden = YES;
    self.queue = RosRyuMissingPacks();
    self.currentIndex = 0;

    long long needBytes = 0;
    for (RosRyuPack *p in self.queue) {
        if (!p.optional) needBytes += p.size;
    }
    NSDictionary *fsAttrs = [[NSFileManager defaultManager] attributesOfFileSystemForPath:RosRyuDocsPath() error:nil];
    long long freeBytes = [fsAttrs[NSFileSystemFreeSize] longLongValue];
    if (freeBytes > 0 && needBytes > freeBytes) {
        self.statusLabel.text = @"Not enough free storage";
        self.detailLabel.text = [NSString stringWithFormat:@"Free up %.2f GB and tap Retry.", (double)needBytes / (1024.0 * 1024.0 * 1024.0)];
        self.retryButton.hidden = NO;
        return;
    }

    [self downloadNext];
}

- (void)downloadNext {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (self.currentIndex >= self.queue.count) {
            [self.session finishTasksAndInvalidate];
            self.statusLabel.text = @"Download complete";
            self.detailLabel.text = @"Starting ROS RYU...";
            self.progressBar.progress = 1.0;
            StartEngineAndShowLogin();
            return;
        }

        RosRyuPack *pack = self.queue[self.currentIndex];
        self.statusLabel.text = [NSString stringWithFormat:@"Downloading game content (%lu/%lu)", (unsigned long)(self.currentIndex + 1), (unsigned long)self.queue.count];
        self.detailLabel.text = [NSString stringWithFormat:@"%@ (0.0 / %.1f MB)", [pack.path lastPathComponent], (double)pack.size / (1024.0 * 1024.0)];
        self.progressBar.progress = 0.0;

        NSFileManager *fm = [NSFileManager defaultManager];
        self.currentStorePath = [RosRyuStoreDir() stringByAppendingPathComponent:pack.path];
        self.currentPartPath = [self.currentStorePath stringByAppendingString:@".part"];
        [fm createDirectoryAtPath:[self.currentStorePath stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];

        self.haveBytes = 0;
        if ([fm fileExistsAtPath:self.currentPartPath]) {
            NSDictionary *attrs = [fm attributesOfItemAtPath:self.currentPartPath error:nil];
            long long sz = (long long)[attrs fileSize];
            if (sz > 0 && sz < pack.size) {
                self.haveBytes = sz;
            } else if (sz >= pack.size) {
                [fm removeItemAtPath:self.currentPartPath error:nil];
            }
        }
        if (![fm fileExistsAtPath:self.currentPartPath]) {
            [fm createFileAtPath:self.currentPartPath contents:nil attributes:nil];
        }
        self.outHandle = [NSFileHandle fileHandleForWritingAtPath:self.currentPartPath];
        if (self.haveBytes > 0) [self.outHandle seekToEndOfFile];

        NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/%@", ROS_RYU_CDN_BASE, pack.path]];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
        req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
        if (self.haveBytes > 0) {
            [req setValue:[NSString stringWithFormat:@"bytes=%lld-", self.haveBytes] forHTTPHeaderField:@"Range"];
        }
        self.lastStatusCode = 0;
        [[self.session dataTaskWithRequest:req] resume];
    });
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveResponse:(NSURLResponse *)response completionHandler:(void (^)(NSURLSessionResponseDisposition))completionHandler {
    NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
    self.lastStatusCode = http.statusCode;
    if (http.statusCode == 200 && self.haveBytes > 0) {
        self.haveBytes = 0;
        [self.outHandle truncateFileAtOffset:0];
    }
    completionHandler(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
    RosRyuPack *pack = self.queue[self.currentIndex];
    if (self.lastStatusCode >= 400 || !self.outHandle) return;
    [self.outHandle writeData:data];
    self.haveBytes += (long long)data.length;
    float prog = pack.size > 0 ? (float)self.haveBytes / (float)pack.size : 0.0f;
    long long cur = self.haveBytes;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.progressBar.progress = MIN(1.0f, prog);
        self.detailLabel.text = [NSString stringWithFormat:@"%@ (%.1f / %.1f MB)",
            [pack.path lastPathComponent],
            (double)cur / (1024.0 * 1024.0),
            (double)pack.size / (1024.0 * 1024.0)];
    });
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    [self.outHandle closeFile];
    self.outHandle = nil;
    RosRyuPack *pack = self.queue[self.currentIndex];
    NSFileManager *fm = [NSFileManager defaultManager];

    if (error || self.lastStatusCode >= 400) {
        [fm removeItemAtPath:self.currentPartPath error:nil];
        if (pack.optional && self.lastStatusCode == 404) {
            self.currentIndex++;
            [self downloadNext];
            return;
        }
        NSString *errMsg = error ? error.localizedDescription : [NSString stringWithFormat:@"HTTP %ld on %@", (long)self.lastStatusCode, pack.path];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.statusLabel.text = @"Content download failed";
            self.detailLabel.text = [NSString stringWithFormat:@"%@\nUpload res/*.npk to /opt/ros-ryu/cdn/ios/res/", errMsg];
            self.retryButton.hidden = NO;
        });
        return;
    }

    if (pack.sha256.length) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self.detailLabel.text = [NSString stringWithFormat:@"Verifying %@...", [pack.path lastPathComponent]];
        });
        NSString *actual = RosRyuSHA256File(self.currentPartPath);
        if (![actual isEqualToString:pack.sha256]) {
            [fm removeItemAtPath:self.currentPartPath error:nil];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.text = @"Verification failed";
                self.detailLabel.text = [NSString stringWithFormat:@"SHA-256 mismatch on %@", [pack.path lastPathComponent]];
                self.retryButton.hidden = NO;
            });
            return;
        }
    }

    [fm removeItemAtPath:self.currentStorePath error:nil];
    [fm moveItemAtPath:self.currentPartPath toPath:self.currentStorePath error:nil];
    [fm createFileAtPath:[self.currentStorePath stringByAppendingString:@".ok"] contents:[NSData data] attributes:nil];
    RosRyuLinkLivePack(pack, self.currentStorePath);

    self.currentIndex++;
    [self downloadNext];
}

@end

// --- Login UI ---
@interface RosRyuLoginVC : UIViewController <UITextFieldDelegate, SFSafariViewControllerDelegate>
@property (nonatomic, strong) CAGradientLayer *bgGradient;
@property (nonatomic, strong) UIScrollView *scrollView;
@property (nonatomic, strong) UIView *cardView;
@property (nonatomic, strong) UILabel *onlineLabel;
@property (nonatomic, strong) UILabel *errorLabel;
@property (nonatomic, strong) UIView *errorBox;
@property (nonatomic, strong) UIStackView *signInStack;
@property (nonatomic, strong) UIStackView *sessionStack;
@property (nonatomic, strong) UILabel *signedInLabel;
@property (nonatomic, strong) UITextField *usernameField;
@property (nonatomic, strong) UITextField *passwordField;
@property (nonatomic, strong) UIButton *primaryButton;
@property (nonatomic, strong) UIButton *deployButton;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@end

@implementation RosRyuLoginVC

- (BOOL)prefersStatusBarHidden { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskLandscape; }

- (void)viewDidLoad {
    [super viewDidLoad];
    [self setupBackground];
    [self setupCard];
    [self refreshModeFromKeychain];
    [self fetchOnlineCount];

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKeyboard)];
    tap.cancelsTouchesInView = NO;
    [self.view addGestureRecognizer:tap];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(keyboardWillChange:) name:UIKeyboardWillChangeFrameNotification object:nil];
}

- (void)dealloc { [[NSNotificationCenter defaultCenter] removeObserver:self]; }

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    self.bgGradient.frame = self.view.bounds;
}

- (void)setupBackground {
    self.bgGradient = [CAGradientLayer layer];
    self.bgGradient.colors = @[
        (id)[UIColor colorWithRed:0.06 green:0.07 blue:0.09 alpha:1.0].CGColor,
        (id)[UIColor colorWithRed:0.02 green:0.02 blue:0.03 alpha:1.0].CGColor
    ];
    [self.view.layer insertSublayer:self.bgGradient atIndex:0];
}

- (void)setupCard {
    self.scrollView = [[UIScrollView alloc] init];
    self.scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    self.scrollView.alwaysBounceVertical = YES;
    [self.view addSubview:self.scrollView];

    self.cardView = [[UIView alloc] init];
    self.cardView.translatesAutoresizingMaskIntoConstraints = NO;
    self.cardView.backgroundColor = [UIColor colorWithRed:0.04 green:0.05 blue:0.07 alpha:0.97];
    self.cardView.layer.cornerRadius = 12.0;
    self.cardView.layer.borderWidth = 1.0;
    self.cardView.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.16].CGColor;
    [self.scrollView addSubview:self.cardView];

    UIView *headerView = nil;
    UIImage *logoImg = [UIImage imageNamed:@"ros_ryu_logo.png"];
    if (logoImg) {
        UIImageView *iv = [[UIImageView alloc] initWithImage:logoImg];
        iv.contentMode = UIViewContentModeScaleAspectFit;
        [iv.heightAnchor constraintEqualToConstant:64.0].active = YES;
        headerView = iv;
    } else {
        UILabel *title = [[UILabel alloc] init];
        title.text = ROS_RYU_TITLE;
        title.font = [UIFont systemFontOfSize:30.0 weight:UIFontWeightBlack];
        title.textColor = [UIColor whiteColor];
        title.textAlignment = NSTextAlignmentCenter;
        headerView = title;
    }

    UILabel *subtitle = [[UILabel alloc] init];
    subtitle.text = ROS_RYU_SUBTITLE;
    subtitle.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    subtitle.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
    subtitle.textAlignment = NSTextAlignmentCenter;

    self.onlineLabel = [[UILabel alloc] init];
    self.onlineLabel.text = @"• CONNECTING TO ROSRYU.COM";
    self.onlineLabel.font = [UIFont monospacedDigitSystemFontOfSize:11.0 weight:UIFontWeightBold];
    self.onlineLabel.textColor = [UIColor colorWithRed:0.25 green:0.86 blue:0.48 alpha:1.0];
    self.onlineLabel.textAlignment = NSTextAlignmentCenter;

    self.errorBox = [[UIView alloc] init];
    self.errorBox.hidden = YES;
    self.errorBox.backgroundColor = [UIColor colorWithRed:0.95 green:0.20 blue:0.25 alpha:0.15];
    self.errorBox.layer.cornerRadius = 6.0;
    self.errorLabel = [[UILabel alloc] init];
    self.errorLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.errorLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    self.errorLabel.textColor = [UIColor colorWithRed:1.0 green:0.48 blue:0.52 alpha:1.0];
    self.errorLabel.textAlignment = NSTextAlignmentCenter;
    self.errorLabel.numberOfLines = 0;
    [self.errorBox addSubview:self.errorLabel];
    [NSLayoutConstraint activateConstraints:@[
        [self.errorLabel.topAnchor constraintEqualToAnchor:self.errorBox.topAnchor constant:7.0],
        [self.errorLabel.bottomAnchor constraintEqualToAnchor:self.errorBox.bottomAnchor constant:-7.0],
        [self.errorLabel.leadingAnchor constraintEqualToAnchor:self.errorBox.leadingAnchor constant:10.0],
        [self.errorLabel.trailingAnchor constraintEqualToAnchor:self.errorBox.trailingAnchor constant:-10.0],
    ]];

    self.usernameField = [self styledField:@"Username" secure:NO returnKey:UIReturnKeyNext];
    self.passwordField = [self styledField:@"Password" secure:YES returnKey:UIReturnKeyGo];
    self.primaryButton = [self styledButton:@"LOG IN & DEPLOY" bg:[UIColor whiteColor] fg:[UIColor blackColor] action:@selector(handleSignIn)];
    UIButton *regBtn = [self styledButton:@"+ REGISTER (INVITE CODE)" bg:[UIColor colorWithWhite:1.0 alpha:0.08] fg:[UIColor whiteColor] action:@selector(openRegister)];

    self.signInStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.usernameField, self.passwordField, self.primaryButton, regBtn]];
    self.signInStack.axis = UILayoutConstraintAxisVertical;
    self.signInStack.spacing = 8.0;

    self.signedInLabel = [[UILabel alloc] init];
    self.signedInLabel.font = [UIFont systemFontOfSize:14.0 weight:UIFontWeightSemibold];
    self.signedInLabel.textColor = [UIColor whiteColor];
    self.signedInLabel.textAlignment = NSTextAlignmentCenter;

    self.deployButton = [self styledButton:@"DEPLOY TO HOME" bg:[UIColor whiteColor] fg:[UIColor blackColor] action:@selector(handleQuickDeploy)];
    UIButton *logoutBtn = [self styledButton:@"SWITCH ACCOUNT" bg:[UIColor colorWithWhite:1.0 alpha:0.08] fg:[UIColor colorWithWhite:0.8 alpha:1.0] action:@selector(handleLogout)];

    self.sessionStack = [[UIStackView alloc] initWithArrangedSubviews:@[self.signedInLabel, self.deployButton, logoutBtn]];
    self.sessionStack.axis = UILayoutConstraintAxisVertical;
    self.sessionStack.spacing = 9.0;

    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinner.color = [UIColor whiteColor];
    self.spinner.hidesWhenStopped = YES;

    UIStackView *rootStack = [[UIStackView alloc] initWithArrangedSubviews:@[headerView, subtitle, self.onlineLabel, self.errorBox, self.signInStack, self.sessionStack, self.spinner]];
    rootStack.translatesAutoresizingMaskIntoConstraints = NO;
    rootStack.axis = UILayoutConstraintAxisVertical;
    rootStack.spacing = 8.0;
    [self.cardView addSubview:rootStack];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.scrollView.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.scrollView.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor],
        [self.scrollView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [self.scrollView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor],
        [self.cardView.centerXAnchor constraintEqualToAnchor:self.scrollView.frameLayoutGuide.centerXAnchor],
        [self.cardView.centerYAnchor constraintGreaterThanOrEqualToAnchor:self.scrollView.frameLayoutGuide.centerYAnchor],
        [self.cardView.topAnchor constraintGreaterThanOrEqualToAnchor:self.scrollView.contentLayoutGuide.topAnchor constant:10.0],
        [self.cardView.bottomAnchor constraintLessThanOrEqualToAnchor:self.scrollView.contentLayoutGuide.bottomAnchor constant:-10.0],
        [self.cardView.widthAnchor constraintEqualToConstant:380.0],
        [rootStack.topAnchor constraintEqualToAnchor:self.cardView.topAnchor constant:16.0],
        [rootStack.bottomAnchor constraintEqualToAnchor:self.cardView.bottomAnchor constant:-16.0],
        [rootStack.leadingAnchor constraintEqualToAnchor:self.cardView.leadingAnchor constant:20.0],
        [rootStack.trailingAnchor constraintEqualToAnchor:self.cardView.trailingAnchor constant:-20.0],
        [self.usernameField.heightAnchor constraintEqualToConstant:38.0],
        [self.passwordField.heightAnchor constraintEqualToConstant:38.0],
        [self.primaryButton.heightAnchor constraintEqualToConstant:40.0],
        [regBtn.heightAnchor constraintEqualToConstant:36.0],
        [self.deployButton.heightAnchor constraintEqualToConstant:40.0],
        [logoutBtn.heightAnchor constraintEqualToConstant:36.0],
    ]];
}

- (UITextField *)styledField:(NSString *)placeholder secure:(BOOL)secure returnKey:(UIReturnKeyType)rk {
    UITextField *f = [[UITextField alloc] init];
    f.delegate = self; f.secureTextEntry = secure; f.returnKeyType = rk;
    f.autocapitalizationType = UITextAutocapitalizationTypeNone; f.autocorrectionType = UITextAutocorrectionTypeNo;
    f.keyboardAppearance = UIKeyboardAppearanceDark; f.textColor = [UIColor whiteColor]; f.font = [UIFont systemFontOfSize:14.0];
    f.backgroundColor = [UIColor colorWithRed:0.06 green:0.07 blue:0.09 alpha:1.0];
    f.layer.cornerRadius = 6.0; f.layer.borderWidth = 1.0; f.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.15].CGColor;
    f.attributedPlaceholder = [[NSAttributedString alloc] initWithString:placeholder attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.48 alpha:1.0]}];
    f.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 12, 1)]; f.leftViewMode = UITextFieldViewModeAlways;
    return f;
}

- (UIButton *)styledButton:(NSString *)title bg:(UIColor *)bg fg:(UIColor *)fg action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal]; [b setTitleColor:fg forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightBold];
    b.backgroundColor = bg; b.layer.cornerRadius = 6.0;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)refreshModeFromKeychain {
    NSString *session = KeychainGet(kKeychainSession), *user = KeychainGet(kKeychainUser);
    BOOL hasSession = (session.length > 0 && user.length > 0);
    self.signInStack.hidden = hasSession;
    self.sessionStack.hidden = !hasSession;
    if (hasSession) self.signedInLabel.text = [NSString stringWithFormat:@"SURVIVOR: %@", user];
}

- (void)setBusy:(BOOL)busy {
    gIsAuthenticating = busy;
    self.primaryButton.enabled = !busy; self.deployButton.enabled = !busy;
    if (busy) [self.spinner startAnimating]; else [self.spinner stopAnimating];
}

- (void)showError:(NSString *)msg { self.errorLabel.text = msg; self.errorBox.hidden = (msg.length == 0); }
- (void)dismissKeyboard { [self.view endEditing:YES]; }

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    if (textField == self.usernameField) [self.passwordField becomeFirstResponder]; else [self handleSignIn];
    return YES;
}

- (void)keyboardWillChange:(NSNotification *)note {
    CGRect kb = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGRect local = [self.view convertRect:kb fromView:nil];
    CGFloat overlap = MAX(0.0, CGRectGetMaxY(self.view.bounds) - CGRectGetMinY(local));
    self.scrollView.contentInset = UIEdgeInsetsMake(0, 0, overlap, 0);
    self.scrollView.verticalScrollIndicatorInsets = self.scrollView.contentInset;
}

- (void)fetchOnlineCount {
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/v2/ros/online-count", ROS_RYU_API_BASE]];
    [[[NSURLSession sharedSession] dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err || !data) return;
        NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSInteger cnt = [json[@"total_online"] integerValue];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.onlineLabel.text = [NSString stringWithFormat:@"• %ld %@ ONLINE • 120 FPS READY", (long)cnt, cnt == 1 ? @"PLAYER" : @"PLAYERS"];
        });
    }] resume];
}

- (void)openRegister {
    SFSafariViewController *svc = [[SFSafariViewController alloc] initWithURL:[NSURL URLWithString:ROS_RYU_REGISTER_URL]];
    svc.delegate = self;
    [self presentViewController:svc animated:YES completion:nil];
}

- (void)postJSON:(NSString *)path body:(NSDictionary *)body completion:(void (^)(NSDictionary *json, NSError *err))cb {
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@%@", ROS_RYU_API_BASE, path]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST"; req.timeoutInterval = 15.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSDictionary *json = (!err && data) ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        dispatch_async(dispatch_get_main_queue(), ^{ cb(json, err); });
    }] resume];
}

- (void)handleSignIn {
    if (gIsAuthenticating) return;
    [self dismissKeyboard];
    NSString *user = [self.usernameField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *pass = self.passwordField.text ?: @"";
    self.passwordField.text = @"";
    if (!user.length || !pass.length) { [self showError:@"Enter your username and password."]; return; }
    [self showError:nil]; [self setBusy:YES];
    [self postJSON:@"/v2/ros/login_mobile_ios_v2"
              body:@{@"username": user, @"password": pass, @"device_id": RosRyuDeviceID(), @"device_model": RosRyuDeviceModel(), @"ios_version": RosRyuIOSVersion()}
        completion:^(NSDictionary *json, NSError *err) {
        if (err || !json) { [self setBusy:NO]; [self showError:@"Cannot reach api.rosryu.com."]; return; }
        if (![json[@"success"] boolValue]) { [self setBusy:NO]; [self showError:SafeStr(json[@"message"]) ?: @"Login failed."]; return; }
        NSString *sess = SafeStr(json[@"session"]);
        NSString *uname = SafeStr(json[@"username"]) ?: user;
        NSString *ticket = SafeStr(json[@"ticket"]);
        if (sess.length) KeychainSet(kKeychainSession, sess);
        if (uname.length) KeychainSet(kKeychainUser, uname);
        [self exchangeTicket:ticket];
    }];
}

- (void)handleQuickDeploy {
    if (gIsAuthenticating) return;
    NSString *session = KeychainGet(kKeychainSession);
    if (!session.length) { [self refreshModeFromKeychain]; return; }
    [self showError:nil]; [self setBusy:YES];
    [self postJSON:@"/v2/ros/relaunch_mobile_ios_v2"
              body:@{@"session": session, @"device_id": RosRyuDeviceID(), @"device_model": RosRyuDeviceModel(), @"ios_version": RosRyuIOSVersion()}
        completion:^(NSDictionary *json, NSError *err) {
        if (err || !json) { [self setBusy:NO]; [self showError:@"Cannot reach api.rosryu.com."]; return; }
        if ([json[@"session_dead"] boolValue] || ![json[@"success"] boolValue]) {
            [self clearKeychainSession]; [self setBusy:NO]; [self showError:SafeStr(json[@"message"]) ?: @"Session expired. Please sign in again."]; return;
        }
        [self exchangeTicket:SafeStr(json[@"ticket"])];
    }];
}

- (void)handleLogout {
    NSString *session = KeychainGet(kKeychainSession);
    if (session.length) [self postJSON:@"/v2/ros/logout" body:@{@"session": session} completion:^(NSDictionary *j, NSError *e) {}];
    [self clearKeychainSession]; [self showError:nil];
}

- (void)clearKeychainSession {
    KeychainSet(kKeychainSession, nil); KeychainSet(kKeychainUser, nil);
    gActiveUser = nil; gActiveToken = nil;
    [self refreshModeFromKeychain];
}

- (void)exchangeTicket:(NSString *)ticket {
    if (!ticket.length) { [self setBusy:NO]; [self showError:@"Missing launch ticket."]; return; }
    [self postJSON:@"/v2/account/rosl/exchangeTicket" body:@{@"ticket": ticket, @"device_id": RosRyuDeviceID()} completion:^(NSDictionary *json, NSError *err) {
        [self setBusy:NO];
        if (![json[@"success"] boolValue]) { [self showError:SafeStr(json[@"message"]) ?: @"Ticket exchange failed."]; return; }
        NSString *uname = SafeStr(json[@"username"]) ?: KeychainGet(kKeychainUser);
        NSString *rtok = SafeStr(json[@"ros_token"]);
        if (!uname.length || !rtok.length) { [self showError:@"Invalid server token response."]; return; }
        if (gLoginWindow) {
            gLoginWindow.hidden = YES;
            gLoginWindow = nil;
        }
        if (gPrevKeyWindow) {
            [gPrevKeyWindow makeKeyAndVisible];
        }
        RosRyuStampUniSDK(uname, rtok);
        NSString *cheatReason = DetectTamperReason();
        if (cheatReason.length) CaptureAndReportCheat(cheatReason);
    }];
}

@end

// --- Launch Flow & Delegate Hooks ---
static UIWindow *MakeOverlayWindow(CGFloat level, UIViewController *vc) {
    UIWindow *win = nil;
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]] && scene.activationState == UISceneActivationStateForegroundActive) {
                win = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
                break;
            }
        }
        if (!win) {
            for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
                if ([scene isKindOfClass:[UIWindowScene class]]) {
                    win = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
                    break;
                }
            }
        }
    }
    if (!win) win = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    win.windowLevel = level;
    win.rootViewController = vc;
    return win;
}

static void ShowRosRyuLoginOverlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gActiveUser.length && gActiveToken.length) {
            RosRyuStampUniSDK(gActiveUser, gActiveToken);
            return;
        }
        if (!gLoginWindow) {
            for (UIWindow *w in [UIApplication sharedApplication].windows) {
                if (w.isKeyWindow) { gPrevKeyWindow = w; break; }
            }
            if (!gPrevKeyWindow) gPrevKeyWindow = [UIApplication sharedApplication].windows.firstObject;
            gLoginWindow = MakeOverlayWindow(UIWindowLevelAlert + 1, [[RosRyuLoginVC alloc] init]);
            [gLoginWindow makeKeyAndVisible];
        }
    });
}

static void StartEngineAndShowLogin(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gEngineStarted) {
            gEngineStarted = YES;
            if (gOrigDidFinish && gAppDelegate) {
                gOrigDidFinish(gAppDelegate, @selector(application:didFinishLaunchingWithOptions:), gAppInstance, gLaunchOptions);
            }
            if (gOrigDidBecomeActive && gAppDelegate && gAppInstance) {
                gOrigDidBecomeActive(gAppDelegate, @selector(applicationDidBecomeActive:), gAppInstance);
            }
        }
        if (gContentWindow) {
            gContentWindow.hidden = YES;
            gContentWindow = nil;
        }
    });
}

static BOOL hooked_didFinishLaunching(id self, SEL _cmd, id app, id opts) {
    gAppDelegate = self;
    gAppInstance = app;
    gLaunchOptions = opts;

    if (!RosRyuHasMissingRequiredContent()) {
        gEngineStarted = YES;
        return gOrigDidFinish ? gOrigDidFinish(self, _cmd, app, opts) : YES;
    }

    // Hold engine startup until required .npk packs finish downloading into Documents/res/
    gEngineStarted = NO;
    gContentWindow = MakeOverlayWindow(UIWindowLevelAlert + 2, [[RosRyuContentVC alloc] init]);
    [gContentWindow makeKeyAndVisible];
    return YES;
}

static void hooked_didBecomeActive(id self, SEL _cmd, id app) {
    if (gEngineStarted && gOrigDidBecomeActive) gOrigDidBecomeActive(self, _cmd, app);
}
static void hooked_willResignActive(id self, SEL _cmd, id app) {
    if (gEngineStarted && gOrigWillResignActive) gOrigWillResignActive(self, _cmd, app);
}
static void hooked_didEnterBg(id self, SEL _cmd, id app) {
    if (gEngineStarted && gOrigDidEnterBg) gOrigDidEnterBg(self, _cmd, app);
}
static void hooked_willEnterFg(id self, SEL _cmd, id app) {
    if (gEngineStarted && gOrigWillEnterFg) gOrigWillEnterFg(self, _cmd, app);
}

static UIInterfaceOrientationMask hooked_supportedOrientations(id self, SEL _cmd, id app, id window) {
    if (window && (window == gLoginWindow || window == gContentWindow)) {
        return UIInterfaceOrientationMaskLandscape;
    }
    if (gOrigSupportedOrient) return gOrigSupportedOrient(self, _cmd, app, window);
    return UIInterfaceOrientationMaskLandscape;
}

static void hooked_setDelegate(id self, SEL _cmd, id delegate) {
    if (gOrigSetDelegate) gOrigSetDelegate(self, _cmd, delegate);
    if (!gDelegateHooked && delegate) {
        gDelegateHooked = YES;
        Class delCls = [delegate class];
        Method mFinish = class_getInstanceMethod(delCls, @selector(application:didFinishLaunchingWithOptions:));
        if (mFinish) gOrigDidFinish = (BOOL (*)(id, SEL, id, id))method_setImplementation(mFinish, (IMP)hooked_didFinishLaunching);

        Method mAct = class_getInstanceMethod(delCls, @selector(applicationDidBecomeActive:));
        if (mAct) gOrigDidBecomeActive = (void (*)(id, SEL, id))method_setImplementation(mAct, (IMP)hooked_didBecomeActive);

        Method mRes = class_getInstanceMethod(delCls, @selector(applicationWillResignActive:));
        if (mRes) gOrigWillResignActive = (void (*)(id, SEL, id))method_setImplementation(mRes, (IMP)hooked_willResignActive);

        Method mBg = class_getInstanceMethod(delCls, @selector(applicationDidEnterBackground:));
        if (mBg) gOrigDidEnterBg = (void (*)(id, SEL, id))method_setImplementation(mBg, (IMP)hooked_didEnterBg);

        Method mFg = class_getInstanceMethod(delCls, @selector(applicationWillEnterForeground:));
        if (mFg) gOrigWillEnterFg = (void (*)(id, SEL, id))method_setImplementation(mFg, (IMP)hooked_willEnterFg);

        Method mOrient = class_getInstanceMethod(delCls, @selector(application:supportedInterfaceOrientationsForWindow:));
        if (mOrient) gOrigSupportedOrient = (UIInterfaceOrientationMask (*)(id, SEL, id, id))method_setImplementation(mOrient, (IMP)hooked_supportedOrientations);
    }
}

static void hooked_ntLogin(id self, SEL _cmd) {
    NSString *cheatReason = DetectTamperReason();
    if (cheatReason.length) CaptureAndReportCheat(cheatReason);
    if (gActiveUser.length && gActiveToken.length) { RosRyuStampUniSDK(gActiveUser, gActiveToken); return; }
    ShowRosRyuLoginOverlay();
}

static void hooked_ntCheckOrder(id self, SEL _cmd, id order) {}
static void hooked_ntOpenManager(id self, SEL _cmd) {}

// --- Game Socket Redirect & Network Trace Hooks (fishhook over LC_DYLD_INFO_ONLY) ---
static int (*gOrigConnect)(int, const struct sockaddr *, socklen_t) = NULL;
static ssize_t (*gOrigSendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = NULL;
static int (*gOrigGetaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;

static pthread_mutex_t gNetLock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t gAllowedIPv4[32];
static size_t gAllowedIPv4Count = 0;
static NSMutableArray<NSDictionary *> *gPendingTraces = nil;
static NSMutableSet<NSString *> *gSeenTraces = nil;
static BOOL gTraceFlushScheduled = NO;

static uint32_t RosRyuTargetIPv4Net(void) {
    struct in_addr addr;
    inet_pton(AF_INET, ROS_RYU_GAME_HOST_IP, &addr);
    return addr.s_addr;
}

static void RecordAllowedIPv4(uint32_t net_ip) {
    pthread_mutex_lock(&gNetLock);
    for (size_t i = 0; i < gAllowedIPv4Count; i++) {
        if (gAllowedIPv4[i] == net_ip) {
            pthread_mutex_unlock(&gNetLock);
            return;
        }
    }
    if (gAllowedIPv4Count < 32) {
        gAllowedIPv4[gAllowedIPv4Count++] = net_ip;
    }
    pthread_mutex_unlock(&gNetLock);
}

static BOOL IsAllowedIPv4(uint32_t net_ip) {
    uint32_t host_ip = ntohl(net_ip);
    if (host_ip == 0 || (host_ip & 0xFF000000U) == 0x7F000000U) return YES; // 0.0.0.0 / 127.x
    if (net_ip == RosRyuTargetIPv4Net()) return YES;
    BOOL found = NO;
    pthread_mutex_lock(&gNetLock);
    for (size_t i = 0; i < gAllowedIPv4Count; i++) {
        if (gAllowedIPv4[i] == net_ip) { found = YES; break; }
    }
    pthread_mutex_unlock(&gNetLock);
    return found;
}

static BOOL ShouldRedirectPort(uint16_t host_port) {
    return (host_port != 0 && host_port != 53 && host_port != 80 && host_port != 443);
}

static void EnqueueNetTrace(NSString *proto, NSString *host, int port, BOOL redirected, NSString *note) {
    if (!host.length) return;
    NSString *key = [NSString stringWithFormat:@"%@|%@|%d|%d", proto, host, port, redirected ? 1 : 0];
    BOOL shouldSchedule = NO;
    pthread_mutex_lock(&gNetLock);
    if (!gPendingTraces) gPendingTraces = [NSMutableArray array];
    if (!gSeenTraces) gSeenTraces = [NSMutableSet set];
    if (![gSeenTraces containsObject:key]) {
        if (gSeenTraces.count > 256) [gSeenTraces removeAllObjects];
        [gSeenTraces addObject:key];
        [gPendingTraces addObject:@{
            @"proto": proto ?: @"tcp",
            @"orig_host": host,
            @"orig_port": @(port),
            @"redirected": @(redirected),
            @"note": note ?: @""
        }];
        if (!gTraceFlushScheduled) {
            gTraceFlushScheduled = YES;
            shouldSchedule = YES;
        }
    }
    pthread_mutex_unlock(&gNetLock);

    if (shouldSchedule) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
            NSArray *batch = nil;
            pthread_mutex_lock(&gNetLock);
            gTraceFlushScheduled = NO;
            if (gPendingTraces.count > 0) {
                batch = [gPendingTraces copy];
                [gPendingTraces removeAllObjects];
            }
            pthread_mutex_unlock(&gNetLock);
            if (!batch.count) return;
            NSDictionary *body = @{
                @"username": gActiveUser ?: KeychainGet(kKeychainUser) ?: @"",
                @"device_id": RosRyuDeviceID(),
                @"events": batch
            };
            NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/v2/ros/nettrace", ROS_RYU_API_BASE]];
            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
            req.HTTPMethod = @"POST";
            req.timeoutInterval = 8.0;
            [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
            req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
            [[[NSURLSession sharedSession] dataTaskWithRequest:req] resume];
        });
    }
}

static int hooked_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    int rc = gOrigGetaddrinfo ? gOrigGetaddrinfo(node, service, hints, res) : EAI_FAIL;
    if (node && node[0] != '\0') {
        NSString *hostStr = [NSString stringWithUTF8String:node];
        int port = service ? atoi(service) : 0;
        BOOL isOwnHost = (hostStr && ([hostStr isEqualToString:@"rosryu.com"] || [hostStr hasSuffix:@".rosryu.com"]));
        if (isOwnHost && rc == 0 && res && *res) {
            for (struct addrinfo *p = *res; p != NULL; p = p->ai_next) {
                if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(struct sockaddr_in)) {
                    RecordAllowedIPv4(((struct sockaddr_in *)p->ai_addr)->sin_addr.s_addr);
                }
            }
        } else if (!isOwnHost && hostStr.length) {
            EnqueueNetTrace(@"dns", hostStr, port, NO, rc == 0 ? @"resolved" : @"failed");
        }
    }
    return rc;
}

static int hooked_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (!gOrigConnect) return -1;
    if (addr && addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in copy = *(const struct sockaddr_in *)addr;
        uint16_t port = ntohs(copy.sin_port);
        char ipbuf[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &copy.sin_addr, ipbuf, sizeof(ipbuf));
        if (!IsAllowedIPv4(copy.sin_addr.s_addr)) {
            BOOL redir = ShouldRedirectPort(port);
            EnqueueNetTrace(@"tcp_connect", [NSString stringWithUTF8String:ipbuf], (int)port, redir,
                            redir ? @"redirected_to_vps" : @"passthrough_port");
            if (redir) {
                copy.sin_addr.s_addr = RosRyuTargetIPv4Net();
                copy.sin_port = htons(ROS_RYU_GAME_PORT);
                return gOrigConnect(sockfd, (const struct sockaddr *)&copy, sizeof(copy));
            }
        }
    } else if (addr && addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 copy6 = *(const struct sockaddr_in6 *)addr;
        uint16_t port = ntohs(copy6.sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&copy6.sin6_addr)) {
            uint32_t v4net = 0;
            memcpy(&v4net, &copy6.sin6_addr.s6_addr[12], 4);
            char ipbuf[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &v4net, ipbuf, sizeof(ipbuf));
            if (!IsAllowedIPv4(v4net)) {
                BOOL redir = ShouldRedirectPort(port);
                EnqueueNetTrace(@"tcp6_connect", [NSString stringWithUTF8String:ipbuf], (int)port, redir,
                                redir ? @"redirected_to_vps" : @"passthrough_port");
                if (redir) {
                    uint32_t targetNet = RosRyuTargetIPv4Net();
                    memcpy(&copy6.sin6_addr.s6_addr[12], &targetNet, 4);
                    copy6.sin6_port = htons(ROS_RYU_GAME_PORT);
                    return gOrigConnect(sockfd, (const struct sockaddr *)&copy6, sizeof(copy6));
                }
            }
        }
    }
    return gOrigConnect(sockfd, addr, addrlen);
}

static ssize_t hooked_sendto(int sockfd, const void *buf, size_t len, int flags,
                             const struct sockaddr *dest_addr, socklen_t addrlen) {
    if (!gOrigSendto) return -1;
    if (dest_addr && dest_addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in copy = *(const struct sockaddr_in *)dest_addr;
        uint16_t port = ntohs(copy.sin_port);
        char ipbuf[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &copy.sin_addr, ipbuf, sizeof(ipbuf));
        if (!IsAllowedIPv4(copy.sin_addr.s_addr)) {
            BOOL redir = ShouldRedirectPort(port);
            EnqueueNetTrace(@"udp_sendto", [NSString stringWithUTF8String:ipbuf], (int)port, redir,
                            [NSString stringWithFormat:@"len=%zu", len]);
            if (redir) {
                copy.sin_addr.s_addr = RosRyuTargetIPv4Net();
                copy.sin_port = htons(ROS_RYU_GAME_PORT);
                return gOrigSendto(sockfd, buf, len, flags, (const struct sockaddr *)&copy, sizeof(copy));
            }
        }
    } else if (dest_addr && dest_addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 copy6 = *(const struct sockaddr_in6 *)dest_addr;
        uint16_t port = ntohs(copy6.sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&copy6.sin6_addr)) {
            uint32_t v4net = 0;
            memcpy(&v4net, &copy6.sin6_addr.s6_addr[12], 4);
            char ipbuf[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &v4net, ipbuf, sizeof(ipbuf));
            if (!IsAllowedIPv4(v4net)) {
                BOOL redir = ShouldRedirectPort(port);
                EnqueueNetTrace(@"udp6_sendto", [NSString stringWithUTF8String:ipbuf], (int)port, redir,
                                [NSString stringWithFormat:@"len=%zu", len]);
                if (redir) {
                    uint32_t targetNet = RosRyuTargetIPv4Net();
                    memcpy(&copy6.sin6_addr.s6_addr[12], &targetNet, 4);
                    copy6.sin6_port = htons(ROS_RYU_GAME_PORT);
                    return gOrigSendto(sockfd, buf, len, flags, (const struct sockaddr *)&copy6, sizeof(copy6));
                }
            }
        }
    }
    return gOrigSendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

typedef struct {
    const char *name;
    void *replacement;
} RosRyuRebindEntry;

static void RebindSectionSymbols(const struct section_64 *sect, intptr_t slide,
                                 struct nlist_64 *symtab, const struct symtab_command *symtab_cmd,
                                 const char *strtab, uint32_t *indirect_symtab,
                                 const RosRyuRebindEntry *rebinds, size_t rebinds_count) {
    uint32_t *indirect_indices = indirect_symtab + sect->reserved1;
    void **bindings = (void **)((uintptr_t)slide + sect->addr);
    size_t count = (size_t)(sect->size / sizeof(void *));
    for (size_t i = 0; i < count; i++) {
        uint32_t sym_idx = indirect_indices[i];
        if (sym_idx == INDIRECT_SYMBOL_ABS || sym_idx == INDIRECT_SYMBOL_LOCAL ||
            sym_idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) || sym_idx >= symtab_cmd->nsyms) {
            continue;
        }
        uint32_t str_off = symtab[sym_idx].n_un.n_strx;
        if (str_off >= symtab_cmd->strsize) continue;
        const char *sym_name = strtab + str_off;
        if (sym_name[0] != '_') continue;
        for (size_t j = 0; j < rebinds_count; j++) {
            if (strcmp(sym_name + 1, rebinds[j].name) == 0) {
                vm_address_t page = trunc_page((vm_address_t)&bindings[i]);
                kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, FALSE,
                                              VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                if (kr == KERN_SUCCESS) {
                    bindings[i] = rebinds[j].replacement;
                }
                break;
            }
        }
    }
}

static void RebindAppImage(const struct mach_header *mh, intptr_t slide,
                           const RosRyuRebindEntry *rebinds, size_t rebinds_count) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const struct mach_header_64 *header = (const struct mach_header_64 *)mh;
    const struct segment_command_64 *linkedit_seg = NULL;
    const struct symtab_command *symtab_cmd = NULL;
    const struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cur;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit_seg = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = (const struct symtab_command *)cur;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (const struct dysymtab_command *)cur;
        }
        cur += lc->cmdsize;
    }
    if (!linkedit_seg || !symtab_cmd || !dysymtab_cmd || !dysymtab_cmd->nindirectsyms) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_seg->vmaddr - linkedit_seg->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    const char *strtab = (const char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cur;
            if (strcmp(seg->segname, SEG_DATA) == 0 || strcmp(seg->segname, "__DATA_CONST") == 0) {
                const struct section_64 *sects = (const struct section_64 *)(cur + sizeof(struct segment_command_64));
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    uint32_t stype = sects[s].flags & SECTION_TYPE;
                    if ((stype == S_LAZY_SYMBOL_POINTERS || stype == S_NON_LAZY_SYMBOL_POINTERS) &&
                        sects[s].reserved1 < dysymtab_cmd->nindirectsyms) {
                        RebindSectionSymbols(&sects[s], slide, symtab, symtab_cmd, strtab,
                                             indirect_symtab, rebinds, rebinds_count);
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}

static void InstallSocketHooks(void) {
    gOrigConnect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_DEFAULT, "connect");
    gOrigSendto = (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t))dlsym(RTLD_DEFAULT, "sendto");
    gOrigGetaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))dlsym(RTLD_DEFAULT, "getaddrinfo");

    const RosRyuRebindEntry rebinds[] = {
        { "connect", (void *)hooked_connect },
        { "sendto", (void *)hooked_sendto },
        { "getaddrinfo", (void *)hooked_getaddrinfo }
    };
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || strstr(name, ".app/") == NULL || strstr(name, "rosauthhook") != NULL) continue;
        RebindAppImage(_dyld_get_image_header(i), _dyld_get_image_vmaddr_slide(i),
                       rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
    }
}

__attribute__((constructor))
static void RosRyuInit(void) {
    InstallSocketHooks();

    Method mFPS = class_getInstanceMethod([CADisplayLink class], @selector(setPreferredFramesPerSecond:));
    if (mFPS) gOrigSetFPS = (void (*)(id, SEL, NSInteger))method_setImplementation(mFPS, (IMP)hooked_setPreferredFramesPerSecond);

    Method mSetDel = class_getInstanceMethod([UIApplication class], @selector(setDelegate:));
    if (mSetDel) gOrigSetDelegate = (void (*)(id, SEL, id))method_setImplementation(mSetDel, (IMP)hooked_setDelegate);

    Class sdkCls = NSClassFromString(@"NtSdkBase");
    if (!sdkCls) return;
    Method mLogin = class_getInstanceMethod(sdkCls, NSSelectorFromString(@"ntLogin"));
    if (mLogin) method_setImplementation(mLogin, (IMP)hooked_ntLogin);
    Method mOrder = class_getInstanceMethod(sdkCls, NSSelectorFromString(@"ntCheckOrder:"));
    if (mOrder) method_setImplementation(mOrder, (IMP)hooked_ntCheckOrder);
    Method mMgr = class_getInstanceMethod(sdkCls, NSSelectorFromString(@"ntOpenManager"));
    if (mMgr) method_setImplementation(mMgr, (IMP)hooked_ntOpenManager);
}

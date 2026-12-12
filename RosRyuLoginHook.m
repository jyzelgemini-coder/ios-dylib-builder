// RosRyuLoginHook.m
// Custom ARM64 iOS library for ROS RYU (rosryu.com).
// Displays ros_ryu_logo.png from the app bundle on the login screen.
//
// Compile on macOS:
//   xcrun -sdk iphoneos clang -arch arm64 -shared -fobjc-arc \
//     -framework UIKit -framework Foundation -framework QuartzCore -framework Security -framework SafariServices \
//     -install_name @executable_path/rosauthhook.dylib \
//     -o rosauthhook.dylib RosRyuLoginHook.m

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <SafariServices/SafariServices.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#include <unistd.h>

#define ROS_RYU_TITLE        @"ROS RYU"
#define ROS_RYU_SUBTITLE     @"RULES OF SURVIVAL • CLASSIC 1.X"
#define ROS_RYU_API_BASE     @"https://api.rosryu.com"
#define ROS_RYU_REGISTER_URL @"https://rosryu.com/api/lregister"

static NSString *const kKeychainService = @"com.ryu.ros.auth";
static NSString *const kKeychainSession = @"session_token";
static NSString *const kKeychainUser    = @"session_user";

static UIWindow *gLoginWindow = nil;
static NSString *gActiveUser = nil;
static NSString *gActiveToken = nil;
static BOOL gIsAuthenticating = NO;
static BOOL gAntiCheatReported = NO;
static void (*gOrigSetFPS)(id, SEL, NSInteger) = NULL;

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
            ((void (*)(id, SEL, NSString *, NSString *))objc_msgSend)(mgr, setPropStr, username, @"NT_UID");
            ((void (*)(id, SEL, NSString *, NSString *))objc_msgSend)(mgr, setPropStr, token, @"SESSION");
            ((void (*)(id, SEL, NSString *, NSString *))objc_msgSend)(mgr, setPropStr, @"1", @"LOGIN_STAT");
        }
        if (mgr && [mgr respondsToSelector:setPropInt]) {
            ((void (*)(id, SEL, NSInteger, NSString *))objc_msgSend)(mgr, setPropInt, 1, @"login_state");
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

    self.deployButton = [self styledButton:@"DEPLOY TO LOBBY" bg:[UIColor whiteColor] fg:[UIColor blackColor] action:@selector(handleQuickDeploy)];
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
        if (![json[@"success"] boolValue]) { [self setBusy:NO]; [self showError:json[@"message"] ?: @"Login failed."]; return; }
        KeychainSet(kKeychainSession, json[@"session"]);
        KeychainSet(kKeychainUser, json[@"username"] ?: user);
        [self exchangeTicket:json[@"ticket"]];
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
            [self clearKeychainSession]; [self setBusy:NO]; [self showError:json[@"message"] ?: @"Session expired. Please sign in again."]; return;
        }
        [self exchangeTicket:json[@"ticket"]];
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
        if (![json[@"success"] boolValue]) { [self showError:json[@"message"] ?: @"Ticket exchange failed."]; return; }
        RosRyuStampUniSDK(json[@"username"], json[@"ros_token"]);
        gLoginWindow.hidden = YES; gLoginWindow = nil;
        NSString *cheatReason = DetectTamperReason();
        if (cheatReason.length) CaptureAndReportCheat(cheatReason);
    }];
}

@end

static void hooked_ntLogin(id self, SEL _cmd) {
    NSString *cheatReason = DetectTamperReason();
    if (cheatReason.length) CaptureAndReportCheat(cheatReason);
    if (gActiveUser.length && gActiveToken.length) { RosRyuStampUniSDK(gActiveUser, gActiveToken); return; }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!gLoginWindow) {
            gLoginWindow = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
            gLoginWindow.windowLevel = UIWindowLevelAlert + 1;
            gLoginWindow.rootViewController = [[RosRyuLoginVC alloc] init];
            [gLoginWindow makeKeyAndVisible];
        }
    });
}

static void hooked_ntCheckOrder(id self, SEL _cmd, id order) {}
static void hooked_ntOpenManager(id self, SEL _cmd) {}

__attribute__((constructor))
static void RosRyuInit(void) {
    Method mFPS = class_getInstanceMethod([CADisplayLink class], @selector(setPreferredFramesPerSecond:));
    if (mFPS) gOrigSetFPS = (void (*)(id, SEL, NSInteger))method_setImplementation(mFPS, (IMP)hooked_setPreferredFramesPerSecond);
    Class sdkCls = NSClassFromString(@"NtSdkBase");
    if (!sdkCls) return;
    Method mLogin = class_getInstanceMethod(sdkCls, NSSelectorFromString(@"ntLogin"));
    if (mLogin) method_setImplementation(mLogin, (IMP)hooked_ntLogin);
    Method mOrder = class_getInstanceMethod(sdkCls, NSSelectorFromString(@"ntCheckOrder:"));
    if (mOrder) method_setImplementation(mOrder, (IMP)hooked_ntCheckOrder);
    Method mMgr = class_getInstanceMethod(sdkCls, NSSelectorFromString(@"ntOpenManager"));
    if (mMgr) method_setImplementation(mMgr, (IMP)hooked_ntOpenManager);
}

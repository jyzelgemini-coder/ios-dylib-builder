#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#include <cmath>
#include <cstring>

// --- 1. Access Key & Duration Mapping ---
// Replace or extend with an HTTPS validation call for production licensing
static NSTimeInterval DurationForAccessKey(NSString *rawKey) {
    if (!rawKey) return 0;
    NSString *key = [[rawKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if ([key isEqualToString:@"TEST-1H"])    return 3600.0;          // 1 Hour
    if ([key isEqualToString:@"KEY-1DAY"])   return 86400.0;         // 1 Day
    if ([key isEqualToString:@"KEY-7DAYS"])  return 7.0 * 86400.0;   // 7 Days
    if ([key isEqualToString:@"KEY-30DAYS"]) return 30.0 * 86400.0;  // 30 Days
    return 0;
}

static NSString *const kPrefExpireTimestamp = @"kModOverlayKeyExpireTimestamp";
static NSString *const kPrefSavedKey        = @"kModOverlaySavedKey";

// --- 2. Active Key Window & Top ViewController Helpers ---
static UIWindow *GetActiveKeyWindow(void) {
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive &&
                [scene isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *windowScene = (UIWindowScene *)scene;
                for (UIWindow *window in windowScene.windows) {
                    if (window.isKeyWindow) return window;
                }
                if (windowScene.windows.count > 0) {
                    return windowScene.windows.firstObject;
                }
            }
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return UIApplication.sharedApplication.keyWindow;
#pragma clang diagnostic pop
}

static UIViewController *GetTopMostViewController(UIWindow *window) {
    UIViewController *top = window.rootViewController;
    while (top.presentedViewController) {
        top = top.presentedViewController;
    }
    return top;
}

// --- 3. Always-Visible Floating Menu, Key Gate & Live Countdown Overlay ---
@interface ModOverlayController : NSObject
@property (nonatomic, strong) UIButton *floatingButton;
@property (nonatomic, strong) UIView *menuPanel;
@property (nonatomic, strong) UILabel *headerLabel;
@property (nonatomic, strong) UILabel *countdownLabel;
@property (nonatomic, strong) UIButton *toggle1Button;
@property (nonatomic, strong) UIButton *toggle2Button;
@property (nonatomic, strong) UIButton *toggle3Button;
@property (nonatomic, strong) UIButton *keyButton;
@property (nonatomic, strong) NSTimer *refreshTimer;

@property (nonatomic, assign) BOOL uiInitialized;
@property (nonatomic, assign) BOOL menuVisible;
@property (nonatomic, assign) BOOL feature1Active;
@property (nonatomic, assign) BOOL feature2Active;
@property (nonatomic, assign) BOOL feature3Active;
@property (nonatomic, assign) NSTimeInterval expireTimestamp;
@end

@implementation ModOverlayController

+ (instancetype)shared {
    static ModOverlayController *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ instance = [[ModOverlayController alloc] init]; });
    return instance;
}

- (void)start {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    self.expireTimestamp = [defaults doubleForKey:kPrefExpireTimestamp];
    self.menuVisible = YES;

    dispatch_async(dispatch_get_main_queue(), ^{
        self.refreshTimer = [NSTimer scheduledTimerWithTimeInterval:0.5
                                                             target:self
                                                           selector:@selector(onTimerTick)
                                                           userInfo:nil
                                                            repeats:YES];
    });
}

- (BOOL)hasValidKey {
    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    return (self.expireTimestamp > now);
}

- (NSString *)remainingTimeFormatted {
    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    NSTimeInterval remaining = self.expireTimestamp - now;
    if (remaining <= 0) {
        return @"EXPIRED (Enter Key)";
    }
    long totalSeconds = (long)remaining;
    long days    = totalSeconds / 86400;
    long hours   = (totalSeconds % 86400) / 3600;
    long minutes = (totalSeconds % 3600) / 60;
    long seconds = totalSeconds % 60;
    return [NSString stringWithFormat:@"%02ldd %02ldh %02ldm %02lds", days, hours, minutes, seconds];
}

- (void)setupUIInWindow:(UIWindow *)window {
    if (self.uiInitialized) return;
    self.uiInitialized = YES;

    // Always-visible draggable floating toggle button
    self.floatingButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.floatingButton.frame = CGRectMake(14, 54, 68, 28);
    self.floatingButton.backgroundColor = [UIColor colorWithRed:0.10 green:0.45 blue:0.85 alpha:0.95];
    self.floatingButton.layer.cornerRadius = 14;
    self.floatingButton.layer.borderWidth = 1.2;
    self.floatingButton.layer.borderColor = [UIColor whiteColor].CGColor;
    self.floatingButton.titleLabel.font = [UIFont boldSystemFontOfSize:11];
    [self.floatingButton setTitle:@"MENU" forState:UIControlStateNormal];
    [self.floatingButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.floatingButton addTarget:self action:@selector(onFloatingButtonTapped) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *buttonPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePanGesture:)];
    [self.floatingButton addGestureRecognizer:buttonPan];
    [window addSubview:self.floatingButton];

    // Expandable control card
    self.menuPanel = [[UIView alloc] initWithFrame:CGRectMake(14, 88, 174, 154)];
    self.menuPanel.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.84];
    self.menuPanel.layer.cornerRadius = 8;
    self.menuPanel.layer.borderWidth = 1.0;
    self.menuPanel.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.28].CGColor;

    UIPanGestureRecognizer *panelPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePanGesture:)];
    [self.menuPanel addGestureRecognizer:panelPan];

    self.headerLabel = [[UILabel alloc] initWithFrame:CGRectMake(6, 5, 162, 15)];
    self.headerLabel.font = [UIFont boldSystemFontOfSize:10.5];
    self.headerLabel.textAlignment = NSTextAlignmentCenter;
    self.headerLabel.textColor = [UIColor whiteColor];
    self.headerLabel.text = @"CONTROL MENU";
    [self.menuPanel addSubview:self.headerLabel];

    self.countdownLabel = [[UILabel alloc] initWithFrame:CGRectMake(6, 21, 162, 15)];
    self.countdownLabel.font = [UIFont monospacedDigitSystemFontOfSize:10 weight:UIFontWeightBold];
    self.countdownLabel.textAlignment = NSTextAlignmentCenter;
    [self.menuPanel addSubview:self.countdownLabel];

    self.toggle1Button = [self createToggleButtonWithFrame:CGRectMake(8, 41, 158, 23) selector:@selector(onToggle1)];
    [self.menuPanel addSubview:self.toggle1Button];

    self.toggle2Button = [self createToggleButtonWithFrame:CGRectMake(8, 68, 158, 23) selector:@selector(onToggle2)];
    [self.menuPanel addSubview:self.toggle2Button];

    self.toggle3Button = [self createToggleButtonWithFrame:CGRectMake(8, 95, 158, 23) selector:@selector(onToggle3)];
    [self.menuPanel addSubview:self.toggle3Button];

    self.keyButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.keyButton.frame = CGRectMake(8, 123, 158, 23);
    self.keyButton.titleLabel.font = [UIFont boldSystemFontOfSize:10];
    self.keyButton.layer.cornerRadius = 4;
    self.keyButton.backgroundColor = [UIColor colorWithRed:0.16 green:0.44 blue:0.82 alpha:0.95];
    [self.keyButton setTitle:@"Enter Access Key" forState:UIControlStateNormal];
    [self.keyButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.keyButton addTarget:self action:@selector(showKeyInputDialog) forControlEvents:UIControlEventTouchUpInside];
    [self.menuPanel addSubview:self.keyButton];

    [window addSubview:self.menuPanel];
    [self updateUIState];
}

- (UIButton *)createToggleButtonWithFrame:(CGRect)frame selector:(SEL)sel {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.frame = frame;
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:10.5];
    btn.layer.cornerRadius = 4;
    [btn addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

- (void)onFloatingButtonTapped {
    if (![self hasValidKey]) {
        self.menuVisible = YES;
        self.menuPanel.hidden = NO;
        [self showKeyInputDialog];
        return;
    }
    self.menuVisible = !self.menuVisible;
    self.menuPanel.hidden = !self.menuVisible;
}

- (void)showKeyInputDialog {
    UIWindow *window = GetActiveKeyWindow();
    UIViewController *topVC = GetTopMostViewController(window);
    if (!topVC) return;

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Access Key Required"
                                                                   message:@"Enter your access key to unlock the menu and start the countdown timer."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = @"KEY-1DAY / KEY-7DAYS / KEY-30DAYS";
        textField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];

    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Activate" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        NSString *enteredKey = alert.textFields.firstObject.text;
        NSTimeInterval duration = DurationForAccessKey(enteredKey);
        if (duration > 0) {
            NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
            self.expireTimestamp = now + duration;

            NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
            [defaults setDouble:self.expireTimestamp forKey:kPrefExpireTimestamp];
            [defaults setObject:enteredKey forKey:kPrefSavedKey];
            [defaults synchronize];

            self.menuVisible = YES;
            self.menuPanel.hidden = NO;
            [self updateUIState];
        } else {
            UIAlertController *invalidAlert = [UIAlertController alertControllerWithTitle:@"Invalid Key"
                                                                                  message:@"That access key was not recognized. Please check the key and try again."
                                                                           preferredStyle:UIAlertControllerStyleAlert];
            [invalidAlert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
            [topVC presentViewController:invalidAlert animated:YES completion:nil];
        }
    }]];

    [topVC presentViewController:alert animated:YES completion:nil];
}

- (BOOL)verifyUnlockedOrPrompt {
    if ([self hasValidKey]) return YES;
    [self showKeyInputDialog];
    return NO;
}

// --- Modular Feature Callbacks (Attach your legitimate app/HUD logic here) ---
- (void)onFeature1Changed:(BOOL)enabled {
    // Handle Option 1 state change in your own app/test environment
}

- (void)onFeature2Changed:(BOOL)enabled {
    // Handle Option 2 state change in your own app/test environment
}

- (void)onFeature3Changed:(BOOL)enabled {
    // Handle Option 3 state change in your own app/test environment
}

- (void)onToggle1 {
    if (![self verifyUnlockedOrPrompt]) return;
    self.feature1Active = !self.feature1Active;
    [self onFeature1Changed:self.feature1Active];
    [self updateUIState];
}

- (void)onToggle2 {
    if (![self verifyUnlockedOrPrompt]) return;
    self.feature2Active = !self.feature2Active;
    [self onFeature2Changed:self.feature2Active];
    [self updateUIState];
}

- (void)onToggle3 {
    if (![self verifyUnlockedOrPrompt]) return;
    self.feature3Active = !self.feature3Active;
    [self onFeature3Changed:self.feature3Active];
    [self updateUIState];
}

- (void)handlePanGesture:(UIPanGestureRecognizer *)pan {
    UIView *targetView = pan.view;
    if (!targetView || !targetView.superview) return;
    CGPoint translation = [pan translationInView:targetView.superview];
    targetView.center = CGPointMake(targetView.center.x + translation.x, targetView.center.y + translation.y);
    [pan setTranslation:CGPointZero inView:targetView.superview];
}

- (void)applyStyleToButton:(UIButton *)btn label:(NSString *)label isOn:(BOOL)isOn unlocked:(BOOL)unlocked {
    if (!unlocked) {
        [btn setTitle:[NSString stringWithFormat:@"%@ [LOCKED]", label] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithWhite:0.24 alpha:0.88];
        [btn setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
        return;
    }
    if (isOn) {
        [btn setTitle:[NSString stringWithFormat:@"%@: ON", label] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithRed:0.12 green:0.58 blue:0.24 alpha:0.95];
        [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    } else {
        [btn setTitle:[NSString stringWithFormat:@"%@: OFF", label] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithRed:0.55 green:0.16 blue:0.16 alpha:0.90];
        [btn setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    }
}

- (void)updateUIState {
    if (!self.uiInitialized) return;
    BOOL unlocked = [self hasValidKey];

    if (!unlocked) {
        if (self.feature1Active) { self.feature1Active = NO; [self onFeature1Changed:NO]; }
        if (self.feature2Active) { self.feature2Active = NO; [self onFeature2Changed:NO]; }
        if (self.feature3Active) { self.feature3Active = NO; [self onFeature3Changed:NO]; }

        self.countdownLabel.textColor = [UIColor colorWithRed:1.0 green:0.38 blue:0.38 alpha:1.0];
        [self.keyButton setTitle:@"Enter Access Key" forState:UIControlStateNormal];
        self.floatingButton.backgroundColor = [UIColor colorWithRed:0.65 green:0.18 blue:0.18 alpha:0.95];
    } else {
        self.countdownLabel.textColor = [UIColor colorWithRed:0.35 green:1.0 blue:0.45 alpha:1.0];
        [self.keyButton setTitle:@"Switch / Renew Key" forState:UIControlStateNormal];
        self.floatingButton.backgroundColor = [UIColor colorWithRed:0.10 green:0.48 blue:0.88 alpha:0.95];
    }

    self.countdownLabel.text = [self remainingTimeFormatted];

    [self applyStyleToButton:self.toggle1Button label:@"Option 1" isOn:self.feature1Active unlocked:unlocked];
    [self applyStyleToButton:self.toggle2Button label:@"Option 2" isOn:self.feature2Active unlocked:unlocked];
    [self applyStyleToButton:self.toggle3Button label:@"Option 3" isOn:self.feature3Active unlocked:unlocked];
}

- (void)onTimerTick {
    UIWindow *window = GetActiveKeyWindow();
    if (!window || window.bounds.size.width <= 0 || window.bounds.size.height <= 0) {
        return;
    }

    [self setupUIInWindow:window];

    if (self.floatingButton.superview != window) {
        [window addSubview:self.floatingButton];
    }
    if (self.menuPanel.superview != window) {
        [window addSubview:self.menuPanel];
    }
    [window bringSubviewToFront:self.menuPanel];
    [window bringSubviewToFront:self.floatingButton];

    [self updateUIState];
}

@end

__attribute__((constructor))
static void InitializeModOverlay(void) {
    [[ModOverlayController shared] start];
}

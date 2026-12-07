#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#include <cmath>
#include <vector>
#include <set>
#include <cfloat>
#include <cstring>
#include <mach/mach.h>
#include <mach-o/dyld.h>

// --- 1. Basic Math & Enemy Structures ---
struct Vec2 { float x, y; };
struct Vec3 { float x, y, z; };

struct Enemy {
    uintptr_t address;
    Vec3 headPos;
    float hp;
    bool isKnocked;
    bool isTeammate;
    bool isAlive() const { return hp > 0.0f; }
};

// --- 2. Verified Binary Offsets (client ARM64) ---
static uintptr_t g_baseAddr = 0;

constexpr uintptr_t OFFSET_WORLD_MGR       = 0x37819f0; // Local player & world manager
constexpr uintptr_t OFFSET_ENTITY_MAP      = 0x3781a58; // Active entity std::map
constexpr uintptr_t OFFSET_ENTITY_MAP_ALT  = 0x37819d8; // Secondary entity registry in .bss
constexpr uintptr_t OFFSET_CAMERA_MGR      = 0x38ed678; // NeoX Camera manager
constexpr uintptr_t OFFSET_PLAYER_CAM      = 0x339d238; // Player camera controller

// Entity struct offsets
constexpr uintptr_t OFFSET_LOCAL_CONT      = 0xf80;     // WorldMgr -> local container
constexpr uintptr_t OFFSET_LOCAL_ENT       = 0x18;      // Container -> local Entity*
constexpr uintptr_t OFFSET_ENT_POS_X       = 0x1c;      // Entity -> float X
constexpr uintptr_t OFFSET_ENT_POS_Y       = 0x20;      // Entity -> float Y (feet)
constexpr uintptr_t OFFSET_ENT_POS_Z       = 0x24;      // Entity -> float Z
constexpr uintptr_t OFFSET_ENT_HEAD_Y      = 0x44;      // Entity -> float Y (head)
constexpr uintptr_t OFFSET_ENT_STATE       = 0x54;      // Entity -> int32 state/team ID

// Camera & controller offsets
constexpr uintptr_t OFFSET_ACTIVE_CAM      = 0x28;      // CameraMgr -> active Camera*
constexpr uintptr_t OFFSET_CAM_W2C_VTABLE  = 0x168;     // Camera vtable -> WorldToCamera(this, Vec3* out, const Vec3* in)
constexpr uintptr_t OFFSET_CAM_W2S_VTABLE  = 0x178;     // Camera vtable -> WorldToScreen(this, const Vec3* in, Vec2* out)
constexpr uintptr_t OFFSET_CAM_ROT         = 0x48;      // PlayerCamCtrl -> rotation target

// Corrected argument order matching disassembly at 0x100b795dc / 0x100b795e8
typedef void (*EngineW2CFn)(void *camera, Vec3 *outCamPos, const Vec3 *inWorldPos);
typedef void (*EngineW2SFn)(void *camera, const Vec3 *inWorldPos, Vec2 *outScreenPos);

// --- 3. Crash-Safe Memory Helpers ---
template <typename T>
bool SafeRead(uintptr_t addr, T &out) {
    if (addr < 0x10000ULL) return false;
    vm_size_t outSize = sizeof(T);
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        (vm_address_t)addr,
        sizeof(T),
        (vm_address_t)&out,
        &outSize
    );
    return (kr == KERN_SUCCESS && outSize == sizeof(T));
}

template <typename T>
bool SafeWrite(uintptr_t addr, const T &val) {
    if (addr < 0x10000ULL) return false;
    kern_return_t kr = vm_write(
        mach_task_self(),
        (vm_address_t)addr,
        (vm_offset_t)&val,
        sizeof(T)
    );
    return (kr == KERN_SUCCESS);
}

uintptr_t SafeReadPtr(uintptr_t addr) {
    uintptr_t ptr = 0;
    if (!SafeRead<uintptr_t>(addr, ptr)) return 0;
    return ptr;
}

bool IsValidBinaryVtable(uintptr_t vtable) {
    return (g_baseAddr != 0 &&
            vtable > g_baseAddr &&
            vtable < (g_baseAddr + 0x5000000ULL) &&
            (vtable & 0x7ULL) == 0);
}

// --- 4. Native Camera World-to-Screen Projection ---
uintptr_t GetActiveCamera() {
    if (!g_baseAddr) return 0;
    uintptr_t camMgr = SafeReadPtr(g_baseAddr + OFFSET_CAMERA_MGR);
    if (!camMgr) return 0;
    return SafeReadPtr(camMgr + OFFSET_ACTIVE_CAM);
}

bool EngineWorldToScreen(uintptr_t activeCam, const Vec3 &world, float screenW, float screenH, Vec2 &out) {
    if (!activeCam) return false;
    uintptr_t vtable = SafeReadPtr(activeCam + 0x0);
    if (!IsValidBinaryVtable(vtable)) return false;

    // 1. Check depth in front of camera via WorldToCamera (x0=cam, x1=outCamPos, x2=inWorldPos)
    uintptr_t w2cAddr = SafeReadPtr(vtable + OFFSET_CAM_W2C_VTABLE);
    if (w2cAddr) {
        Vec3 camSpace = { 0.0f, 0.0f, 0.0f };
        EngineW2CFn w2c = (EngineW2CFn)w2cAddr;
        w2c((void *)activeCam, &camSpace, &world);
        if (!std::isfinite(camSpace.z) || camSpace.z <= 0.1f) return false;
    }

    // 2. Project to 2D screen coordinates via WorldToScreen (x0=cam, x1=inWorldPos, x2=outScreenPos)
    uintptr_t w2sAddr = SafeReadPtr(vtable + OFFSET_CAM_W2S_VTABLE);
    if (!w2sAddr) return false;

    Vec2 rawOut = { -1.0f, -1.0f };
    EngineW2SFn w2s = (EngineW2SFn)w2sAddr;
    w2s((void *)activeCam, &world, &rawOut);

    if (!std::isfinite(rawOut.x) || !std::isfinite(rawOut.y)) return false;

    CGFloat scale = [UIScreen mainScreen].scale;
    if (scale < 1.0) scale = 1.0;

    if (rawOut.x > screenW || rawOut.y > screenH) {
        out.x = rawOut.x / (float)scale;
        out.y = rawOut.y / (float)scale;
    } else {
        out.x = rawOut.x;
        out.y = rawOut.y;
    }

    return (out.x >= -50.0f && out.x <= screenW + 50.0f &&
            out.y >= -50.0f && out.y <= screenH + 50.0f);
}

// --- 5. Aim Angle Calculation (Degrees) ---
Vec2 CalcAimAnglesDeg(const Vec3 &eyePos, const Vec3 &targetPos) {
    float dx = targetPos.x - eyePos.x;
    float dy = targetPos.y - eyePos.y;
    float dz = targetPos.z - eyePos.z;
    float horizDist = sqrtf(dx * dx + dz * dz);

    float yaw   = atan2f(dx, dz) * (180.0f / (float)M_PI);
    float pitch = -atan2f(dy, horizDist) * (180.0f / (float)M_PI);
    return { pitch, yaw };
}

// --- 6. Local Player & Entity Map Reader ---
uintptr_t GetLocalEntity() {
    if (!g_baseAddr) return 0;
    uintptr_t worldMgr = SafeReadPtr(g_baseAddr + OFFSET_WORLD_MGR);
    if (!worldMgr) return 0;

    uintptr_t container = SafeReadPtr(worldMgr + OFFSET_LOCAL_CONT);
    if (!container) return 0;

    uintptr_t holder = SafeReadPtr(container + 0x0);
    if (!holder) return 0;

    return SafeReadPtr(holder + OFFSET_LOCAL_ENT);
}

bool ReadEntityPos(uintptr_t entAddr, Vec3 &outHeadPos, int32_t &outState) {
    uintptr_t vtable = SafeReadPtr(entAddr + 0x0);
    if (!IsValidBinaryVtable(vtable)) return false;

    float x = 0.0f, y = 0.0f, z = 0.0f, headY = 0.0f;
    if (!SafeRead<float>(entAddr + OFFSET_ENT_POS_X, x) ||
        !SafeRead<float>(entAddr + OFFSET_ENT_POS_Y, y) ||
        !SafeRead<float>(entAddr + OFFSET_ENT_POS_Z, z)) {
        return false;
    }

    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) return false;
    if (fabsf(x) < 0.01f && fabsf(z) < 0.01f) return false;
    if (fabsf(x) > 16000.0f || fabsf(y) > 5000.0f || fabsf(z) > 16000.0f) return false;

    if (!SafeRead<float>(entAddr + OFFSET_ENT_HEAD_Y, headY) ||
        !std::isfinite(headY) || fabsf(headY - y) > 3.0f || fabsf(headY - y) < 0.2f) {
        headY = y + 1.65f;
    }

    SafeRead<int32_t>(entAddr + OFFSET_ENT_STATE, outState);
    outHeadPos = { x, headY, z };
    return true;
}

static bool TryAddEntityCandidate(uintptr_t candidate,
                                  uintptr_t localEnt,
                                  const Vec3 &localEyePos,
                                  bool hasLocalEye,
                                  int32_t localState,
                                  std::set<uintptr_t> &seenEntities,
                                  std::vector<Enemy> &outList) {
    if (!candidate || candidate == localEnt || seenEntities.count(candidate)) return false;

    Vec3 headPos;
    int32_t state = 0;
    if (!ReadEntityPos(candidate, headPos, state)) return false;

    if (hasLocalEye) {
        float dx = headPos.x - localEyePos.x;
        float dz = headPos.z - localEyePos.z;
        float distSq = dx * dx + dz * dz;
        // Skip self-attached subcomponents (< 0.5m) and out-of-range objects (> 1000m)
        if (distSq < 0.25f || distSq > 1000000.0f) return false;
    }

    seenEntities.insert(candidate);
    Enemy e;
    e.address    = candidate;
    e.headPos    = headPos;
    e.hp         = (state >= 0) ? 100.0f : 0.0f;
    e.isKnocked  = false;
    e.isTeammate = (localState != 0 && state == localState);
    outList.push_back(e);
    return true;
}

static void CollectFromTree(uintptr_t mapAddr,
                            uintptr_t localEnt,
                            const Vec3 &localEyePos,
                            bool hasLocalEye,
                            int32_t localState,
                            std::set<uintptr_t> &seenEntities,
                            std::vector<Enemy> &outList) {
    uintptr_t beginNode = SafeReadPtr(mapAddr + 0x0);
    uintptr_t endNode   = mapAddr + 0x8;
    if (!beginNode || beginNode == endNode) return;

    std::vector<uintptr_t> stack;
    std::set<uintptr_t> visitedNodes;
    uintptr_t rootNode = SafeReadPtr(endNode + 0x0);
    if (rootNode) stack.push_back(rootNode);
    stack.push_back(beginNode);

    while (!stack.empty() && visitedNodes.size() < 512) {
        uintptr_t node = stack.back();
        stack.pop_back();

        if (!node || node == endNode || visitedNodes.count(node)) continue;
        visitedNodes.insert(node);

        uintptr_t left  = SafeReadPtr(node + 0x0);
        uintptr_t right = SafeReadPtr(node + 0x8);
        if (left && left != endNode)   stack.push_back(left);
        if (right && right != endNode) stack.push_back(right);

        // Check direct Entity* slots (+0x28, +0x20) and wrapped holder (+0x18)
        const uintptr_t valueOffsets[2] = { 0x28, 0x20 };
        for (uintptr_t vOff : valueOffsets) {
            uintptr_t rawPtr = SafeReadPtr(node + vOff);
            if (!rawPtr) continue;

            if (TryAddEntityCandidate(rawPtr, localEnt, localEyePos, hasLocalEye, localState, seenEntities, outList)) {
                break;
            }

            uintptr_t innerEnt = SafeReadPtr(rawPtr + OFFSET_LOCAL_ENT);
            if (TryAddEntityCandidate(innerEnt, localEnt, localEyePos, hasLocalEye, localState, seenEntities, outList)) {
                break;
            }
        }
    }
}

std::vector<Enemy> ReadEnemies(Vec3 &outLocalEyePos, bool &hasLocalEye) {
    std::vector<Enemy> list;
    hasLocalEye = false;
    if (!g_baseAddr) return list;

    uintptr_t localEnt = GetLocalEntity();
    int32_t localState = 0;

    if (localEnt) {
        hasLocalEye = ReadEntityPos(localEnt, outLocalEyePos, localState);
    }

    std::set<uintptr_t> seenEntities;
    CollectFromTree(g_baseAddr + OFFSET_ENTITY_MAP, localEnt, outLocalEyePos, hasLocalEye, localState, seenEntities, list);
    CollectFromTree(g_baseAddr + OFFSET_ENTITY_MAP_ALT, localEnt, outLocalEyePos, hasLocalEye, localState, seenEntities, list);

    return list;
}

void WriteCameraAngles(const Vec2 &anglesDeg) {
    if (!g_baseAddr) return;
    uintptr_t camRoot = SafeReadPtr(g_baseAddr + OFFSET_PLAYER_CAM);
    if (!camRoot) return;

    uintptr_t camCtrl = SafeReadPtr(camRoot + 0x0);
    if (!camCtrl) return;

    Vec2 current = { 0.0f, 0.0f };
    if (!SafeRead<Vec2>(camCtrl + OFFSET_CAM_ROT, current)) return;
    if (!std::isfinite(current.x) || !std::isfinite(current.y)) return;

    // Auto-detect whether controller stores radians ([-2*pi, 2*pi]) or degrees
    constexpr float kDegToRad = (float)M_PI / 180.0f;
    bool isRadians = (fabsf(current.x) <= 6.5f && fabsf(current.y) <= 6.5f);

    Vec2 outAngles = isRadians
        ? Vec2{ anglesDeg.x * kDegToRad, anglesDeg.y * kDegToRad }
        : anglesDeg;

    SafeWrite<Vec2>(camCtrl + OFFSET_CAM_ROT, outAngles);
}

// --- 7. Active iOS Window Helper ---
static UIWindow *GetKeyWindow(void) {
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if (scene.activationState == UISceneActivationStateForegroundActive &&
                [scene isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *windowScene = (UIWindowScene *)scene;
                for (UIWindow *window in windowScene.windows) {
                    if (window.isKeyWindow) return window;
                }
            }
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return UIApplication.sharedApplication.keyWindow;
#pragma clang diagnostic pop
}

// --- 8. Overlay, Under-Map Toggle Buttons & Frame Loop ---
@interface ModOverlay : NSObject
@property (nonatomic, strong) CAShapeLayer *espLayer;
@property (nonatomic, strong) UIView *menuContainer;
@property (nonatomic, strong) UIButton *aimLockButton;
@property (nonatomic, strong) UIButton *enemyLocButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, assign) uintptr_t lockedTargetAddr;
@property (nonatomic, assign) BOOL aimLockEnabled;
@property (nonatomic, assign) BOOL enemyLocEnabled;
@end

@implementation ModOverlay

+ (instancetype)shared {
    static ModOverlay *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ instance = [[ModOverlay alloc] init]; });
    return instance;
}

- (void)start {
    g_baseAddr = (uintptr_t)_dyld_get_image_header(0);
    self.aimLockEnabled = YES;
    self.enemyLocEnabled = YES;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIWindow *window = GetKeyWindow();
        if (!window) return;

        // 1. ESP Snapline Layer
        self.espLayer = [CAShapeLayer layer];
        self.espLayer.frame = window.bounds;
        self.espLayer.strokeColor = [UIColor redColor].CGColor;
        self.espLayer.fillColor = [UIColor clearColor].CGColor;
        self.espLayer.lineWidth = 1.5;
        [window.layer addSublayer:self.espLayer];

        // 2. Draggable Control Box Directly Under Top-Left Minimap
        self.menuContainer = [[UIView alloc] initWithFrame:CGRectMake(12, 125, 118, 70)];
        self.menuContainer.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.68];
        self.menuContainer.layer.cornerRadius = 6;
        self.menuContainer.layer.borderWidth = 1.0;
        self.menuContainer.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.25].CGColor;

        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
        [self.menuContainer addGestureRecognizer:pan];

        self.aimLockButton = [UIButton buttonWithType:UIButtonTypeCustom];
        self.aimLockButton.frame = CGRectMake(4, 4, 110, 22);
        self.aimLockButton.titleLabel.font = [UIFont boldSystemFontOfSize:10.5];
        self.aimLockButton.layer.cornerRadius = 4;
        [self.aimLockButton addTarget:self action:@selector(toggleAimLock) forControlEvents:UIControlEventTouchUpInside];
        [self.menuContainer addSubview:self.aimLockButton];

        self.enemyLocButton = [UIButton buttonWithType:UIButtonTypeCustom];
        self.enemyLocButton.frame = CGRectMake(4, 29, 110, 22);
        self.enemyLocButton.titleLabel.font = [UIFont boldSystemFontOfSize:10.5];
        self.enemyLocButton.layer.cornerRadius = 4;
        [self.enemyLocButton addTarget:self action:@selector(toggleEnemyLoc) forControlEvents:UIControlEventTouchUpInside];
        [self.menuContainer addSubview:self.enemyLocButton];

        self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(4, 53, 110, 14)];
        self.statusLabel.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightSemibold];
        self.statusLabel.textAlignment = NSTextAlignmentCenter;
        self.statusLabel.textColor = [UIColor colorWithRed:0.4 green:1.0 blue:0.4 alpha:1.0];
        self.statusLabel.text = @"CAM:-- | ENT:0";
        [self.menuContainer addSubview:self.statusLabel];

        [self refreshButtonStyles];
        [window addSubview:self.menuContainer];

        // 3. Frame Loop
        self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrame)];
        [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    });
}

- (void)refreshButtonStyles {
    if (self.aimLockEnabled) {
        [self.aimLockButton setTitle:@"AIM Lock: ON" forState:UIControlStateNormal];
        self.aimLockButton.backgroundColor = [UIColor colorWithRed:0.12 green:0.55 blue:0.22 alpha:0.92];
        [self.aimLockButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    } else {
        [self.aimLockButton setTitle:@"AIM Lock: OFF" forState:UIControlStateNormal];
        self.aimLockButton.backgroundColor = [UIColor colorWithRed:0.55 green:0.15 blue:0.15 alpha:0.85];
        [self.aimLockButton setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    }

    if (self.enemyLocEnabled) {
        [self.enemyLocButton setTitle:@"Enemy Loc: ON" forState:UIControlStateNormal];
        self.enemyLocButton.backgroundColor = [UIColor colorWithRed:0.12 green:0.55 blue:0.22 alpha:0.92];
        [self.enemyLocButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    } else {
        [self.enemyLocButton setTitle:@"Enemy Loc: OFF" forState:UIControlStateNormal];
        self.enemyLocButton.backgroundColor = [UIColor colorWithRed:0.55 green:0.15 blue:0.15 alpha:0.85];
        [self.enemyLocButton setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    }
}

- (void)toggleAimLock {
    self.aimLockEnabled = !self.aimLockEnabled;
    if (!self.aimLockEnabled) {
        self.lockedTargetAddr = 0;
    }
    [self refreshButtonStyles];
}

- (void)toggleEnemyLoc {
    self.enemyLocEnabled = !self.enemyLocEnabled;
    if (!self.enemyLocEnabled) {
        self.espLayer.path = nil;
    }
    [self refreshButtonStyles];
}

- (void)handleDrag:(UIPanGestureRecognizer *)pan {
    UIView *view = pan.view;
    if (!view || !view.superview) return;
    CGPoint delta = [pan translationInView:view.superview];
    view.center = CGPointMake(view.center.x + delta.x, view.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:view.superview];
}

- (void)onFrame {
    UIWindow *window = GetKeyWindow();
    if (window) {
        if (!CGRectEqualToRect(self.espLayer.frame, window.bounds)) {
            self.espLayer.frame = window.bounds;
        }
        if (self.menuContainer.superview != window) {
            [window addSubview:self.menuContainer];
        }
        [window bringSubviewToFront:self.menuContainer];
    }

    uintptr_t activeCam = GetActiveCamera();
    Vec3 localEyePos = { 0.0f, 0.0f, 0.0f };
    bool hasLocalEye = false;
    std::vector<Enemy> enemies = ReadEnemies(localEyePos, hasLocalEye);

    self.statusLabel.text = [NSString stringWithFormat:@"CAM:%s | ENT:%lu",
                             activeCam ? "ON" : "OFF",
                             (unsigned long)enemies.size()];

    if (!activeCam || (!self.enemyLocEnabled && !self.aimLockEnabled)) {
        self.espLayer.path = nil;
        return;
    }

    CGSize screen = self.espLayer.bounds.size;
    UIBezierPath *linesPath = self.enemyLocEnabled ? [UIBezierPath bezierPath] : nil;

    const Enemy *lockedEnemy = nullptr;
    const Enemy *closestEnemy = nullptr;
    float bestDist2D = FLT_MAX;
    Vec2 screenCenter = { (float)screen.width * 0.5f, (float)screen.height * 0.5f };

    for (const Enemy &e : enemies) {
        if (e.isTeammate || !e.isAlive() || e.isKnocked) continue;

        Vec2 screenPos;
        if (EngineWorldToScreen(activeCam, e.headPos, screen.width, screen.height, screenPos)) {
            if (self.enemyLocEnabled && linesPath) {
                [linesPath moveToPoint:CGPointMake(screen.width * 0.5f, 0.0f)];
                [linesPath addLineToPoint:CGPointMake(screenPos.x, screenPos.y)];
            }

            if (self.aimLockEnabled) {
                if (e.address == self.lockedTargetAddr) {
                    lockedEnemy = &e;
                }

                float dx = screenPos.x - screenCenter.x;
                float dy = screenPos.y - screenCenter.y;
                float dist = sqrtf(dx * dx + dy * dy);
                if (dist < bestDist2D) {
                    bestDist2D = dist;
                    closestEnemy = &e;
                }
            }
        }
    }

    self.espLayer.path = (self.enemyLocEnabled && linesPath) ? linesPath.CGPath : nil;

    if (self.aimLockEnabled) {
        const Enemy *activeTarget = lockedEnemy ? lockedEnemy : closestEnemy;
        if (activeTarget && hasLocalEye) {
            self.lockedTargetAddr = activeTarget->address;
            Vec2 aimAngles = CalcAimAnglesDeg(localEyePos, activeTarget->headPos);
            WriteCameraAngles(aimAngles);
        } else {
            self.lockedTargetAddr = 0;
        }
    }
}

@end

__attribute__((constructor))
static void InitMod() {
    [[ModOverlay shared] start];
}

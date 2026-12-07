#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#include <cmath>
#include <vector>
#include <cfloat>
#include <cstring>
#include <mach/mach.h>
#include <mach-o/dyld.h>

// --- 1. Basic Math & Entity Structures ---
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

// --- 2. Extracted Binary Offsets (client ARM64) ---
static uintptr_t g_baseAddr = 0;

// Global pointer offsets relative to ASLR image base
constexpr uintptr_t OFFSET_WORLD_MGR       = 0x37819f0; // World / Scene manager pointer
constexpr uintptr_t OFFSET_CAMERA_MGR      = 0x38ed678; // NeoX Camera manager pointer
constexpr uintptr_t OFFSET_PLAYER_CAM      = 0x339d238; // Player camera controller pointer
constexpr uintptr_t OFFSET_W2S_FUNC        = 0xb78d94;  // C++ Camera::WorldToScreen implementation

// Struct chain offsets inside heap objects
constexpr uintptr_t OFFSET_ENTITY_CONT     = 0xf80;     // WorldMgr -> entity container
constexpr uintptr_t OFFSET_ENTITY_LIST_PTR = 0x18;      // Container -> entity array base
constexpr uintptr_t OFFSET_ENTITY_COUNT    = 0x20;      // Container -> active entity count
constexpr uintptr_t OFFSET_ENT_POS_X       = 0x1c;      // Entity -> float X
constexpr uintptr_t OFFSET_ENT_POS_Y       = 0x20;      // Entity -> float Y (feet/root)
constexpr uintptr_t OFFSET_ENT_POS_Z       = 0x24;      // Entity -> float Z
constexpr uintptr_t OFFSET_ENT_HEAD_Y      = 0x44;      // Entity -> float head/upper Y
constexpr uintptr_t OFFSET_ENT_STATE       = 0x54;      // Entity -> int32 state/team ID

constexpr uintptr_t OFFSET_ACTIVE_CAM      = 0x28;      // CameraMgr -> active Camera*
constexpr uintptr_t OFFSET_CAM_MATRIX      = 0x100;     // Camera* -> 4x4 View-Projection matrix
constexpr uintptr_t OFFSET_CAM_POS         = 0x80;      // Camera* -> Vec3 world position
constexpr uintptr_t OFFSET_CAM_ROT         = 0x48;      // PlayerCamCtrl -> Vec2 (pitch, yaw)

// --- 3. Safe Memory Helpers (Prevents EXC_BAD_ACCESS in Lobby) ---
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

// --- 4. 3D World to 2D Screen Projection ---
bool WorldToScreen(const Vec3& world, const float m[16], float screenW, float screenH, Vec2& out) {
    float clipX = world.x * m[0] + world.y * m[4] + world.z * m[8]  + m[12];
    float clipY = world.x * m[1] + world.y * m[5] + world.z * m[9]  + m[13];
    float clipW = world.x * m[3] + world.y * m[7] + world.z * m[11] + m[15];

    if (clipW < 0.01f) return false; // Behind camera

    float ndcX = clipX / clipW;
    float ndcY = clipY / clipW;

    out.x = (screenW * 0.5f) * (1.0f + ndcX);
    out.y = (screenH * 0.5f) * (1.0f - ndcY);
    return true;
}

// --- 5. Aim Angle Calculation (NeoX Y-Up Space) ---
Vec2 CalcAimAngles(const Vec3& camPos, const Vec3& targetPos) {
    float dx = targetPos.x - camPos.x;
    float dy = targetPos.y - camPos.y;
    float dz = targetPos.z - camPos.z;
    float horizDist = sqrtf(dx * dx + dz * dz);

    float yaw   = atan2f(dx, dz) * (180.0f / (float)M_PI);
    float pitch = -atan2f(dy, horizDist) * (180.0f / (float)M_PI);
    return { pitch, yaw };
}

// --- 6. Read & Write Game State ---
std::vector<Enemy> ReadEnemies() {
    std::vector<Enemy> list;
    if (!g_baseAddr) return list;

    uintptr_t worldMgr = SafeReadPtr(g_baseAddr + OFFSET_WORLD_MGR);
    if (!worldMgr) return list;

    uintptr_t container = SafeReadPtr(worldMgr + OFFSET_ENTITY_CONT);
    if (!container) return list;

    uintptr_t arrayHolder = SafeReadPtr(container + 0x0);
    if (!arrayHolder) return list;

    uintptr_t arrayBase = SafeReadPtr(arrayHolder + OFFSET_ENTITY_LIST_PTR);
    if (!arrayBase) return list;

    int32_t count = 0;
    SafeRead<int32_t>(arrayHolder + OFFSET_ENTITY_COUNT, count);
    if (count <= 0 || count > 120) count = 60; // Cap scan range safely

    int32_t localState = 0;
    uintptr_t localEnt = SafeReadPtr(arrayBase);
    if (localEnt) {
        SafeRead<int32_t>(localEnt + OFFSET_ENT_STATE, localState);
    }

    for (int32_t i = 1; i < count; ++i) {
        uintptr_t entAddr = SafeReadPtr(arrayBase + (i * sizeof(uintptr_t)));
        if (!entAddr || entAddr == localEnt) continue;

        float x = 0.0f, y = 0.0f, z = 0.0f, headY = 0.0f;
        int32_t state = 0;

        if (!SafeRead<float>(entAddr + OFFSET_ENT_POS_X, x) ||
            !SafeRead<float>(entAddr + OFFSET_ENT_POS_Y, y) ||
            !SafeRead<float>(entAddr + OFFSET_ENT_POS_Z, z)) {
            continue;
        }

        // Skip uninitialized origin entities
        if (fabsf(x) < 0.01f && fabsf(z) < 0.01f) continue;

        if (!SafeRead<float>(entAddr + OFFSET_ENT_HEAD_Y, headY) || fabsf(headY - y) > 3.0f) {
            headY = y + 1.65f; // Fallback standing head height in NeoX meters
        }

        SafeRead<int32_t>(entAddr + OFFSET_ENT_STATE, state);

        Enemy e;
        e.address    = entAddr;
        e.headPos    = { x, headY, z };
        e.hp         = (state >= 0) ? 100.0f : 0.0f;
        e.isKnocked  = false;
        e.isTeammate = (localState != 0 && state == localState);
        list.push_back(e);
    }

    return list;
}

bool ReadViewMatrix(float outMatrix[16]) {
    if (!g_baseAddr) return false;
    uintptr_t camMgr = SafeReadPtr(g_baseAddr + OFFSET_CAMERA_MGR);
    if (!camMgr) return false;

    uintptr_t activeCam = SafeReadPtr(camMgr + OFFSET_ACTIVE_CAM);
    if (!activeCam) return false;

    vm_size_t outSize = sizeof(float) * 16;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        (vm_address_t)(activeCam + OFFSET_CAM_MATRIX),
        sizeof(float) * 16,
        (vm_address_t)outMatrix,
        &outSize
    );
    return (kr == KERN_SUCCESS && outSize == sizeof(float) * 16);
}

bool ReadCameraPos(Vec3 &outPos) {
    if (!g_baseAddr) return false;
    uintptr_t camMgr = SafeReadPtr(g_baseAddr + OFFSET_CAMERA_MGR);
    if (!camMgr) return false;

    uintptr_t activeCam = SafeReadPtr(camMgr + OFFSET_ACTIVE_CAM);
    if (!activeCam) return false;

    return SafeRead<Vec3>(activeCam + OFFSET_CAM_POS, outPos);
}

void WriteCameraAngles(const Vec2& angles) {
    if (!g_baseAddr) return;
    uintptr_t camRoot = SafeReadPtr(g_baseAddr + OFFSET_PLAYER_CAM);
    if (!camRoot) return;

    uintptr_t camCtrl = SafeReadPtr(camRoot + 0x0);
    if (!camCtrl) return;

    SafeWrite<Vec2>(camCtrl + OFFSET_CAM_ROT, angles);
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

// --- 8. Overlay & Frame Loop ---
@interface ModOverlay : NSObject
@property (nonatomic, strong) CAShapeLayer *espLayer;
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, assign) uintptr_t lockedTargetAddr;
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

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        UIWindow *window = GetKeyWindow();
        if (!window) return;

        self.espLayer = [CAShapeLayer layer];
        self.espLayer.frame = window.bounds;
        self.espLayer.strokeColor = [UIColor redColor].CGColor;
        self.espLayer.fillColor = [UIColor clearColor].CGColor;
        self.espLayer.lineWidth = 1.5;
        [window.layer addSublayer:self.espLayer];

        self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrame)];
        [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    });
}

- (void)onFrame {
    UIWindow *window = GetKeyWindow();
    if (window && !CGRectEqualToRect(self.espLayer.frame, window.bounds)) {
        self.espLayer.frame = window.bounds;
    }

    float viewMatrix[16];
    if (!ReadViewMatrix(viewMatrix)) {
        self.espLayer.path = nil;
        return;
    }

    CGSize screen = self.espLayer.bounds.size;
    std::vector<Enemy> enemies = ReadEnemies();
    UIBezierPath *linesPath = [UIBezierPath bezierPath];

    const Enemy *lockedEnemy = nullptr;
    const Enemy *closestEnemy = nullptr;
    float bestDist2D = FLT_MAX;
    Vec2 screenCenter = { (float)screen.width * 0.5f, (float)screen.height * 0.5f };

    for (const Enemy &e : enemies) {
        if (e.isTeammate || !e.isAlive() || e.isKnocked) continue;

        Vec2 screenPos;
        if (WorldToScreen(e.headPos, viewMatrix, screen.width, screen.height, screenPos)) {
            [linesPath moveToPoint:CGPointMake(screen.width * 0.5f, 0.0f)];
            [linesPath addLineToPoint:CGPointMake(screenPos.x, screenPos.y)];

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

    self.espLayer.path = linesPath.CGPath;

    const Enemy *activeTarget = lockedEnemy ? lockedEnemy : closestEnemy;
    Vec3 camPos;
    if (activeTarget && ReadCameraPos(camPos)) {
        self.lockedTargetAddr = activeTarget->address;
        Vec2 aimAngles = CalcAimAngles(camPos, activeTarget->headPos);
        WriteCameraAngles(aimAngles);
    } else {
        self.lockedTargetAddr = 0;
    }
}

@end

__attribute__((constructor))
static void InitMod() {
    [[ModOverlay shared] start];
}

#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#include <cmath>
#include <vector>
#include <cfloat>
#include <cstring>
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

// --- 2. Game Offsets (Replace 0x0 with real offsets from Ghidra) ---
static uintptr_t g_baseAddr = 0;
constexpr uintptr_t OFFSET_ENTITY_LIST = 0x0;
constexpr uintptr_t OFFSET_VIEW_MATRIX = 0x0;
constexpr uintptr_t OFFSET_CAMERA_POS  = 0x0;
constexpr uintptr_t OFFSET_CAMERA_ROT  = 0x0;

// --- 3. 3D World to 2D Screen Projection ---
bool WorldToScreen(const Vec3& world, const float m[16], float screenW, float screenH, Vec2& out) {
    float clipX = world.x * m[0] + world.y * m[4] + world.z * m[8]  + m[12];
    float clipY = world.x * m[1] + world.y * m[5] + world.z * m[9]  + m[13];
    float clipW = world.x * m[3] + world.y * m[7] + world.z * m[11] + m[15];

    if (clipW < 0.01f) return false; // Enemy is behind camera

    float ndcX = clipX / clipW;
    float ndcY = clipY / clipW;

    out.x = (screenW * 0.5f) * (1.0f + ndcX);
    out.y = (screenH * 0.5f) * (1.0f - ndcY);
    return true;
}

// --- 4. Aim Angle Calculation ---
Vec2 CalcAimAngles(const Vec3& camPos, const Vec3& targetPos) {
    float dx = targetPos.x - camPos.x;
    float dy = targetPos.y - camPos.y;
    float dz = targetPos.z - camPos.z;
    float horizDist = sqrtf(dx * dx + dz * dz);

    float yaw   = atan2f(dx, dz) * (180.0f / M_PI);
    float pitch = -atan2f(dy, horizDist) * (180.0f / M_PI);
    return { pitch, yaw };
}

// --- 5. Read & Write Game Memory ---
std::vector<Enemy> ReadEnemies() {
    std::vector<Enemy> list;
    if (!g_baseAddr || !OFFSET_ENTITY_LIST) return list;
    // Populate Enemy structs from (g_baseAddr + OFFSET_ENTITY_LIST) once offsets are mapped
    return list;
}

bool ReadViewMatrix(float outMatrix[16]) {
    if (!g_baseAddr || !OFFSET_VIEW_MATRIX) return false;
    std::memcpy(outMatrix, (void*)(g_baseAddr + OFFSET_VIEW_MATRIX), sizeof(float) * 16);
    return true;
}

Vec3 ReadCameraPos() {
    return *(Vec3*)(g_baseAddr + OFFSET_CAMERA_POS);
}

void WriteCameraAngles(const Vec2& angles) {
    *(Vec2*)(g_baseAddr + OFFSET_CAMERA_ROT) = angles;
}

// --- 6. Active iOS Window Helper ---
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

// --- 7. Overlay & Frame Loop (ESP Snaplines + Aim Lock) ---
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
    float viewMatrix[16];
    if (!ReadViewMatrix(viewMatrix)) return;

    CGSize screen = self.espLayer.bounds.size;
    std::vector<Enemy> enemies = ReadEnemies();
    UIBezierPath *linesPath = [UIBezierPath bezierPath];

    const Enemy *lockedEnemy = nullptr;
    const Enemy *closestEnemy = nullptr;
    float bestDist2D = FLT_MAX;
    Vec2 screenCenter = { (float)screen.width * 0.5f, (float)screen.height * 0.5f };

    for (const Enemy &e : enemies) {
        // Skip teammates, dead enemies, and knocked enemies
        if (e.isTeammate || !e.isAlive() || e.isKnocked) continue;

        Vec2 screenPos;
        if (WorldToScreen(e.headPos, viewMatrix, screen.width, screen.height, screenPos)) {
            // Draw red line from top-center of screen to enemy head
            [linesPath moveToPoint:CGPointMake(screen.width * 0.5f, 0.0f)];
            [linesPath addLineToPoint:CGPointMake(screenPos.x, screenPos.y)];

            // Keep lock on current target if still alive and not knocked
            if (e.address == self.lockedTargetAddr) {
                lockedEnemy = &e;
            }

            // Track closest valid enemy to crosshair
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

    // Lock onto current enemy until dead/knocked, then switch to nearest valid enemy
    const Enemy *activeTarget = lockedEnemy ? lockedEnemy : closestEnemy;
    if (activeTarget) {
        self.lockedTargetAddr = activeTarget->address;
        Vec3 camPos = ReadCameraPos();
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

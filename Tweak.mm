#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <CoreGraphics/CoreGraphics.h>
#import <objc/runtime.h>
#include <cmath>
#include <vector>
#include <set>
#include <cfloat>
#include <cstring>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <dlfcn.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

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

// --- 2. Binary Offsets (client ARM64) & Tuning ---
static uintptr_t g_baseAddr = 0;

constexpr uintptr_t OFFSET_WORLD_MGR       = 0x37819f0;
constexpr uintptr_t OFFSET_ENTITY_MAP      = 0x3781a58;
constexpr uintptr_t OFFSET_ENTITY_MAP_ALT  = 0x37819d8;
constexpr uintptr_t OFFSET_CAMERA_MGR      = 0x38ed678;
constexpr uintptr_t OFFSET_PLAYER_CAM      = 0x339d238;

constexpr uintptr_t OFFSET_LOCAL_CONT      = 0xf80;
constexpr uintptr_t OFFSET_LOCAL_ENT       = 0x18;
constexpr uintptr_t OFFSET_ENT_POS_X       = 0x1c;
constexpr uintptr_t OFFSET_ENT_POS_Y       = 0x20;
constexpr uintptr_t OFFSET_ENT_POS_Z       = 0x24;
constexpr uintptr_t OFFSET_ENT_HEAD_Y      = 0x44;
constexpr uintptr_t OFFSET_ENT_STATE       = 0x54;

constexpr uintptr_t OFFSET_ACTIVE_CAM      = 0x28;
constexpr uintptr_t OFFSET_CAM_W2C_VTABLE  = 0x168;
constexpr uintptr_t OFFSET_CAM_W2S_VTABLE  = 0x178;
constexpr uintptr_t OFFSET_CAM_ROT         = 0x48;

constexpr float kMaxFovPoints  = 95.0f;            // Screen-center lock radius (points)
constexpr float kMaxAimDistSq  = 200.0f * 200.0f;  // Max target distance squared (200m)
constexpr float kAimSmooth     = 0.22f;            // Per-frame angle smoothing factor

typedef void (*EngineW2CFn)(void *camera, Vec3 *outCamPos, const Vec3 *inWorldPos);
typedef void (*EngineW2SFn)(void *camera, const Vec3 *inWorldPos, Vec2 *outScreenPos);

// --- 3. Key & Duration Configuration ---
static NSString *const kPrefExpireTimestamp = @"kModKeyExpireTimestampV1";
static NSString *const kPrefSavedKey        = @"kModSavedKeyStringV1";

static NSTimeInterval DurationForAccessKey(NSString *rawKey) {
    if (!rawKey) return 0;
    NSString *key = [[rawKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if ([key isEqualToString:@"TEST-1H"])    return 3600.0;          // 1 Hour
    if ([key isEqualToString:@"KEY-1DAY"])   return 86400.0;         // 1 Day
    if ([key isEqualToString:@"KEY-7DAYS"])  return 7.0 * 86400.0;   // 7 Days
    if ([key isEqualToString:@"KEY-30DAYS"]) return 30.0 * 86400.0;  // 30 Days
    return 0;
}

// --- 4. In-Memory Mach-O Header Erasure, Clean Disk Shadow & Syscall Cloaking ---
static char g_selfImagePath[1024]          = { 0 };
static char g_mainExecPath[1024]           = { 0 };
static char g_cleanExecShadowPath[1024]    = { 0 };
static char g_cleanCodeResShadowPath[1024] = { 0 };
static const struct mach_header *g_selfHeader = nullptr;

static uint32_t (*orig_dyld_image_count)(void) = nullptr;
static const char *(*orig_dyld_get_image_name)(uint32_t) = nullptr;
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t) = nullptr;
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = nullptr;
static void *(*orig_dlsym)(void *, const char *) = nullptr;
static int (*orig_stat)(const char *, struct stat *) = nullptr;
static int (*orig_lstat)(const char *, struct stat *) = nullptr;
static int (*orig_access)(const char *, int) = nullptr;
static int (*orig_open)(const char *, int, ...) = nullptr;
static FILE *(*orig_fopen)(const char *, const char *) = nullptr;
static struct dirent *(*orig_readdir)(DIR *) = nullptr;
static int (*orig_readdir_r)(DIR *, struct dirent *, struct dirent **) = nullptr;
static ssize_t (*orig_getdirentries64)(int, void *, size_t, off_t *) = nullptr;
static int (*orig_csops)(pid_t, unsigned int, void *, size_t) = nullptr;

extern "C" ssize_t __getdirentries64(int fd, void *buf, size_t nbytes, off_t *basep);
extern "C" int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

static void ResetAppKeychainOnce(void) {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if ([defaults boolForKey:@"kModKeychainClearedV5"]) return;

    typedef OSStatus (*SecItemDeleteFn)(CFDictionaryRef query);
    SecItemDeleteFn pSecItemDelete = (SecItemDeleteFn)dlsym(RTLD_DEFAULT, "SecItemDelete");
    CFTypeRef *pKSecClass = (CFTypeRef *)dlsym(RTLD_DEFAULT, "kSecClass");

    const char *secClasses[] = {
        "kSecClassGenericPassword",
        "kSecClassInternetPassword",
        "kSecClassCertificate",
        "kSecClassKey",
        "kSecClassIdentity"
    };

    if (pSecItemDelete && pKSecClass && *pKSecClass) {
        for (const char *clsName : secClasses) {
            CFTypeRef *pVal = (CFTypeRef *)dlsym(RTLD_DEFAULT, clsName);
            if (pVal && *pVal) {
                NSDictionary *query = @{ (__bridge id)(*pKSecClass): (__bridge id)(*pVal) };
                pSecItemDelete((__bridge CFDictionaryRef)query);
            }
        }
    }

    [defaults setBool:YES forKey:@"kModKeychainClearedV5"];
    [defaults synchronize];
}

// Strip mycheat.dylib LC_LOAD_DYLIB from the LIVE Mach-O header in RAM after dyld finishes mapping
static void EraseSelfFromLiveMachOHeader(void) {
    struct mach_header_64 *hdr = (struct mach_header_64 *)_dyld_get_image_header(0);
    if (!hdr || hdr->magic != MH_MAGIC_64) return;

    uint32_t cmdsStart = sizeof(struct mach_header_64);
    uint32_t cmdsEnd   = cmdsStart + hdr->sizeofcmds;
    size_t protectSize = (size_t)cmdsEnd;

    kern_return_t kr = vm_protect(
        mach_task_self(),
        (vm_address_t)hdr,
        protectSize,
        FALSE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY
    );
    if (kr != KERN_SUCCESS) return;

    uint8_t *base = (uint8_t *)hdr;
    uint32_t offset = cmdsStart;
    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        if (offset + sizeof(struct load_command) > cmdsEnd) break;
        struct load_command *lc = (struct load_command *)(base + offset);
        if (lc->cmdsize == 0 || offset + lc->cmdsize > cmdsEnd) break;

        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB) {
            struct dylib_command *dlc = (struct dylib_command *)lc;
            uint32_t strOff = dlc->dylib.name.offset;
            if (strOff < lc->cmdsize) {
                const char *name = (const char *)(base + offset + strOff);
                if (strstr(name, "mycheat.dylib") != nullptr) {
                    uint32_t removedSize = lc->cmdsize;
                    uint32_t tailBytes   = cmdsEnd - (offset + removedSize);
                    if (tailBytes > 0) {
                        memmove(base + offset, base + offset + removedSize, tailBytes);
                    }
                    memset(base + cmdsEnd - removedSize, 0, removedSize);
                    hdr->ncmds -= 1;
                    hdr->sizeofcmds -= removedSize;
                    break;
                }
            }
        }
        offset += lc->cmdsize;
    }

    vm_protect(
        mach_task_self(),
        (vm_address_t)hdr,
        protectSize,
        FALSE,
        VM_PROT_READ | VM_PROT_EXECUTE
    );
}

// Reconstructs the exact original Mach-O binary on disk without our injected LC_LOAD_DYLIB
static void BuildCleanExecutableShadow(void) {
    uint32_t pathSize = sizeof(g_mainExecPath);
    char rawExec[1024] = { 0 };
    if (_NSGetExecutablePath(rawExec, &pathSize) != 0) return;
    if (!realpath(rawExec, g_mainExecPath)) {
        strncpy(g_mainExecPath, rawExec, sizeof(g_mainExecPath) - 1);
    }

    int fd = orig_open ? orig_open(g_mainExecPath, O_RDONLY) : open(g_mainExecPath, O_RDONLY);
    if (fd < 0) return;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= (off_t)sizeof(struct mach_header_64)) {
        close(fd);
        return;
    }

    size_t fileSize = (size_t)st.st_size;
    std::vector<uint8_t> buf(fileSize);
    size_t totalRead = 0;
    while (totalRead < fileSize) {
        ssize_t n = read(fd, buf.data() + totalRead, fileSize - totalRead);
        if (n <= 0) break;
        totalRead += (size_t)n;
    }
    close(fd);
    if (totalRead != fileSize) return;

    struct mach_header_64 *hdr = (struct mach_header_64 *)buf.data();
    if (hdr->magic != MH_MAGIC_64) return;

    uint32_t cmdsStart = sizeof(struct mach_header_64);
    uint32_t cmdsEnd   = cmdsStart + hdr->sizeofcmds;
    if (cmdsEnd > fileSize) return;

    uint32_t offset = cmdsStart;
    bool stripped = false;
    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        if (offset + sizeof(struct load_command) > cmdsEnd) break;
        struct load_command *lc = (struct load_command *)(buf.data() + offset);
        if (lc->cmdsize == 0 || offset + lc->cmdsize > cmdsEnd) break;

        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB) {
            struct dylib_command *dlc = (struct dylib_command *)lc;
            uint32_t strOff = dlc->dylib.name.offset;
            if (strOff < lc->cmdsize) {
                const char *name = (const char *)(buf.data() + offset + strOff);
                if (strstr(name, "mycheat.dylib") != nullptr) {
                    uint32_t removedSize = lc->cmdsize;
                    uint32_t tailBytes   = cmdsEnd - (offset + removedSize);
                    if (tailBytes > 0) {
                        memmove(buf.data() + offset, buf.data() + offset + removedSize, tailBytes);
                    }
                    memset(buf.data() + cmdsEnd - removedSize, 0, removedSize);
                    hdr->ncmds -= 1;
                    hdr->sizeofcmds -= removedSize;
                    stripped = true;
                    break;
                }
            }
        }
        offset += lc->cmdsize;
    }

    if (!stripped) return;

    NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@".com.apple.dyld.client.clean"];
    const char *cTmpPath = [tmpPath UTF8String];
    if (!cTmpPath) return;

    int outFd = orig_open ? orig_open(cTmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                          : open(cTmpPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (outFd < 0) return;

    size_t totalWritten = 0;
    while (totalWritten < fileSize) {
        ssize_t w = write(outFd, buf.data() + totalWritten, fileSize - totalWritten);
        if (w <= 0) break;
        totalWritten += (size_t)w;
    }
    close(outFd);

    if (totalWritten == fileSize) {
        strncpy(g_cleanExecShadowPath, cTmpPath, sizeof(g_cleanExecShadowPath) - 1);
        g_cleanExecShadowPath[sizeof(g_cleanExecShadowPath) - 1] = '\0';
    }
}

// Strip mycheat.dylib entry from _CodeSignature/CodeResources shadow copy
static void BuildCleanCodeResourcesShadow(void) {
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    if (!bundlePath) return;
    NSString *codeResPath = [bundlePath stringByAppendingPathComponent:@"_CodeSignature/CodeResources"];
    NSMutableDictionary *plist = [NSMutableDictionary dictionaryWithContentsOfFile:codeResPath];
    if (!plist) return;

    BOOL modified = NO;
    NSMutableDictionary *files = [plist[@"files"] mutableCopy];
    if (files && files[@"mycheat.dylib"]) {
        [files removeObjectForKey:@"mycheat.dylib"];
        plist[@"files"] = files;
        modified = YES;
    }
    NSMutableDictionary *files2 = [plist[@"files2"] mutableCopy];
    if (files2 && files2[@"mycheat.dylib"]) {
        [files2 removeObjectForKey:@"mycheat.dylib"];
        plist[@"files2"] = files2;
        modified = YES;
    }
    if (!modified) return;

    NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@".com.apple.dyld.coderes.clean"];
    if ([plist writeToFile:tmpPath atomically:YES]) {
        const char *cTmp = [tmpPath UTF8String];
        if (cTmp) {
            strncpy(g_cleanCodeResShadowPath, cTmp, sizeof(g_cleanCodeResShadowPath) - 1);
            g_cleanCodeResShadowPath[sizeof(g_cleanCodeResShadowPath) - 1] = '\0';
        }
    }
}

static bool IsHiddenPath(const char *path) {
    if (!path) return false;
    if (g_selfImagePath[0] != '\0' && strcmp(path, g_selfImagePath) == 0) return true;
    if (g_cleanExecShadowPath[0] != '\0' && strcmp(path, g_cleanExecShadowPath) == 0) return true;
    if (g_cleanCodeResShadowPath[0] != '\0' && strcmp(path, g_cleanCodeResShadowPath) == 0) return true;
    return (strstr(path, "mycheat.dylib") != nullptr ||
            strstr(path, ".com.apple.dyld.") != nullptr);
}

static bool IsMainExecutablePath(const char *path) {
    if (!path || g_mainExecPath[0] == '\0' || g_cleanExecShadowPath[0] == '\0') return false;
    if (strcmp(path, g_mainExecPath) == 0) return true;
    size_t len = strlen(path);
    return (len >= 7 && strcmp(path + len - 7, "/client") == 0);
}

static bool IsCodeResourcesPath(const char *path) {
    if (!path || g_cleanCodeResShadowPath[0] == '\0') return false;
    size_t len = strlen(path);
    return (len >= 14 && strcmp(path + len - 14, "/CodeResources") == 0);
}

static bool IsHiddenImageIndex(uint32_t rawIndex) {
    if (g_selfHeader && orig_dyld_get_image_header) {
        if (orig_dyld_get_image_header(rawIndex) == g_selfHeader) return true;
    }
    if (orig_dyld_get_image_name) {
        const char *name = orig_dyld_get_image_name(rawIndex);
        if (IsHiddenPath(name)) return true;
    }
    return false;
}

static uint32_t MapVisibleToRawIndex(uint32_t visibleIndex, bool &found) {
    found = false;
    if (!orig_dyld_image_count) return visibleIndex;
    uint32_t total = orig_dyld_image_count();
    uint32_t curVisible = 0;
    for (uint32_t i = 0; i < total; ++i) {
        if (IsHiddenImageIndex(i)) continue;
        if (curVisible == visibleIndex) {
            found = true;
            return i;
        }
        ++curVisible;
    }
    return visibleIndex;
}

static uint32_t hooked_dyld_image_count(void) {
    if (!orig_dyld_image_count) return 0;
    uint32_t total = orig_dyld_image_count();
    uint32_t visible = 0;
    for (uint32_t i = 0; i < total; ++i) {
        if (!IsHiddenImageIndex(i)) ++visible;
    }
    return visible;
}

static const char *hooked_dyld_get_image_name(uint32_t index) {
    if (!orig_dyld_get_image_name) return nullptr;
    bool found = false;
    uint32_t rawIdx = MapVisibleToRawIndex(index, found);
    return found ? orig_dyld_get_image_name(rawIdx) : nullptr;
}

static const struct mach_header *hooked_dyld_get_image_header(uint32_t index) {
    if (!orig_dyld_get_image_header) return nullptr;
    bool found = false;
    uint32_t rawIdx = MapVisibleToRawIndex(index, found);
    return found ? orig_dyld_get_image_header(rawIdx) : nullptr;
}

static intptr_t hooked_dyld_get_image_vmaddr_slide(uint32_t index) {
    if (!orig_dyld_get_image_vmaddr_slide) return 0;
    bool found = false;
    uint32_t rawIdx = MapVisibleToRawIndex(index, found);
    return found ? orig_dyld_get_image_vmaddr_slide(rawIdx) : 0;
}

static int hooked_stat(const char *path, struct stat *buf) {
    if (IsHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (IsMainExecutablePath(path)) {
        return orig_stat ? orig_stat(g_cleanExecShadowPath, buf) : stat(g_cleanExecShadowPath, buf);
    }
    if (IsCodeResourcesPath(path)) {
        return orig_stat ? orig_stat(g_cleanCodeResShadowPath, buf) : stat(g_cleanCodeResShadowPath, buf);
    }
    return orig_stat ? orig_stat(path, buf) : stat(path, buf);
}

static int hooked_lstat(const char *path, struct stat *buf) {
    if (IsHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    if (IsMainExecutablePath(path)) {
        return orig_lstat ? orig_lstat(g_cleanExecShadowPath, buf) : lstat(g_cleanExecShadowPath, buf);
    }
    if (IsCodeResourcesPath(path)) {
        return orig_lstat ? orig_lstat(g_cleanCodeResShadowPath, buf) : lstat(g_cleanCodeResShadowPath, buf);
    }
    return orig_lstat ? orig_lstat(path, buf) : lstat(path, buf);
}

static int hooked_access(const char *path, int mode) {
    if (IsHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    return orig_access ? orig_access(path, mode) : access(path, mode);
}

static int hooked_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list args;
        va_start(args, oflag);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    if (IsHiddenPath(path)) {
        errno = ENOENT;
        return -1;
    }
    const char *targetPath = path;
    if ((oflag & O_ACCMODE) == O_RDONLY) {
        if (IsMainExecutablePath(path)) {
            targetPath = g_cleanExecShadowPath;
        } else if (IsCodeResourcesPath(path)) {
            targetPath = g_cleanCodeResShadowPath;
        }
    }
    if (orig_open) {
        return (oflag & O_CREAT) ? orig_open(targetPath, oflag, mode) : orig_open(targetPath, oflag);
    }
    return (oflag & O_CREAT) ? open(targetPath, oflag, mode) : open(targetPath, oflag);
}

static FILE *hooked_fopen(const char *path, const char *mode) {
    if (IsHiddenPath(path)) {
        errno = ENOENT;
        return nullptr;
    }
    const char *targetPath = path;
    if (mode && strchr(mode, 'r') != nullptr) {
        if (IsMainExecutablePath(path)) {
            targetPath = g_cleanExecShadowPath;
        } else if (IsCodeResourcesPath(path)) {
            targetPath = g_cleanCodeResShadowPath;
        }
    }
    return orig_fopen ? orig_fopen(targetPath, mode) : fopen(targetPath, mode);
}

static struct dirent *hooked_readdir(DIR *dirp) {
    struct dirent *(*fn)(DIR *) = orig_readdir ? orig_readdir : &readdir;
    struct dirent *entry = nullptr;
    while ((entry = fn(dirp)) != nullptr) {
        if (strstr(entry->d_name, "mycheat.dylib") != nullptr ||
            strstr(entry->d_name, ".com.apple.dyld.") != nullptr) {
            continue;
        }
        return entry;
    }
    return nullptr;
}

static int hooked_readdir_r(DIR *dirp, struct dirent *entry, struct dirent **result) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int (*fn)(DIR *, struct dirent *, struct dirent **) = orig_readdir_r ? orig_readdir_r : &readdir_r;
#pragma clang diagnostic pop
    int ret = 0;
    while ((ret = fn(dirp, entry, result)) == 0 && result && *result != nullptr) {
        if (strstr((*result)->d_name, "mycheat.dylib") != nullptr ||
            strstr((*result)->d_name, ".com.apple.dyld.") != nullptr) {
            continue;
        }
        return 0;
    }
    return ret;
}

// Filters mycheat.dylib out of low-level iOS directory scans (used by NSFileManager & POSIX)
static ssize_t hooked_getdirentries64(int fd, void *buf, size_t nbytes, off_t *basep) {
    ssize_t (*fn)(int, void *, size_t, off_t *) = orig_getdirentries64 ? orig_getdirentries64 : &__getdirentries64;
    ssize_t bytesRead = fn(fd, buf, nbytes, basep);
    if (bytesRead <= 0 || !buf) return bytesRead;

    uint8_t *ptr = (uint8_t *)buf;
    ssize_t offset = 0;
    while (offset + (ssize_t)offsetof(struct dirent, d_name) < bytesRead) {
        struct dirent *d = (struct dirent *)(ptr + offset);
        uint16_t reclen = d->d_reclen;
        if (reclen == 0 || offset + reclen > bytesRead) break;

        if (strstr(d->d_name, "mycheat.dylib") != nullptr ||
            strstr(d->d_name, ".com.apple.dyld.") != nullptr) {
            ssize_t remaining = bytesRead - (offset + reclen);
            if (remaining > 0) {
                memmove(ptr + offset, ptr + offset + reclen, (size_t)remaining);
            }
            bytesRead -= reclen;
            continue;
        }
        offset += reclen;
    }
    return bytesRead;
}

static int hooked_csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize) {
    int ret = orig_csops ? orig_csops(pid, ops, useraddr, usersize) : csops(pid, ops, useraddr, usersize);
    if (ret == 0 && ops == 0 /* CS_OPS_STATUS */ && useraddr && usersize >= sizeof(uint32_t)) {
        uint32_t *flags = (uint32_t *)useraddr;
        *flags |= 0x20000001U;   // CS_VALID | CS_SIGNED
        *flags &= ~0x00000306U;  // Clear CS_ADHOC | CS_GET_TASK_ALLOW | CS_HARD | CS_KILL
    }
    return ret;
}

static void *hooked_dlsym(void *handle, const char *symbol) {
    if (symbol) {
        if (strcmp(symbol, "_dyld_image_count") == 0)            return (void *)hooked_dyld_image_count;
        if (strcmp(symbol, "_dyld_get_image_name") == 0)         return (void *)hooked_dyld_get_image_name;
        if (strcmp(symbol, "_dyld_get_image_header") == 0)       return (void *)hooked_dyld_get_image_header;
        if (strcmp(symbol, "_dyld_get_image_vmaddr_slide") == 0) return (void *)hooked_dyld_get_image_vmaddr_slide;
        if (strcmp(symbol, "stat") == 0)                         return (void *)hooked_stat;
        if (strcmp(symbol, "lstat") == 0)                        return (void *)hooked_lstat;
        if (strcmp(symbol, "access") == 0)                       return (void *)hooked_access;
        if (strcmp(symbol, "open") == 0)                         return (void *)hooked_open;
        if (strcmp(symbol, "fopen") == 0)                        return (void *)hooked_fopen;
        if (strcmp(symbol, "readdir") == 0)                      return (void *)hooked_readdir;
        if (strcmp(symbol, "readdir_r") == 0)                    return (void *)hooked_readdir_r;
        if (strcmp(symbol, "__getdirentries64") == 0)            return (void *)hooked_getdirentries64;
        if (strcmp(symbol, "csops") == 0)                        return (void *)hooked_csops;
    }
    return orig_dlsym ? orig_dlsym(handle, symbol) : dlsym(handle, symbol);
}

struct SymbolBinding {
    const char *name;
    void *replacement;
    void **original;
};

static void RebindImageSymbols(const struct mach_header_64 *header,
                               intptr_t slide,
                               const SymbolBinding *bindings,
                               size_t bindingCount) {
    if (!header || header->magic != MH_MAGIC_64) return;
    if ((const struct mach_header *)header == g_selfHeader) return;

    const struct symtab_command *symtab = nullptr;
    const struct dysymtab_command *dysymtab = nullptr;
    const struct segment_command_64 *linkedit = nullptr;
    std::vector<const struct segment_command_64 *> dataSegs;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; ++i) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SYMTAB) {
            symtab = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab = (const struct dysymtab_command *)lc;
        } else if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                linkedit = seg;
            } else if (strcmp(seg->segname, "__DATA") == 0 || strcmp(seg->segname, "__DATA_CONST") == 0) {
                dataSegs.push_back(seg);
            }
        }
        cur += lc->cmdsize;
    }
    if (!symtab || !dysymtab || !linkedit) return;

    uintptr_t linkeditBase = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkeditBase + symtab->symoff);
    const char *strs = (const char *)(linkeditBase + symtab->stroff);
    const uint32_t *indirectSyms = (const uint32_t *)(linkeditBase + dysymtab->indirectsymoff);

    for (const struct segment_command_64 *seg : dataSegs) {
        const struct section_64 *sects = (const struct section_64 *)((uintptr_t)seg + sizeof(struct segment_command_64));
        for (uint32_t s = 0; s < seg->nsects; ++s) {
            uint32_t type = sects[s].flags & SECTION_TYPE;
            if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) continue;

            uint32_t count = (uint32_t)(sects[s].size / sizeof(void *));
            void **ptrs = (void **)((uintptr_t)slide + sects[s].addr);

            for (uint32_t j = 0; j < count; ++j) {
                uint32_t indirectIdx = sects[s].reserved1 + j;
                if (indirectIdx >= dysymtab->nindirectsyms) continue;

                uint32_t symIdx = indirectSyms[indirectIdx];
                if ((symIdx & (INDIRECT_SYMBOL_ABS | INDIRECT_SYMBOL_LOCAL)) != 0) continue;
                if (symIdx >= symtab->nsyms) continue;

                uint32_t strx = syms[symIdx].n_un.n_strx;
                if (strx >= symtab->strsize) continue;

                const char *symName = strs + strx;
                for (size_t b = 0; b < bindingCount; ++b) {
                    if (strcmp(symName, bindings[b].name) == 0 && ptrs[j] != bindings[b].replacement) {
                        kern_return_t kr = vm_protect(
                            mach_task_self(),
                            (vm_address_t)&ptrs[j],
                            sizeof(void *),
                            FALSE,
                            VM_PROT_READ | VM_PROT_WRITE
                        );
                        if (kr != KERN_SUCCESS) {
                            kr = vm_protect(
                                mach_task_self(),
                                (vm_address_t)&ptrs[j],
                                sizeof(void *),
                                FALSE,
                                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY
                            );
                        }
                        if (kr == KERN_SUCCESS) {
                            if (bindings[b].original && !*(bindings[b].original)) {
                                *(bindings[b].original) = ptrs[j];
                            }
                            ptrs[j] = bindings[b].replacement;
                        }
                        break;
                    }
                }
            }
        }
    }
}

static BOOL (*orig_fileExistsAtPath)(id, SEL, NSString *) = nullptr;
static NSArray<NSString *> *(*orig_contentsOfDir)(id, SEL, NSString *, NSError **) = nullptr;

static BOOL swizzled_fileExistsAtPath(id self, SEL _cmd, NSString *path) {
    if (path && ([path rangeOfString:@"mycheat.dylib"].location != NSNotFound ||
                 [path rangeOfString:@".com.apple.dyld."].location != NSNotFound)) {
        return NO;
    }
    return orig_fileExistsAtPath ? orig_fileExistsAtPath(self, _cmd, path) : NO;
}

static NSArray<NSString *> *swizzled_contentsOfDir(id self, SEL _cmd, NSString *path, NSError **error) {
    NSArray<NSString *> *items = orig_contentsOfDir ? orig_contentsOfDir(self, _cmd, path, error) : nil;
    if (!items) return nil;
    NSMutableArray<NSString *> *filtered = [NSMutableArray arrayWithCapacity:items.count];
    for (NSString *item in items) {
        if ([item rangeOfString:@"mycheat.dylib"].location == NSNotFound &&
            [item rangeOfString:@".com.apple.dyld."].location == NSNotFound) {
            [filtered addObject:item];
        }
    }
    return filtered;
}

static void InstallAntiDetection(void) {
    ResetAppKeychainOnce();

    orig_dyld_image_count = &_dyld_image_count;
    orig_dyld_get_image_name = &_dyld_get_image_name;
    orig_dyld_get_image_header = &_dyld_get_image_header;
    orig_dyld_get_image_vmaddr_slide = &_dyld_get_image_vmaddr_slide;
    orig_dlsym = &dlsym;
    orig_stat = &stat;
    orig_lstat = &lstat;
    orig_access = &access;
    orig_open = &open;
    orig_fopen = &fopen;
    orig_readdir = &readdir;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    orig_readdir_r = &readdir_r;
#pragma clang diagnostic pop
    orig_getdirentries64 = &__getdirentries64;
    orig_csops = &csops;

    Dl_info info;
    if (dladdr((void *)&InstallAntiDetection, &info) != 0) {
        g_selfHeader = (const struct mach_header *)info.dli_fbase;
        if (info.dli_fname) {
            strncpy(g_selfImagePath, info.dli_fname, sizeof(g_selfImagePath) - 1);
            g_selfImagePath[sizeof(g_selfImagePath) - 1] = '\0';
        }
    }

    EraseSelfFromLiveMachOHeader();
    BuildCleanExecutableShadow();
    BuildCleanCodeResourcesShadow();

    SymbolBinding bindings[] = {
        { "__dyld_image_count",            (void *)hooked_dyld_image_count,            (void **)&orig_dyld_image_count },
        { "__dyld_get_image_name",         (void *)hooked_dyld_get_image_name,         (void **)&orig_dyld_get_image_name },
        { "__dyld_get_image_header",       (void *)hooked_dyld_get_image_header,       (void **)&orig_dyld_get_image_header },
        { "__dyld_get_image_vmaddr_slide", (void *)hooked_dyld_get_image_vmaddr_slide, (void **)&orig_dyld_get_image_vmaddr_slide },
        { "_dlsym",                        (void *)hooked_dlsym,                        (void **)&orig_dlsym },
        { "_stat",                         (void *)hooked_stat,                         (void **)&orig_stat },
        { "_lstat",                        (void *)hooked_lstat,                        (void **)&orig_lstat },
        { "_access",                       (void *)hooked_access,                       (void **)&orig_access },
        { "_open",                         (void *)hooked_open,                         (void **)&orig_open },
        { "_fopen",                        (void *)hooked_fopen,                        (void **)&orig_fopen },
        { "_readdir",                      (void *)hooked_readdir,                      (void **)&orig_readdir },
        { "_readdir_r",                    (void *)hooked_readdir_r,                    (void **)&orig_readdir_r },
        { "___getdirentries64",            (void *)hooked_getdirentries64,            (void **)&orig_getdirentries64 },
        { "_csops",                        (void *)hooked_csops,                        (void **)&orig_csops }
    };
    const size_t bindingCount = sizeof(bindings) / sizeof(bindings[0]);

    uint32_t imgCount = orig_dyld_image_count();
    for (uint32_t i = 0; i < imgCount; ++i) {
        const char *imgName = orig_dyld_get_image_name(i);
        if (!imgName || strncmp(imgName, "/System/", 8) == 0 || strncmp(imgName, "/usr/", 5) == 0) {
            continue;
        }
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)orig_dyld_get_image_header(i);
        intptr_t slide = orig_dyld_get_image_vmaddr_slide(i);
        RebindImageSymbols(hdr, slide, bindings, bindingCount);
    }

    Class fmClass = [NSFileManager class];
    Method mExists = class_getInstanceMethod(fmClass, @selector(fileExistsAtPath:));
    if (mExists) {
        orig_fileExistsAtPath = (BOOL (*)(id, SEL, NSString *))method_getImplementation(mExists);
        method_setImplementation(mExists, (IMP)swizzled_fileExistsAtPath);
    }
    Method mDir = class_getInstanceMethod(fmClass, @selector(contentsOfDirectoryAtPath:error:));
    if (mDir) {
        orig_contentsOfDir = (NSArray<NSString *> *(*)(id, SEL, NSString *, NSError **))method_getImplementation(mDir);
        method_setImplementation(mDir, (IMP)swizzled_contentsOfDir);
    }
}

// --- 5. Crash-Safe Memory Helpers ---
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

// --- 6. Native Camera World-to-Screen Projection ---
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

    uintptr_t w2cAddr = SafeReadPtr(vtable + OFFSET_CAM_W2C_VTABLE);
    if (w2cAddr) {
        Vec3 camSpace = { 0.0f, 0.0f, 0.0f };
        EngineW2CFn w2c = (EngineW2CFn)w2cAddr;
        w2c((void *)activeCam, &camSpace, &world);
        if (!std::isfinite(camSpace.z) || camSpace.z <= 0.1f) return false;
    }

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

// --- 7. Smoothed Aim Angle Calculation ---
Vec2 CalcAimAnglesDeg(const Vec3 &eyePos, const Vec3 &targetPos) {
    float dx = targetPos.x - eyePos.x;
    float dy = targetPos.y - eyePos.y;
    float dz = targetPos.z - eyePos.z;
    float horizDist = sqrtf(dx * dx + dz * dz);

    float yaw   = atan2f(dx, dz) * (180.0f / (float)M_PI);
    float pitch = -atan2f(dy, horizDist) * (180.0f / (float)M_PI);
    return { pitch, yaw };
}

static float NormalizeAngleDeg(float angle) {
    while (angle > 180.0f) angle -= 360.0f;
    while (angle < -180.0f) angle += 360.0f;
    return angle;
}

static float SmoothAngleDeg(float currentDeg, float targetDeg, float factor) {
    float delta = NormalizeAngleDeg(targetDeg - currentDeg);
    return NormalizeAngleDeg(currentDeg + delta * factor);
}

// --- 8. Local Player, Speed x2 & Entity Map Reader ---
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

static uintptr_t g_lastLocalEntForSpeed = 0;
static Vec3      g_lastLocalPosForSpeed = { 0.0f, 0.0f, 0.0f };
static bool      g_hasLastLocalPos      = false;

void ApplySpeed2x(uintptr_t localEnt, bool enabled) {
    if (!enabled || !localEnt) {
        g_hasLastLocalPos = false;
        g_lastLocalEntForSpeed = 0;
        return;
    }
    uintptr_t vtable = SafeReadPtr(localEnt + 0x0);
    if (!IsValidBinaryVtable(vtable)) {
        g_hasLastLocalPos = false;
        return;
    }
    float x = 0.0f, y = 0.0f, z = 0.0f;
    if (!SafeRead<float>(localEnt + OFFSET_ENT_POS_X, x) ||
        !SafeRead<float>(localEnt + OFFSET_ENT_POS_Y, y) ||
        !SafeRead<float>(localEnt + OFFSET_ENT_POS_Z, z)) {
        return;
    }
    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) return;

    if (localEnt != g_lastLocalEntForSpeed || !g_hasLastLocalPos) {
        g_lastLocalEntForSpeed = localEnt;
        g_lastLocalPosForSpeed = { x, y, z };
        g_hasLastLocalPos = true;
        return;
    }

    float dx = x - g_lastLocalPosForSpeed.x;
    float dz = z - g_lastLocalPosForSpeed.z;
    float stepDist = sqrtf(dx * dx + dz * dz);

    if (stepDist > 0.005f && stepDist < 1.50f) {
        float newX = x + dx;
        float newZ = z + dz;
        SafeWrite<float>(localEnt + OFFSET_ENT_POS_X, newX);
        SafeWrite<float>(localEnt + OFFSET_ENT_POS_Z, newZ);
        g_lastLocalPosForSpeed = { newX, y, newZ };
    } else {
        g_lastLocalPosForSpeed = { x, y, z };
    }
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

std::vector<Enemy> ReadEnemies(uintptr_t localEnt, Vec3 &outLocalEyePos, bool &hasLocalEye) {
    std::vector<Enemy> list;
    hasLocalEye = false;
    if (!g_baseAddr) return list;

    int32_t localState = 0;
    if (localEnt) {
        hasLocalEye = ReadEntityPos(localEnt, outLocalEyePos, localState);
    }

    std::set<uintptr_t> seenEntities;
    CollectFromTree(g_baseAddr + OFFSET_ENTITY_MAP, localEnt, outLocalEyePos, hasLocalEye, localState, seenEntities, list);
    CollectFromTree(g_baseAddr + OFFSET_ENTITY_MAP_ALT, localEnt, outLocalEyePos, hasLocalEye, localState, seenEntities, list);

    return list;
}

void WriteCameraAngles(const Vec2 &targetAnglesDeg) {
    if (!g_baseAddr) return;
    uintptr_t camRoot = SafeReadPtr(g_baseAddr + OFFSET_PLAYER_CAM);
    if (!camRoot) return;

    uintptr_t camCtrl = SafeReadPtr(camRoot + 0x0);
    if (!camCtrl) return;

    Vec2 current = { 0.0f, 0.0f };
    if (!SafeRead<Vec2>(camCtrl + OFFSET_CAM_ROT, current)) return;
    if (!std::isfinite(current.x) || !std::isfinite(current.y)) return;

    constexpr float kDegToRad = (float)M_PI / 180.0f;
    constexpr float kRadToDeg = 180.0f / (float)M_PI;
    bool isRadians = (fabsf(current.x) <= 6.5f && fabsf(current.y) <= 6.5f);

    float curPitchDeg = isRadians ? (current.x * kRadToDeg) : current.x;
    float curYawDeg   = isRadians ? (current.y * kRadToDeg) : current.y;

    float nextPitchDeg = SmoothAngleDeg(curPitchDeg, targetAnglesDeg.x, kAimSmooth);
    float nextYawDeg   = SmoothAngleDeg(curYawDeg,   targetAnglesDeg.y, kAimSmooth);

    if (nextPitchDeg > 85.0f)  nextPitchDeg = 85.0f;
    if (nextPitchDeg < -85.0f) nextPitchDeg = -85.0f;

    Vec2 outAngles = isRadians
        ? Vec2{ nextPitchDeg * kDegToRad, nextYawDeg * kDegToRad }
        : Vec2{ nextPitchDeg, nextYawDeg };

    SafeWrite<Vec2>(camCtrl + OFFSET_CAM_ROT, outAngles);
}

// --- 9. Active iOS Window (UIScene + Legacy UIWindow Fallback) ---
static UIWindow *GetKeyWindow(void) {
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]]) {
                UIWindowScene *windowScene = (UIWindowScene *)scene;
                for (UIWindow *window in windowScene.windows) {
                    if (window.isKeyWindow && !window.hidden) return window;
                }
                for (UIWindow *window in windowScene.windows) {
                    if (!window.hidden && window.bounds.size.width > 0) return window;
                }
            }
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    UIWindow *keyWin = UIApplication.sharedApplication.keyWindow;
    if (keyWin && !keyWin.hidden) return keyWin;
    for (UIWindow *win in UIApplication.sharedApplication.windows) {
        if (!win.hidden && win.bounds.size.width > 0) return win;
    }
#pragma clang diagnostic pop
    return nil;
}

static UIViewController *TopMostViewController(UIWindow *window) {
    UIViewController *top = window.rootViewController;
    while (top.presentedViewController) {
        top = top.presentedViewController;
    }
    return top;
}

// --- 10. Always-Visible Menu, Key Gate, Countdown & Features ---
@interface ModOverlay : NSObject
@property (nonatomic, strong) CAShapeLayer *espLayer;
@property (nonatomic, strong) UIButton *floatingButton;
@property (nonatomic, strong) UIView *menuContainer;
@property (nonatomic, strong) UILabel *titleLabel;
@property (nonatomic, strong) UILabel *countdownLabel;
@property (nonatomic, strong) UIButton *aimLockButton;
@property (nonatomic, strong) UIButton *enemyLocButton;
@property (nonatomic, strong) UIButton *speed2xButton;
@property (nonatomic, strong) UIButton *keyActionButton;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) CADisplayLink *displayLink;

@property (nonatomic, assign) uintptr_t lockedTargetAddr;
@property (nonatomic, assign) BOOL uiBuilt;
@property (nonatomic, assign) BOOL menuExpanded;
@property (nonatomic, assign) BOOL aimLockEnabled;
@property (nonatomic, assign) BOOL enemyLocEnabled;
@property (nonatomic, assign) BOOL speed2xEnabled;
@property (nonatomic, assign) NSTimeInterval expireTimestamp;
@property (nonatomic, assign) NSTimeInterval lastLabelUpdate;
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
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    self.expireTimestamp = [defaults doubleForKey:kPrefExpireTimestamp];
    self.menuExpanded = YES;
    self.aimLockEnabled = NO;
    self.enemyLocEnabled = YES;
    self.speed2xEnabled = NO;

    dispatch_async(dispatch_get_main_queue(), ^{
        self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrame)];
        [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    });
}

- (BOOL)isKeyActive {
    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    return (self.expireTimestamp > now);
}

- (NSString *)formattedRemainingTime {
    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    NSTimeInterval rem = self.expireTimestamp - now;
    if (rem <= 0) {
        return @"EXPIRED (Tap Key)";
    }
    long totalSec = (long)rem;
    long days  = totalSec / 86400;
    long hours = (totalSec % 86400) / 3600;
    long mins  = (totalSec % 3600) / 60;
    long secs  = totalSec % 60;
    return [NSString stringWithFormat:@"%02ldd %02ldh %02ldm %02lds", days, hours, mins, secs];
}

- (void)buildUIInWindow:(UIWindow *)window {
    if (self.uiBuilt) return;
    self.uiBuilt = YES;

    self.espLayer = [CAShapeLayer layer];
    self.espLayer.frame = window.bounds;
    self.espLayer.strokeColor = [UIColor redColor].CGColor;
    self.espLayer.fillColor = [UIColor clearColor].CGColor;
    self.espLayer.lineWidth = 1.5;
    [window.layer addSublayer:self.espLayer];

    self.floatingButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.floatingButton.frame = CGRectMake(12, 88, 64, 26);
    self.floatingButton.backgroundColor = [UIColor colorWithRed:0.10 green:0.48 blue:0.88 alpha:0.94];
    self.floatingButton.layer.cornerRadius = 13;
    self.floatingButton.layer.borderWidth = 1.2;
    self.floatingButton.layer.borderColor = [UIColor whiteColor].CGColor;
    self.floatingButton.titleLabel.font = [UIFont boldSystemFontOfSize:10.5];
    [self.floatingButton setTitle:@"MENU" forState:UIControlStateNormal];
    [self.floatingButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.floatingButton addTarget:self action:@selector(onFloatingButtonTap) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer *btnPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    [self.floatingButton addGestureRecognizer:btnPan];
    [window addSubview:self.floatingButton];

    self.menuContainer = [[UIView alloc] initWithFrame:CGRectMake(12, 120, 152, 160)];
    self.menuContainer.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.78];
    self.menuContainer.layer.cornerRadius = 8;
    self.menuContainer.layer.borderWidth = 1.0;
    self.menuContainer.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.28].CGColor;

    UIPanGestureRecognizer *panelPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    [self.menuContainer addGestureRecognizer:panelPan];

    self.titleLabel = [[UILabel alloc] initWithFrame:CGRectMake(6, 4, 140, 14)];
    self.titleLabel.font = [UIFont boldSystemFontOfSize:10];
    self.titleLabel.textAlignment = NSTextAlignmentCenter;
    self.titleLabel.textColor = [UIColor whiteColor];
    self.titleLabel.text = @"ROS MOD MENU";
    [self.menuContainer addSubview:self.titleLabel];

    self.countdownLabel = [[UILabel alloc] initWithFrame:CGRectMake(6, 19, 140, 14)];
    self.countdownLabel.font = [UIFont monospacedDigitSystemFontOfSize:9.5 weight:UIFontWeightBold];
    self.countdownLabel.textAlignment = NSTextAlignmentCenter;
    [self.menuContainer addSubview:self.countdownLabel];

    self.aimLockButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.aimLockButton.frame = CGRectMake(6, 37, 140, 22);
    self.aimLockButton.titleLabel.font = [UIFont boldSystemFontOfSize:10];
    self.aimLockButton.layer.cornerRadius = 4;
    [self.aimLockButton addTarget:self action:@selector(toggleAimLock) forControlEvents:UIControlEventTouchUpInside];
    [self.menuContainer addSubview:self.aimLockButton];

    self.enemyLocButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.enemyLocButton.frame = CGRectMake(6, 63, 140, 22);
    self.enemyLocButton.titleLabel.font = [UIFont boldSystemFontOfSize:10];
    self.enemyLocButton.layer.cornerRadius = 4;
    [self.enemyLocButton addTarget:self action:@selector(toggleEnemyLoc) forControlEvents:UIControlEventTouchUpInside];
    [self.menuContainer addSubview:self.enemyLocButton];

    self.speed2xButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.speed2xButton.frame = CGRectMake(6, 89, 140, 22);
    self.speed2xButton.titleLabel.font = [UIFont boldSystemFontOfSize:10];
    self.speed2xButton.layer.cornerRadius = 4;
    [self.speed2xButton addTarget:self action:@selector(toggleSpeed2x) forControlEvents:UIControlEventTouchUpInside];
    [self.menuContainer addSubview:self.speed2xButton];

    self.keyActionButton = [UIButton buttonWithType:UIButtonTypeCustom];
    self.keyActionButton.frame = CGRectMake(6, 115, 140, 22);
    self.keyActionButton.titleLabel.font = [UIFont boldSystemFontOfSize:9.5];
    self.keyActionButton.layer.cornerRadius = 4;
    self.keyActionButton.backgroundColor = [UIColor colorWithRed:0.16 green:0.44 blue:0.82 alpha:0.95];
    [self.keyActionButton setTitle:@"Enter Access Key" forState:UIControlStateNormal];
    [self.keyActionButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [self.keyActionButton addTarget:self action:@selector(promptForKey) forControlEvents:UIControlEventTouchUpInside];
    [self.menuContainer addSubview:self.keyActionButton];

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(6, 141, 140, 14)];
    self.statusLabel.font = [UIFont boldSystemFontOfSize:9];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.textColor = [UIColor colorWithRed:0.4 green:1.0 blue:0.4 alpha:1.0];
    self.statusLabel.text = @"CAM:-- | ENT:0";
    [self.menuContainer addSubview:self.statusLabel];

    [window addSubview:self.menuContainer];
    [self refreshButtonStyles];
}

- (void)onFloatingButtonTap {
    if (![self isKeyActive]) {
        self.menuExpanded = YES;
        self.menuContainer.hidden = NO;
        [self promptForKey];
        return;
    }
    self.menuExpanded = !self.menuExpanded;
    self.menuContainer.hidden = !self.menuExpanded;
}

- (void)promptForKey {
    UIWindow *window = GetKeyWindow();
    UIViewController *vc = TopMostViewController(window);
    if (!vc) return;

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Enter Access Key"
                                                                   message:@"Enter key (KEY-1DAY / KEY-7DAYS / KEY-30DAYS) to unlock features."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *textField) {
        textField.placeholder = @"KEY-1DAY";
        textField.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
        textField.autocorrectionType = UITextAutocorrectionTypeNo;
        textField.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];

    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Activate" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        NSString *entered = alert.textFields.firstObject.text;
        NSTimeInterval duration = DurationForAccessKey(entered);
        if (duration > 0) {
            NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
            self.expireTimestamp = now + duration;
            NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
            [defaults setDouble:self.expireTimestamp forKey:kPrefExpireTimestamp];
            [defaults setObject:entered forKey:kPrefSavedKey];
            [defaults synchronize];

            self.enemyLocEnabled = YES;
            self.menuExpanded = YES;
            self.menuContainer.hidden = NO;
            [self refreshButtonStyles];
        } else {
            UIAlertController *err = [UIAlertController alertControllerWithTitle:@"Invalid Key"
                                                                         message:@"Key not valid. Try TEST-1H, KEY-1DAY, KEY-7DAYS, or KEY-30DAYS."
                                                                  preferredStyle:UIAlertControllerStyleAlert];
            [err addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
            [vc presentViewController:err animated:YES completion:nil];
        }
    }]];

    [vc presentViewController:alert animated:YES completion:nil];
}

- (BOOL)ensureKeyUnlocked {
    if ([self isKeyActive]) return YES;
    [self promptForKey];
    return NO;
}

- (void)styleBtn:(UIButton *)btn title:(NSString *)title on:(BOOL)on unlocked:(BOOL)unlocked {
    if (!unlocked) {
        [btn setTitle:[NSString stringWithFormat:@"%@ [LOCKED]", title] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithWhite:0.24 alpha:0.88];
        [btn setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
        return;
    }
    if (on) {
        [btn setTitle:[NSString stringWithFormat:@"%@: ON", title] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithRed:0.12 green:0.55 blue:0.22 alpha:0.92];
        [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    } else {
        [btn setTitle:[NSString stringWithFormat:@"%@: OFF", title] forState:UIControlStateNormal];
        btn.backgroundColor = [UIColor colorWithRed:0.55 green:0.15 blue:0.15 alpha:0.85];
        [btn setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    }
}

- (void)refreshButtonStyles {
    if (!self.uiBuilt) return;
    BOOL unlocked = [self isKeyActive];

    self.countdownLabel.text = [self formattedRemainingTime];

    if (!unlocked) {
        self.aimLockEnabled = NO;
        self.enemyLocEnabled = NO;
        self.speed2xEnabled = NO;
        self.lockedTargetAddr = 0;
        if (self.espLayer) self.espLayer.path = nil;

        self.countdownLabel.textColor = [UIColor colorWithRed:1.0 green:0.38 blue:0.38 alpha:1.0];
        [self.keyActionButton setTitle:@"Enter Access Key" forState:UIControlStateNormal];
        self.floatingButton.backgroundColor = [UIColor colorWithRed:0.65 green:0.18 blue:0.18 alpha:0.94];
    } else {
        self.countdownLabel.textColor = [UIColor colorWithRed:0.35 green:1.0 blue:0.45 alpha:1.0];
        [self.keyActionButton setTitle:@"Switch / Renew Key" forState:UIControlStateNormal];
        self.floatingButton.backgroundColor = [UIColor colorWithRed:0.10 green:0.48 blue:0.88 alpha:0.94];
    }

    [self styleBtn:self.aimLockButton  title:@"AIM Lock"  on:self.aimLockEnabled  unlocked:unlocked];
    [self styleBtn:self.enemyLocButton title:@"Enemy Loc" on:self.enemyLocEnabled unlocked:unlocked];
    [self styleBtn:self.speed2xButton  title:@"Speed x2"  on:self.speed2xEnabled  unlocked:unlocked];
}

- (void)toggleAimLock {
    if (![self ensureKeyUnlocked]) return;
    self.aimLockEnabled = !self.aimLockEnabled;
    if (!self.aimLockEnabled) self.lockedTargetAddr = 0;
    [self refreshButtonStyles];
}

- (void)toggleEnemyLoc {
    if (![self ensureKeyUnlocked]) return;
    self.enemyLocEnabled = !self.enemyLocEnabled;
    if (!self.enemyLocEnabled && self.espLayer) self.espLayer.path = nil;
    [self refreshButtonStyles];
}

- (void)toggleSpeed2x {
    if (![self ensureKeyUnlocked]) return;
    self.speed2xEnabled = !self.speed2xEnabled;
    if (!self.speed2xEnabled) g_hasLastLocalPos = false;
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
    if (!window || window.bounds.size.width <= 0 || window.bounds.size.height <= 0) {
        return;
    }

    [self buildUIInWindow:window];

    CGRect bounds = window.bounds;
    CGRect frame = self.espLayer.frame;
    if (frame.origin.x != bounds.origin.x || frame.origin.y != bounds.origin.y ||
        frame.size.width != bounds.size.width || frame.size.height != bounds.size.height) {
        self.espLayer.frame = bounds;
    }
    if (self.espLayer.superlayer != window.layer) {
        [window.layer addSublayer:self.espLayer];
    }
    if (self.menuContainer.superview != window) {
        [window addSubview:self.menuContainer];
    }
    if (self.floatingButton.superview != window) {
        [window addSubview:self.floatingButton];
    }
    [window bringSubviewToFront:self.menuContainer];
    [window bringSubviewToFront:self.floatingButton];

    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    if (now - self.lastLabelUpdate >= 0.25) {
        self.lastLabelUpdate = now;
        [self refreshButtonStyles];
    }

    uintptr_t activeCam = GetActiveCamera();
    uintptr_t localEnt  = GetLocalEntity();
    BOOL unlocked = [self isKeyActive];

    ApplySpeed2x(localEnt, unlocked && activeCam && self.speed2xEnabled);

    Vec3 localEyePos = { 0.0f, 0.0f, 0.0f };
    bool hasLocalEye = false;
    std::vector<Enemy> enemies = ReadEnemies(localEnt, localEyePos, hasLocalEye);

    self.statusLabel.text = [NSString stringWithFormat:@"CAM:%s | ENT:%lu",
                             activeCam ? "ON" : "OFF",
                             (unsigned long)enemies.size()];

    if (!unlocked || !activeCam || (!self.enemyLocEnabled && !self.aimLockEnabled)) {
        self.espLayer.path = nil;
        self.lockedTargetAddr = 0;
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

            if (self.aimLockEnabled && hasLocalEye) {
                float dx3 = e.headPos.x - localEyePos.x;
                float dy3 = e.headPos.y - localEyePos.y;
                float dz3 = e.headPos.z - localEyePos.z;
                float dist3DSq = dx3 * dx3 + dy3 * dy3 + dz3 * dz3;
                if (dist3DSq > kMaxAimDistSq) continue;

                float dx2 = screenPos.x - screenCenter.x;
                float dy2 = screenPos.y - screenCenter.y;
                float dist2D = sqrtf(dx2 * dx2 + dy2 * dy2);

                if (e.address == self.lockedTargetAddr && dist2D <= kMaxFovPoints * 1.35f) {
                    lockedEnemy = &e;
                }

                if (dist2D <= kMaxFovPoints && dist2D < bestDist2D) {
                    bestDist2D = dist2D;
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
    InstallAntiDetection();
    [[ModOverlay shared] start];
}

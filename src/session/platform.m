#import <AppKit/AppKit.h>
#import <Security/AuthSession.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <errno.h>
#include <sys/acl.h>
#include <unistd.h>

@interface KeeDesktop : NSObject
@property(nonatomic) uint64_t generation;
@property(nonatomic) BOOL dataUnavailable;
@property(nonatomic) BOOL sleeping;
@property(nonatomic) BOOL displaySleeping;
@property(nonatomic) BOOL switchedOut;
@property(nonatomic, strong) NSMutableArray *workspaceObservers;
@property(nonatomic, strong) NSMutableArray *applicationObservers;
@end

@implementation KeeDesktop
@end

static void observe(NSNotificationCenter *center, NSMutableArray *observers,
                    NSNotificationName name, void (^transition)(void)) {
    id token = [center addObserverForName:name object:nil queue:NSOperationQueue.mainQueue
                              usingBlock:^(__unused NSNotification *note) { transition(); }];
    [observers addObject:token];
}

void *kee_desktop_start(void) {
    @autoreleasepool {
        if (@available(macOS 12.0, *)) {
            SessionAttributeBits attributes = 0;
            if (SessionGetInfo(callerSecuritySession, NULL, &attributes) != 0
                || !(attributes & sessionHasGraphicAccess) || (attributes & sessionIsRemote)) {
                return NULL;
            }
            NSApplication *application = NSApplication.sharedApplication;
            [application setActivationPolicy:NSApplicationActivationPolicyProhibited];
            KeeDesktop *desktop = [KeeDesktop new];
            desktop.workspaceObservers = [NSMutableArray new];
            desktop.applicationObservers = [NSMutableArray new];
            NSNotificationCenter *workspace = NSWorkspace.sharedWorkspace.notificationCenter;
            NSNotificationCenter *app = NSNotificationCenter.defaultCenter;
            __weak KeeDesktop *weak = desktop;
            observe(app, desktop.applicationObservers, NSApplicationProtectedDataWillBecomeUnavailableNotification, ^{
                KeeDesktop *state = weak;
                state.dataUnavailable = YES;
                state.generation++;
            });
            observe(app, desktop.applicationObservers, NSApplicationProtectedDataDidBecomeAvailableNotification, ^{
                KeeDesktop *state = weak;
                state.dataUnavailable = NO;
                state.generation++;
            });
            observe(workspace, desktop.workspaceObservers, NSWorkspaceWillSleepNotification, ^{
                KeeDesktop *state = weak;
                state.sleeping = YES;
                state.generation++;
            });
            observe(workspace, desktop.workspaceObservers, NSWorkspaceDidWakeNotification, ^{
                KeeDesktop *state = weak;
                state.sleeping = NO;
                state.generation++;
            });
            observe(workspace, desktop.workspaceObservers, NSWorkspaceScreensDidSleepNotification, ^{
                KeeDesktop *state = weak;
                state.displaySleeping = YES;
                state.generation++;
            });
            observe(workspace, desktop.workspaceObservers, NSWorkspaceScreensDidWakeNotification, ^{
                KeeDesktop *state = weak;
                state.displaySleeping = NO;
                state.generation++;
            });
            observe(workspace, desktop.workspaceObservers, NSWorkspaceSessionDidResignActiveNotification, ^{
                KeeDesktop *state = weak;
                state.switchedOut = YES;
                state.generation++;
            });
            observe(workspace, desktop.workspaceObservers, NSWorkspaceSessionDidBecomeActiveNotification, ^{
                KeeDesktop *state = weak;
                state.switchedOut = NO;
                state.generation++;
            });
            [application finishLaunching];
            return (__bridge_retained void *)desktop;
        }
        return NULL;
    }
}

int kee_desktop_sample(void *handle, uint64_t *generation) {
    @autoreleasepool {
        if (@available(macOS 12.0, *)) {
            KeeDesktop *desktop = (__bridge KeeDesktop *)handle;
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.04, false);
            *generation = desktop.generation;
            uid_t owner = (uid_t)-1;
            CFStringRef user = SCDynamicStoreCopyConsoleUser(NULL, &owner, NULL);
            if (user == NULL) {
                return 0;
            }
            CFRelease(user);
            return owner == geteuid()
                && NSApplication.sharedApplication.isProtectedDataAvailable
                && !desktop.dataUnavailable && !desktop.sleeping
                && !desktop.displaySleeping && !desktop.switchedOut;
        }
        return 0;
    }
}

void kee_desktop_stop(void *handle) {
    @autoreleasepool {
        KeeDesktop *desktop = (__bridge_transfer KeeDesktop *)handle;
        for (id token in desktop.workspaceObservers) {
            [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:token];
        }
        for (id token in desktop.applicationObservers) {
            [NSNotificationCenter.defaultCenter removeObserver:token];
        }
    }
}

// Return 1 for an ACL that can mutate the path, 0 for no such grant, or -1 on error.
int kee_writable_acl(const char *path) {
    acl_t acl = acl_get_link_np(path, ACL_TYPE_EXTENDED);
    if (acl == NULL) {
        return errno == ENOENT ? 0 : -1;
    }
    int result = -1;
    if (acl_valid(acl) == 0) {
        result = 0;
        acl_entry_t entry;
        int next = ACL_FIRST_ENTRY;
        while (acl_get_entry(acl, next, &entry) == 0) {
            next = ACL_NEXT_ENTRY;
            acl_tag_t type;
            acl_permset_t rights;
            if (acl_get_tag_type(entry, &type) != 0 || acl_get_permset(entry, &rights) != 0) {
                result = -1;
                break;
            }
            if (type != ACL_EXTENDED_ALLOW) {
                continue;
            }
            const acl_perm_t writes[] = {
                ACL_WRITE_DATA, ACL_DELETE, ACL_APPEND_DATA, ACL_DELETE_CHILD,
                ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER,
            };
            for (size_t i = 0; i < sizeof(writes) / sizeof(*writes); ++i) {
                int granted = acl_get_perm_np(rights, writes[i]);
                if (granted != 0) {
                    result = granted;
                    break;
                }
            }
            if (result != 0) {
                break;
            }
        }
        if (result == 0 && errno != EINVAL) {
            result = -1;
        }
    }
    acl_free(acl);
    return result;
}

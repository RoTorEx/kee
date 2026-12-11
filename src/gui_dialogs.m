#import <AppKit/AppKit.h>
#import <Security/AuthSession.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef char *(*KeeUnlockCallback)(const char *password_utf8, void *ctx);
typedef char *(*KeeMatchUnlockCallback)(const char *password_utf8, void *ctx, char **out_entries_json);
typedef char *(*KeeMatchBindCallback)(const char *bind_json_utf8, void *ctx, char **out_message);
typedef void (*KeeDialogFreeCallback)(char *ptr);

static BOOL kee_dlg_has_aqua(void) {
    SessionAttributeBits attributes = 0;
    if (SessionGetInfo(callerSecuritySession, NULL, &attributes) != 0) {
        return NO;
    }
    return (attributes & sessionHasGraphicAccess) && !(attributes & sessionIsRemote);
}

static void kee_install_edit_menu(id target, SEL closeAction) {
    NSMenu *mainMenu = [[NSMenu alloc] initWithTitle:@""];

    NSMenuItem *appItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"Kee"];
    NSMenuItem *closeItem = [[NSMenuItem alloc] initWithTitle:@"Close" action:closeAction keyEquivalent:@"w"];
    closeItem.target = target;
    [appMenu addItem:closeItem];
    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit" action:closeAction keyEquivalent:@"q"];
    quitItem.target = target;
    [appMenu addItem:quitItem];
    appItem.submenu = appMenu;
    [mainMenu addItem:appItem];

    NSMenuItem *editItem = [[NSMenuItem alloc] initWithTitle:@"Edit" action:nil keyEquivalent:@""];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    [editMenu addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
    NSMenuItem *redo = [editMenu addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"];
    redo.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = editMenu;
    [mainMenu addItem:editItem];

    NSApp.mainMenu = mainMenu;
}

static NSString *kee_slugify(NSString *raw, BOOL uppercase) {
    NSMutableString *out = [NSMutableString string];
    unichar sep = uppercase ? '_' : '-';
    BOOL prevSep = YES;
    for (NSUInteger i = 0; i < raw.length; i++) {
        unichar c = [raw characterAtIndex:i];
        BOOL isAlnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (isAlnum) {
            NSString *s = [NSString stringWithCharacters:&c length:1];
            [out appendString:(uppercase ? s.uppercaseString : s.lowercaseString)];
            prevSep = NO;
        } else if (!prevSep) {
            [out appendFormat:@"%C", sep];
            prevSep = YES;
        }
    }
    NSCharacterSet *trim = [NSCharacterSet characterSetWithCharactersInString:(uppercase ? @"_" : @"-")];
    NSString *trimmed = [out stringByTrimmingCharactersInSet:trim];
    if (trimmed.length == 0) {
        return uppercase ? @"API_TOKEN" : @"credential";
    }
    unichar first = [trimmed characterAtIndex:0];
    if (uppercase && first >= '0' && first <= '9') {
        return [@"K_" stringByAppendingString:trimmed];
    }
    return trimmed;
}

// ============================================================================
// 1. NATIVE MACOS UNLOCK DIALOG (`kee read --terminal`, `kee broker unlock`)
// ============================================================================

@interface KeeUnlockController : NSObject <NSWindowDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, assign) KeeUnlockCallback unlockCb;
@property(nonatomic, assign) KeeDialogFreeCallback freeCb;
@property(nonatomic, assign) void *cbCtx;
@property(nonatomic, assign) int resultCode; // 0 unlocked, 1 cancelled
@property(nonatomic, assign) BOOL busy;

@property(nonatomic, strong) NSSecureTextField *passField;
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSButton *unlockBtn;
@property(nonatomic, strong) NSButton *cancelBtn;
@end

@implementation KeeUnlockController

- (instancetype)initWithMeta:(NSDictionary *)meta
                    unlockCb:(KeeUnlockCallback)unlockCb
                      freeCb:(KeeDialogFreeCallback)freeCb
                         ctx:(void *)ctx {
    self = [super init];
    if (self) {
        _unlockCb = unlockCb;
        _freeCb = freeCb;
        _cbCtx = ctx;
        _resultCode = 1;
        kee_install_edit_menu(self, @selector(onCancel:));
        [self buildWindowWithMeta:meta];
    }
    return self;
}

- (void)buildWindowWithMeta:(NSDictionary *)meta {
    NSString *title = meta[@"title"] ?: @"Unlock KeePass Vault";
    NSString *vaultFile = meta[@"vault"] ?: @"TECH.kdbx";
    NSString *actionText = meta[@"action"] ?: @"Requested secret access";
    NSArray<NSString *> *items = [meta[@"items"] isKindOfClass:[NSArray class]] ? meta[@"items"] : @[];

    const CGFloat W = 470;
    const CGFloat listH = MIN(110, MAX(38, (CGFloat)items.count * 20 + 16));
    const CGFloat H = 220 + listH;

    NSRect rect = NSMakeRect(0, 0, W, H);
    self.window = [[NSWindow alloc] initWithContentRect:rect
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Kee — Unlock Vault";
    self.window.delegate = self;
    self.window.releasedWhenClosed = NO;
    self.window.level = NSFloatingWindowLevel;

    NSView *root = [[NSView alloc] initWithFrame:rect];
    self.window.contentView = root;

    CGFloat y = H - 38;
    NSTextField *heading = [NSTextField labelWithString:title];
    heading.frame = NSMakeRect(22, y, W - 150, 22);
    heading.font = [NSFont systemFontOfSize:15 weight:NSFontWeightSemibold];
    [root addSubview:heading];

    NSTextField *badge = [NSTextField labelWithString:vaultFile];
    badge.frame = NSMakeRect(W - 138, y + 2, 116, 18);
    badge.alignment = NSTextAlignmentRight;
    badge.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightMedium];
    badge.textColor = NSColor.systemGreenColor;
    [root addSubview:badge];

    y -= 24;
    NSTextField *actionLbl = [NSTextField labelWithString:actionText];
    actionLbl.frame = NSMakeRect(22, y, W - 44, 18);
    actionLbl.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    actionLbl.textColor = NSColor.secondaryLabelColor;
    actionLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [root addSubview:actionLbl];

    // Context box showing requested aliases
    y -= (listH + 10);
    NSBox *card = [[NSBox alloc] initWithFrame:NSMakeRect(20, y, W - 40, listH)];
    card.boxType = NSBoxCustom;
    card.cornerRadius = 8;
    card.borderWidth = 1;
    card.borderColor = NSColor.separatorColor;
    card.fillColor = NSColor.controlBackgroundColor;
    card.titlePosition = NSNoTitle;

    NSMutableString *bullets = [NSMutableString string];
    for (NSString *it in items) {
        [bullets appendFormat:@"• %@\n", it];
    }
    if (bullets.length == 0) {
        [bullets appendString:@"• Unlock requested vault lease"];
    }
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(8, 6, W - 56, listH - 12)];
    scroll.hasVerticalScroller = YES;
    scroll.drawsBackground = NO;
    NSTextView *tv = [[NSTextView alloc] initWithFrame:scroll.bounds];
    tv.editable = NO;
    tv.selectable = YES;
    tv.drawsBackground = NO;
    tv.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    tv.textColor = NSColor.labelColor;
    tv.string = [bullets stringByTrimmingCharactersInSet:NSCharacterSet.newlineCharacterSet];
    scroll.documentView = tv;
    [card addSubview:scroll];
    [root addSubview:card];

    // Password input
    y -= 40;
    NSTextField *pwLbl = [NSTextField labelWithString:@"Master key"];
    pwLbl.frame = NSMakeRect(20, y + 3, 78, 18);
    pwLbl.alignment = NSTextAlignmentRight;
    pwLbl.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
    pwLbl.textColor = NSColor.secondaryLabelColor;
    [root addSubview:pwLbl];

    self.passField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(106, y, W - 126, 24)];
    self.passField.placeholderString = @"Enter KeePass database password";
    self.passField.bezelStyle = NSTextFieldRoundedBezel;
    self.passField.font = [NSFont systemFontOfSize:13];
    self.passField.target = self;
    self.passField.action = @selector(onUnlock:);
    [root addSubview:self.passField];

    // Status + spinner
    y -= 28;
    self.spinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(22, y + 2, 16, 16)];
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.controlSize = NSControlSizeSmall;
    self.spinner.displayedWhenStopped = NO;
    [root addSubview:self.spinner];

    self.statusLabel = [NSTextField labelWithString:@"Enter to unlock  ·  Esc to cancel"];
    self.statusLabel.frame = NSMakeRect(42, y + 1, W - 64, 18);
    self.statusLabel.font = [NSFont systemFontOfSize:11.5];
    self.statusLabel.textColor = NSColor.secondaryLabelColor;
    self.statusLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [root addSubview:self.statusLabel];

    // Buttons
    y -= 42;
    self.unlockBtn = [NSButton buttonWithTitle:@"Unlock" target:self action:@selector(onUnlock:)];
    self.unlockBtn.frame = NSMakeRect(W - 124, y, 104, 32);
    self.unlockBtn.bezelStyle = NSBezelStyleRounded;
    self.unlockBtn.keyEquivalent = @"\r";
    if (@available(macOS 11.0, *)) {
        self.unlockBtn.bezelColor = NSColor.controlAccentColor;
    }
    [root addSubview:self.unlockBtn];

    self.cancelBtn = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(onCancel:)];
    self.cancelBtn.frame = NSMakeRect(W - 220, y, 88, 32);
    self.cancelBtn.bezelStyle = NSBezelStyleRounded;
    self.cancelBtn.keyEquivalent = @"\033";
    [root addSubview:self.cancelBtn];

    [self.window center];
    [self.window makeFirstResponder:self.passField];
}

- (void)onUnlock:(id)sender {
    if (self.busy) return;
    NSString *pw = self.passField.stringValue ?: @"";
    if (pw.length == 0) {
        self.statusLabel.stringValue = @"Enter your KeePass master password.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        [self.window makeFirstResponder:self.passField];
        return;
    }
    self.busy = YES;
    self.unlockBtn.enabled = NO;
    self.passField.enabled = NO;
    [self.spinner startAnimation:nil];
    self.statusLabel.stringValue = @"Decrypting vault…";
    self.statusLabel.textColor = NSColor.secondaryLabelColor;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *err = self.unlockCb(pw.UTF8String, self.cbCtx);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.busy = NO;
            [self.spinner stopAnimation:nil];
            if (err == NULL) {
                self.resultCode = 0;
                self.passField.stringValue = @"";
                [self.window close];
                [NSApp stopModal];
            } else {
                NSString *msg = [NSString stringWithUTF8String:err] ?: @"Unlock failed";
                if (self.freeCb) self.freeCb(err);
                self.statusLabel.stringValue = msg;
                self.statusLabel.textColor = NSColor.systemRedColor;
                self.unlockBtn.enabled = YES;
                self.passField.enabled = YES;
                self.passField.stringValue = @"";
                [self.window makeFirstResponder:self.passField];
            }
        });
    });
}

- (void)onCancel:(id)sender {
    if (self.busy) return;
    self.resultCode = 1;
    self.passField.stringValue = @"";
    [self.window close];
    [NSApp stopModal];
}

- (void)windowWillClose:(NSNotification *)notification {
    self.passField.stringValue = @"";
    [NSApp stopModal];
}

@end

int kee_gui_unlock_run(const char *meta_json_utf8,
                       KeeUnlockCallback unlock_cb,
                       KeeDialogFreeCallback free_cb,
                       void *ctx) {
    @autoreleasepool {
        if (!kee_dlg_has_aqua() || meta_json_utf8 == NULL || unlock_cb == NULL) {
            return -1;
        }
        NSData *data = [NSData dataWithBytes:meta_json_utf8 length:strlen(meta_json_utf8)];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![parsed isKindOfClass:[NSDictionary class]]) {
            return -1;
        }
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];

        KeeUnlockController *ctrl = [[KeeUnlockController alloc] initWithMeta:(NSDictionary *)parsed
                                                                     unlockCb:unlock_cb
                                                                       freeCb:free_cb
                                                                          ctx:ctx];
        [app activateIgnoringOtherApps:YES];
        [ctrl.window makeKeyAndOrderFront:nil];
        [app runModalForWindow:ctrl.window];
        return ctrl.resultCode;
    }
}

// ============================================================================
// 2. NATIVE MACOS CREDENTIAL MAPPING WINDOW (`kee match`)
// ============================================================================

@interface KeeMatchController : NSObject <NSWindowDelegate, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) NSDictionary *metaDict;
@property(nonatomic, assign) KeeMatchUnlockCallback unlockCb;
@property(nonatomic, assign) KeeMatchBindCallback bindCb;
@property(nonatomic, assign) KeeDialogFreeCallback freeCb;
@property(nonatomic, assign) void *cbCtx;
@property(nonatomic, assign) int boundCount;
@property(nonatomic, assign) BOOL busy;
@property(nonatomic, assign) BOOL unlocked;

@property(nonatomic, strong) NSSecureTextField *masterField;
@property(nonatomic, strong) NSButton *unlockBtn;
@property(nonatomic, strong) NSSearchField *searchField;
@property(nonatomic, strong) NSTableView *tableView;
@property(nonatomic, strong) NSTextField *entryTitleLbl;
@property(nonatomic, strong) NSTextField *entryUuidLbl;
@property(nonatomic, strong) NSPopUpButton *sourcePopup;
@property(nonatomic, strong) NSTextField *aliasField;
@property(nonatomic, strong) NSTextField *envLabel;
@property(nonatomic, strong) NSTextField *envField;
@property(nonatomic, strong) NSTextField *descField;
@property(nonatomic, strong) NSButton *replaceCheck;
@property(nonatomic, strong) NSButton *bindBtn;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSTextField *statusLabel;

@property(nonatomic, strong) NSArray<NSDictionary *> *allEntries;
@property(nonatomic, strong) NSArray<NSDictionary *> *filteredEntries;
@property(nonatomic, strong) NSArray<NSDictionary *> *currentSources;
@property(nonatomic, copy) NSString *prefillAlias;
@property(nonatomic, copy) NSString *prefillEnv;
@property(nonatomic, copy) NSString *prefillField;
@property(nonatomic, copy) NSString *prefillQuery;
@property(nonatomic, assign) BOOL prefillReplace;
@property(nonatomic, assign) BOOL userEditedAlias;
@end

@implementation KeeMatchController

- (instancetype)initWithMeta:(NSDictionary *)meta
                    unlockCb:(KeeMatchUnlockCallback)unlockCb
                      bindCb:(KeeMatchBindCallback)bindCb
                      freeCb:(KeeDialogFreeCallback)freeCb
                         ctx:(void *)ctx {
    self = [super init];
    if (self) {
        _metaDict = meta;
        _unlockCb = unlockCb;
        _bindCb = bindCb;
        _freeCb = freeCb;
        _cbCtx = ctx;
        _allEntries = @[];
        _filteredEntries = @[];
        _currentSources = @[];
        _prefillAlias = [meta[@"alias"] isKindOfClass:[NSString class]] ? meta[@"alias"] : @"";
        _prefillEnv = [meta[@"env"] isKindOfClass:[NSString class]] ? meta[@"env"] : @"";
        _prefillField = [meta[@"field"] isKindOfClass:[NSString class]] ? meta[@"field"] : @"";
        _prefillQuery = [meta[@"query"] isKindOfClass:[NSString class]] ? meta[@"query"] : @"";
        _prefillReplace = [meta[@"replace"] boolValue];
        kee_install_edit_menu(self, @selector(onDone:));
        [self buildWindow];
    }
    return self;
}

- (NSTextField *)makeFieldLabel:(NSString *)text frame:(NSRect)frame {
    NSTextField *lbl = [NSTextField labelWithString:text];
    lbl.frame = frame;
    lbl.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
    lbl.textColor = NSColor.secondaryLabelColor;
    return lbl;
}

- (void)buildWindow {
    const CGFloat W = 720;
    const CGFloat H = 530;
    NSRect rect = NSMakeRect(0, 0, W, H);
    self.window = [[NSWindow alloc] initWithContentRect:rect
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    NSString *vaultName = self.metaDict[@"vault"] ?: @"TECH.kdbx";
    self.window.title = [NSString stringWithFormat:@"Kee — Map Credentials (%@)", vaultName];
    self.window.delegate = self;
    self.window.releasedWhenClosed = NO;

    NSView *root = [[NSView alloc] initWithFrame:rect];
    self.window.contentView = root;

    // Top unlock strip
    CGFloat topY = H - 46;
    NSTextField *vaultBadge = [NSTextField labelWithString:[NSString stringWithFormat:@"Vault: %@", vaultName]];
    vaultBadge.frame = NSMakeRect(20, topY + 4, 150, 18);
    vaultBadge.font = [NSFont monospacedSystemFontOfSize:12 weight:NSFontWeightSemibold];
    vaultBadge.textColor = NSColor.systemGreenColor;
    [root addSubview:vaultBadge];

    self.masterField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(176, topY, 396, 24)];
    self.masterField.placeholderString = @"Enter master password to browse entries (values stay hidden)";
    self.masterField.bezelStyle = NSTextFieldRoundedBezel;
    self.masterField.font = [NSFont systemFontOfSize:12.5];
    self.masterField.target = self;
    self.masterField.action = @selector(onUnlock:);
    [root addSubview:self.masterField];

    self.unlockBtn = [NSButton buttonWithTitle:@"Unlock Vault" target:self action:@selector(onUnlock:)];
    self.unlockBtn.frame = NSMakeRect(582, topY - 2, 118, 28);
    self.unlockBtn.bezelStyle = NSBezelStyleRounded;
    if (@available(macOS 11.0, *)) {
        self.unlockBtn.bezelColor = NSColor.controlAccentColor;
    }
    [root addSubview:self.unlockBtn];

    NSBox *topSep = [[NSBox alloc] initWithFrame:NSMakeRect(20, topY - 12, W - 40, 1)];
    topSep.boxType = NSBoxSeparator;
    [root addSubview:topSep];

    // Left pane: Search + Entries list
    const CGFloat leftX = 20;
    const CGFloat leftW = 310;
    const CGFloat paneTop = topY - 24;
    const CGFloat paneBottom = 64;

    self.searchField = [[NSSearchField alloc] initWithFrame:NSMakeRect(leftX, paneTop - 26, leftW, 24)];
    self.searchField.placeholderString = @"Search entries, folders, fields…";
    self.searchField.delegate = self;
    self.searchField.enabled = NO;
    if (self.prefillQuery.length > 0) {
        self.searchField.stringValue = self.prefillQuery;
    } else if (self.prefillAlias.length > 0) {
        self.searchField.stringValue = [self.prefillAlias stringByReplacingOccurrencesOfString:@"-" withString:@" "];
    }
    [root addSubview:self.searchField];

    NSScrollView *tableScroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(leftX, paneBottom, leftW, paneTop - paneBottom - 36)];
    tableScroll.hasVerticalScroller = YES;
    tableScroll.borderType = NSBezelBorder;

    self.tableView = [[NSTableView alloc] initWithFrame:tableScroll.bounds];
    self.tableView.headerView = nil;
    self.tableView.rowHeight = 36;
    self.tableView.usesAlternatingRowBackgroundColors = YES;
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    NSTableColumn *col = [[NSTableColumn alloc] initWithIdentifier:@"entry"];
    col.width = leftW - 20;
    [self.tableView addTableColumn:col];
    tableScroll.documentView = self.tableView;
    [root addSubview:tableScroll];

    // Vertical divider
    NSBox *vSep = [[NSBox alloc] initWithFrame:NSMakeRect(leftX + leftW + 14, paneBottom, 1, paneTop - paneBottom)];
    vSep.boxType = NSBoxSeparator;
    [root addSubview:vSep];

    // Right pane: Binding form
    const CGFloat rx = leftX + leftW + 28;
    const CGFloat rw = W - rx - 20;
    CGFloat ry = paneTop - 22;

    self.entryTitleLbl = [NSTextField labelWithString:@"Unlock vault to select an entry"];
    self.entryTitleLbl.frame = NSMakeRect(rx, ry, rw, 22);
    self.entryTitleLbl.font = [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold];
    self.entryTitleLbl.lineBreakMode = NSLineBreakByTruncatingTail;
    [root addSubview:self.entryTitleLbl];

    ry -= 18;
    self.entryUuidLbl = [NSTextField labelWithString:@"Metadata only · secret values never leave KeePass"];
    self.entryUuidLbl.frame = NSMakeRect(rx, ry, rw, 16);
    self.entryUuidLbl.font = [NSFont monospacedSystemFontOfSize:10.5 weight:NSFontWeightRegular];
    self.entryUuidLbl.textColor = NSColor.secondaryLabelColor;
    self.entryUuidLbl.lineBreakMode = NSLineBreakByTruncatingMiddle;
    [root addSubview:self.entryUuidLbl];

    ry -= 32;
    [root addSubview:[self makeFieldLabel:@"Field or Attachment" frame:NSMakeRect(rx, ry, rw, 16)]];
    ry -= 26;
    self.sourcePopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(rx, ry, rw, 26) pullsDown:NO];
    self.sourcePopup.target = self;
    self.sourcePopup.action = @selector(onSourceChanged:);
    self.sourcePopup.enabled = NO;
    [root addSubview:self.sourcePopup];

    ry -= 28;
    [root addSubview:[self makeFieldLabel:@"Alias name (used by Kee & agents)" frame:NSMakeRect(rx, ry, rw, 16)]];
    ry -= 26;
    self.aliasField = [[NSTextField alloc] initWithFrame:NSMakeRect(rx, ry, rw, 24)];
    self.aliasField.placeholderString = @"e.g. cloudflare-agent-smith";
    self.aliasField.bezelStyle = NSTextFieldRoundedBezel;
    self.aliasField.font = [NSFont monospacedSystemFontOfSize:12.5 weight:NSFontWeightRegular];
    self.aliasField.delegate = self;
    self.aliasField.enabled = NO;
    if (self.prefillAlias.length > 0) {
        self.aliasField.stringValue = self.prefillAlias;
        self.userEditedAlias = YES;
    }
    [root addSubview:self.aliasField];

    ry -= 28;
    self.envLabel = [self makeFieldLabel:@"ENV variable (for text fields)" frame:NSMakeRect(rx, ry, rw, 16)];
    [root addSubview:self.envLabel];
    ry -= 26;
    self.envField = [[NSTextField alloc] initWithFrame:NSMakeRect(rx, ry, rw, 24)];
    self.envField.placeholderString = @"e.g. CLOUDFLARE_API_TOKEN";
    self.envField.bezelStyle = NSTextFieldRoundedBezel;
    self.envField.font = [NSFont monospacedSystemFontOfSize:12.5 weight:NSFontWeightRegular];
    self.envField.enabled = NO;
    if (self.prefillEnv.length > 0) {
        self.envField.stringValue = self.prefillEnv;
    }
    [root addSubview:self.envField];

    ry -= 28;
    [root addSubview:[self makeFieldLabel:@"Description (optional)" frame:NSMakeRect(rx, ry, rw, 16)]];
    ry -= 26;
    self.descField = [[NSTextField alloc] initWithFrame:NSMakeRect(rx, ry, rw, 24)];
    self.descField.placeholderString = @"Short note shown in kee mappings";
    self.descField.bezelStyle = NSTextFieldRoundedBezel;
    self.descField.font = [NSFont systemFontOfSize:12.5];
    self.descField.enabled = NO;
    [root addSubview:self.descField];

    ry -= 32;
    self.replaceCheck = [NSButton checkboxWithTitle:@"Replace existing alias if already bound" target:nil action:nil];
    self.replaceCheck.frame = NSMakeRect(rx, ry, rw, 20);
    self.replaceCheck.state = self.prefillReplace ? NSControlStateValueOn : NSControlStateValueOff;
    self.replaceCheck.enabled = NO;
    [root addSubview:self.replaceCheck];

    ry -= 44;
    self.bindBtn = [NSButton buttonWithTitle:@"Bind Alias" target:self action:@selector(onBind:)];
    self.bindBtn.frame = NSMakeRect(rx, ry, 140, 32);
    self.bindBtn.bezelStyle = NSBezelStyleRounded;
    self.bindBtn.keyEquivalent = @"\r";
    self.bindBtn.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    self.bindBtn.enabled = NO;
    if (@available(macOS 11.0, *)) {
        self.bindBtn.bezelColor = NSColor.controlAccentColor;
    }
    [root addSubview:self.bindBtn];

    // Bottom status bar
    NSBox *botSep = [[NSBox alloc] initWithFrame:NSMakeRect(20, 52, W - 40, 1)];
    botSep.boxType = NSBoxSeparator;
    [root addSubview:botSep];

    self.spinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(20, 19, 16, 16)];
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.controlSize = NSControlSizeSmall;
    self.spinner.displayedWhenStopped = NO;
    [root addSubview:self.spinner];

    self.statusLabel = [NSTextField labelWithString:@"Enter master password above to browse vault metadata"];
    self.statusLabel.frame = NSMakeRect(42, 18, W - 160, 18);
    self.statusLabel.font = [NSFont systemFontOfSize:11.5];
    self.statusLabel.textColor = NSColor.secondaryLabelColor;
    self.statusLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [root addSubview:self.statusLabel];

    NSButton *doneBtn = [NSButton buttonWithTitle:@"Done" target:self action:@selector(onDone:)];
    doneBtn.frame = NSMakeRect(W - 108, 12, 88, 30);
    doneBtn.bezelStyle = NSBezelStyleRounded;
    doneBtn.keyEquivalent = @"\033";
    [root addSubview:doneBtn];

    [self.window center];
    [self.window makeFirstResponder:self.masterField];
}

- (void)applyFilter {
    NSString *q = [self.searchField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
    if (q.length == 0) {
        self.filteredEntries = self.allEntries;
    } else {
        NSArray<NSString *> *words = [q componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSMutableArray *out = [NSMutableArray array];
        for (NSDictionary *e in self.allEntries) {
            NSString *hay = [NSString stringWithFormat:@"%@ %@ %@ %@",
                e[@"path"] ?: @"",
                e[@"title"] ?: @"",
                [(NSArray *)e[@"fields"] componentsJoinedByString:@" "] ?: @"",
                [(NSArray *)e[@"attachments"] componentsJoinedByString:@" "] ?: @""].lowercaseString;
            BOOL ok = YES;
            for (NSString *w in words) {
                if (w.length > 0 && ![hay containsString:w]) {
                    ok = NO;
                    break;
                }
            }
            if (ok) [out addObject:e];
        }
        self.filteredEntries = out;
    }
    [self.tableView reloadData];
    if (self.filteredEntries.count > 0) {
        [self.tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
        [self loadSelectedEntry];
    } else {
        self.currentSources = @[];
        [self.sourcePopup removeAllItems];
        self.entryTitleLbl.stringValue = @"No matching entries";
        self.entryUuidLbl.stringValue = @"";
        self.bindBtn.enabled = NO;
    }
}

- (void)loadSelectedEntry {
    NSInteger row = self.tableView.selectedRow;
    if (row < 0 || row >= (NSInteger)self.filteredEntries.count) {
        return;
    }
    NSDictionary *e = self.filteredEntries[(NSUInteger)row];
    NSString *title = e[@"title"] ?: @"Entry";
    NSString *path = e[@"path"] ?: title;
    NSString *uuid = e[@"uuid"] ?: @"";
    self.entryTitleLbl.stringValue = path;
    self.entryUuidLbl.stringValue = [NSString stringWithFormat:@"UUID: %@", uuid];

    NSMutableArray<NSDictionary *> *sources = [NSMutableArray array];
    for (NSString *f in (NSArray *)e[@"fields"] ?: @[]) {
        [sources addObject:@{@"kind": @"field", @"name": f, @"label": [NSString stringWithFormat:@"Field · %@", f]}];
    }
    for (NSString *a in (NSArray *)e[@"attachments"] ?: @[]) {
        [sources addObject:@{@"kind": @"attachment", @"name": a, @"label": [NSString stringWithFormat:@"File · %@ (→ stdin)", a]}];
    }
    self.currentSources = sources;
    [self.sourcePopup removeAllItems];
    NSInteger preferredIdx = 0;
    for (NSUInteger i = 0; i < sources.count; i++) {
        [self.sourcePopup addItemWithTitle:sources[i][@"label"]];
        if (self.prefillField.length > 0 &&
            [sources[i][@"kind"] isEqualToString:@"field"] &&
            [sources[i][@"name"] caseInsensitiveCompare:self.prefillField] == NSOrderedSame) {
            preferredIdx = (NSInteger)i;
        }
    }
    if (sources.count > 0) {
        [self.sourcePopup selectItemAtIndex:preferredIdx];
    }
    self.sourcePopup.enabled = (sources.count > 0);
    self.aliasField.enabled = (sources.count > 0);
    self.descField.enabled = (sources.count > 0);
    self.replaceCheck.enabled = (sources.count > 0);
    self.bindBtn.enabled = (sources.count > 0);

    if (!self.userEditedAlias && self.prefillAlias.length == 0) {
        self.aliasField.stringValue = kee_slugify(title, NO);
    }
    if (self.prefillEnv.length == 0) {
        self.envField.stringValue = kee_slugify(title, YES);
    }
    self.descField.stringValue = [NSString stringWithFormat:@"Credential for %@", title];
    [self onSourceChanged:nil];
}

- (void)onSourceChanged:(id)sender {
    NSInteger idx = self.sourcePopup.indexOfSelectedItem;
    if (idx < 0 || idx >= (NSInteger)self.currentSources.count) {
        self.envField.enabled = NO;
        return;
    }
    BOOL isField = [self.currentSources[(NSUInteger)idx][@"kind"] isEqualToString:@"field"];
    self.envField.enabled = isField;
    self.envField.hidden = !isField;
    self.envLabel.hidden = !isField;
}

- (void)onUnlock:(id)sender {
    if (self.busy) return;
    NSString *pw = self.masterField.stringValue ?: @"";
    if (pw.length == 0) {
        self.statusLabel.stringValue = @"Enter master password first.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        return;
    }
    self.busy = YES;
    self.unlockBtn.enabled = NO;
    self.masterField.enabled = NO;
    [self.spinner startAnimation:nil];
    self.statusLabel.stringValue = @"Loading vault metadata (values hidden)…";
    self.statusLabel.textColor = NSColor.secondaryLabelColor;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *entriesJson = NULL;
        char *err = self.unlockCb(pw.UTF8String, self.cbCtx, &entriesJson);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.busy = NO;
            [self.spinner stopAnimation:nil];
            self.masterField.stringValue = @"";
            if (err != NULL) {
                NSString *msg = [NSString stringWithUTF8String:err] ?: @"Unlock failed";
                if (self.freeCb) self.freeCb(err);
                self.statusLabel.stringValue = msg;
                self.statusLabel.textColor = NSColor.systemRedColor;
                self.unlockBtn.enabled = YES;
                self.masterField.enabled = YES;
                [self.window makeFirstResponder:self.masterField];
                return;
            }
            NSArray *entries = @[];
            if (entriesJson != NULL) {
                NSData *d = [NSData dataWithBytes:entriesJson length:strlen(entriesJson)];
                id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
                if ([parsed isKindOfClass:[NSArray class]]) {
                    entries = (NSArray *)parsed;
                }
                if (self.freeCb) self.freeCb(entriesJson);
            }
            self.unlocked = YES;
            self.allEntries = entries;
            self.searchField.enabled = YES;
            self.unlockBtn.title = @"Unlocked";
            self.statusLabel.stringValue = [NSString stringWithFormat:@"Loaded %lu entries (0 secret values). Pick an entry and click Bind Alias (⌘↩).",
                (unsigned long)entries.count];
            self.statusLabel.textColor = NSColor.systemGreenColor;
            [self applyFilter];
            [self.window makeFirstResponder:self.searchField];
        });
    });
}

- (void)onBind:(id)sender {
    if (self.busy || !self.unlocked) return;
    NSInteger row = self.tableView.selectedRow;
    NSInteger sIdx = self.sourcePopup.indexOfSelectedItem;
    if (row < 0 || row >= (NSInteger)self.filteredEntries.count ||
        sIdx < 0 || sIdx >= (NSInteger)self.currentSources.count) {
        return;
    }
    NSDictionary *entry = self.filteredEntries[(NSUInteger)row];
    NSDictionary *src = self.currentSources[(NSUInteger)sIdx];
    NSString *alias = [self.aliasField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    BOOL isField = [src[@"kind"] isEqualToString:@"field"];
    NSString *envVar = [self.envField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *desc = [self.descField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];

    if (alias.length == 0) {
        self.statusLabel.stringValue = @"Alias name is required.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        [self.window makeFirstResponder:self.aliasField];
        return;
    }
    if (isField && envVar.length == 0) {
        self.statusLabel.stringValue = @"ENV variable name is required for text fields.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        [self.window makeFirstResponder:self.envField];
        return;
    }

    NSMutableDictionary *payload = [NSMutableDictionary dictionaryWithDictionary:@{
        @"uuid": entry[@"uuid"] ?: @"",
        @"alias": alias,
        @"kind": src[@"kind"],
        @"source_name": src[@"name"],
        @"description": desc,
        @"replace": @(self.replaceCheck.state == NSControlStateValueOn),
    }];
    if (isField) {
        payload[@"env"] = envVar;
    }
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    NSString *jsonStr = [[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding];

    char *okMsg = NULL;
    char *err = self.bindCb(jsonStr.UTF8String, self.cbCtx, &okMsg);
    if (err != NULL) {
        NSString *msg = [NSString stringWithUTF8String:err] ?: @"Bind failed";
        if (self.freeCb) self.freeCb(err);
        self.statusLabel.stringValue = msg;
        self.statusLabel.textColor = NSColor.systemRedColor;
        if ([msg containsString:@"already exists"]) {
            self.replaceCheck.state = NSControlStateValueOn;
        }
        return;
    }
    self.boundCount += 1;
    NSString *msg = okMsg ? ([NSString stringWithUTF8String:okMsg] ?: @"Bound!") : @"Bound!";
    if (okMsg && self.freeCb) self.freeCb(okMsg);
    self.statusLabel.stringValue = [NSString stringWithFormat:@"✓ %@  (bind another or click Done)", msg];
    self.statusLabel.textColor = NSColor.systemGreenColor;
    // Reset prefill so user can easily bind additional entries in the same session
    self.prefillAlias = @"";
    self.prefillEnv = @"";
    self.userEditedAlias = NO;
}

- (void)onDone:(id)sender {
    self.masterField.stringValue = @"";
    [self.window close];
    [NSApp stopModal];
}

- (void)windowWillClose:(NSNotification *)notification {
    self.masterField.stringValue = @"";
    [NSApp stopModal];
}

// NSTableViewDataSource / Delegate
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    return (NSInteger)self.filteredEntries.count;
}

- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)row {
    NSTableCellView *cell = [tableView makeViewWithIdentifier:@"EntryCell" owner:self];
    if (!cell) {
        cell = [[NSTableCellView alloc] initWithFrame:NSMakeRect(0, 0, tableColumn.width, 36)];
        cell.identifier = @"EntryCell";
        NSTextField *t = [NSTextField labelWithString:@""];
        t.frame = NSMakeRect(6, 17, tableColumn.width - 12, 16);
        t.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
        t.lineBreakMode = NSLineBreakByTruncatingTail;
        t.tag = 1;
        [cell addSubview:t];
        NSTextField *sub = [NSTextField labelWithString:@""];
        sub.frame = NSMakeRect(6, 2, tableColumn.width - 12, 14);
        sub.font = [NSFont systemFontOfSize:10.5];
        sub.textColor = NSColor.secondaryLabelColor;
        sub.lineBreakMode = NSLineBreakByTruncatingMiddle;
        sub.tag = 2;
        [cell addSubview:sub];
    }
    NSDictionary *e = self.filteredEntries[(NSUInteger)row];
    NSTextField *t = [cell viewWithTag:1];
    NSTextField *sub = [cell viewWithTag:2];
    t.stringValue = e[@"title"] ?: @"(untitled)";
    NSUInteger fc = [(NSArray *)e[@"fields"] count];
    NSUInteger ac = [(NSArray *)e[@"attachments"] count];
    sub.stringValue = [NSString stringWithFormat:@"%@  ·  %lu field(s), %lu file(s)",
        e[@"path"] ?: @"", (unsigned long)fc, (unsigned long)ac];
    return cell;
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    [self loadSelectedEntry];
}

- (void)controlTextDidChange:(NSNotification *)obj {
    if (obj.object == self.searchField) {
        [self applyFilter];
    } else if (obj.object == self.aliasField) {
        self.userEditedAlias = (self.aliasField.stringValue.length > 0);
    }
}

@end

int kee_gui_match_run(const char *meta_json_utf8,
                      KeeMatchUnlockCallback unlock_cb,
                      KeeMatchBindCallback bind_cb,
                      KeeDialogFreeCallback free_cb,
                      void *ctx) {
    @autoreleasepool {
        if (!kee_dlg_has_aqua() || meta_json_utf8 == NULL || unlock_cb == NULL || bind_cb == NULL) {
            return -1;
        }
        NSData *data = [NSData dataWithBytes:meta_json_utf8 length:strlen(meta_json_utf8)];
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![parsed isKindOfClass:[NSDictionary class]]) {
            return -1;
        }
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];

        KeeMatchController *ctrl = [[KeeMatchController alloc] initWithMeta:(NSDictionary *)parsed
                                                                   unlockCb:unlock_cb
                                                                     bindCb:bind_cb
                                                                     freeCb:free_cb
                                                                        ctx:ctx];
        [app activateIgnoringOtherApps:YES];
        [ctrl.window makeKeyAndOrderFront:nil];
        [app runModalForWindow:ctrl.window];
        return ctrl.boundCount > 0 ? 0 : 1;
    }
}

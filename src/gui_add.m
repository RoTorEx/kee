#import <AppKit/AppKit.h>
#import <Security/AuthSession.h>
#import <Security/SecRandom.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef char *(*KeeSaveCallback)(size_t vault_index, const char *json_utf8, void *ctx);
typedef void (*KeeFreeCallback)(char *ptr);

static BOOL kee_has_aqua_session(void) {
    SessionAttributeBits attributes = 0;
    if (SessionGetInfo(callerSecuritySession, NULL, &attributes) != 0) {
        return NO;
    }
    return (attributes & sessionHasGraphicAccess) && !(attributes & sessionIsRemote);
}

static NSString *kee_generate_password(NSUInteger length) {
    static const char charset[] =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+";
    const size_t charset_len = sizeof(charset) - 1;
    NSMutableString *out = [NSMutableString stringWithCapacity:length];
    uint8_t byte = 0;
    const uint8_t limit = (uint8_t)(256 - (256 % charset_len));
    while (out.length < length) {
        if (SecRandomCopyBytes(kSecRandomDefault, 1, &byte) != errSecSuccess) {
            break;
        }
        if (byte >= limit) {
            continue;
        }
        [out appendFormat:@"%c", charset[byte % charset_len]];
    }
    return out;
}

@interface KeeDropView : NSView
@property(nonatomic, copy) void (^onDropFiles)(NSArray<NSString *> *paths);
@end

@implementation KeeDropView
- (instancetype)initWithFrame:(NSRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
    }
    return self;
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    return NSDragOperationCopy;
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    NSPasteboard *pb = [sender draggingPasteboard];
    NSArray<NSURL *> *urls = [pb readObjectsForClasses:@[[NSURL class]]
                                               options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    for (NSURL *url in urls) {
        if (url.isFileURL && url.path.length > 0) {
            [paths addObject:url.path];
        }
    }
    if (paths.count > 0 && self.onDropFiles) {
        self.onDropFiles(paths);
        return YES;
    }
    return NO;
}
@end

@interface KeeAddController : NSObject <NSWindowDelegate, NSTextFieldDelegate, NSTextViewDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) NSArray<NSDictionary *> *vaults;
@property(nonatomic, assign) NSInteger selectedVault;
@property(nonatomic, assign) BOOL allowTabSwitch;
@property(nonatomic, assign) KeeSaveCallback saveCb;
@property(nonatomic, assign) KeeFreeCallback freeCb;
@property(nonatomic, assign) void *cbCtx;
@property(nonatomic, assign) int resultCode; // 0 saved, 1 cancelled
@property(nonatomic, assign) BOOL saving;

@property(nonatomic, strong) NSSegmentedControl *tabs;
@property(nonatomic, strong) NSTextField *vaultSubtitle;
@property(nonatomic, strong) NSTextField *nameField;
@property(nonatomic, strong) NSTextField *userField;
@property(nonatomic, strong) NSTextField *urlField;
@property(nonatomic, strong) NSSecureTextField *passSecure;
@property(nonatomic, strong) NSTextField *passPlain;
@property(nonatomic, strong) NSButton *showPassBtn;
@property(nonatomic, assign) BOOL showingPass;
@property(nonatomic, strong) NSTextView *notesView;
@property(nonatomic, strong) NSTextField *filesLabel;
@property(nonatomic, strong) NSButton *clearFilesBtn;
@property(nonatomic, strong) NSTextField *attrsLabel;
@property(nonatomic, strong) NSButton *clearAttrsBtn;
@property(nonatomic, strong) NSSecureTextField *masterField;
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSButton *saveBtn;
@property(nonatomic, strong) NSButton *cancelBtn;

@property(nonatomic, strong) NSMutableArray<NSString *> *attachedPaths;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *extraAttrs;
@end

@implementation KeeAddController

- (instancetype)initWithVaults:(NSArray<NSDictionary *> *)vaults
                  initialIndex:(NSInteger)initialIndex
                allowTabSwitch:(BOOL)allowTabSwitch
                        saveCb:(KeeSaveCallback)saveCb
                        freeCb:(KeeFreeCallback)freeCb
                           ctx:(void *)ctx {
    self = [super init];
    if (self) {
        _vaults = vaults;
        _selectedVault = (initialIndex >= 0 && initialIndex < (NSInteger)vaults.count) ? initialIndex : 0;
        _allowTabSwitch = allowTabSwitch;
        _saveCb = saveCb;
        _freeCb = freeCb;
        _cbCtx = ctx;
        _resultCode = 1;
        _attachedPaths = [NSMutableArray array];
        _extraAttrs = [NSMutableDictionary dictionary];
        [self buildMenu];
        [self buildWindow];
    }
    return self;
}

- (void)buildMenu {
    NSMenu *mainMenu = [[NSMenu alloc] initWithTitle:@""];

    NSMenuItem *appItem = [[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"Kee"];
    [appMenu addItemWithTitle:@"Close" action:@selector(onCancel:) keyEquivalent:@"w"];
    [appMenu addItemWithTitle:@"Quit" action:@selector(onCancel:) keyEquivalent:@"q"];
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

    if (self.allowTabSwitch && self.vaults.count > 1) {
        NSMenuItem *vaultItem = [[NSMenuItem alloc] initWithTitle:@"Vault" action:nil keyEquivalent:@""];
        NSMenu *vaultMenu = [[NSMenu alloc] initWithTitle:@"Vault"];
        for (NSUInteger i = 0; i < self.vaults.count && i < 9; i++) {
            NSString *name = self.vaults[i][@"name"] ?: @"vault";
            NSString *key = [NSString stringWithFormat:@"%lu", (unsigned long)(i + 1)];
            NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:name
                                                          action:@selector(onSelectVaultMenuItem:)
                                                   keyEquivalent:key];
            item.tag = (NSInteger)i;
            item.target = self;
            [vaultMenu addItem:item];
        }
        vaultItem.submenu = vaultMenu;
        [mainMenu addItem:vaultItem];
    }

    NSApp.mainMenu = mainMenu;
}

- (NSTextField *)makeLabel:(NSString *)text frame:(NSRect)frame {
    NSTextField *lbl = [NSTextField labelWithString:text];
    lbl.frame = frame;
    lbl.alignment = NSTextAlignmentRight;
    lbl.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
    lbl.textColor = NSColor.secondaryLabelColor;
    return lbl;
}

- (NSTextField *)makeInput:(NSString *)placeholder frame:(NSRect)frame {
    NSTextField *tf = [[NSTextField alloc] initWithFrame:frame];
    tf.placeholderString = placeholder;
    tf.bezelStyle = NSTextFieldRoundedBezel;
    tf.font = [NSFont systemFontOfSize:13];
    tf.delegate = self;
    return tf;
}

- (void)buildWindow {
    const CGFloat W = 490;
    const CGFloat H = 528;
    NSRect rect = NSMakeRect(0, 0, W, H);
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable;
    self.window = [[NSWindow alloc] initWithContentRect:rect
                                              styleMask:style
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Kee — New Entry";
    self.window.delegate = self;
    self.window.releasedWhenClosed = NO;

    KeeDropView *root = [[KeeDropView alloc] initWithFrame:rect];
    __weak KeeAddController *weakSelf = self;
    root.onDropFiles = ^(NSArray<NSString *> *paths) {
        [weakSelf addFilePaths:paths];
    };
    self.window.contentView = root;

    CGFloat y = H - 46;

    // Top vault tabs (NSSegmentedControl)
    self.tabs = [[NSSegmentedControl alloc] initWithFrame:NSMakeRect(20, y, W - 40, 28)];
    self.tabs.segmentCount = (NSInteger)self.vaults.count;
    self.tabs.segmentStyle = NSSegmentStyleRounded;
    self.tabs.trackingMode = NSSegmentSwitchTrackingSelectOne;
    self.tabs.target = self;
    self.tabs.action = @selector(onTabChanged:);
    self.tabs.enabled = self.allowTabSwitch;
    CGFloat segW = (W - 44) / MAX(1, (CGFloat)self.vaults.count);
    for (NSUInteger i = 0; i < self.vaults.count; i++) {
        NSString *name = self.vaults[i][@"name"] ?: @"vault";
        NSString *label = [NSString stringWithFormat:@"%lu · %@", (unsigned long)(i + 1), name];
        [self.tabs setLabel:label forSegment:(NSInteger)i];
        [self.tabs setWidth:segW forSegment:(NSInteger)i];
    }
    self.tabs.selectedSegment = self.selectedVault;
    [root addSubview:self.tabs];

    y -= 22;
    self.vaultSubtitle = [NSTextField labelWithString:@""];
    self.vaultSubtitle.frame = NSMakeRect(20, y, W - 40, 16);
    self.vaultSubtitle.alignment = NSTextAlignmentCenter;
    self.vaultSubtitle.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
    self.vaultSubtitle.textColor = NSColor.secondaryLabelColor;
    [root addSubview:self.vaultSubtitle];
    [self refreshVaultSubtitle];

    // Form fields
    const CGFloat labelX = 16;
    const CGFloat labelW = 90;
    const CGFloat fieldX = 114;
    const CGFloat fieldW = W - fieldX - 22;

    y -= 38;
    [root addSubview:[self makeLabel:@"Name" frame:NSMakeRect(labelX, y + 3, labelW, 18)]];
    self.nameField = [self makeInput:@"e.g. Spotify, Bank, GitHub" frame:NSMakeRect(fieldX, y, fieldW, 24)];
    [root addSubview:self.nameField];

    y -= 34;
    [root addSubview:[self makeLabel:@"Username" frame:NSMakeRect(labelX, y + 3, labelW, 18)]];
    self.userField = [self makeInput:@"email or login (optional)" frame:NSMakeRect(fieldX, y, fieldW, 24)];
    [root addSubview:self.userField];

    y -= 34;
    [root addSubview:[self makeLabel:@"URL" frame:NSMakeRect(labelX, y + 3, labelW, 18)]];
    self.urlField = [self makeInput:@"https://… (optional)" frame:NSMakeRect(fieldX, y, fieldW, 24)];
    [root addSubview:self.urlField];

    y -= 34;
    [root addSubview:[self makeLabel:@"Password" frame:NSMakeRect(labelX, y + 3, labelW, 18)]];
    CGFloat passW = fieldW - 114;
    self.passSecure = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(fieldX, y, passW, 24)];
    self.passSecure.placeholderString = @"entry password (optional)";
    self.passSecure.bezelStyle = NSTextFieldRoundedBezel;
    self.passSecure.font = [NSFont systemFontOfSize:13];
    self.passSecure.delegate = self;
    [root addSubview:self.passSecure];

    self.passPlain = [self makeInput:@"entry password (optional)" frame:NSMakeRect(fieldX, y, passW, 24)];
    self.passPlain.hidden = YES;
    [root addSubview:self.passPlain];

    self.showPassBtn = [NSButton buttonWithTitle:@"Show" target:self action:@selector(onTogglePass:)];
    self.showPassBtn.frame = NSMakeRect(fieldX + passW + 6, y - 2, 54, 28);
    self.showPassBtn.bezelStyle = NSBezelStyleRounded;
    [root addSubview:self.showPassBtn];

    NSButton *genBtn = [NSButton buttonWithTitle:@"Gen" target:self action:@selector(onGenPass:)];
    genBtn.frame = NSMakeRect(fieldX + passW + 64, y - 2, 50, 28);
    genBtn.bezelStyle = NSBezelStyleRounded;
    [root addSubview:genBtn];

    // Multi-line Notes
    y -= 92;
    [root addSubview:[self makeLabel:@"Notes" frame:NSMakeRect(labelX, y + 60, labelW, 18)]];
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(fieldX, y, fieldW, 82)];
    scroll.hasVerticalScroller = YES;
    scroll.borderType = NSBezelBorder;
    self.notesView = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, fieldW - 4, 80)];
    self.notesView.font = [NSFont systemFontOfSize:12.5];
    self.notesView.richText = NO;
    self.notesView.automaticQuoteSubstitutionEnabled = NO;
    self.notesView.automaticDashSubstitutionEnabled = NO;
    self.notesView.allowsUndo = YES;
    self.notesView.delegate = self;
    self.notesView.textContainerInset = NSMakeSize(4, 4);
    scroll.documentView = self.notesView;
    [root addSubview:scroll];

    // Files row
    y -= 36;
    [root addSubview:[self makeLabel:@"Files" frame:NSMakeRect(labelX, y + 4, labelW, 18)]];
    NSButton *attachBtn = [NSButton buttonWithTitle:@"+ Attach…" target:self action:@selector(onAttachFiles:)];
    attachBtn.frame = NSMakeRect(fieldX, y - 1, 90, 28);
    attachBtn.bezelStyle = NSBezelStyleRounded;
    [root addSubview:attachBtn];

    self.clearFilesBtn = [NSButton buttonWithTitle:@"Clear" target:self action:@selector(onClearFiles:)];
    self.clearFilesBtn.frame = NSMakeRect(W - 76, y - 1, 56, 28);
    self.clearFilesBtn.bezelStyle = NSBezelStyleRounded;
    self.clearFilesBtn.hidden = YES;
    [root addSubview:self.clearFilesBtn];

    self.filesLabel = [NSTextField labelWithString:@"or drag & drop files onto window"];
    self.filesLabel.frame = NSMakeRect(fieldX + 96, y + 4, fieldW - 156, 18);
    self.filesLabel.font = [NSFont systemFontOfSize:11.5];
    self.filesLabel.textColor = NSColor.secondaryLabelColor;
    self.filesLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [root addSubview:self.filesLabel];

    // Extra protected fields row
    y -= 32;
    [root addSubview:[self makeLabel:@"Extra" frame:NSMakeRect(labelX, y + 4, labelW, 18)]];
    NSButton *attrBtn = [NSButton buttonWithTitle:@"+ Field…" target:self action:@selector(onAddAttr:)];
    attrBtn.frame = NSMakeRect(fieldX, y - 1, 90, 28);
    attrBtn.bezelStyle = NSBezelStyleRounded;
    [root addSubview:attrBtn];

    self.clearAttrsBtn = [NSButton buttonWithTitle:@"Clear" target:self action:@selector(onClearAttrs:)];
    self.clearAttrsBtn.frame = NSMakeRect(W - 76, y - 1, 56, 28);
    self.clearAttrsBtn.bezelStyle = NSBezelStyleRounded;
    self.clearAttrsBtn.hidden = YES;
    [root addSubview:self.clearAttrsBtn];

    self.attrsLabel = [NSTextField labelWithString:@"optional hidden custom attributes"];
    self.attrsLabel.frame = NSMakeRect(fieldX + 96, y + 4, fieldW - 156, 18);
    self.attrsLabel.font = [NSFont systemFontOfSize:11.5];
    self.attrsLabel.textColor = NSColor.secondaryLabelColor;
    self.attrsLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [root addSubview:self.attrsLabel];

    // Separator
    y -= 16;
    NSBox *sep = [[NSBox alloc] initWithFrame:NSMakeRect(20, y, W - 40, 1)];
    sep.boxType = NSBoxSeparator;
    [root addSubview:sep];

    // Master password
    y -= 38;
    [root addSubview:[self makeLabel:@"Vault key" frame:NSMakeRect(labelX, y + 3, labelW, 18)]];
    self.masterField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(fieldX, y, fieldW, 24)];
    self.masterField.placeholderString = @"KeePass database master password";
    self.masterField.bezelStyle = NSTextFieldRoundedBezel;
    self.masterField.font = [NSFont systemFontOfSize:13];
    self.masterField.target = self;
    self.masterField.action = @selector(onSave:);
    [root addSubview:self.masterField];

    // Status line + spinner
    y -= 30;
    self.spinner = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(22, y + 2, 16, 16)];
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.controlSize = NSControlSizeSmall;
    self.spinner.displayedWhenStopped = NO;
    [root addSubview:self.spinner];

    self.statusLabel = [NSTextField labelWithString:@"⌘↩ Save  ·  ⌘1/⌘2 Switch vault  ·  Esc Cancel"];
    self.statusLabel.frame = NSMakeRect(42, y + 1, W - 64, 18);
    self.statusLabel.font = [NSFont systemFontOfSize:11.5];
    self.statusLabel.textColor = NSColor.secondaryLabelColor;
    self.statusLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    [root addSubview:self.statusLabel];

    // Action buttons
    y -= 42;
    self.saveBtn = [NSButton buttonWithTitle:@"Save to _inbox" target:self action:@selector(onSave:)];
    self.saveBtn.frame = NSMakeRect(W - 156, y, 136, 32);
    self.saveBtn.bezelStyle = NSBezelStyleRounded;
    self.saveBtn.keyEquivalent = @"\r";
    self.saveBtn.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    if (@available(macOS 11.0, *)) {
        self.saveBtn.hasDestructiveAction = NO;
        self.saveBtn.bezelColor = NSColor.controlAccentColor;
    }
    [root addSubview:self.saveBtn];

    self.cancelBtn = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(onCancel:)];
    self.cancelBtn.frame = NSMakeRect(W - 252, y, 88, 32);
    self.cancelBtn.bezelStyle = NSBezelStyleRounded;
    self.cancelBtn.keyEquivalent = @"\033";
    [root addSubview:self.cancelBtn];

    // Keyboard tab loop
    self.nameField.nextKeyView = self.userField;
    self.userField.nextKeyView = self.urlField;
    self.urlField.nextKeyView = self.passSecure;
    self.passSecure.nextKeyView = self.notesView;
    self.passPlain.nextKeyView = self.notesView;
    self.notesView.nextKeyView = self.masterField;
    self.masterField.nextKeyView = self.nameField;

    [self.window center];
    [self.window makeFirstResponder:self.nameField];
}

- (void)refreshVaultSubtitle {
    if (self.selectedVault >= 0 && self.selectedVault < (NSInteger)self.vaults.count) {
        NSDictionary *v = self.vaults[(NSUInteger)self.selectedVault];
        NSString *file = v[@"file"] ?: @"vault.kdbx";
        self.vaultSubtitle.stringValue = [NSString stringWithFormat:@"%@  →  _inbox", file];
    }
}

- (void)refreshFilesLabel {
    if (self.attachedPaths.count == 0) {
        self.filesLabel.stringValue = @"or drag & drop files onto window";
        self.filesLabel.textColor = NSColor.secondaryLabelColor;
        self.clearFilesBtn.hidden = YES;
    } else {
        NSMutableArray<NSString *> *names = [NSMutableArray array];
        for (NSString *p in self.attachedPaths) {
            [names addObject:p.lastPathComponent];
        }
        self.filesLabel.stringValue = [NSString stringWithFormat:@"%lu: %@",
            (unsigned long)names.count, [names componentsJoinedByString:@", "]];
        self.filesLabel.textColor = NSColor.labelColor;
        self.clearFilesBtn.hidden = NO;
    }
}

- (void)refreshAttrsLabel {
    if (self.extraAttrs.count == 0) {
        self.attrsLabel.stringValue = @"optional hidden custom attributes";
        self.attrsLabel.textColor = NSColor.secondaryLabelColor;
        self.clearAttrsBtn.hidden = YES;
    } else {
        NSArray<NSString *> *keys = [[self.extraAttrs allKeys] sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
        self.attrsLabel.stringValue = [NSString stringWithFormat:@"%lu: %@",
            (unsigned long)keys.count, [keys componentsJoinedByString:@", "]];
        self.attrsLabel.textColor = NSColor.labelColor;
        self.clearAttrsBtn.hidden = NO;
    }
}

- (void)addFilePaths:(NSArray<NSString *> *)paths {
    for (NSString *p in paths) {
        if (![self.attachedPaths containsObject:p]) {
            [self.attachedPaths addObject:p];
        }
    }
    [self refreshFilesLabel];
}

- (NSString *)currentEntryPassword {
    return self.showingPass ? self.passPlain.stringValue : self.passSecure.stringValue;
}

- (void)onTabChanged:(id)sender {
    self.selectedVault = self.tabs.selectedSegment;
    [self refreshVaultSubtitle];
}

- (void)onSelectVaultMenuItem:(NSMenuItem *)sender {
    if (!self.allowTabSwitch || self.saving) return;
    if (sender.tag >= 0 && sender.tag < (NSInteger)self.vaults.count) {
        self.selectedVault = sender.tag;
        self.tabs.selectedSegment = sender.tag;
        [self refreshVaultSubtitle];
    }
}

- (void)onTogglePass:(id)sender {
    if (self.showingPass) {
        self.passSecure.stringValue = self.passPlain.stringValue;
        self.passPlain.hidden = YES;
        self.passSecure.hidden = NO;
        self.showPassBtn.title = @"Show";
        self.showingPass = NO;
        self.urlField.nextKeyView = self.passSecure;
    } else {
        self.passPlain.stringValue = self.passSecure.stringValue;
        self.passSecure.hidden = YES;
        self.passPlain.hidden = NO;
        self.showPassBtn.title = @"Hide";
        self.showingPass = YES;
        self.urlField.nextKeyView = self.passPlain;
    }
}

- (void)onGenPass:(id)sender {
    NSString *pw = kee_generate_password(24);
    self.passSecure.stringValue = pw;
    self.passPlain.stringValue = pw;
    self.statusLabel.stringValue = @"Generated 24-character random password";
    self.statusLabel.textColor = NSColor.systemGreenColor;
}

- (void)onAttachFiles:(id)sender {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = YES;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse resp) {
        if (resp == NSModalResponseOK) {
            NSMutableArray<NSString *> *paths = [NSMutableArray array];
            for (NSURL *url in panel.URLs) {
                if (url.path.length > 0) [paths addObject:url.path];
            }
            [self addFilePaths:paths];
        }
    }];
}

- (void)onClearFiles:(id)sender {
    [self.attachedPaths removeAllObjects];
    [self refreshFilesLabel];
}

- (void)onAddAttr:(id)sender {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"Add Protected Field";
    alert.informativeText = @"Custom attribute stored encrypted in KeePass.";
    [alert addButtonWithTitle:@"Add"];
    [alert addButtonWithTitle:@"Cancel"];

    NSView *acc = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 300, 62)];
    NSTextField *kField = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 34, 300, 24)];
    kField.placeholderString = @"Field name (e.g. API Token, PIN)";
    kField.bezelStyle = NSTextFieldRoundedBezel;
    NSSecureTextField *vField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 4, 300, 24)];
    vField.placeholderString = @"Hidden value";
    vField.bezelStyle = NSTextFieldRoundedBezel;
    [acc addSubview:kField];
    [acc addSubview:vField];
    alert.accessoryView = acc;
    [alert.window setInitialFirstResponder:kField];

    if ([alert runModal] == NSAlertFirstButtonReturn) {
        NSString *name = [kField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSString *val = vField.stringValue ?: @"";
        if (name.length > 0) {
            self.extraAttrs[name] = val;
            [self refreshAttrsLabel];
        }
    }
    vField.stringValue = @"";
}

- (void)onClearAttrs:(id)sender {
    [self.extraAttrs removeAllObjects];
    [self refreshAttrsLabel];
}

// Enter on regular text fields advances cleanly to the next field instead of submitting early!
- (BOOL)control:(NSControl *)control textView:(NSTextView *)textView doCommandBySelector:(SEL)commandSelector {
    if (commandSelector == @selector(insertNewline:)) {
        if (control == self.nameField) {
            [self.window makeFirstResponder:self.userField];
            return YES;
        }
        if (control == self.userField) {
            [self.window makeFirstResponder:self.urlField];
            return YES;
        }
        if (control == self.urlField) {
            [self.window makeFirstResponder:(self.showingPass ? self.passPlain : self.passSecure)];
            return YES;
        }
        if (control == self.passSecure || control == self.passPlain) {
            [self.window makeFirstResponder:self.notesView];
            return YES;
        }
    }
    return NO;
}

// Tab inside Notes jumps to Master password; Shift+Tab jumps back to Password!
- (BOOL)textView:(NSTextView *)textView doCommandBySelector:(SEL)commandSelector {
    if (commandSelector == @selector(insertTab:)) {
        [self.window makeFirstResponder:self.masterField];
        return YES;
    }
    if (commandSelector == @selector(insertBacktab:)) {
        [self.window makeFirstResponder:(self.showingPass ? self.passPlain : self.passSecure)];
        return YES;
    }
    return NO;
}

- (void)clearSecrets {
    self.passSecure.stringValue = @"";
    self.passPlain.stringValue = @"";
    self.masterField.stringValue = @"";
    [self.extraAttrs removeAllObjects];
}

- (void)onSave:(id)sender {
    if (self.saving) return;
    NSString *title = [self.nameField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (title.length == 0) {
        self.statusLabel.stringValue = @"Name is required.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        [self.window makeFirstResponder:self.nameField];
        return;
    }
    NSString *masterPw = self.masterField.stringValue ?: @"";
    if (masterPw.length == 0) {
        self.statusLabel.stringValue = @"Enter the KeePass vault master password to save.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        [self.window makeFirstResponder:self.masterField];
        return;
    }

    NSDictionary *payload = @{
        @"title": title,
        @"username": self.userField.stringValue ?: @"",
        @"url": self.urlField.stringValue ?: @"",
        @"password": [self currentEntryPassword] ?: @"",
        @"notes": self.notesView.string ?: @"",
        @"attachments": [self.attachedPaths copy],
        @"attributes": [self.extraAttrs copy],
        @"master_password": masterPw,
    };
    NSError *jsonErr = nil;
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&jsonErr];
    if (!jsonData) {
        self.statusLabel.stringValue = @"Failed to serialize entry.";
        self.statusLabel.textColor = NSColor.systemRedColor;
        return;
    }
    NSString *jsonStr = [[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding];
    size_t vaultIdx = (size_t)self.selectedVault;

    self.saving = YES;
    self.saveBtn.enabled = NO;
    self.tabs.enabled = NO;
    [self.spinner startAnimation:nil];
    self.statusLabel.stringValue = @"Saving & verifying in KeePass…";
    self.statusLabel.textColor = NSColor.secondaryLabelColor;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *err = self.saveCb(vaultIdx, jsonStr.UTF8String, self.cbCtx);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.saving = NO;
            [self.spinner stopAnimation:nil];
            if (err == NULL) {
                self.resultCode = 0;
                [self clearSecrets];
                [self.window close];
                [NSApp stopModal];
            } else {
                NSString *msg = [NSString stringWithUTF8String:err] ?: @"Save failed";
                if (self.freeCb) {
                    self.freeCb(err);
                }
                self.statusLabel.stringValue = msg;
                self.statusLabel.textColor = NSColor.systemRedColor;
                self.saveBtn.enabled = YES;
                self.tabs.enabled = self.allowTabSwitch;
                [self.window makeFirstResponder:self.masterField];
            }
        });
    });
}

- (void)onCancel:(id)sender {
    if (self.saving) return;
    self.resultCode = 1;
    [self clearSecrets];
    [self.window close];
    [NSApp stopModal];
}

- (void)windowWillClose:(NSNotification *)notification {
    [self clearSecrets];
    [NSApp stopModal];
}

@end

int kee_gui_available(void) {
    @autoreleasepool {
        return kee_has_aqua_session() ? 1 : 0;
    }
}

int kee_gui_add_run(const char *vaults_json_utf8,
                    size_t initial_index,
                    int allow_tab_switch,
                    KeeSaveCallback save_cb,
                    KeeFreeCallback free_cb,
                    void *ctx) {
    @autoreleasepool {
        if (!kee_has_aqua_session() || vaults_json_utf8 == NULL || save_cb == NULL) {
            return -1;
        }
        NSData *data = [NSData dataWithBytes:vaults_json_utf8 length:strlen(vaults_json_utf8)];
        NSError *err = nil;
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
        if (![parsed isKindOfClass:[NSArray class]] || [(NSArray *)parsed count] == 0) {
            return -1;
        }
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app finishLaunching];

        KeeAddController *ctrl = [[KeeAddController alloc] initWithVaults:(NSArray *)parsed
                                                             initialIndex:(NSInteger)initial_index
                                                           allowTabSwitch:(allow_tab_switch != 0)
                                                                   saveCb:save_cb
                                                                   freeCb:free_cb
                                                                      ctx:ctx];
        [app activateIgnoringOtherApps:YES];
        [ctrl.window makeKeyAndOrderFront:nil];
        [app runModalForWindow:ctrl.window];
        return ctrl.resultCode;
    }
}

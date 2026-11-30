/* SPDX-License-Identifier: GPL-3.0-only */
/* The dialogs on macOS: NSAlert with a certificate menu and a secure PIN
 * field. AppKit lives on the main thread, so the server's thread hands
 * each dialog over with dispatch_sync. The agent is an accessory app (no
 * Dock icon). */
#import <Cocoa/Cocoa.h>

#include "ui.h"

#include <string.h>

static NSString *text(const char *s) {
    return s ? [NSString stringWithUTF8String:s] : @"";
}

/* Brings an alert in front of the browser. An accessory app started from a
 * terminal is not made active by activateIgnoringOtherApps on recent
 * macOS, so the alert would open behind the page that asked for it. */
static void bring_to_front(NSAlert *alert) {
    [alert layout];
    alert.window.level = NSModalPanelWindowLevel;
    if (@available(macOS 14.0, *)) {
        [NSApp activate];
    } else {
        [NSApp activateIgnoringOtherApps:YES];
    }
    [alert.window orderFrontRegardless];
}

/* The signal sources live as long as the app: under ARC a local one is
 * released when stop_on returns, and its handler never runs (Ctrl-C and
 * SIGTERM were ignored). */
static dispatch_source_t stop_sources[2];

static void stop_on(size_t slot, int sig) {
    signal(sig, SIG_IGN);
    dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, (uintptr_t)sig, 0,
                                                      dispatch_get_main_queue());
    dispatch_source_set_event_handler(source, ^{
      [NSApp stop:nil];
      /* stop: takes effect after the next event. */
      [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined location:NSZeroPoint
                                     modifierFlags:0 timestamp:0 windowNumber:0 context:nil subtype:0 data1:0 data2:0]
               atStart:YES];
    });
    dispatch_resume(source);
    stop_sources[slot] = source;
}

void ui_main(const sigset_t *stop) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
        stop_on(0, SIGINT);
        stop_on(1, SIGTERM);
        pthread_sigmask(SIG_UNBLOCK, stop, NULL);
        [NSApp run];
    }
}

int ui_confirm(const ui_words *w, const char *title, const char *detail) {
    __block int result = 0;
    dispatch_sync(dispatch_get_main_queue(), ^{
      @autoreleasepool {
          NSAlert *alert = [[NSAlert alloc] init];
          alert.messageText = text(title);
          alert.informativeText = text(detail);
          [alert addButtonWithTitle:text(w->allow)];
          [alert addButtonWithTitle:text(w->deny)];
          bring_to_front(alert);
          result = [alert runModal] == NSAlertFirstButtonReturn;
      }
    });
    return result;
}

int ui_pick_certificate(const ui_words *w, const char *title, const char *detail, const ui_cert *certs,
                        size_t count, size_t preselected, size_t *chosen, char *pin, size_t pin_size) {
    if (count == 0) return 0;
    __block int result = 0;
    dispatch_sync(dispatch_get_main_queue(), ^{
      @autoreleasepool {
          NSView *view = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 440, 60)];
          NSPopUpButton *menu = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(0, 32, 440, 26) pullsDown:NO];
          for (size_t i = 0; i < count; i++) {
              NSString *line = [NSString stringWithFormat:@"%@, %@ (%@ %@, %@)", text(certs[i].holder),
                                                          text(certs[i].document), text(w->expires),
                                                          text(certs[i].not_after), text(certs[i].token)];
              [menu addItemWithTitle:line];
          }
          [menu selectItemAtIndex:(NSInteger)preselected];
          NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 440, 24)];
          field.placeholderString = text(w->pin);
          [view addSubview:menu];
          [view addSubview:field];

          NSAlert *alert = [[NSAlert alloc] init];
          alert.messageText = text(title);
          alert.informativeText = text(detail);
          alert.accessoryView = view;
          [alert addButtonWithTitle:text(w->sign)];
          [alert addButtonWithTitle:text(w->cancel)];
          [alert layout];
          alert.window.initialFirstResponder = field;
          bring_to_front(alert);
          if ([alert runModal] != NSAlertFirstButtonReturn) return;

          const char *typed = field.stringValue.UTF8String;
          size_t len = typed ? strlen(typed) : 0;
          if (len > 0 && len < pin_size) {
              memcpy(pin, typed, len + 1);
              *chosen = (size_t)menu.indexOfSelectedItem;
              result = *chosen < count;
          }
          field.stringValue = @"";
      }
    });
    return result;
}

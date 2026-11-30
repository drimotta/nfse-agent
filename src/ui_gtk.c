/* SPDX-License-Identifier: GPL-3.0-only */
/* The dialogs on Linux, with GTK 4. GTK lives on the main thread: the
 * server's thread hands each dialog over with g_main_context_invoke and
 * waits for the answer. */
#include "ui.h"

#include <glib-unix.h>
#include <gtk/gtk.h>
#include <string.h>

typedef struct {
    int done;
    int result;
} answer;

static void finish(answer *a, int result) {
    a->result = result;
    a->done = 1;
}

static gboolean on_close(GtkWindow *w, gpointer data) {
    (void)w;
    finish(data, 0);
    return TRUE;
}

static void on_yes(GtkButton *b, gpointer data) {
    (void)b;
    finish(data, 1);
}

static void on_no(GtkButton *b, gpointer data) {
    (void)b;
    finish(data, 0);
}

static GtkWidget *window_for(const char *title, answer *a) {
    GtkWidget *w = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(w), title);
    gtk_window_set_modal(GTK_WINDOW(w), TRUE);
    gtk_window_set_resizable(GTK_WINDOW(w), FALSE);
    gtk_window_set_default_size(GTK_WINDOW(w), 460, -1);
    g_signal_connect(w, "close-request", G_CALLBACK(on_close), a);
    return w;
}

static GtkWidget *column(GtkWidget *window, const char *detail) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(box, 18);
    gtk_widget_set_margin_bottom(box, 18);
    gtk_widget_set_margin_start(box, 18);
    gtk_widget_set_margin_end(box, 18);
    GtkWidget *label = gtk_label_new(detail);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 60);
    gtk_box_append(GTK_BOX(box), label);
    gtk_window_set_child(GTK_WINDOW(window), box);
    return box;
}

static void buttons(GtkWidget *box, const char *yes, const char *no, answer *a) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(row, GTK_ALIGN_END);
    GtkWidget *cancel = gtk_button_new_with_label(no);
    GtkWidget *ok = gtk_button_new_with_label(yes);
    gtk_widget_add_css_class(ok, "suggested-action");
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_no), a);
    g_signal_connect(ok, "clicked", G_CALLBACK(on_yes), a);
    gtk_box_append(GTK_BOX(row), cancel);
    gtk_box_append(GTK_BOX(row), ok);
    gtk_box_append(GTK_BOX(box), row);
}

static void wait_for(GtkWidget *w, answer *a) {
    gtk_window_present(GTK_WINDOW(w));
    while (!a->done) g_main_context_iteration(NULL, TRUE);
}

static void close_window(GtkWidget *w) {
    gtk_window_destroy(GTK_WINDOW(w));
    while (g_main_context_pending(NULL)) g_main_context_iteration(NULL, FALSE);
}

/* A dialog asked for from another thread. */
typedef struct {
    int (*run)(void *);
    void *args;
    int result;
    int finished;
    GMutex lock;
    GCond cond;
} call;

static gboolean on_main(gpointer data) {
    call *c = data;
    int result = c->run(c->args);
    g_mutex_lock(&c->lock);
    c->result = result;
    c->finished = 1;
    g_cond_signal(&c->cond);
    g_mutex_unlock(&c->lock);
    return G_SOURCE_REMOVE;
}

static int on_main_thread(int (*run)(void *), void *args) {
    call c = {run, args, 0, 0, {0}, {0}};
    g_mutex_init(&c.lock);
    g_cond_init(&c.cond);
    g_main_context_invoke(NULL, on_main, &c);
    g_mutex_lock(&c.lock);
    while (!c.finished) g_cond_wait(&c.cond, &c.lock);
    g_mutex_unlock(&c.lock);
    g_mutex_clear(&c.lock);
    g_cond_clear(&c.cond);
    return c.result;
}

static gboolean on_signal(gpointer loop) {
    g_main_loop_quit(loop);
    return G_SOURCE_REMOVE;
}

void ui_main(const sigset_t *stop) {
    if (!gtk_init_check()) {
        g_printerr("nfse-agent: no display for the dialogs\n");
        int sig;
        sigwait(stop, &sig);
        return;
    }
    GMainLoop *loop = g_main_loop_new(NULL, FALSE);
    g_unix_signal_add(SIGINT, on_signal, loop);
    g_unix_signal_add(SIGTERM, on_signal, loop);
    pthread_sigmask(SIG_UNBLOCK, stop, NULL);
    g_main_loop_run(loop);
    g_main_loop_unref(loop);
}

typedef struct {
    const ui_words *w;
    const char *title, *detail;
} confirm_args;

static int confirm(void *data) {
    confirm_args *c = data;
    answer a = {0, 0};
    GtkWidget *w = window_for(c->title, &a);
    buttons(column(w, c->detail), c->w->allow, c->w->deny, &a);
    wait_for(w, &a);
    close_window(w);
    return a.result;
}

int ui_confirm(const ui_words *w, const char *title, const char *detail) {
    confirm_args c = {w, title, detail};
    return on_main_thread(confirm, &c);
}

typedef struct {
    const ui_words *w;
    const char *title, *detail;
    const ui_cert *certs;
    size_t count, preselected, *chosen;
    char *pin;
    size_t pin_size;
} pick_args;

static void on_activate(GtkPasswordEntry *e, gpointer data) {
    (void)e;
    finish(data, 1);
}

static int pick(void *data) {
    pick_args *p = data;
    answer a = {0, 0};
    GtkWidget *w = window_for(p->title, &a);
    GtkWidget *box = column(w, p->detail);
    GtkStringList *items = gtk_string_list_new(NULL);
    for (size_t i = 0; i < p->count; i++) {
        char line[512];
        snprintf(line, sizeof line, "%s, %s (%s %s, %s)", p->certs[i].holder ? p->certs[i].holder : "?",
                 p->certs[i].document, p->w->expires, p->certs[i].not_after, p->certs[i].token);
        gtk_string_list_append(items, line);
    }
    GtkWidget *drop = gtk_drop_down_new(G_LIST_MODEL(items), NULL);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(drop), (guint)p->preselected);
    gtk_box_append(GTK_BOX(box), gtk_label_new(p->w->certificate));
    gtk_box_append(GTK_BOX(box), drop);
    GtkWidget *entry = gtk_password_entry_new();
    g_object_set(entry, "placeholder-text", p->w->pin, NULL);
    g_signal_connect(entry, "activate", G_CALLBACK(on_activate), &a);
    gtk_box_append(GTK_BOX(box), entry);
    buttons(box, p->w->sign, p->w->cancel, &a);
    gtk_widget_grab_focus(entry);
    const char *typed;
    for (;;) {
        wait_for(w, &a);
        typed = gtk_editable_get_text(GTK_EDITABLE(entry));
        if (!a.result || (typed && *typed)) break;
        a.done = 0; /* signing with no PIN: ask again */
    }
    int ok = a.result && strlen(typed) < p->pin_size;
    if (ok) {
        memcpy(p->pin, typed, strlen(typed) + 1);
        *p->chosen = gtk_drop_down_get_selected(GTK_DROP_DOWN(drop));
    }
    gtk_editable_set_text(GTK_EDITABLE(entry), "");
    close_window(w);
    return ok && *p->chosen < p->count;
}

int ui_pick_certificate(const ui_words *w, const char *title, const char *detail, const ui_cert *certs,
                        size_t count, size_t preselected, size_t *chosen, char *pin, size_t pin_size) {
    if (count == 0) return 0;
    pick_args p = {w, title, detail, certs, count, preselected, chosen, pin, pin_size};
    return on_main_thread(pick, &p);
}

// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// The console's window on Linux (ADR 0039, ADR 0046). It runs the vgconsole program beside it and shows that program's
// page in the system's WebKitGTK. Nothing is verified or decided here: this is the window, and the dialog that saves a
// file.

#include <string.h>

#include <gtk/gtk.h>
#include <webkit2/webkit2.h>

#define NAME "com.vaultgenome.console"

static struct {
    GtkWindow *window;
    WebKitWebView *web;
    char *home; // --data-dir, which is the program's
    // While our end of its standard input is open the program knows that this window stands; it ends by itself some time
    // after, once nothing that was signed here is on its way. This window never ends it.
    GSubprocess *program;
    gint64 began;
    char *page, *origin;
    gboolean ready, failed; // the page is there; it could not be loaded, or not be kept
    GQueue passes; // that a person opened, and no page has answered for yet
    guint giving, given; // the number of the giving that is not over yet, or 0, and of the last one
} console = {.passes = G_QUEUE_INIT};

static void fail(const char *why) {
    GtkWidget *said = gtk_message_dialog_new(console.window, GTK_DIALOG_MODAL, GTK_MESSAGE_ERROR, GTK_BUTTONS_CLOSE, "Vault Genome could not start");
    gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(said), "%s", why);
    gtk_dialog_run(GTK_DIALOG(said));
    gtk_widget_destroy(said);
    gtk_window_close(console.window);
}

// ---- the program ----

static void said(GObject *from, GAsyncResult *result, gpointer unused) {
    (void)unused;
    g_autoptr(GError) error = NULL;
    g_autofree char *line = g_data_input_stream_read_line_finish_utf8(G_DATA_INPUT_STREAM(from), result, NULL, &error);
    const char *here = "http://127.0.0.1:", *path = line && g_str_has_prefix(line, here) ? strchr(line + strlen(here), '/') : NULL;
    if (!path) return fail(line ? line : error ? error->message : "the program said nothing");
    g_free(console.origin);
    console.origin = g_strndup(line, path + 1 - line);
    console.page = g_steal_pointer(&line);
    console.ready = console.failed = FALSE;
    webkit_web_view_load_uri(console.web, console.page);
}

// Runs the program, and shows its page: the first line it says is where that is, or why there is none. One that runs
// already is asked by the new one, which says where that one's page is, and leaves.
static void start(void) {
    console.began = g_get_monotonic_time();
    g_clear_pointer(&console.page, g_free);
    g_clear_object(&console.program);
    g_autoptr(GError) error = NULL;
    g_autofree char *self = g_file_read_link("/proc/self/exe", NULL), *beside = g_path_get_dirname(self), *program = g_build_filename(beside, "vgconsole", NULL);
    const char *run[] = {program, "--window", console.home ? "--data-dir" : NULL, console.home, NULL};
    console.program = g_subprocess_newv(run, G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE, &error);
    if (!console.program) return fail(error->message);
    g_autoptr(GDataInputStream) out = g_data_input_stream_new(g_subprocess_get_stdout_pipe(console.program));
    g_data_input_stream_read_line_async(out, G_PRIORITY_DEFAULT, NULL, said, NULL);
}

// Whether the page is lost: it is titled Closed when its program is gone, or it could not be loaded, or not be kept.
static gboolean lost(void) {
    const char *title = webkit_web_view_get_title(console.web);
    return console.failed || (title && g_str_has_prefix(title, "Closed"));
}

static void give(void);

// The program of a page that is lost is run again, though no sooner than ten seconds after it was run last.
static gboolean again(gpointer unused) {
    (void)unused;
    gint64 since = (g_get_monotonic_time() - console.began) / 1000;
    if (!console.page) return G_SOURCE_REMOVE; // it is being run
    if (!lost()) give();
    else if (since < 10000) g_timeout_add(10000 - since, again, NULL);
    else start();
    return G_SOURCE_REMOVE;
}

// ---- passes ----

static void answers(GObject *web, GAsyncResult *result, gpointer nth) {
    g_autoptr(JSCValue) answer = webkit_web_view_call_async_javascript_function_finish(WEBKIT_WEB_VIEW(web), result, NULL);
    if (GPOINTER_TO_UINT(nth) != console.giving) return; // another page has the pass by now
    console.giving = 0;
    gboolean goes = answer && jsc_value_to_boolean(answer);
    if (!goes && !(answer && console.ready)) return; // the next page is given it
    g_object_unref(g_queue_pop_head(&console.passes));
    console.ready = !goes;
    give();
}

// Gives the page one pass after another. It opens them as it does a file chosen or dropped there, and says itself what is
// wrong with one. Where it goes to another page with a pass, that page is given the next. Where it goes, or dies, before
// it has answered for one, the page that comes is given that one again: a pass opened twice is open. While the page is
// lost the passes wait.
static void give(void) {
    if (!console.page || !console.ready || lost() || console.giving || g_queue_is_empty(&console.passes)) return;
    console.giving = ++console.given;
    g_autofree char *raw = NULL;
    gsize size = 0;
    g_file_load_contents(g_queue_peek_head(&console.passes), NULL, &raw, &size, NULL, NULL);
    g_autofree char *text = g_utf8_make_valid(raw ? raw : "", size);
    webkit_web_view_call_async_javascript_function(console.web, "return await openPass(new Blob([raw])) === true", -1,
                                                   g_variant_new_parsed("{'raw': <%s>}", text), NULL, NULL, NULL, answers,
                                                   GUINT_TO_POINTER(console.giving));
}

// ---- the page ----

// The page is the program's, and nothing else is shown here. A blob is a file that the page gives a person.
static gboolean decides(WebKitWebView *web, WebKitPolicyDecision *decision, WebKitPolicyDecisionType of) {
    (void)web;
    if (of == WEBKIT_POLICY_DECISION_TYPE_RESPONSE) return FALSE;
    WebKitNavigationAction *action = webkit_navigation_policy_decision_get_navigation_action(WEBKIT_NAVIGATION_POLICY_DECISION(decision));
    const char *to = webkit_uri_request_get_uri(webkit_navigation_action_get_request(action));
    if (g_str_has_prefix(to, "blob:")) webkit_policy_decision_download(decision);
    else if (of == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION && console.origin && g_str_has_prefix(to, console.origin)) webkit_policy_decision_use(decision);
    else webkit_policy_decision_ignore(decision);
    return TRUE;
}

static void loads(WebKitWebView *web, WebKitLoadEvent at) {
    (void)web;
    if (at == WEBKIT_LOAD_COMMITTED) console.giving = 0; // another page is in the place of the one that had the pass
    console.ready = at == WEBKIT_LOAD_FINISHED;
    if (console.ready) give();
}

// Nobody answers where the page is. The engine shows nothing of its own about it. A load that gives way to another, or is
// refused because it was sent elsewhere, has not failed.
static gboolean fails(WebKitWebView *web, WebKitLoadEvent at, const char *uri, GError *why) {
    (void)web, (void)at, (void)uri;
    if (g_error_matches(why, WEBKIT_NETWORK_ERROR, WEBKIT_NETWORK_ERROR_CANCELLED) ||
        g_error_matches(why, WEBKIT_POLICY_ERROR, WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE)) return TRUE;
    console.failed = TRUE;
    again(NULL);
    return TRUE;
}

// The engine's process that held the page died.
static void ended(void) {
    console.failed = TRUE;
    again(NULL);
}

// Such as the pass of somebody they invited.
static gboolean saves(WebKitDownload *file, const char *named) {
    g_autoptr(GtkFileChooserNative) dialog = gtk_file_chooser_native_new("Save", console.window, GTK_FILE_CHOOSER_ACTION_SAVE, NULL, NULL);
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(dialog), TRUE);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(dialog), named);
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        g_autofree char *to = gtk_file_chooser_get_uri(GTK_FILE_CHOOSER(dialog));
        webkit_download_set_allow_overwrite(file, TRUE); // the person was asked whether to replace it
        webkit_download_set_destination(file, to);
    } else webkit_download_cancel(file);
    return TRUE;
}

static void downloads(WebKitWebContext *context, WebKitDownload *file) {
    (void)context;
    g_signal_connect(file, "decide-destination", G_CALLBACK(saves), NULL);
}

// ---- the window ----

// The title bar is of the page's paper, by day and by night, and so is what is under the page. A desktop says which it is
// in its settings; GTK 3 does not read them, and WebKit asks GTK. Which of the two the bar has is told by the theme's own
// paper: the buttons on it are drawn to be seen on that.
static void look(GSettings *desktop) {
    static GtkCssProvider *css;
    g_autofree char *scheme = desktop ? g_settings_get_string(desktop, "color-scheme") : NULL;
    g_object_set(gtk_settings_get_default(), "gtk-application-prefer-dark-theme", g_strcmp0(scheme, "prefer-dark") == 0, NULL);
    g_autoptr(GtkStyleContext) theme = gtk_style_context_new();
    GdkRGBA of = {1, 1, 1, 1};
    gtk_style_context_lookup_color(theme, "theme_base_color", &of);
    const char *paper = of.red + of.green + of.blue < 1.5 ? "#1c1c1e" : "#fbfbfd";
    g_autofree char *style = g_strdup_printf("window, headerbar { background: %s; border: none; box-shadow: none; }", paper);
    if (!css) {
        css = gtk_css_provider_new();
        gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    gtk_css_provider_load_from_data(css, style, -1, NULL);
    gdk_rgba_parse(&of, paper);
    webkit_web_view_set_background_color(console.web, &of);
}

static GSettings *desktop(void) {
    GSettingsSchemaSource *source = g_settings_schema_source_get_default();
    g_autoptr(GSettingsSchema) schema = source ? g_settings_schema_source_lookup(source, "org.gnome.desktop.interface", TRUE) : NULL;
    return schema && g_settings_schema_has_key(schema, "color-scheme") ? g_settings_new("org.gnome.desktop.interface") : NULL;
}

static void activate(GApplication *app) {
    if (console.window) return gtk_window_present(console.window);

    console.window = GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(app)));
    g_signal_connect(console.window, "destroy", G_CALLBACK(gtk_widget_destroyed), &console.window);
    gtk_window_set_title(console.window, "Vault Genome");
    gtk_window_set_icon_name(console.window, NAME);
    gtk_window_set_default_size(console.window, 1180, 780);
    gtk_window_set_geometry_hints(console.window, NULL, &(GdkGeometry){.min_width = 820, .min_height = 620}, GDK_HINT_MIN_SIZE);
    GtkWidget *bar = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(bar), TRUE);
    gtk_header_bar_set_custom_title(GTK_HEADER_BAR(bar), gtk_label_new(NULL));
    gtk_window_set_titlebar(console.window, bar);

    g_autoptr(WebKitWebContext) context = webkit_web_context_new_ephemeral();
    g_signal_connect(context, "download-started", G_CALLBACK(downloads), NULL);
    console.web = WEBKIT_WEB_VIEW(webkit_web_view_new_with_context(context));
    g_signal_connect(console.web, "decide-policy", G_CALLBACK(decides), NULL);
    g_signal_connect(console.web, "load-changed", G_CALLBACK(loads), NULL);
    g_signal_connect(console.web, "load-failed", G_CALLBACK(fails), NULL);
    g_signal_connect(console.web, "notify::title", G_CALLBACK(again), NULL);
    g_signal_connect(console.web, "web-process-terminated", G_CALLBACK(ended), NULL);
    gtk_container_add(GTK_CONTAINER(console.window), GTK_WIDGET(console.web));

    GSettings *settings = desktop();
    look(settings);
    if (settings) g_signal_connect(settings, "changed::color-scheme", G_CALLBACK(look), NULL);
    g_signal_connect_swapped(gtk_settings_get_default(), "notify::gtk-theme-name", G_CALLBACK(look), settings);
    gtk_widget_show_all(GTK_WIDGET(console.window));
    start();
}

static void opened(GApplication *app, GFile **files, int n) {
    for (int i = 0; i < n; i++) g_queue_push_tail(&console.passes, g_object_ref(files[i]));
    activate(app);
    give();
}

// ---- one window for a person ----

// Opened again, the application gives what it was opened with to the window that stands, and that one is shown. It may be
// leaving at that moment: its name on the session's bus is its own until it has left, and what comes to it then is lost.
// So the one that was opened asks until the name is answered for, or is its own; and one that gave something away is done
// once that was taken, or else begins anew. *gives is whether another window has the name.
static int registers(GApplication *app, GVariantDict *options, gboolean *gives) {
    (void)options;
    for (int i = 1;; i++) {
        g_autoptr(GError) error = NULL;
        if (g_application_register(app, NULL, &error)) {
            *gives = g_application_get_is_remote(app);
            return -1; // and on with it
        }
        if (error->domain != G_DBUS_ERROR || i == 100) { // it is not leaving: it hangs, or there is no bus any more
            g_printerr("vault-genome: %s\n", error->message);
            return 1;
        }
        g_usleep(G_USEC_PER_SEC / 20);
    }
}

// The window that stands answers each in its turn: this one, once it has taken what came before.
static gboolean taken(GDBusConnection *bus) {
    g_autoptr(GVariant) answer = g_dbus_connection_call_sync(bus, NAME, "/com/vaultgenome/console", "org.gtk.Actions", "DescribeAll", NULL, NULL,
                                                             G_DBUS_CALL_FLAGS_NONE, -1, NULL, NULL);
    return answer != NULL;
}

int main(int argc, char **argv) {
    const GOptionEntry options[] = {{"data-dir", 0, 0, G_OPTION_ARG_FILENAME, &console.home, "Where this person's key and servers are kept", "DIR"}, {0}};
    g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL); // the one that the application asks on too
    for (;;) {
        gboolean gives = FALSE;
        g_autoptr(GtkApplication) app = gtk_application_new(NAME, G_APPLICATION_HANDLES_OPEN);
        g_application_add_main_option_entries(G_APPLICATION(app), options);
        g_signal_connect(app, "handle-local-options", G_CALLBACK(registers), &gives);
        g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
        g_signal_connect(app, "open", G_CALLBACK(opened), NULL);
        int status = g_application_run(G_APPLICATION(app), argc, argv);
        if (!gives || taken(bus)) return status;
    }
}

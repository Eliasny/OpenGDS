/* OpenGDS frontends, shared base - the main window (ogui_shell.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_shell.h"

#include "ogui_alarm.h"
#include "ogui_style.h"

#include "common/banned.h"

#define SHELL_KEY "ogui-shell"
#define COPY_ACCEL "<Control>c"

struct _OguiShell {
    GtkWindow *win;
    char *product;
    GMenu *menu;
    GSimpleAction *find; /* win.find, unless the program has put its own in its place */
    GtkWidget *menubar;
    GtkWidget *toolbar, *tools, *search;
    GtkWidget *outer, *inner, *center; /* paned: nav | (center | props); center: tabs / bottom */
    GtkWidget *nav, *props, *bottom;   /* region panels or NULL */
    GtkNotebook *tabs;
    GtkWidget *before;   /* weak: the page shown before the last change of tab */
    GtkWidget *switched; /* the page that change showed; only compared */
    gint64 switchedAt;
    GtkWidget *statusLeft, *statusRight;
    int navW, propsW, bottomH; /* first sizes, set once the window has its size */
    gboolean sized;
    guint tick;
    gulong firstShow; /* the window's "realize", until it has come */
};

static void shell_free(gpointer p) {
    OguiShell *s = p;
    g_clear_weak_pointer(&s->before);
    g_clear_object(&s->menu);
    g_clear_object(&s->find);
    g_free(s->product);
    g_free(s);
}

/* ---- panels ---- */

static void on_panel_close(GtkButton *b, gpointer panel) {
    (void)b;
    gtk_widget_set_visible(GTK_WIDGET(panel), FALSE);
}

GtkWidget *ogui_panel_new(const char *title, GtkWidget *child) {
    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(panel, "ogui-panel");
    GtkWidget *head = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(head, "ogui-panel-header");
    GtkWidget *label = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(label, TRUE);
    gtk_box_append(GTK_BOX(head), label);
    GtkWidget *extra = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(head), extra);
    GtkWidget *close = gtk_button_new();
    gtk_button_set_child(GTK_BUTTON(close), ogui_icon("x", FALSE));
    gtk_widget_add_css_class(close, "ogui-panel-close");
    gtk_widget_set_tooltip_text(close, "Hide this panel (View menu shows it again)");
    gtk_accessible_update_property(GTK_ACCESSIBLE(close), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Hide panel", -1);
    g_signal_connect(close, "clicked", G_CALLBACK(on_panel_close), panel);
    gtk_box_append(GTK_BOX(head), close);
    gtk_box_append(GTK_BOX(panel), head);
    if(child) {
        gtk_widget_set_vexpand(child, TRUE);
        gtk_box_append(GTK_BOX(panel), child);
    }
    g_object_set_data(G_OBJECT(panel), "ogui-title", label);
    g_object_set_data(G_OBJECT(panel), "ogui-extra", extra);
    return panel;
}

void ogui_panel_set_title(GtkWidget *panel, const char *title) {
    GtkLabel *l = g_object_get_data(G_OBJECT(panel), "ogui-title");
    if(l)
        gtk_label_set_text(l, title);
}

void ogui_panel_add_header_widget(GtkWidget *panel, GtkWidget *w) {
    GtkWidget *extra = g_object_get_data(G_OBJECT(panel), "ogui-extra");
    if(extra)
        gtk_box_append(GTK_BOX(extra), w);
}

GtkWidget *ogui_subheader_new(const char *title) {
    GtkWidget *l = gtk_label_new(title);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_widget_add_css_class(l, "ogui-subheader");
    return l;
}

GtkWidget *ogui_banner_new(int priority, const char *markup) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 9);
    gtk_widget_add_css_class(b, "ogui-banner");
    gtk_box_append(GTK_BOX(b), priority > 0 ? ogui_alarm_marker_new(priority) : ogui_icon("info", FALSE));
    GtkWidget *l = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(l), markup);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    /* a banner can show a name from the other side: one long word must not
     * set the width of the window */
    gtk_label_set_wrap_mode(GTK_LABEL(l), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    gtk_widget_set_hexpand(l, TRUE);
    gtk_box_append(GTK_BOX(b), l);
    return b;
}

GtkWidget *ogui_button_new(const char *icon, const char *label, gboolean primary) {
    GtkWidget *btn = gtk_button_new();
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    if(icon)
        gtk_box_append(GTK_BOX(box), ogui_icon(icon, primary));
    GtkWidget *l = gtk_label_new_with_mnemonic(label);
    gtk_box_append(GTK_BOX(box), l);
    gtk_button_set_child(GTK_BUTTON(btn), box);
    gtk_label_set_mnemonic_widget(GTK_LABEL(l), btn);
    gtk_widget_add_css_class(btn, "ogui-button");
    if(primary)
        gtk_widget_add_css_class(btn, "ogui-primary");
    return btn;
}

GtkWidget *ogui_banner_add_button(GtkWidget *banner, const char *icon, const char *label,
                                  const char *action) {
    GtkWidget *btn = ogui_button_new(icon, label, FALSE);
    if(action)
        gtk_actionable_set_action_name(GTK_ACTIONABLE(btn), action);
    gtk_widget_set_valign(btn, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(banner), btn);
    return btn;
}

GtkWidget *ogui_button_bar_new(void) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_add_css_class(b, "ogui-button-bar");
    gtk_widget_set_halign(b, GTK_ALIGN_FILL);
    return b;
}

/* ---- window ---- */

static const char *region_names[] = {"navigation", "properties", "bottom"};

static GtkWidget **region_slot(OguiShell *s, const char *region) {
    if(g_strcmp0(region, "navigation") == 0)
        return &s->nav;
    if(g_strcmp0(region, "properties") == 0)
        return &s->props;
    if(g_strcmp0(region, "bottom") == 0)
        return &s->bottom;
    return NULL;
}

static void sync_action(OguiShell *s, const char *region) {
    GtkWidget **slot = region_slot(s, region);
    char *name = g_strdup_printf("show-%s", region);
    GAction *a = g_action_map_lookup_action(G_ACTION_MAP(s->win), name);
    g_free(name);
    if(a && slot)
        g_simple_action_set_state(G_SIMPLE_ACTION(a),
                                  g_variant_new_boolean(*slot && gtk_widget_get_visible(*slot)));
}

static void on_region_visible(GObject *o, GParamSpec *p, gpointer data) {
    (void)p;
    OguiShell *s = data;
    for(size_t i = 0; i < G_N_ELEMENTS(region_names); i++) {
        GtkWidget **slot = region_slot(s, region_names[i]);
        if(slot && *slot == GTK_WIDGET(o))
            sync_action(s, region_names[i]);
    }
}

static void on_show_region(GSimpleAction *a, GVariant *v, gpointer data) {
    OguiShell *s = data;
    const char *name = g_action_get_name(G_ACTION(a)) + 5; /* "show-" */
    ogui_shell_show_region(s, name, g_variant_get_boolean(v));
}

void ogui_shell_show_region(OguiShell *s, const char *region, gboolean show) {
    GtkWidget **slot = region_slot(s, region);
    if(slot && *slot)
        gtk_widget_set_visible(*slot, show);
    sync_action(s, region);
}

static void set_region(OguiShell *s, const char *region, GtkWidget *panel) {
    GtkWidget **slot = region_slot(s, region);
    if(!slot)
        return;
    if(*slot)
        g_signal_handlers_disconnect_matched(*slot, G_SIGNAL_MATCH_DATA, 0, 0, NULL, NULL, s);
    *slot = panel;
    if(g_strcmp0(region, "navigation") == 0)
        gtk_paned_set_start_child(GTK_PANED(s->outer), panel);
    else if(g_strcmp0(region, "properties") == 0)
        gtk_paned_set_end_child(GTK_PANED(s->inner), panel);
    else
        gtk_paned_set_end_child(GTK_PANED(s->center), panel);
    if(panel)
        g_signal_connect(panel, "notify::visible", G_CALLBACK(on_region_visible), s);
    sync_action(s, region);
}

void ogui_shell_set_navigation(OguiShell *s, GtkWidget *panel) {
    if(panel)
        gtk_widget_set_size_request(panel, 200, -1);
    set_region(s, "navigation", panel);
}

void ogui_shell_set_properties(OguiShell *s, GtkWidget *panel) {
    if(panel)
        gtk_widget_set_size_request(panel, 240, -1);
    set_region(s, "properties", panel);
}

void ogui_shell_set_bottom(OguiShell *s, GtkWidget *panel) {
    if(panel)
        gtk_widget_set_size_request(panel, -1, 96);
    set_region(s, "bottom", panel);
}

static GtkWidget *paned(GtkOrientation o) {
    GtkWidget *p = gtk_paned_new(o);
    gtk_paned_set_wide_handle(GTK_PANED(p), FALSE);
    gtk_paned_set_shrink_start_child(GTK_PANED(p), FALSE);
    gtk_paned_set_shrink_end_child(GTK_PANED(p), FALSE);
    gtk_widget_add_css_class(p, "ogui-split");
    return p;
}

static GMenu *submenu(GMenu *bar, const char *label) {
    GMenu *m = g_menu_new();
    g_menu_append_submenu(bar, label, G_MENU_MODEL(m));
    g_object_unref(m);
    return m;
}

static void section(GMenu *m, const char *const *items) {
    GMenu *sec = g_menu_new();
    for(size_t i = 0; items[i]; i += 2) {
        GMenuItem *it = g_menu_item_new(items[i], items[i + 1]);
        /* the other keys are application accelerators, which a menu shows
         * by itself; Copy's is the window's (add_shortcuts) */
        if(g_strcmp0(items[i + 1], "win.copy") == 0)
            g_menu_item_set_attribute(it, "accel", "s", COPY_ACCEL);
        g_menu_append_item(sec, it);
        g_object_unref(it);
    }
    g_menu_append_section(m, NULL, G_MENU_MODEL(sec));
    g_object_unref(sec);
}

static void build_menu(OguiShell *s) {
    s->menu = g_menu_new();
    GMenu *file = submenu(s->menu, "_File");
    static const char *const f1[] = {"_Connect…", "app.connect", "_Disconnect", "app.disconnect", NULL};
    static const char *const f2[] = {"_Quit", "app.quit", NULL};
    section(file, f1);
    section(file, f2);
    GMenu *edit = submenu(s->menu, "_Edit");
    static const char *const e1[] = {"_Copy", "win.copy", "_Find", "win.find", NULL};
    section(edit, e1);
    GMenu *view = submenu(s->menu, "_View");
    static const char *const v1[] = {"_Navigation", "win.show-navigation", "_Properties",
                                     "win.show-properties", "_Events and alarms", "win.show-bottom",
                                     NULL};
    static const char *const v2[] = {"_Refresh", "win.refresh", NULL};
    section(view, v1);
    section(view, v2);
    GMenu *window = submenu(s->menu, "_Window");
    static const char *const w1[] = {"_New window", "app.new-window", NULL};
    section(window, w1);
    GMenu *help = submenu(s->menu, "_Help");
    static const char *const h1[] = {"_About", "app.about", NULL};
    section(help, h1);
}

/* The place of the bar's menu with this label, or -1. From the end: the
 * frame's own menus come after the product's. */
static int menu_at(const OguiShell *s, const char *label) {
    GMenuModel *bar = G_MENU_MODEL(s->menu);
    int at = -1;
    for(int i = g_menu_model_get_n_items(bar) - 1; at < 0 && i >= 0; i--) {
        char *l = NULL;
        if(g_menu_model_get_item_attribute(bar, i, G_MENU_ATTRIBUTE_LABEL, "s", &l) &&
           g_strcmp0(l, label) == 0)
            at = i;
        g_free(l);
    }
    return at;
}

/* Only a program that can open a second window has the Window menu. It may add
 * its actions after the frame is made, so this is decided when the window is
 * first shown. */
static void on_first_realize(GtkWidget *w, gpointer data) {
    OguiShell *s = data;
    g_clear_signal_handler(&s->firstShow, w);
    GtkApplication *app = gtk_window_get_application(GTK_WINDOW(w));
    if(app && g_action_map_lookup_action(G_ACTION_MAP(app), "new-window"))
        return;
    int at = menu_at(s, "_Window");
    if(at >= 0)
        g_menu_remove(s->menu, at);
}

GMenu *ogui_shell_menu(OguiShell *s) {
    return s->menu;
}

void ogui_shell_insert_menu(OguiShell *s, const char *label, GMenuModel *menu) {
    /* after File, Edit, View and the product menus already inserted, before
     * Window, or before Help where there is no Window */
    int at = menu_at(s, "_Window");
    if(at < 0)
        at = menu_at(s, "_Help");
    g_menu_insert_submenu(s->menu, at, label, menu);
}

static void tool_face(GtkWidget *btn, const char *icon, const char *label) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    if(icon)
        gtk_box_append(GTK_BOX(box), ogui_icon(icon, FALSE));
    gtk_box_append(GTK_BOX(box), gtk_label_new(label));
    gtk_button_set_child(GTK_BUTTON(btn), box);
}

GtkWidget *ogui_shell_add_tool(OguiShell *s, const char *icon, const char *label,
                               const char *action, const char *tooltip) {
    GtkWidget *btn = gtk_button_new();
    tool_face(btn, icon, label);
    gtk_widget_add_css_class(btn, "ogui-tool");
    gtk_widget_set_focus_on_click(btn, FALSE);
    if(action)
        gtk_actionable_set_action_name(GTK_ACTIONABLE(btn), action);
    if(tooltip)
        gtk_widget_set_tooltip_text(btn, tooltip);
    gtk_box_append(GTK_BOX(s->tools), btn);
    return btn;
}

void ogui_shell_set_tool(GtkWidget *tool, const char *icon, const char *label, const char *action,
                         const char *tooltip) {
    tool_face(tool, icon, label);
    gtk_actionable_set_action_name(GTK_ACTIONABLE(tool), action);
    if(!action) /* a button greys out with its action: one without is free again */
        gtk_widget_set_sensitive(tool, TRUE);
    gtk_widget_set_tooltip_text(tool, tooltip);
}

void ogui_shell_add_tool_separator(OguiShell *s) {
    GtkWidget *sep = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep, "ogui-tool-separator");
    gtk_box_append(GTK_BOX(s->tools), sep);
}

void ogui_shell_clear_tools(OguiShell *s) {
    GtkWidget *c;
    while((c = gtk_widget_get_first_child(s->tools)))
        gtk_box_remove(GTK_BOX(s->tools), c);
}

GtkSearchEntry *ogui_shell_search(OguiShell *s, const char *placeholder) {
    gtk_widget_set_visible(s->search, TRUE);
    if(placeholder)
        gtk_search_entry_set_placeholder_text(GTK_SEARCH_ENTRY(s->search), placeholder);
    return GTK_SEARCH_ENTRY(s->search);
}

GtkNotebook *ogui_shell_tabs(OguiShell *s) {
    return s->tabs;
}

/* A press this near a change of tab is the press that made it. */
#define PRESS_SWITCH_USEC (G_USEC_PER_SEC / 10)

static void on_switch_tab(GtkNotebook *nb, GtkWidget *page, guint n, gpointer data) {
    (void)n;
    OguiShell *s = data;
    int i = gtk_notebook_get_current_page(nb); /* still the one before */
    g_set_weak_pointer(&s->before, i < 0 ? NULL : gtk_notebook_get_nth_page(nb, i));
    s->switched = page;
    s->switchedAt = g_get_monotonic_time();
}

static void on_close_press(GtkGestureClick *g, int n, double x, double y, gpointer pressed) {
    (void)g, (void)n, (void)x, (void)y;
    *(gint64 *)pressed = g_get_monotonic_time();
}

/* The press on a background tab's x shows that tab first: closing it must
 * not leave the user on its neighbour. */
static void on_tab_close(GtkButton *b, gpointer page) {
    GtkWidget *nb = gtk_widget_get_ancestor(GTK_WIDGET(page), GTK_TYPE_NOTEBOOK);
    if(!nb)
        return;
    const OguiShell *s = g_object_get_data(G_OBJECT(b), "ogui-shell");
    gint64 *pressed = g_object_get_data(G_OBJECT(b), "ogui-pressed");
    GtkWidget *back = NULL;
    if(*pressed && s->switched == page && ABS(s->switchedAt - *pressed) < PRESS_SWITCH_USEC)
        back = s->before;
    *pressed = 0; /* the next click may come from the keyboard */
    gtk_notebook_remove_page(GTK_NOTEBOOK(nb), gtk_notebook_page_num(GTK_NOTEBOOK(nb), page));
    int i = back ? gtk_notebook_page_num(GTK_NOTEBOOK(nb), back) : -1;
    if(i >= 0)
        gtk_notebook_set_current_page(GTK_NOTEBOOK(nb), i);
}

int ogui_shell_add_tab(OguiShell *s, const char *icon, const char *title, GtkWidget *page,
                       gboolean closable) {
    GtkWidget *tab = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 7);
    if(icon)
        gtk_box_append(GTK_BOX(tab), ogui_icon(icon, FALSE));
    GtkWidget *l = gtk_label_new(title);
    gtk_box_append(GTK_BOX(tab), l);
    if(closable) {
        GtkWidget *x = gtk_button_new();
        gtk_button_set_child(GTK_BUTTON(x), ogui_icon("x", FALSE));
        gtk_widget_add_css_class(x, "ogui-tab-close");
        gtk_accessible_update_property(GTK_ACCESSIBLE(x), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                       "Close tab", -1);
        g_object_set_data(G_OBJECT(x), "ogui-shell", s);
        gint64 *pressed = g_new0(gint64, 1);
        g_object_set_data_full(G_OBJECT(x), "ogui-pressed", pressed, g_free);
        GtkGesture *press = gtk_gesture_click_new();
        gtk_event_controller_set_propagation_phase(GTK_EVENT_CONTROLLER(press), GTK_PHASE_CAPTURE);
        g_signal_connect(press, "pressed", G_CALLBACK(on_close_press), pressed);
        gtk_widget_add_controller(x, GTK_EVENT_CONTROLLER(press));
        g_signal_connect(x, "clicked", G_CALLBACK(on_tab_close), page);
        gtk_box_append(GTK_BOX(tab), x);
    }
    g_object_set_data(G_OBJECT(page), "ogui-tab-label", l);
    int i = gtk_notebook_append_page(s->tabs, page, tab);
    gtk_notebook_set_tab_reorderable(s->tabs, page, TRUE);
    return i;
}

void ogui_shell_set_tab_title(OguiShell *s, GtkWidget *page, const char *title) {
    (void)s;
    GtkLabel *l = g_object_get_data(G_OBJECT(page), "ogui-tab-label");
    if(l)
        gtk_label_set_text(l, title);
}

static GtkWidget *status_segment(OguiShell *s, gboolean right) {
    GtkWidget *seg = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_add_css_class(seg, "ogui-status-segment");
    gtk_box_append(GTK_BOX(right ? s->statusRight : s->statusLeft), seg);
    return seg;
}

GtkLabel *ogui_shell_add_status(OguiShell *s, const char *icon, gboolean right) {
    GtkWidget *seg = status_segment(s, right);
    if(icon)
        gtk_box_append(GTK_BOX(seg), ogui_icon(icon, FALSE));
    GtkWidget *l = gtk_label_new("");
    gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
    gtk_box_append(GTK_BOX(seg), l);
    return GTK_LABEL(l);
}

void ogui_shell_add_status_widget(OguiShell *s, GtkWidget *w, gboolean right) {
    gtk_box_append(GTK_BOX(status_segment(s, right)), w);
}

void ogui_shell_hide_all(void) {
    GListModel *tops = gtk_window_get_toplevels();
    for(guint i = 0; i < g_list_model_get_n_items(tops); i++) {
        GtkWidget *w = g_list_model_get_item(tops, i);
        gtk_widget_set_visible(w, FALSE);
        g_object_unref(w);
    }
    GdkDisplay *d = gdk_display_get_default();
    if(d)
        gdk_display_sync(d);
}

void ogui_shell_set_context(OguiShell *s, const char *context) {
    if(context && *context) {
        char *t = g_strdup_printf("%s - %s", context, s->product);
        gtk_window_set_title(s->win, t);
        g_free(t);
    } else {
        gtk_window_set_title(s->win, s->product);
    }
}

static gboolean on_tick(GtkWidget *w, GdkFrameClock *clock, gpointer data);

void ogui_shell_set_region_size(OguiShell *s, const char *region, int px) {
    if(g_strcmp0(region, "navigation") == 0)
        s->navW = px;
    else if(g_strcmp0(region, "properties") == 0)
        s->propsW = px;
    else if(g_strcmp0(region, "bottom") == 0)
        s->bottomH = px;
    s->sized = FALSE;
    if(!s->tick)
        s->tick = gtk_widget_add_tick_callback(GTK_WIDGET(s->win), on_tick, s, NULL);
}

/* Paned positions count from the start: the right and bottom panels get
 * their size once the window knows its own. */
static gboolean on_tick(GtkWidget *w, GdkFrameClock *clock, gpointer data) {
    (void)w, (void)clock;
    OguiShell *s = data;
    int outerW = gtk_widget_get_width(s->outer);
    int innerW = gtk_widget_get_width(s->inner), centerH = gtk_widget_get_height(s->center);
    if(outerW <= 0)
        return G_SOURCE_CONTINUE;
    gtk_paned_set_position(GTK_PANED(s->outer), s->navW);
    if(innerW > 0 && innerW > s->propsW)
        gtk_paned_set_position(GTK_PANED(s->inner), innerW - s->propsW);
    else
        return G_SOURCE_CONTINUE; /* the inner paned gets its width next frame */
    if(centerH > s->bottomH)
        gtk_paned_set_position(GTK_PANED(s->center), centerH - s->bottomH);
    s->sized = TRUE;
    s->tick = 0;
    return G_SOURCE_REMOVE;
}

GtkWindow *ogui_shell_window(OguiShell *s) {
    return s->win;
}

OguiShell *ogui_shell_from_window(GtkWindow *w) {
    return w ? g_object_get_data(G_OBJECT(w), SHELL_KEY) : NULL;
}

/* ---- keyboard shortcuts (docs/ui-base.md, "Keyboard shortcuts") ---- */

static void on_find(GSimpleAction *a, GVariant *v, gpointer data) {
    (void)a, (void)v;
    OguiShell *s = data;
    /* the cursor only: what is typed there already stays as it is */
    gtk_widget_grab_focus(s->search);
}

static void on_search_visible(GObject *o, GParamSpec *p, gpointer data) {
    (void)p;
    OguiShell *s = data;
    g_simple_action_set_enabled(s->find, gtk_widget_get_visible(GTK_WIDGET(o)));
}

static void add_shortcuts(OguiShell *s, GtkApplication *app) {
    /* Application accelerators: GTK handles them before the widget with
     * the focus sees the key, so only keys that no text field uses. A key
     * the program has given the action itself is kept. */
    static const char *const keys[][2] = {
        {"app.quit", "<Control>q"}, {"win.find", "<Control>f"}, {"win.refresh", "F5"}};
    for(size_t i = 0; i < G_N_ELEMENTS(keys); i++) {
        char **own = gtk_application_get_accels_for_action(app, keys[i][0]);
        if(own && !own[0]) {
            const char *const accels[] = {keys[i][1], NULL};
            gtk_application_set_accels_for_action(app, keys[i][0], accels);
        }
        g_strfreev(own);
    }

    /* Find: the shell's own action, on while its search field is shown */
    s->find = g_simple_action_new("find", NULL);
    g_simple_action_set_enabled(s->find, gtk_widget_get_visible(s->search));
    g_signal_connect(s->find, "activate", G_CALLBACK(on_find), s);
    g_action_map_add_action(G_ACTION_MAP(s->win), G_ACTION(s->find));
    g_signal_connect(s->search, "notify::visible", G_CALLBACK(on_search_visible), s);

    /* Copy: on the window, after the widgets. An entry, a text view or a
     * selectable label with the focus takes Ctrl+C for its own selection,
     * and the key gets here only from a widget that has no use for it. */
    GtkShortcutTrigger *copy = gtk_shortcut_trigger_parse_string(COPY_ACCEL);
    if(copy) {
        GtkEventController *c = gtk_shortcut_controller_new();
        gtk_shortcut_controller_add_shortcut(
            GTK_SHORTCUT_CONTROLLER(c), gtk_shortcut_new(copy, gtk_named_action_new("win.copy")));
        gtk_widget_add_controller(GTK_WIDGET(s->win), c);
    }
}

OguiShell *ogui_shell_new(GtkApplication *app, const char *product) {
    ogui_style_init();
    OguiShell *s = g_new0(OguiShell, 1);
    s->product = g_strdup(product);
    s->win = GTK_WINDOW(gtk_application_window_new(app));
    g_object_set_data_full(G_OBJECT(s->win), SHELL_KEY, s, shell_free);
    gtk_widget_add_css_class(GTK_WIDGET(s->win), "ogui");
    gtk_window_set_default_size(s->win, 1440, 900);
    ogui_shell_set_context(s, NULL);

    for(size_t i = 0; i < G_N_ELEMENTS(region_names); i++) {
        char *name = g_strdup_printf("show-%s", region_names[i]);
        GSimpleAction *a = g_simple_action_new_stateful(name, NULL, g_variant_new_boolean(FALSE));
        g_signal_connect(a, "change-state", G_CALLBACK(on_show_region), s);
        g_action_map_add_action(G_ACTION_MAP(s->win), G_ACTION(a));
        g_object_unref(a);
        g_free(name);
    }

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    build_menu(s);
    s->firstShow = g_signal_connect(s->win, "realize", G_CALLBACK(on_first_realize), s);
    s->menubar = gtk_popover_menu_bar_new_from_model(G_MENU_MODEL(s->menu));
    gtk_widget_add_css_class(s->menubar, "ogui-menubar");
    gtk_box_append(GTK_BOX(root), s->menubar);

    s->toolbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 2);
    gtk_widget_add_css_class(s->toolbar, "ogui-toolbar");
    s->tools = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 2);
    gtk_widget_set_hexpand(s->tools, TRUE);
    gtk_box_append(GTK_BOX(s->toolbar), s->tools);
    s->search = gtk_search_entry_new();
    gtk_widget_add_css_class(s->search, "ogui-search");
    gtk_widget_set_size_request(s->search, 220, -1);
    gtk_widget_set_valign(s->search, GTK_ALIGN_CENTER);
    gtk_widget_set_visible(s->search, FALSE);
    gtk_box_append(GTK_BOX(s->toolbar), s->search);
    gtk_box_append(GTK_BOX(root), s->toolbar);
    add_shortcuts(s, app);

    s->outer = paned(GTK_ORIENTATION_HORIZONTAL);
    s->inner = paned(GTK_ORIENTATION_HORIZONTAL);
    s->center = paned(GTK_ORIENTATION_VERTICAL);
    gtk_paned_set_resize_start_child(GTK_PANED(s->outer), FALSE);
    gtk_paned_set_resize_end_child(GTK_PANED(s->inner), FALSE);
    gtk_paned_set_resize_end_child(GTK_PANED(s->center), FALSE);
    gtk_paned_set_end_child(GTK_PANED(s->outer), s->inner);
    gtk_paned_set_start_child(GTK_PANED(s->inner), s->center);
    s->tabs = GTK_NOTEBOOK(gtk_notebook_new());
    gtk_notebook_set_scrollable(s->tabs, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(s->tabs), "ogui-tabs");
    g_signal_connect(s->tabs, "switch-page", G_CALLBACK(on_switch_tab), s);
    gtk_paned_set_start_child(GTK_PANED(s->center), GTK_WIDGET(s->tabs));
    gtk_widget_set_vexpand(s->outer, TRUE);
    gtk_widget_add_css_class(s->outer, "ogui-body");
    gtk_box_append(GTK_BOX(root), s->outer);

    GtkWidget *status = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_add_css_class(status, "ogui-statusbar");
    s->statusLeft = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    s->statusRight = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_hexpand(s->statusLeft, TRUE);
    gtk_box_append(GTK_BOX(status), s->statusLeft);
    gtk_box_append(GTK_BOX(status), s->statusRight);
    gtk_box_append(GTK_BOX(root), status);

    gtk_window_set_child(s->win, root);
    s->navW = 236;
    s->propsW = 304;
    s->bottomH = 152;
    s->tick = gtk_widget_add_tick_callback(GTK_WIDGET(s->win), on_tick, s, NULL);
    return s;
}

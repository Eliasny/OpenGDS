/* OpenGDS frontends, shared base - the look (ogui_style.h).
 * SPDX-License-Identifier: MPL-2.0 */
#include "ogui_style.h"

#include "ogui_resources.h"

#include "common/banned.h"

#define RES_CSS "/org/opengds/ui/ogui.css"
#define RES_ICONS "/org/opengds/ui/icons"
/* icons/ogui-NAME.svg and ogui-NAME-light.svg: unthemed icons of the
 * resource path, found by their file name */

void ogui_style_init(void) {
    static gboolean done;
    GdkDisplay *d = gdk_display_get_default();
    if(done || !d)
        return;
    done = TRUE;
    ogui_register_resource();
    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_resource(css, RES_CSS);
    /* above the theme, below a user's own ~/.config/gtk-4.0/gtk.css */
    gtk_style_context_add_provider_for_display(d, GTK_STYLE_PROVIDER(css),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);
    gtk_icon_theme_add_resource_path(gtk_icon_theme_get_for_display(d), RES_ICONS);
    /* a dark system theme must not turn the grey plant screens dark */
    g_object_set(gtk_settings_get_for_display(d), "gtk-application-prefer-dark-theme", FALSE,
                 NULL);
}

GtkWidget *ogui_icon(const char *name, gboolean light) {
    char *n = g_strdup_printf("ogui-%s%s", name, light ? "-light" : "");
    GtkWidget *img = gtk_image_new_from_icon_name(n);
    g_free(n);
    gtk_image_set_pixel_size(GTK_IMAGE(img), 16);
    gtk_widget_add_css_class(img, "ogui-icon");
    return img;
}

void ogui_add_class(GtkWidget *w, const char *cls) {
    gtk_widget_add_css_class(w, cls);
}

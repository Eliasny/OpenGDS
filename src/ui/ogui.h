/* OpenGDS frontends, shared base: everything in one include
 * (docs/ui-base.md). The OpenGDS Manager, the UASM Manager and the OpenGDS
 * Auditor build their windows from these parts.
 *   ogui_core      ogui_cert.h ogui_trustdiff.h ogui_text.h   (OpenSSL, no GTK)
 *   ogui_gtk       ogui_style.h ogui_shell.h ogui_nav.h ogui_table.h
 *                  ogui_props.h ogui_alarm.h ogui_dialog.h ogui_certview.h
 *                  ogui_pki.h
 *   ogui_net       ogui_session.h ogui_signin.h   (open62541, libgdsclient)
 * The base's readers of certificates and CRLs, ogui_session_new and
 * ogui_fetch_server_cert keep OpenSSL from asking for a pass phrase at the
 * terminal from then on (common/no_prompt.h).
 * SPDX-License-Identifier: MPL-2.0 */
#ifndef OPENGDS_UI_OGUI_H
#define OPENGDS_UI_OGUI_H

#include "ogui_alarm.h"
#include "ogui_cert.h"
#include "ogui_certview.h"
#include "ogui_dialog.h"
#include "ogui_nav.h"
#include "ogui_pki.h"
#include "ogui_props.h"
#include "ogui_shell.h"
#include "ogui_style.h"
#include "ogui_table.h"
#include "ogui_text.h"
#include "ogui_trustdiff.h"
#ifdef OGUI_WITH_SESSION
#include "ogui_session.h"
#include "ogui_signin.h"
#endif

#endif

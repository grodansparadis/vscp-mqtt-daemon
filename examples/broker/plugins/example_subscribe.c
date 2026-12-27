/*
  example_subscribe.c - subscribe and unsubscribe

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

    on_subscribe    Only clients with the VSCP right to shut down (admins)
                    may subscribe to "#" or "$SYS/#"; others get at most
                    "max-subscriptions" (an option, default 50).
    on_unsubscribe  Nobody unsubscribes from "alerts/#": it is mandatory.

  The access checks of the broker (ACLs, dynamic security, acl_check of
  plugins) are made first; these hooks come after them.

  Configuration:

    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_subscribe.so",
        "hooks": [ "subscribe", "unsubscribe" ],
        "options": { "max-subscriptions": "20" } }
    ]

  The MIT License (MIT) - Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct vscp_broker_api *g_api;
static int g_max = 50;

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_version(void)
{
  return VSCP_BROKER_PLUGIN_VERSION;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_init(void **userdata,
                        const struct vscp_broker_plugin_opt *opts,
                        int count,
                        const struct vscp_broker_api *api)
{
  g_api = api;
  for (int i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "max-subscriptions") == 0) {
      g_max = atoi(opts[i].value);
    }
  }
  *userdata = NULL;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_subscribe(void *userdata, const struct vscp_broker_client *client, const char *filter, int qos)
{
  char text[256];
  (void) userdata;
  (void) qos;
  if (client->vscp_rights & VSCP_BROKER_RIGHT_SHUTDOWN) {
    return VSCP_BROKER_PLUGIN_DEFER; /* Admins may do anything */
  }
  if (strcmp(filter, "#") == 0 || strcmp(filter, "$SYS/#") == 0) {
    snprintf(text, sizeof(text), "example_subscribe: %s may not subscribe to %s", client->clientid, filter);
    g_api->log(VSCP_BROKER_LOG_INFO, text);
    return VSCP_BROKER_PLUGIN_DENY; /* The client gets "not authorized" for this filter */
  }
  if (g_max > 0 && client->subscriptions >= g_max) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_unsubscribe(void *userdata, const struct vscp_broker_client *client, const char *filter)
{
  (void) userdata;
  (void) client;
  return strcmp(filter, "alerts/#") == 0 ? VSCP_BROKER_PLUGIN_DENY : VSCP_BROKER_PLUGIN_DEFER;
}

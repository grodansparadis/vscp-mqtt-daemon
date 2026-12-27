/*
  example_presence.c - connected and disconnected

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

    on_connected     Publishes a retained presence message for the client:
                       presence/<clientid>  {"state":"online","user":"..","address":"..","time":".."}
    on_disconnected  Publishes "offline" (the client said goodbye) or "lost"
                     (the connection broke) on the same topic.

  The payloads are made with a template, compiled once in init. The topic
  prefix is the option "topic" (default "presence").

  Configuration:

    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_presence.so",
        "hooks": [ "connected", "disconnected" ],
        "options": { "topic": "site/presence" } }
    ]

  The MIT License (MIT) - Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct state {
  const struct vscp_broker_api *api;
  struct vscp_broker_template *online;
  char prefix[128];
};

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
  char err[200];
  struct state *st = calloc(1, sizeof(*st));
  if (!st) {
    return 1;
  }
  st->api = api;
  snprintf(st->prefix, sizeof(st->prefix), "presence");
  for (int i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "topic") == 0) {
      snprintf(st->prefix, sizeof(st->prefix), "%s", opts[i].value);
    }
  }
  /* |json: the values are put inside JSON strings */
  st->online = api->template_compile("{\"state\":\"online\",\"user\":\"{{username|json}}\","
                                     "\"address\":\"{{address}}\",\"time\":\"{{isotime}}\"}",
                                     err,
                                     sizeof(err));
  if (!st->online) {
    api->log(VSCP_BROKER_LOG_ERROR, err);
    free(st);
    return 1; /* cleanup is not called after a failed init */
  }
  *userdata = st;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  struct state *st = userdata;
  st->api->template_free(st->online);
  free(st);
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_connected(void *userdata, const struct vscp_broker_client *client)
{
  struct state *st = userdata;
  char topic[512];
  int len;
  if (client->bridge) {
    return; /* Bridges are not people */
  }
  snprintf(topic, sizeof(topic), "%s/%s", st->prefix, client->clientid);
  const char *payload = st->api->template_render(st->online, client, NULL, &len);
  st->api->publish(topic, payload, len, 1, 1);
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_disconnected(void *userdata, const struct vscp_broker_client *client, int reason)
{
  struct state *st = userdata;
  char topic[512];
  if (client->bridge) {
    return;
  }
  const char *payload = reason == VSCP_BROKER_DISCONNECT_NORMAL ? "{\"state\":\"offline\"}" : "{\"state\":\"lost\"}";
  snprintf(topic, sizeof(topic), "%s/%s", st->prefix, client->clientid);
  st->api->publish(topic, payload, (int) strlen(payload), 1, 1);
}

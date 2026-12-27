/*
  test_plugin_v2.c

  A version 2 plugin for the hook tests of the internal broker.

    on_connecting    client id "blocked" is refused; "mapme" becomes user "mapped"
    on_connected     publishes "events/connected" with the client id
    on_subscribe     "forbidden/#" is refused
    on_message_in    "in/upper/..."  payload upper case (a template)
                     "in/move/X"     topic becomes "moved/X"
                     "in/tpl/..."    payload from the "template" option
                     payload "drop"  dropped
    on_message_out   receivers whose client id starts with "tag-" get
                     "[<client id>] " before the payload, on "tagged/#"
    on_disconnected, on_tick, on_reload  counted (test_plugin_v2_count)

  The MIT License (MIT) - Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <string.h>

static const struct vscp_broker_api *g_api;
static struct vscp_broker_template *g_upper;
static struct vscp_broker_template *g_option;
static int g_counts[8];

VSCP_BROKER_PLUGIN_EXPORT int
test_plugin_v2_count(int which)
{
  return (which >= 0 && which < 8) ? g_counts[which] : -1;
}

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
  int i;
  g_api   = api;
  g_upper = api->template_compile("{{payload|upper}}", err, sizeof(err));
  if (!g_upper) {
    return 1;
  }
  for (i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "template") == 0) {
      g_option = api->template_compile(opts[i].value, err, sizeof(err));
      if (!g_option) {
        api->log(VSCP_BROKER_LOG_ERROR, err);
        api->template_free(g_upper); /* No cleanup after a failed init */
        g_upper = NULL;
        return 2;
      }
    }
  }
  api->set_variable("plugin-var", "42");
  *userdata = (void *) g_api;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  (void) userdata;
  g_api->template_free(g_upper);
  if (g_option) {
    g_api->template_free(g_option);
  }
  g_api->set_variable("plugin-var", NULL);
  g_upper = g_option = NULL;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_connecting(void *userdata, struct vscp_broker_client *client)
{
  (void) userdata;
  if (strcmp(client->clientid, "blocked") == 0) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  if (strcmp(client->clientid, "mapme") == 0) {
    g_api->client_set_username(client, "mapped");
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_connected(void *userdata, const struct vscp_broker_client *client)
{
  (void) userdata;
  g_counts[0]++;
  g_api->publish("events/connected", client->clientid, (int) strlen(client->clientid), 0, 0);
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_subscribe(void *userdata, const struct vscp_broker_client *client, const char *filter, int qos)
{
  (void) userdata;
  (void) client;
  (void) qos;
  return strcmp(filter, "forbidden/#") == 0 ? VSCP_BROKER_PLUGIN_DENY : VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_message_in(void *userdata, const struct vscp_broker_client *client, struct vscp_broker_message *msg)
{
  int len;
  const char *out;
  (void) userdata;
  if (msg->payloadlen == 4 && memcmp(msg->payload, "drop", 4) == 0) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  if (strncmp(msg->topic, "in/upper/", 9) == 0) {
    out = g_api->template_render(g_upper, client, msg, &len);
    g_api->msg_set_payload(msg, out, len);
  }
  else if (strncmp(msg->topic, "in/move/", 8) == 0) {
    char topic[256];
    snprintf(topic, sizeof(topic), "moved/%s", msg->topic + 8);
    g_api->msg_set_topic(msg, topic);
  }
  else if (strncmp(msg->topic, "in/tpl/", 7) == 0 && g_option) {
    out = g_api->template_render(g_option, client, msg, &len);
    g_api->msg_set_payload(msg, out, len);
    g_api->msg_set_qos(msg, 0);
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_message_out(void *userdata,
                                  const struct vscp_broker_client *receiver,
                                  struct vscp_broker_message *msg)
{
  char buf[512];
  int n;
  (void) userdata;
  if (strncmp(receiver->clientid, "tag-", 4) != 0 || strncmp(msg->topic, "tagged/", 7) != 0) {
    return VSCP_BROKER_PLUGIN_DEFER;
  }
  n = snprintf(buf, sizeof(buf), "[%s] %.*s", receiver->clientid, msg->payloadlen, (const char *) msg->payload);
  g_api->msg_set_payload(msg, buf, n);
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_disconnected(void *userdata, const struct vscp_broker_client *client, int reason)
{
  (void) userdata;
  (void) client;
  g_counts[reason == VSCP_BROKER_DISCONNECT_NORMAL ? 1 : 2]++;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_tick(void *userdata, int64_t now_ms)
{
  (void) userdata;
  (void) now_ms;
  g_counts[3]++;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_reload(void *userdata, const struct vscp_broker_plugin_opt *opts, int count)
{
  (void) userdata;
  (void) opts;
  (void) count;
  g_counts[4]++;
}

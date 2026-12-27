/*
  example_tick_reload.c - tick, reload, kick and variables

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

    on_tick       Every "interval" seconds (an option, default 60) publishes
                  a heartbeat on "heartbeat-topic" (default "broker/heartbeat")
                  made with a template:
                    {"uptime":<seconds>,"connected":<n>,"site":"{{site}}"}
                  and disconnects the clients named in the variable "kick"
                  (set it from another plugin, or in "variables" and reload).
    on_connected, on_disconnected   count the connected clients
    on_reload     The configuration was reloaded (SIGHUP): reads the options
                  again and disconnects the users of the "banned" option
                  ("name,name").

  The broker calls on_tick about ten times a second from its own thread:
  keep it short, and do the work only when it is due.

  Configuration:

    "variables": { "site": "home" },
    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_tick_reload.so",
        "options": { "interval": "30", "banned": "mallory" } }
    ]

  The MIT License (MIT) - Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct state {
  const struct vscp_broker_api *api;
  struct vscp_broker_template *heartbeat;
  int interval;
  char topic[128];
  char banned[512];
  int64_t start;
  int64_t next;
  int connected;
};

static void
readOptions(struct state *st, const struct vscp_broker_plugin_opt *opts, int count)
{
  st->interval = 60;
  snprintf(st->topic, sizeof(st->topic), "broker/heartbeat");
  st->banned[0] = 0;
  for (int i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "interval") == 0) {
      st->interval = atoi(opts[i].value);
    }
    else if (strcmp(opts[i].key, "heartbeat-topic") == 0) {
      snprintf(st->topic, sizeof(st->topic), "%s", opts[i].value);
    }
    else if (strcmp(opts[i].key, "banned") == 0) {
      snprintf(st->banned, sizeof(st->banned), "%s", opts[i].value);
    }
  }
  if (st->interval < 1) {
    st->interval = 1;
  }
}

/* Calls fn for each name of a "name,name" list */
static void
eachName(const char *list, void (*fn)(const struct vscp_broker_api *, const char *), const struct vscp_broker_api *api)
{
  char buf[512];
  snprintf(buf, sizeof(buf), "%s", list);
  for (char *tok = strtok(buf, ", "); tok; tok = strtok(NULL, ", ")) {
    fn(api, tok);
  }
}

static void
kickUser(const struct vscp_broker_api *api, const char *name)
{
  api->kick_user(name);
}

static void
kickClient(const struct vscp_broker_api *api, const char *name)
{
  api->kick_client(name);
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
  char err[256];
  struct state *st = calloc(1, sizeof(*st));
  if (!st) {
    return 1;
  }
  st->api = api;
  readOptions(st, opts, count);
  /* {{var.connected}} and {{var.uptime}} are variables this plugin sets */
  st->heartbeat = api->template_compile("{\"uptime\":{{var.uptime}},\"connected\":{{var.connected}},"
                                        "\"site\":\"{{site}}\",\"time\":\"{{isotime}}\"}",
                                        err,
                                        sizeof(err));
  if (!st->heartbeat) {
    api->log(VSCP_BROKER_LOG_ERROR, err);
    free(st);
    return 1;
  }
  *userdata = st;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  struct state *st = userdata;
  st->api->template_free(st->heartbeat);
  st->api->set_variable("uptime", NULL); /* NULL removes a variable */
  st->api->set_variable("connected", NULL);
  free(st);
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_connected(void *userdata, const struct vscp_broker_client *client)
{
  (void) client;
  ((struct state *) userdata)->connected++;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_disconnected(void *userdata, const struct vscp_broker_client *client, int reason)
{
  (void) client;
  (void) reason;
  ((struct state *) userdata)->connected--;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_tick(void *userdata, int64_t now_ms)
{
  struct state *st = userdata;
  char value[256];
  int len;
  if (st->start == 0) {
    st->start = now_ms;
    st->next  = now_ms + (int64_t) st->interval * 1000;
    return;
  }
  if (now_ms < st->next) {
    return; /* Most ticks end here */
  }
  st->next = now_ms + (int64_t) st->interval * 1000;

  snprintf(value, sizeof(value), "%lld", (long long) ((now_ms - st->start) / 1000));
  st->api->set_variable("uptime", value);
  snprintf(value, sizeof(value), "%d", st->connected);
  st->api->set_variable("connected", value);
  const char *payload = st->api->template_render(st->heartbeat, NULL, NULL, &len);
  st->api->publish(st->topic, payload, len, 0, 1);

  /* Clients named in the variable "kick" */
  if (st->api->get_variable("kick", value, sizeof(value)) > 0) {
    eachName(value, kickClient, st->api);
    st->api->set_variable("kick", NULL);
  }
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_reload(void *userdata, const struct vscp_broker_plugin_opt *opts, int count)
{
  struct state *st = userdata;
  readOptions(st, opts, count);
  st->api->log(VSCP_BROKER_LOG_INFO, "example_tick_reload: reloaded");
  eachName(st->banned, kickUser, st->api);
}

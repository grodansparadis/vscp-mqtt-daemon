/*
  A broker plugin for the tests: user "plug" with password "in" is let in,
  user "nope" is refused, topic "secret/#" is closed, messages with the
  payload "drop" are dropped, and the client events are counted.

  The MIT License (MIT) - Copyright (C) 2000-2027 Ake Hedman, the VSCP project
*/

#include "vscp_broker_plugin.h"

#include <stdlib.h>
#include <string.h>

struct state {
  char prefix[64];
};

/* Counted client events (read by the test through test_plugin_events) */
static int g_connected;
static int g_disconnected;

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_version(void)
{
  return VSCP_BROKER_PLUGIN_VERSION;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_init(void **userdata, const struct vscp_broker_plugin_opt *opts, int count)
{
  struct state *st = (struct state *) calloc(1, sizeof(struct state));
  int i;
  if (!st) {
    return 1;
  }
  strcpy(st->prefix, "secret/");
  for (i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "closed-prefix") == 0 && strlen(opts[i].value) < sizeof(st->prefix)) {
      strcpy(st->prefix, opts[i].value);
    }
    if (strcmp(opts[i].key, "fail") == 0) {
      free(st);
      return 7;
    }
  }
  *userdata = st;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  free(userdata);
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_basic_auth(void *userdata,
                              const char *clientid,
                              const char *username,
                              const char *password,
                              const char *address)
{
  (void) userdata;
  (void) clientid;
  (void) address;
  if (strcmp(username, "plug") == 0) {
    return (password && strcmp(password, "in") == 0) ? VSCP_BROKER_PLUGIN_ALLOW : VSCP_BROKER_PLUGIN_DENY;
  }
  if (strcmp(username, "nope") == 0) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_acl_check(void *userdata, const char *clientid, const char *username, const char *topic, int access)
{
  struct state *st = (struct state *) userdata;
  (void) clientid;
  (void) username;
  (void) access;
  if (strncmp(topic, st->prefix, strlen(st->prefix)) == 0) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_message(void *userdata,
                           const char *clientid,
                           const char *username,
                           const char *topic,
                           const void *payload,
                           int payloadlen,
                           int qos,
                           int retain)
{
  (void) userdata;
  (void) clientid;
  (void) username;
  (void) topic;
  (void) qos;
  (void) retain;
  if (payloadlen == 4 && memcmp(payload, "drop", 4) == 0) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_client_event(void *userdata, int event, const char *clientid, const char *username)
{
  (void) userdata;
  (void) clientid;
  (void) username;
  if (event == VSCP_BROKER_EVENT_CONNECTED) {
    g_connected++;
  }
  else if (event == VSCP_BROKER_EVENT_DISCONNECTED) {
    g_disconnected++;
  }
}

/* For the test: the counted events */
VSCP_BROKER_PLUGIN_EXPORT int
test_plugin_events(int which)
{
  return which == 1 ? g_connected : g_disconnected;
}

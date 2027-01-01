/*
  example_message_out.c - change messages for one receiver

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

  on_message_out is called for each message the broker is about to send to
  a client. A change is for that client only; DENY skips the client (the
  others still get the message).

    "legacy" user         gets only the value of JSON payloads that have one
                          ({"value":21.5,...} becomes 21.5), and at most QoS 0
    websocket clients     get the topic in the payload as well:
                            {"topic":"..","payload":"<payload as a JSON string>"}
    direct/<clientid>/#   is sent only to the client <clientid>

  Configuration:

    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_message_out.so",
        "hooks": [ "message_out" ] }
    ]

  The MIT License (MIT) - Copyright (C) 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdlib.h>
#include <string.h>

struct state {
  const struct vscp_broker_api *api;
  struct vscp_broker_template *value;
  struct vscp_broker_template *wrapped;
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
  char err[256];
  struct state *st = calloc(1, sizeof(*st));
  (void) opts;
  (void) count;
  if (!st) {
    return 1;
  }
  st->api     = api;
  st->value   = api->template_compile("{{json.value}}", err, sizeof(err));
  st->wrapped = api->template_compile("{\"topic\":\"{{topic|json}}\",\"payload\":\"{{payload|json}}\"}", err, sizeof(err));
  if (!st->value || !st->wrapped) {
    api->log(VSCP_BROKER_LOG_ERROR, err);
    if (st->value) {
      api->template_free(st->value);
    }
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
  st->api->template_free(st->value);
  st->api->template_free(st->wrapped);
  free(st);
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_message_out(void *userdata,
                                  const struct vscp_broker_client *receiver,
                                  struct vscp_broker_message *msg)
{
  struct state *st = userdata;
  int len;

  if (strncmp(msg->topic, "direct/", 7) == 0) {
    size_t n = strlen(receiver->clientid);
    const char *rest = msg->topic + 7;
    if (strncmp(rest, receiver->clientid, n) != 0 || (rest[n] != '/' && rest[n] != 0)) {
      return VSCP_BROKER_PLUGIN_DENY; /* Not for this client */
    }
  }

  if (strcmp(receiver->username, "legacy") == 0) {
    const char *value = st->api->template_render(st->value, receiver, msg, &len);
    if (len > 0) {
      st->api->msg_set_payload(msg, value, len);
    }
    st->api->msg_set_qos(msg, 0); /* Only lowers it */
  }
  else if (receiver->websocket) {
    const char *payload = st->api->template_render(st->wrapped, receiver, msg, &len);
    st->api->msg_set_payload(msg, payload, len);
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

/*
  example_message_in.c - change or drop messages before they are routed

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

  on_message_in is called for each message a client publishes, after the
  access check and before the message is routed to subscribers and
  retained. A change is seen by every subscriber; DENY drops the message
  (QoS 1 and 2 publishers get "not authorized").

    raw/<device>/<what>   moved to "<site>/<device>/<what>" ({{site}} is a
                          variable, from the configuration's "variables")
    measure/#             the payload is wrapped in an envelope:
                            {"site":"..","from":"<clientid>","time":"..","value":<payload>}
                          (the "envelope" option replaces the template)
    bulk/#                QoS 2 is lowered to 1
    events/#              never retained
    any JSON payload with "debug": true   dropped
    an empty payload      dropped, unless it is retained (an empty retained
                          message deletes the retained message of the topic)

  Templates are compiled once, in init: rendering them is fast. The
  variable "messages-in" counts the messages; it is set on tick, not for
  each message, so the hot path stays cheap.

  Configuration:

    "variables": { "site": "home" },
    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_message_in.so",
        "hooks": [ "message_in", "tick" ] }
    ]

  The MIT License (MIT) - Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct state {
  const struct vscp_broker_api *api;
  struct vscp_broker_template *rawTopic;
  struct vscp_broker_template *envelope;
  struct vscp_broker_template *isDebug;
  unsigned long count;
  unsigned long published;
  int64_t lastTick;
};

static int
startsWith(const char *s, const char *prefix)
{
  return strncmp(s, prefix, strlen(prefix)) == 0;
}

static struct vscp_broker_template *
compile(const struct vscp_broker_api *api, const char *text)
{
  char err[256];
  struct vscp_broker_template *t = api->template_compile(text, err, sizeof(err));
  if (!t) {
    api->log(VSCP_BROKER_LOG_ERROR, err);
  }
  return t;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_version(void)
{
  return VSCP_BROKER_PLUGIN_VERSION;
}

VSCP_BROKER_PLUGIN_EXPORT void vscp_broker_plugin_cleanup(void *userdata);

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_init(void **userdata,
                        const struct vscp_broker_plugin_opt *opts,
                        int count,
                        const struct vscp_broker_api *api)
{
  const char *envelope = "{\"site\":\"{{site}}\",\"from\":\"{{clientid|json}}\",\"time\":\"{{isotime}}\","
                         "\"value\":{{payload}}}";
  struct state *st     = calloc(1, sizeof(*st));
  if (!st) {
    return 1;
  }
  for (int i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "envelope") == 0) {
      envelope = opts[i].value;
    }
  }
  st->api      = api;
  st->rawTopic = compile(api, "{{site}}/{{topic.1}}/{{topic.2}}");
  st->envelope = compile(api, envelope);
  /* A section: "1" when the JSON payload has "debug" set and not false or 0 */
  st->isDebug = compile(api, "{{#json.debug}}1{{/json.debug}}");
  if (!st->rawTopic || !st->envelope || !st->isDebug) {
    vscp_broker_plugin_cleanup(st);
    return 1;
  }
  *userdata = st;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  struct state *st = userdata;
  if (st->rawTopic) {
    st->api->template_free(st->rawTopic);
  }
  if (st->envelope) {
    st->api->template_free(st->envelope);
  }
  if (st->isDebug) {
    st->api->template_free(st->isDebug);
  }
  free(st);
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_message_in(void *userdata, const struct vscp_broker_client *client, struct vscp_broker_message *msg)
{
  struct state *st = userdata;
  int len;
  st->count++;

  if (msg->payloadlen == 0) {
    return msg->retain ? VSCP_BROKER_PLUGIN_DEFER : VSCP_BROKER_PLUGIN_DENY;
  }
  if (msg->payloadlen > 0 && ((const char *) msg->payload)[0] == '{') {
    st->api->template_render(st->isDebug, client, msg, &len);
    if (len > 0) {
      return VSCP_BROKER_PLUGIN_DENY;
    }
  }

  if (startsWith(msg->topic, "raw/")) {
    /* The text template_render returns is valid until the next render on
       this thread; msg_set_topic copies it */
    st->api->msg_set_topic(msg, st->api->template_render(st->rawTopic, client, msg, NULL));
  }
  else if (startsWith(msg->topic, "measure/")) {
    const char *payload = st->api->template_render(st->envelope, client, msg, &len);
    st->api->msg_set_payload(msg, payload, len);
  }
  else if (startsWith(msg->topic, "bulk/") && msg->qos == 2) {
    st->api->msg_set_qos(msg, 1);
  }
  else if (startsWith(msg->topic, "events/") && msg->retain) {
    st->api->msg_set_retain(msg, 0);
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_tick(void *userdata, int64_t now_ms)
{
  struct state *st = userdata;
  char value[32];
  if (now_ms - st->lastTick < 1000 || st->count == st->published) {
    return;
  }
  st->lastTick  = now_ms;
  st->published = st->count;
  snprintf(value, sizeof(value), "%lu", st->count);
  st->api->set_variable("messages-in", value); /* {{messages-in}} in any template */
}

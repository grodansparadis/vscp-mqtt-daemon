/*
  example_vscp.c - VSCP events in templates

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

  Each VSCP measurement event published below "vscp/" (in JSON, XML or
  string form) is also published as a plain value, for clients that know
  nothing about VSCP (dashboards, home automation):

    measurements/<guid>/<sensor index>/<class>/<type>   22.5
    measurements/<guid>/<sensor index>/unit             1

  The original event is routed as usual. Events that are not measurements
  are left alone: {{vscp.value}} is empty for them.

  Templates used: {{vscp.guid}}, {{vscp.sensorindex}}, {{vscp.class}},
  {{vscp.type}}, {{vscp.value}}, {{vscp.unit}}, and a section,
  {{#vscp.value}}..{{/vscp.value}}, which renders only for measurements.

  Configuration:

    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_vscp.so",
        "hooks": [ "message_in" ],
        "options": { "prefix": "measurements" } }
    ]

  The MIT License (MIT) - Copyright (C) 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct state {
  const struct vscp_broker_api *api;
  struct vscp_broker_template *valueTopic;
  struct vscp_broker_template *unitTopic;
  struct vscp_broker_template *value;
  struct vscp_broker_template *unit;
};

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
  char err[256], text[512];
  const char *prefix = "measurements";
  struct state *st   = calloc(1, sizeof(*st));
  if (!st) {
    return 1;
  }
  for (int i = 0; i < count; i++) {
    if (strcmp(opts[i].key, "prefix") == 0) {
      prefix = opts[i].value;
    }
  }
  st->api = api;
  /* The section makes the topic empty for events that are no measurements */
  snprintf(text,
           sizeof(text),
           "{{#vscp.value}}%s/{{vscp.guid}}/{{vscp.sensorindex}}/{{vscp.class}}/{{vscp.type}}{{/vscp.value}}",
           prefix);
  st->valueTopic = api->template_compile(text, err, sizeof(err));
  snprintf(text, sizeof(text), "{{#vscp.value}}%s/{{vscp.guid}}/{{vscp.sensorindex}}/unit{{/vscp.value}}", prefix);
  st->unitTopic = api->template_compile(text, err, sizeof(err));
  st->value     = api->template_compile("{{vscp.value}}", err, sizeof(err));
  st->unit      = api->template_compile("{{vscp.unit}}", err, sizeof(err));
  if (!st->valueTopic || !st->unitTopic || !st->value || !st->unit) {
    api->log(VSCP_BROKER_LOG_ERROR, err);
    vscp_broker_plugin_cleanup(st);
    return 1;
  }
  *userdata = st;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  struct state *st                    = userdata;
  struct vscp_broker_template *all[4] = { st->valueTopic, st->unitTopic, st->value, st->unit };
  for (int i = 0; i < 4; i++) {
    if (all[i]) {
      st->api->template_free(all[i]);
    }
  }
  free(st);
}

/* Renders a template into buf (the render buffer is reused by the next render) */
static int
renderTo(const struct state *st,
         const struct vscp_broker_template *tpl,
         const struct vscp_broker_client *client,
         const struct vscp_broker_message *msg,
         char *buf,
         size_t size)
{
  int len;
  const char *text = st->api->template_render(tpl, client, msg, &len);
  if (len <= 0 || (size_t) len >= size) {
    return 0;
  }
  memcpy(buf, text, (size_t) len + 1);
  return len;
}

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_message_in(void *userdata, const struct vscp_broker_client *client, struct vscp_broker_message *msg)
{
  struct state *st = userdata;
  char topic[512], value[64];
  int len;

  if (strncmp(msg->topic, "vscp/", 5) != 0) {
    return VSCP_BROKER_PLUGIN_DEFER;
  }
  /* Each render parses the payload again: for many events a second, use one
     template with all the values and split its output */
  if (!renderTo(st, st->valueTopic, client, msg, topic, sizeof(topic))) {
    return VSCP_BROKER_PLUGIN_DEFER; /* Not a measurement */
  }
  len = renderTo(st, st->value, client, msg, value, sizeof(value));
  st->api->publish(topic, value, len, 0, 1);

  if (renderTo(st, st->unitTopic, client, msg, topic, sizeof(topic))) {
    len = renderTo(st, st->unit, client, msg, value, sizeof(value));
    st->api->publish(topic, value, len, 0, 1);
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

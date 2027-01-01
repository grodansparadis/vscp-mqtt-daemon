/*
  example_mosquitto.c - a plugin with Mosquitto's plugin interface

  A plugin written for Mosquitto 2.0 (plugin interface version 5). It works
  in Mosquitto and in the internal MQTT broker of vscp-mqtt-daemon
  ("type": "mosquitto", Linux and macOS).

    MOSQ_EVT_BASIC_AUTH   the "users" option ("name:password,...") are let in;
                          others are left to the next plugin or the broker
    MOSQ_EVT_ACL_CHECK    its users publish only below "<username>/"
    MOSQ_EVT_MESSAGE      a "stamp/..." message gets the publisher's client id
                          in front of its payload: "<clientid>: <payload>"
    MOSQ_EVT_CONTROL      "$CONTROL/example/v1": {"command":"kick","username":".."}
                          disconnects a user and answers on
                          "$CONTROL/example/v1/response"
    MOSQ_EVT_TICK         logs a line every minute
    MOSQ_EVT_DISCONNECT   logs who left
    MOSQ_EVT_RELOAD       reads the users again

  Mosquitto configuration:

    plugin /usr/lib/mosquitto/example_mosquitto.so
    plugin_opt_users alice:secret1,bob:secret2

  vscp-mqtt-daemon configuration:

    "plugins": [
      { "type": "mosquitto", "path": "/usr/lib/vscp/broker/example_mosquitto.so",
        "options": { "users": "alice:secret1,bob:secret2" } }
    ]

  Build (needs Mosquitto's plugin headers, the Debian/Ubuntu package
  mosquitto-dev or Homebrew's mosquitto):

    gcc -shared -fPIC -o example_mosquitto.so example_mosquitto.c          (Linux)
    cc -bundle -undefined dynamic_lookup -o example_mosquitto.so example_mosquitto.c   (macOS)

  The broker's functions (mosquitto_callback_register and so on) are found
  in the program that loads the plugin.

  The MIT License (MIT) - Copyright (C) 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include <mosquitto.h>
#include <mosquitto_broker.h>
#include <mosquitto_plugin.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_USERS 32

static mosquitto_plugin_id_t *g_id;
static char g_users[MAX_USERS][2][64]; /* name, password */
static int g_count;
static time_t g_lastLog;

static void
readUsers(struct mosquitto_opt *options, int option_count)
{
  char buf[2048] = "";
  g_count        = 0;
  for (int i = 0; i < option_count; i++) {
    if (strcmp(options[i].key, "users") == 0) {
      snprintf(buf, sizeof(buf), "%s", options[i].value);
    }
  }
  for (char *tok = strtok(buf, ","); tok && g_count < MAX_USERS; tok = strtok(NULL, ",")) {
    char *colon = strchr(tok, ':');
    if (colon) {
      *colon = 0;
      snprintf(g_users[g_count][0], sizeof(g_users[0][0]), "%s", tok);
      snprintf(g_users[g_count][1], sizeof(g_users[0][1]), "%s", colon + 1);
      g_count++;
    }
  }
}

static int
findUser(const char *name)
{
  for (int i = 0; name && i < g_count; i++) {
    if (strcmp(g_users[i][0], name) == 0) {
      return i;
    }
  }
  return -1;
}

static int
on_basic_auth(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_basic_auth *ed = event_data;
  (void) event;
  (void) userdata;
  int i = findUser(ed->username);
  if (i < 0) {
    return MOSQ_ERR_PLUGIN_DEFER;
  }
  return (ed->password && strcmp(ed->password, g_users[i][1]) == 0) ? MOSQ_ERR_SUCCESS : MOSQ_ERR_AUTH;
}

static int
on_acl_check(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_acl_check *ed = event_data;
  const char *username               = mosquitto_client_username(ed->client);
  (void) event;
  (void) userdata;
  if (findUser(username) < 0) {
    return MOSQ_ERR_PLUGIN_DEFER;
  }
  if (ed->access == MOSQ_ACL_WRITE) {
    size_t n = strlen(username);
    return (strncmp(ed->topic, username, n) == 0 && ed->topic[n] == '/') ? MOSQ_ERR_SUCCESS : MOSQ_ERR_ACL_DENIED;
  }
  return MOSQ_ERR_SUCCESS; /* Read, subscribe and unsubscribe */
}

static int
on_message(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_message *ed = event_data;
  (void) event;
  (void) userdata;
  if (strncmp(ed->topic, "stamp/", 6) != 0) {
    return MOSQ_ERR_SUCCESS;
  }
  const char *id = mosquitto_client_id(ed->client);
  size_t len     = strlen(id) + 2 + ed->payloadlen;
  char *payload  = mosquitto_malloc(len);
  if (!payload) {
    return MOSQ_ERR_NOMEM;
  }
  memcpy(payload, id, strlen(id));
  memcpy(payload + strlen(id), ": ", 2);
  memcpy(payload + strlen(id) + 2, ed->payload, ed->payloadlen);
  /* The broker frees the old payload; it owns the new one */
  ed->payload    = payload;
  ed->payloadlen = (uint32_t) len;
  return MOSQ_ERR_SUCCESS;
}

static int
on_control(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_control *ed = event_data;
  char buf[512], user[128] = "";
  const char *answer;
  (void) event;
  (void) userdata;
  /* A real plugin parses the JSON (Mosquitto's own use cJSON); this one
     only looks for "username":"..." */
  snprintf(buf, sizeof(buf), "%.*s", (int) ed->payloadlen, (const char *) ed->payload);
  const char *p = strstr(buf, "\"username\"");
  if (p && (p = strchr(p + 10, '"')) != NULL) {
    sscanf(p + 1, "%127[^\"]", user);
  }
  if (strstr(buf, "\"kick\"") && user[0]) {
    mosquitto_kick_client_by_username(user, false);
    answer = "{\"result\":\"kicked\"}";
  }
  else {
    answer = "{\"error\":\"unknown command\"}";
  }
  mosquitto_broker_publish_copy(NULL, "$CONTROL/example/v1/response", (int) strlen(answer), answer, 0, false, NULL);
  return MOSQ_ERR_SUCCESS;
}

static int
on_tick(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_tick *ed = event_data;
  (void) event;
  (void) userdata;
  if (ed->now_s - g_lastLog >= 60) {
    g_lastLog = ed->now_s;
    mosquitto_log_printf(MOSQ_LOG_INFO, "example_mosquitto: %d users", g_count);
  }
  return MOSQ_ERR_SUCCESS;
}

static int
on_disconnect(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_disconnect *ed = event_data;
  (void) event;
  (void) userdata;
  mosquitto_log_printf(MOSQ_LOG_INFO, "example_mosquitto: %s left", mosquitto_client_id(ed->client));
  return MOSQ_ERR_SUCCESS;
}

static int
on_reload(int event, void *event_data, void *userdata)
{
  struct mosquitto_evt_reload *ed = event_data;
  (void) event;
  (void) userdata;
  readUsers(ed->options, ed->option_count);
  return MOSQ_ERR_SUCCESS;
}

int
mosquitto_plugin_version(int supported_version_count, const int *supported_versions)
{
  for (int i = 0; i < supported_version_count; i++) {
    if (supported_versions[i] == 5) {
      return 5;
    }
  }
  return -1;
}

int
mosquitto_plugin_init(mosquitto_plugin_id_t *identifier,
                      void **userdata,
                      struct mosquitto_opt *options,
                      int option_count)
{
  (void) userdata;
  g_id = identifier;
  readUsers(options, option_count);
  mosquitto_callback_register(g_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_MESSAGE, on_message, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_CONTROL, on_control, "$CONTROL/example/v1", NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_TICK, on_tick, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_RELOAD, on_reload, NULL, NULL);
  return MOSQ_ERR_SUCCESS;
}

int
mosquitto_plugin_cleanup(void *userdata, struct mosquitto_opt *options, int option_count)
{
  (void) userdata;
  (void) options;
  (void) option_count;
  mosquitto_callback_unregister(g_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL);
  mosquitto_callback_unregister(g_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL);
  mosquitto_callback_unregister(g_id, MOSQ_EVT_MESSAGE, on_message, NULL);
  mosquitto_callback_unregister(g_id, MOSQ_EVT_CONTROL, on_control, "$CONTROL/example/v1");
  mosquitto_callback_unregister(g_id, MOSQ_EVT_TICK, on_tick, NULL);
  mosquitto_callback_unregister(g_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL);
  mosquitto_callback_unregister(g_id, MOSQ_EVT_RELOAD, on_reload, NULL);
  return MOSQ_ERR_SUCCESS;
}

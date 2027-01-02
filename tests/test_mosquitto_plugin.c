/*
  test_mosquitto_plugin.c

  A plugin with Mosquitto's plugin interface (version 5) for the tests of
  the internal broker. It declares the parts of mosquitto_broker.h it uses
  itself, so the tests need no Mosquitto headers.

    MOSQ_EVT_BASIC_AUTH    user "mosq" password "pw" ok, wrong password refused, others deferred
    MOSQ_EVT_ACL_CHECK     writing "mosq/denied" refused, "mosq/#" allowed, others deferred
    MOSQ_EVT_MESSAGE       "mosq/rewrite" becomes "mosq/rewritten" with payload "<client id>:<payload>";
                           "mosq/badtopic" gets the topic "mosq/#" and "mosq/badqos" QoS 7 (invalid)
    MOSQ_EVT_CONTROL       "$CONTROL/test/v1" answers on "$CONTROL/test/v1/response" with "pong:<payload>"
    MOSQ_EVT_EXT_AUTH_*    method "TEST-METHOD": "hello" -> continue with "challenge", then "answer" -> ok
    MOSQ_EVT_PSK_KEY       identity "mosq-psk" has key 0102030405060708
    MOSQ_EVT_TICK, MOSQ_EVT_DISCONNECT, MOSQ_EVT_RELOAD   counted (test_mosq_count)

  The MIT License (MIT) - Copyright (C) 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

struct mosquitto;
typedef struct mqtt5__property mosquitto_property;
typedef struct mosquitto_plugin_id_t mosquitto_plugin_id_t;

struct mosquitto_opt {
  char *key;
  char *value;
};

enum { MOSQ_EVT_RELOAD = 1, MOSQ_EVT_ACL_CHECK, MOSQ_EVT_BASIC_AUTH, MOSQ_EVT_EXT_AUTH_START, MOSQ_EVT_EXT_AUTH_CONTINUE,
       MOSQ_EVT_CONTROL, MOSQ_EVT_MESSAGE, MOSQ_EVT_PSK_KEY, MOSQ_EVT_TICK, MOSQ_EVT_DISCONNECT };

#define MOSQ_ERR_AUTH_CONTINUE -4
#define MOSQ_ERR_SUCCESS       0
#define MOSQ_ERR_AUTH          11
#define MOSQ_ERR_ACL_DENIED    12
#define MOSQ_ERR_PLUGIN_DEFER  17
#define MOSQ_ACL_WRITE         2
#define MOSQ_LOG_INFO          1

struct mosquitto_evt_reload { void *future; struct mosquitto_opt *options; int option_count; void *future2[4]; };
struct mosquitto_evt_acl_check { void *future; struct mosquitto *client; const char *topic; const void *payload;
  mosquitto_property *properties; int access; uint32_t payloadlen; uint8_t qos; bool retain; void *future2[4]; };
struct mosquitto_evt_basic_auth { void *future; struct mosquitto *client; char *username; char *password; void *future2[4]; };
struct mosquitto_evt_psk_key { void *future; struct mosquitto *client; const char *hint; const char *identity; char *key;
  int max_key_len; void *future2[4]; };
struct mosquitto_evt_extended_auth { void *future; struct mosquitto *client; const void *data_in; void *data_out;
  uint16_t data_in_len; uint16_t data_out_len; const char *auth_method; void *future2[3]; };
struct mosquitto_evt_control { void *future; struct mosquitto *client; const char *topic; const void *payload;
  const mosquitto_property *properties; char *reason_string; uint32_t payloadlen; uint8_t qos; uint8_t reason_code;
  bool retain; void *future2[4]; };
struct mosquitto_evt_message { void *future; struct mosquitto *client; char *topic; void *payload;
  mosquitto_property *properties; char *reason_string; uint32_t payloadlen; uint8_t qos; uint8_t reason_code;
  bool retain; void *future2[4]; };
struct mosquitto_evt_tick { void *future; long now_ns; long next_ns; time_t now_s; time_t next_s; void *future2[4]; };
struct mosquitto_evt_disconnect { void *future; struct mosquitto *client; int reason; void *future2[4]; };

typedef int (*MOSQ_FUNC_generic_callback)(int, void *, void *);

/* From the broker */
int mosquitto_callback_register(mosquitto_plugin_id_t *, int, MOSQ_FUNC_generic_callback, const void *, void *);
int mosquitto_callback_unregister(mosquitto_plugin_id_t *, int, MOSQ_FUNC_generic_callback, const void *);
void *mosquitto_malloc(size_t);
void mosquitto_free(void *);
char *mosquitto_strdup(const char *);
void mosquitto_log_printf(int, const char *, ...);
const char *mosquitto_client_id(const struct mosquitto *);
const char *mosquitto_client_username(const struct mosquitto *);
int mosquitto_broker_publish_copy(const char *, const char *, int, const void *, int, bool, mosquitto_property *);

static mosquitto_plugin_id_t *g_id;
static int g_counts[4];

EXPORT int
test_mosq_count(int which)
{
  return (which >= 0 && which < 4) ? g_counts[which] : -1;
}

static int
on_basic_auth(int event, void *data, void *userdata)
{
  struct mosquitto_evt_basic_auth *ev = data;
  (void) event;
  (void) userdata;
  if (!ev->username || strcmp(ev->username, "mosq") != 0) {
    return MOSQ_ERR_PLUGIN_DEFER;
  }
  return (ev->password && strcmp(ev->password, "pw") == 0) ? MOSQ_ERR_SUCCESS : MOSQ_ERR_AUTH;
}

static int
on_acl(int event, void *data, void *userdata)
{
  struct mosquitto_evt_acl_check *ev = data;
  (void) event;
  (void) userdata;
  if (ev->access == MOSQ_ACL_WRITE && strcmp(ev->topic, "mosq/denied") == 0) {
    return MOSQ_ERR_ACL_DENIED;
  }
  if (strncmp(ev->topic, "mosq/", 5) == 0 || strncmp(ev->topic, "$CONTROL/test/", 14) == 0) {
    return MOSQ_ERR_SUCCESS;
  }
  return MOSQ_ERR_PLUGIN_DEFER; /* For its own clients: refused, as in Mosquitto */
}

static int
on_message(int event, void *data, void *userdata)
{
  struct mosquitto_evt_message *ev = data;
  char buf[512];
  int n;
  (void) event;
  (void) userdata;
  if (strcmp(ev->topic, "mosq/badtopic") == 0) {
    ev->topic = mosquitto_strdup("mosq/#"); /* A wildcard is no topic name */
    return MOSQ_ERR_SUCCESS;
  }
  if (strcmp(ev->topic, "mosq/badqos") == 0) {
    ev->qos = 7;
    return MOSQ_ERR_SUCCESS;
  }
  if (strcmp(ev->topic, "mosq/rewrite") != 0) {
    return MOSQ_ERR_SUCCESS;
  }
  /* The broker frees the old topic and payload */
  ev->topic = mosquitto_strdup("mosq/rewritten");
  n = snprintf(buf, sizeof(buf), "%s:%.*s", mosquitto_client_id(ev->client), (int) ev->payloadlen, (const char *) ev->payload);
  ev->payload = mosquitto_malloc((size_t) n);
  memcpy(ev->payload, buf, (size_t) n);
  ev->payloadlen = (uint32_t) n;
  return MOSQ_ERR_SUCCESS;
}

static int
on_control(int event, void *data, void *userdata)
{
  struct mosquitto_evt_control *ev = data;
  char buf[512];
  int n;
  (void) event;
  (void) userdata;
  n = snprintf(buf, sizeof(buf), "pong:%.*s", (int) ev->payloadlen, (const char *) ev->payload);
  mosquitto_broker_publish_copy(NULL, "$CONTROL/test/v1/response", n, buf, 0, false, NULL);
  return MOSQ_ERR_SUCCESS;
}

static int
on_ext_auth(int event, void *data, void *userdata)
{
  struct mosquitto_evt_extended_auth *ev = data;
  (void) userdata;
  if (event == MOSQ_EVT_EXT_AUTH_START) {
    if (ev->data_in_len == 5 && memcmp(ev->data_in, "hello", 5) == 0) {
      ev->data_out = mosquitto_malloc(9);
      memcpy(ev->data_out, "challenge", 9);
      ev->data_out_len = 9;
      return MOSQ_ERR_AUTH_CONTINUE;
    }
    return MOSQ_ERR_AUTH;
  }
  return (ev->data_in_len == 6 && memcmp(ev->data_in, "answer", 6) == 0) ? MOSQ_ERR_SUCCESS : MOSQ_ERR_AUTH;
}

static int
on_psk(int event, void *data, void *userdata)
{
  struct mosquitto_evt_psk_key *ev = data;
  (void) event;
  (void) userdata;
  if (strcmp(ev->identity, "mosq-psk") != 0) {
    return MOSQ_ERR_PLUGIN_DEFER;
  }
  snprintf(ev->key, (size_t) ev->max_key_len, "0102030405060708");
  return MOSQ_ERR_SUCCESS;
}

static int
on_counted(int event, void *data, void *userdata)
{
  (void) data;
  (void) userdata;
  g_counts[event == MOSQ_EVT_TICK ? 0 : (event == MOSQ_EVT_DISCONNECT ? 1 : 2)]++;
  return MOSQ_ERR_SUCCESS;
}

EXPORT int
mosquitto_plugin_version(int supported_version_count, const int *supported_versions)
{
  int i;
  for (i = 0; i < supported_version_count; i++) {
    if (supported_versions[i] == 5) {
      return 5;
    }
  }
  return -1;
}

EXPORT int
mosquitto_plugin_init(mosquitto_plugin_id_t *identifier, void **userdata, struct mosquitto_opt *options, int option_count)
{
  int i;
  (void) userdata;
  g_id = identifier;
  for (i = 0; i < option_count; i++) {
    if (strcmp(options[i].key, "fail") == 0) {
      return 1;
    }
  }
  mosquitto_log_printf(MOSQ_LOG_INFO, "test plugin with %d options", option_count);
  mosquitto_callback_register(g_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_ACL_CHECK, on_acl, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_MESSAGE, on_message, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_CONTROL, on_control, "$CONTROL/test/v1", NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_EXT_AUTH_START, on_ext_auth, "TEST-METHOD", NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_EXT_AUTH_CONTINUE, on_ext_auth, "TEST-METHOD", NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_PSK_KEY, on_psk, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_TICK, on_counted, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_DISCONNECT, on_counted, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_RELOAD, on_counted, NULL, NULL);
  return MOSQ_ERR_SUCCESS;
}

EXPORT int
mosquitto_plugin_cleanup(void *userdata, struct mosquitto_opt *options, int option_count)
{
  (void) userdata;
  (void) options;
  (void) option_count;
  mosquitto_callback_unregister(g_id, MOSQ_EVT_TICK, on_counted, NULL);
  return MOSQ_ERR_SUCCESS;
}

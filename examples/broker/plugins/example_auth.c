/*
  example_auth.c - connecting, validating and topic access

  An example plugin for the internal MQTT broker of vscp-mqtt-daemon.

    on_connecting   Refuses client ids that do not start with "prefix" (an
                    option). Sensors that connect from the sensor network
                    without a user name get the user name "sensors".
    basic_auth      Checks the users of the "users" option ("name:password,...")
                    and lets "sensors" in without a password from the sensor
                    network. Other users are left to the broker (DEFER).
    acl_check       Users of this plugin may publish only below
                    "users/<name>/" and read everything but other users'
                    "private/" topics. "sensors" may publish below "sensors/".

  Configuration:

    "plugins": [
      { "path": "/usr/lib/vscp/broker/example_auth.so",
        "options": { "users": "alice:secret1,bob:secret2",
                     "prefix": "",
                     "sensor-network": "192.168.1." } }
    ]

  Build:

    gcc -shared -fPIC -o example_auth.so example_auth.c -I<vscp-mqtt-daemon>/src/broker

  The MIT License (MIT) - Copyright (C) 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
*/

#include "vscp_broker_plugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_USERS 32

struct user {
  char name[64];
  char password[64];
};

struct state {
  const struct vscp_broker_api *api;
  struct user users[MAX_USERS];
  int count;
  char prefix[64];
  char sensorNetwork[64];
};

static const char *
option(const struct vscp_broker_plugin_opt *opts, int count, const char *key, const char *dflt)
{
  for (int i = 0; i < count; i++) {
    if (strcmp(opts[i].key, key) == 0) {
      return opts[i].value;
    }
  }
  return dflt;
}

/* "name:password,name:password" */
static void
parseUsers(struct state *st, const char *text)
{
  char buf[2048];
  snprintf(buf, sizeof(buf), "%s", text);
  st->count = 0;
  for (char *tok = strtok(buf, ","); tok && st->count < MAX_USERS; tok = strtok(NULL, ",")) {
    char *colon = strchr(tok, ':');
    if (!colon) {
      continue;
    }
    *colon = 0;
    snprintf(st->users[st->count].name, sizeof(st->users[0].name), "%s", tok);
    snprintf(st->users[st->count].password, sizeof(st->users[0].password), "%s", colon + 1);
    st->count++;
  }
}

static const struct user *
findUser(const struct state *st, const char *name)
{
  for (int i = 0; i < st->count; i++) {
    if (strcmp(st->users[i].name, name) == 0) {
      return &st->users[i];
    }
  }
  return NULL;
}

static int
startsWith(const char *s, const char *prefix)
{
  return strncmp(s, prefix, strlen(prefix)) == 0;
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
  struct state *st = calloc(1, sizeof(*st));
  if (!st) {
    return 1;
  }
  st->api = api;
  parseUsers(st, option(opts, count, "users", ""));
  snprintf(st->prefix, sizeof(st->prefix), "%s", option(opts, count, "prefix", ""));
  snprintf(st->sensorNetwork, sizeof(st->sensorNetwork), "%s", option(opts, count, "sensor-network", ""));

  char text[128];
  snprintf(text, sizeof(text), "example_auth: %d users", st->count);
  api->log(VSCP_BROKER_LOG_INFO, text);
  *userdata = st;
  return 0;
}

VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_cleanup(void *userdata)
{
  free(userdata);
}

/* Connecting: before the user name and password are checked */
VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_connecting(void *userdata, struct vscp_broker_client *client)
{
  struct state *st = userdata;
  if (st->prefix[0] && !startsWith(client->clientid, st->prefix)) {
    return VSCP_BROKER_PLUGIN_DENY; /* The client gets "not authorized" */
  }
  if (st->sensorNetwork[0] && client->username[0] == 0 && startsWith(client->address, st->sensorNetwork)) {
    /* basic_auth below is then called with this name */
    st->api->client_set_username(client, "sensors");
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}

/* Validating: the user name and password */
VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_basic_auth(void *userdata,
                              const char *clientid,
                              const char *username,
                              const char *password,
                              const char *address)
{
  struct state *st = userdata;
  (void) clientid;
  if (strcmp(username, "sensors") == 0) {
    return (st->sensorNetwork[0] && startsWith(address, st->sensorNetwork)) ? VSCP_BROKER_PLUGIN_ALLOW
                                                                            : VSCP_BROKER_PLUGIN_DENY;
  }
  const struct user *u = findUser(st, username);
  if (!u) {
    return VSCP_BROKER_PLUGIN_DEFER; /* Not ours: the broker's own users */
  }
  return (password && strcmp(password, u->password) == 0) ? VSCP_BROKER_PLUGIN_ALLOW : VSCP_BROKER_PLUGIN_DENY;
}

/* Topic access */
VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_acl_check(void *userdata, const char *clientid, const char *username, const char *topic, int access)
{
  struct state *st = userdata;
  char own[128];
  (void) clientid;

  if (strcmp(username, "sensors") == 0) {
    if (access == VSCP_BROKER_ACL_WRITE) {
      return startsWith(topic, "sensors/") ? VSCP_BROKER_PLUGIN_ALLOW : VSCP_BROKER_PLUGIN_DENY;
    }
    return VSCP_BROKER_PLUGIN_DENY; /* Sensors only publish */
  }
  if (!findUser(st, username)) {
    return VSCP_BROKER_PLUGIN_DEFER;
  }
  switch (access) {
    case VSCP_BROKER_ACL_WRITE:
      snprintf(own, sizeof(own), "users/%s/", username);
      return startsWith(topic, own) ? VSCP_BROKER_PLUGIN_ALLOW : VSCP_BROKER_PLUGIN_DENY;
    case VSCP_BROKER_ACL_READ:
    case VSCP_BROKER_ACL_SUBSCRIBE:
      /* "private/<user>/..." is for that user only */
      if (startsWith(topic, "private/")) {
        snprintf(own, sizeof(own), "private/%s/", username);
        return startsWith(topic, own) ? VSCP_BROKER_PLUGIN_ALLOW : VSCP_BROKER_PLUGIN_DENY;
      }
      return VSCP_BROKER_PLUGIN_ALLOW;
    default:
      return VSCP_BROKER_PLUGIN_ALLOW; /* Unsubscribe */
  }
}

/*
  vscp_broker_plugin.h

  The plugin interface of the internal MQTT broker of mqttvscpd. A plugin
  is a shared library (.so, .dylib, .dll) with C functions. Only
  vscp_broker_plugin_version is required; the broker uses the others that
  the library exports.

  The broker calls the functions from its own thread, one call at a time,
  so a hook must return quickly: a slow hook holds up every client.

  Version 2 adds hooks at more places (connecting, connected, subscribe,
  unsubscribe, message in, message out, disconnected, tick, reload) and an
  API the plugin gets at init: it can change messages (topic, payload, QoS,
  retain), publish, disconnect clients, keep variables, and render templates
  with {{variables}}. Version 1 plugins still load.

  This file is part of the VSCP (https://www.vscp.org)

  The MIT License (MIT)

  Copyright (C) 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
*/

/*
  The C interface for plugins of the built-in MQTT broker of mqttvscpd.

  A plugin is a shared library listed under "plugins" in the broker
  configuration. It exports vscp_broker_plugin_version, vscp_broker_plugin_init,
  vscp_broker_plugin_cleanup and the hooks it needs, all with the types
  below and the names vscp_broker_plugin_<name>. Several plugins may be
  loaded; they are asked in their configured order, after dynamic security
  and the rewrite rules, and the first that allows or denies decides.

  Threads: init and cleanup are called from the thread that starts and
  stops the broker. Every hook is called from the broker's network thread,
  one at a time, so a plugin needs no locks for its own state, but it must
  not block: the broker serves no client while a hook runs.
*/
#ifndef VSCP_BROKER_PLUGIN_H
#define VSCP_BROKER_PLUGIN_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#if defined(_WIN32)
#define VSCP_BROKER_PLUGIN_EXPORT __declspec(dllexport)
#else
#define VSCP_BROKER_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

/* The interface version: vscp_broker_plugin_version returns 2 (or 1 for
   a version 1 plugin, which has only init, cleanup, basic_auth, acl_check,
   message and client_event) */
#define VSCP_BROKER_PLUGIN_VERSION 2

/* Answers of the checks and hooks */
#define VSCP_BROKER_PLUGIN_DEFER 0 /* Let the next plugin or the broker decide */
#define VSCP_BROKER_PLUGIN_ALLOW 1
#define VSCP_BROKER_PLUGIN_DENY  2

/* Access for acl_check (one of them) */
#define VSCP_BROKER_ACL_READ        1 /* A message to the client */
#define VSCP_BROKER_ACL_WRITE       2 /* A message from the client */
#define VSCP_BROKER_ACL_SUBSCRIBE   4 /* topic is the subscription's filter */
#define VSCP_BROKER_ACL_UNSUBSCRIBE 8

/* Events for client_event (version 1) */
#define VSCP_BROKER_EVENT_CONNECTED    1
#define VSCP_BROKER_EVENT_DISCONNECTED 2

/* Reasons for on_disconnected */
#define VSCP_BROKER_DISCONNECT_NORMAL 0 /* The client sent DISCONNECT */
#define VSCP_BROKER_DISCONNECT_LOST   1 /* The connection was lost or closed by the broker */

/* Bits of vscp_broker_client.vscp_rights (the same as in the VSCP TCP/IP daemon) */
#define VSCP_BROKER_RIGHT_SHUTDOWN    0x80000000u /* The admin privilege */
#define VSCP_BROKER_RIGHT_RESTART     0x40000000u
#define VSCP_BROKER_RIGHT_INTERFACE   0x20000000u
#define VSCP_BROKER_RIGHT_TEST        0x10000000u
#define VSCP_BROKER_RIGHT_SETGUID     0x08000000u
#define VSCP_BROKER_RIGHT_SETFILTER   0x04000000u
#define VSCP_BROKER_RIGHT_RCV_EVENT   0x00100000u
#define VSCP_BROKER_RIGHT_SEND_HLO    0x00080000u
#define VSCP_BROKER_RIGHT_SEND_L2CTRL 0x00040000u
#define VSCP_BROKER_RIGHT_SEND_L1CTRL 0x00020000u
#define VSCP_BROKER_RIGHT_SEND_EVENT  0x00010000u
#define VSCP_BROKER_RIGHT_WEB         0x00000040u
#define VSCP_BROKER_RIGHT_WEBSOCKET   0x00000020u
#define VSCP_BROKER_RIGHT_TCPIP       0x00000010u

/* Log levels for api->log */
#define VSCP_BROKER_LOG_DEBUG   0
#define VSCP_BROKER_LOG_INFO    1
#define VSCP_BROKER_LOG_WARNING 2
#define VSCP_BROKER_LOG_ERROR   3

/* An option from the plugin's "options" object in the configuration */
struct vscp_broker_plugin_opt {
  const char *key;
  const char *value;
};

/* A client. The strings belong to the broker and live for the call. */
struct vscp_broker_client {
  const char *clientid;
  const char *username;     /* "" when anonymous */
  const char *address;      /* IP address, "" for a Unix socket */
  const char *listener;     /* The listener's name */
  int protocol_version;     /* 3 (3.1), 4 (3.1.1) or 5 */
  int keepalive;
  int clean_start;
  int websocket;
  int bridge;               /* A Mosquitto bridge (try_private) */
  uint32_t vscp_rights;     /* The user's VSCP rights, see VSCP_BROKER_RIGHT_* (anonymous
                               clients: the anonymous rights; 0 before authentication) */
  int subscriptions;
  void *internal;           /* The broker's */
};

/* A message. Read the fields; change them only with the api functions. */
struct vscp_broker_message {
  const char *topic;
  const void *payload;
  int payloadlen;
  int qos;
  int retain;
  const char *origin_clientid; /* The publisher ("" for the broker itself) */
  void *internal;              /* The broker's */
};

/* A compiled template (see template_compile) */
struct vscp_broker_template;

/* What the broker offers a version 2 plugin. Valid until cleanup. */
struct vscp_broker_api {
  int version; /* 2 */

  void (*log)(int level, const char *text);

  /* Publish a message (it is routed after the hook returns). 0 on success. */
  int (*publish)(const char *topic, const void *payload, int payloadlen, int qos, int retain);

  /* Disconnect a client, or every client of a user. 0 on success. */
  int (*kick_client)(const char *clientid);
  int (*kick_user)(const char *username);

  /* In on_message_in and on_message_out: change the message. The fields of
     msg are updated. In on_message_out the change is for that client only.
     0 on success. */
  int (*msg_set_topic)(struct vscp_broker_message *msg, const char *topic);
  int (*msg_set_payload)(struct vscp_broker_message *msg, const void *payload, int payloadlen);
  int (*msg_set_qos)(struct vscp_broker_message *msg, int qos);
  int (*msg_set_retain)(struct vscp_broker_message *msg, int retain);

  /* In on_connecting: the user name the client is authenticated as */
  int (*client_set_username)(struct vscp_broker_client *client, const char *username);

  /* Variables for templates ({{name}} or {{var.name}}), shared by all
     plugins and the configuration's "variables". value NULL removes one.
     get_variable copies the value with a terminating 0 and returns its
     length, or -1 when the variable is not set. */
  int (*set_variable)(const char *name, const char *value);
  int (*get_variable)(const char *name, char *buf, int buflen);

  /* Templates: compile once (at init), render often. On a syntax error
     template_compile returns NULL and writes the error to error. The text
     template_render returns is valid until the next render on the thread;
     len gets its length. client and msg may be NULL. */
  struct vscp_broker_template *(*template_compile)(const char *text, char *error, int errorlen);
  void (*template_free)(struct vscp_broker_template *tpl);
  const char *(*template_render)(const struct vscp_broker_template *tpl,
                                 const struct vscp_broker_client *client,
                                 const struct vscp_broker_message *msg,
                                 int *len);
};

/* Required. Return VSCP_BROKER_PLUGIN_VERSION. */
typedef int (*vscp_broker_plugin_version_t)(void);

/* Called once after loading. Set *userdata for the other calls. Return 0
   on success; anything else stops the broker from starting. Version 1
   plugins get no api: they export vscp_broker_plugin_init with three
   arguments (vscp_broker_plugin_init_v1_t). */
typedef int (*vscp_broker_plugin_init_t)(void **userdata,
                                         const struct vscp_broker_plugin_opt *opts,
                                         int count,
                                         const struct vscp_broker_api *api);
typedef int (*vscp_broker_plugin_init_v1_t)(void **userdata, const struct vscp_broker_plugin_opt *opts, int count);

/* Called before the library is unloaded */
typedef void (*vscp_broker_plugin_cleanup_t)(void *userdata);

/* Validating: user name and password of a CONNECT. password is NULL when
   the client sent none. address is the client's IP address. */
typedef int (*vscp_broker_plugin_basic_auth_t)(void *userdata,
                                               const char *clientid,
                                               const char *username,
                                               const char *password,
                                               const char *address);

/* Topic access, see VSCP_BROKER_ACL_* */
typedef int (*vscp_broker_plugin_acl_check_t)(void *userdata,
                                              const char *clientid,
                                              const char *username,
                                              const char *topic,
                                              int access);

/* Version 1: a message published by a client. DENY drops it. (Version 2
   plugins use on_message_in.) */
typedef int (*vscp_broker_plugin_message_t)(void *userdata,
                                            const char *clientid,
                                            const char *username,
                                            const char *topic,
                                            const void *payload,
                                            int payloadlen,
                                            int qos,
                                            int retain);

/* Version 1: a client connected or disconnected */
typedef void (*vscp_broker_plugin_client_event_t)(void *userdata,
                                                  int event,
                                                  const char *clientid,
                                                  const char *username);

/* Version 2 hooks. Export the ones you need:

     vscp_broker_plugin_on_connecting     a CONNECT, before authentication;
                                          DENY refuses the client
     vscp_broker_plugin_basic_auth        validating (above)
     vscp_broker_plugin_on_connected      the client is connected
     vscp_broker_plugin_acl_check         topic access (above)
     vscp_broker_plugin_on_subscribe      DENY refuses the subscription
     vscp_broker_plugin_on_unsubscribe    DENY refuses the unsubscribe
     vscp_broker_plugin_on_message_in     a message received from a client,
                                          before it is routed; change it or
                                          DENY to drop it
     vscp_broker_plugin_on_message_out    a message being sent to a client;
                                          change it or DENY to skip that
                                          client
     vscp_broker_plugin_on_disconnected   the client is gone
     vscp_broker_plugin_on_tick           about ten times a second
     vscp_broker_plugin_on_reload         the configuration was reloaded

   The configuration's "hooks" list can turn some of them off. */
typedef int (*vscp_broker_plugin_on_connecting_t)(void *userdata, struct vscp_broker_client *client);
typedef void (*vscp_broker_plugin_on_connected_t)(void *userdata, const struct vscp_broker_client *client);
typedef int (*vscp_broker_plugin_on_subscribe_t)(void *userdata,
                                                 const struct vscp_broker_client *client,
                                                 const char *filter,
                                                 int qos);
typedef int (*vscp_broker_plugin_on_unsubscribe_t)(void *userdata,
                                                   const struct vscp_broker_client *client,
                                                   const char *filter);
typedef int (*vscp_broker_plugin_on_message_in_t)(void *userdata,
                                                  const struct vscp_broker_client *client,
                                                  struct vscp_broker_message *msg);
typedef int (*vscp_broker_plugin_on_message_out_t)(void *userdata,
                                                   const struct vscp_broker_client *receiver,
                                                   struct vscp_broker_message *msg);
typedef void (*vscp_broker_plugin_on_disconnected_t)(void *userdata,
                                                     const struct vscp_broker_client *client,
                                                     int reason);
typedef void (*vscp_broker_plugin_on_tick_t)(void *userdata, int64_t now_ms);
typedef void (*vscp_broker_plugin_on_reload_t)(void *userdata,
                                               const struct vscp_broker_plugin_opt *opts,
                                               int count);

#ifdef __cplusplus
}
#endif

#endif

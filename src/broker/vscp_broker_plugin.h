/*
  vscp_broker_plugin.h

  The plugin interface of the internal MQTT broker of mqttvscpd. A plugin
  is a shared library (.so, .dylib, .dll) with C functions. Only
  vscp_broker_plugin_version is required; the broker uses the others that
  the library exports.

  The broker calls the functions from its own thread, one call at a time.

  This file is part of the VSCP (https://www.vscp.org)

  The MIT License (MIT)

  Copyright (C) 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>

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

#ifndef VSCP_BROKER_PLUGIN_H
#define VSCP_BROKER_PLUGIN_H

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define VSCP_BROKER_PLUGIN_EXPORT __declspec(dllexport)
#else
#define VSCP_BROKER_PLUGIN_EXPORT __attribute__((visibility("default")))
#endif

/* The interface version: vscp_broker_plugin_version must return it */
#define VSCP_BROKER_PLUGIN_VERSION 1

/* Answers of the checks */
#define VSCP_BROKER_PLUGIN_DEFER 0 /* Let the next plugin or the broker's own users and ACLs decide */
#define VSCP_BROKER_PLUGIN_ALLOW 1
#define VSCP_BROKER_PLUGIN_DENY  2

/* Access for acl_check (one of them) */
#define VSCP_BROKER_ACL_READ        1 /* A message to the client */
#define VSCP_BROKER_ACL_WRITE       2 /* A message from the client */
#define VSCP_BROKER_ACL_SUBSCRIBE   4 /* topic is the subscription's filter */
#define VSCP_BROKER_ACL_UNSUBSCRIBE 8

/* Events for client_event */
#define VSCP_BROKER_EVENT_CONNECTED    1
#define VSCP_BROKER_EVENT_DISCONNECTED 2

/* An option from the plugin's "options" object in the configuration */
struct vscp_broker_plugin_opt {
  const char *key;
  const char *value;
};

/* Required. Return VSCP_BROKER_PLUGIN_VERSION. */
typedef int (*vscp_broker_plugin_version_t)(void);

/* Called once after loading. Set *userdata for the other calls. Return 0
   on success; anything else stops the broker from starting. */
typedef int (*vscp_broker_plugin_init_t)(void **userdata, const struct vscp_broker_plugin_opt *opts, int count);

/* Called before the library is unloaded */
typedef void (*vscp_broker_plugin_cleanup_t)(void *userdata);

/* User name and password of a CONNECT. password is NULL when the client
   sent none. address is the client's IP address ("" for a Unix socket). */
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

/* A message published by a client. DENY drops it. */
typedef int (*vscp_broker_plugin_message_t)(void *userdata,
                                            const char *clientid,
                                            const char *username,
                                            const char *topic,
                                            const void *payload,
                                            int payloadlen,
                                            int qos,
                                            int retain);

/* A client connected or disconnected */
typedef void (*vscp_broker_plugin_client_event_t)(void *userdata,
                                                  int event,
                                                  const char *clientid,
                                                  const char *username);

#ifdef __cplusplus
}
#endif

#endif

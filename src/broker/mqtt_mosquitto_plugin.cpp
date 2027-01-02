// mqtt_mosquitto_plugin.cpp
//
// Loads Mosquitto plugins (plugin interface version 5, Mosquitto 2.0) into
// the internal broker. Linux and macOS only.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright © 2000-2027 Ake Hedman, the VSCP project <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// The structures and function names below are the binary interface of
// Mosquitto's plugins (mosquitto_broker.h and mosquitto_plugin.h of
// Mosquitto 2.0, EPL-2.0 OR BSD-3-Clause). No Mosquitto code is used: the
// broker implements the functions itself.
//
// A Mosquitto 2.0 plugin (interface version 5) registers callbacks for
// events from mosquitto_plugin_init() with mosquitto_callback_register().
// MosquittoPlugin keeps those callbacks and calls them from the broker's
// extension hooks, translating between the broker's objects and the event
// structures the plugin expects. The mosquitto_* functions plugins call are
// defined at the end of this file and exported from the daemon. Not
// available on Windows, where plugins can not resolve symbols in the
// executable.

#ifndef WIN32

#include "mqtt_mosquitto_plugin.h"
#include "mqtt_packet.h"
#include "mqtt_plugin.h"
#include "mqtt_topic.h"

#include <spdlog/spdlog.h>

#include <dlfcn.h>

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

struct mosquitto;
struct mqtt5__property;
typedef struct mqtt5__property mosquitto_property;
typedef struct mosquitto_plugin_id_t mosquitto_plugin_id_t;

// From libmosquitto (the broker links it for its bridges)
extern "C" void mosquitto_property_free_all(mosquitto_property **properties);

namespace {

// Error codes (mosquitto.h)
enum {
  MOSQ_ERR_AUTH_CONTINUE = -4,
  MOSQ_ERR_SUCCESS       = 0,
  MOSQ_ERR_NOMEM         = 1,
  MOSQ_ERR_INVAL         = 3,
  MOSQ_ERR_NOT_FOUND     = 6,
  MOSQ_ERR_CONN_LOST     = 7,
  MOSQ_ERR_NOT_SUPPORTED = 10,
  MOSQ_ERR_AUTH          = 11,
  MOSQ_ERR_ACL_DENIED    = 12,
  MOSQ_ERR_PLUGIN_DEFER  = 17,
  MOSQ_ERR_ALREADY_EXISTS = 31
};

// Log levels (mosquitto.h)
enum {
  MOSQ_LOG_INFO    = 1 << 0,
  MOSQ_LOG_NOTICE  = 1 << 1,
  MOSQ_LOG_WARNING = 1 << 2,
  MOSQ_LOG_ERR     = 1 << 3,
  MOSQ_LOG_DEBUG   = 1 << 4
};

// Events (mosquitto_broker.h)
enum {
  MOSQ_EVT_RELOAD            = 1,
  MOSQ_EVT_ACL_CHECK         = 2,
  MOSQ_EVT_BASIC_AUTH        = 3,
  MOSQ_EVT_EXT_AUTH_START    = 4,
  MOSQ_EVT_EXT_AUTH_CONTINUE = 5,
  MOSQ_EVT_CONTROL           = 6,
  MOSQ_EVT_MESSAGE           = 7,
  MOSQ_EVT_PSK_KEY           = 8,
  MOSQ_EVT_TICK              = 9,
  MOSQ_EVT_DISCONNECT        = 10
};

enum { mp_mqtt = 0, mp_mqttsn = 1, mp_websockets = 2 };

struct mosquitto_opt {
  char *key;
  char *value;
};

struct evt_reload {
  void *future;
  struct mosquitto_opt *options;
  int option_count;
  void *future2[4];
};

struct evt_acl_check {
  void *future;
  struct mosquitto *client;
  const char *topic;
  const void *payload;
  mosquitto_property *properties;
  int access;
  uint32_t payloadlen;
  uint8_t qos;
  bool retain;
  void *future2[4];
};

struct evt_basic_auth {
  void *future;
  struct mosquitto *client;
  char *username;
  char *password;
  void *future2[4];
};

struct evt_psk_key {
  void *future;
  struct mosquitto *client;
  const char *hint;
  const char *identity;
  char *key;
  int max_key_len;
  void *future2[4];
};

struct evt_extended_auth {
  void *future;
  struct mosquitto *client;
  const void *data_in;
  void *data_out;
  uint16_t data_in_len;
  uint16_t data_out_len;
  const char *auth_method;
  void *future2[3];
};

struct evt_control {
  void *future;
  struct mosquitto *client;
  const char *topic;
  const void *payload;
  const mosquitto_property *properties;
  char *reason_string;
  uint32_t payloadlen;
  uint8_t qos;
  uint8_t reason_code;
  bool retain;
  void *future2[4];
};

struct evt_message {
  void *future;
  struct mosquitto *client;
  char *topic;
  void *payload;
  mosquitto_property *properties;
  char *reason_string;
  uint32_t payloadlen;
  uint8_t qos;
  uint8_t reason_code;
  bool retain;
  void *future2[4];
};

struct evt_tick {
  void *future;
  long now_ns;
  long next_ns;
  time_t now_s;
  time_t next_s;
  void *future2[4];
};

struct evt_disconnect {
  void *future;
  struct mosquitto *client;
  int reason;
  void *future2[4];
};

typedef int (*generic_callback_t)(int, void *, void *);
typedef int (*plugin_version_t)(int, const int *);
typedef int (*plugin_init_t)(mosquitto_plugin_id_t *, void **, struct mosquitto_opt *, int);
typedef int (*plugin_cleanup_t)(void *, struct mosquitto_opt *, int);

// What "struct mosquitto *" points to while a callback runs. Plugins treat
// it as opaque and read it only through the mosquitto_client_* functions
// below, so a snapshot of the client's data is enough. It lives on the
// stack of the hook that calls the plugin.
struct MosqClient {
  std::string clientId;
  std::string username;
  std::string address;
  int protocolVersion = 0;
  int keepalive       = 0;
  bool cleanStart     = false;
  bool websocket      = false;
  int subCount        = 0;
};

const std::string g_noString;

/// Snapshot of a broker client for a plugin callback
MosqClient
fromExt(const vscpbroker::ExtClient &c)
{
  MosqClient m;
  m.clientId        = c.clientId;
  m.username        = c.username;
  m.address         = c.address;
  m.protocolVersion = c.protocolVersion;
  m.keepalive       = c.keepAlive;
  m.cleanStart      = c.cleanStart;
  m.websocket       = c.websocket;
  m.subCount        = (int) c.subscriptions;
  return m;
}

/// The opaque client pointer a plugin gets
struct mosquitto *
asMosq(MosqClient &c)
{
  return reinterpret_cast<struct mosquitto *>(&c);
}

/// Back from the opaque pointer to the snapshot
const MosqClient *
fromMosq(const struct mosquitto *c)
{
  return reinterpret_cast<const MosqClient *>(c);
}

/*!
  Copy a string to malloc'd memory, as the plugin may free or replace it
  with mosquitto_free(). With emptyIsNull an empty string gives NULL, as
  Mosquitto passes an absent user name.
*/
char *
dupOrNull(const std::string &s, bool emptyIsNull)
{
  if (emptyIsNull && s.empty()) {
    return nullptr;
  }
  char *p = (char *) malloc(s.size() + 1);
  if (p) {
    memcpy(p, s.data(), s.size());
    p[s.size()] = 0;
  }
  return p;
}

} // namespace

namespace vscpbroker {

MosquittoPlugin::MosquittoPlugin() {}

/// Calls mosquitto_plugin_cleanup (only after a successful init) and unloads the library
MosquittoPlugin::~MosquittoPlugin()
{
  if (m_handle) {
    if (m_initDone) {
      auto cleanup = (plugin_cleanup_t) symbol("mosquitto_plugin_cleanup");
      if (cleanup) {
        cleanup(m_userdata, m_opts.empty() ? nullptr : (struct mosquitto_opt *) m_opts.data(), (int) m_opts.size());
      }
    }
    dlclose(m_handle);
  }
}

/// Look up an exported function of the plugin
void *
MosquittoPlugin::symbol(const char *name)
{
  return dlsym(m_handle, name);
}

/*!
  Load a Mosquitto plugin and initialize it. Only interface version 5 is
  supported; a plugin for the old auth plugin interface (version 4 and
  older) is reported as such. The options are passed as Mosquitto passes
  "plugin_opt_*" settings; the strings are kept for the plugin's lifetime,
  as plugins may keep pointers to them. The plugin identifier the plugin
  gets is this object.
  @return true if the plugin was loaded and initialized
*/
bool
MosquittoPlugin::load(const std::string &path,
                      const std::map<std::string, std::string> &options,
                      uint32_t rights,
                      std::string &error)
{
  static_assert(sizeof(std::pair<char *, char *>) == sizeof(struct mosquitto_opt), "mosquitto_opt layout");
  m_path   = path;
  m_rights = rights;
  m_handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!m_handle) {
    const char *e = dlerror();
    error         = "Can not load Mosquitto plugin " + path + ": " + (e ? e : "unknown error");
    return false;
  }
  auto version = (plugin_version_t) symbol("mosquitto_plugin_version");
  auto init    = (plugin_init_t) symbol("mosquitto_plugin_init");
  if (!version || !init) {
    error = symbol("mosquitto_auth_plugin_version")
              ? "Mosquitto plugin " + path + " is for the old interface (version 4 or older), which is not supported"
              : "Mosquitto plugin " + path + " has no mosquitto_plugin_version or mosquitto_plugin_init";
    return false;
  }
  const int supported[] = { 5 };
  int v                 = version(1, supported);
  if (v != 5) {
    error = "Mosquitto plugin " + path + " wants interface version " + std::to_string(v) + ", the broker has 5";
    return false;
  }
  // Options as Mosquitto passes them ("plugin_opt_key value")
  m_optStrings.clear();
  for (auto const &o : options) {
    m_optStrings.push_back(o.first);
    m_optStrings.push_back(o.second);
  }
  m_opts.clear();
  for (size_t i = 0; i < m_optStrings.size(); i += 2) {
    m_opts.emplace_back(&m_optStrings[i][0], &m_optStrings[i + 1][0]);
  }
  int rc = init(reinterpret_cast<mosquitto_plugin_id_t *>(this),
                &m_userdata,
                m_opts.empty() ? nullptr : (struct mosquitto_opt *) m_opts.data(),
                (int) m_opts.size());
  if (rc != MOSQ_ERR_SUCCESS) {
    error = "Mosquitto plugin " + path + " init failed (" + std::to_string(rc) + ")";
    return false;
  }
  m_initDone = true;
  return true;
}

/*!
  mosquitto_callback_register: add a callback for an event. A control
  callback needs a "$CONTROL/..." topic, which must not be taken by
  another callback; extended authentication callbacks may name the method
  they handle.
  @return A MOSQ_ERR_xxx code
*/
int
MosquittoPlugin::registerCallback(int event, void *cb, const void *eventData, void *userdata)
{
  if (!cb || event < MOSQ_EVT_RELOAD || event > MOSQ_EVT_DISCONNECT) {
    return MOSQ_ERR_INVAL;
  }
  Callback c;
  c.event    = event;
  c.cb       = cb;
  c.userdata = userdata;
  if (event == MOSQ_EVT_CONTROL) {
    if (!eventData || strncmp((const char *) eventData, "$CONTROL/", 9) != 0) {
      return MOSQ_ERR_INVAL;
    }
    c.data = (const char *) eventData;
  }
  else if ((event == MOSQ_EVT_EXT_AUTH_START || event == MOSQ_EVT_EXT_AUTH_CONTINUE) && eventData) {
    c.data = (const char *) eventData;
  }
  for (auto const &x : m_callbacks) {
    if (x.event == event && (x.cb == cb || (event == MOSQ_EVT_CONTROL && x.data == c.data))) {
      return MOSQ_ERR_ALREADY_EXISTS;
    }
  }
  m_callbacks.push_back(c);
  return MOSQ_ERR_SUCCESS;
}

/// mosquitto_callback_unregister: remove a callback
int
MosquittoPlugin::unregisterCallback(int event, void *cb, const void * /*eventData*/)
{
  for (auto it = m_callbacks.begin(); it != m_callbacks.end(); ++it) {
    if (it->event == event && it->cb == cb) {
      m_callbacks.erase(it);
      return MOSQ_ERR_SUCCESS;
    }
  }
  return MOSQ_ERR_NOT_FOUND;
}

/// Call one registered callback
int
MosquittoPlugin::call(const Callback &cb, int event, void *data)
{
  return ((generic_callback_t) cb.cb)(event, data, cb.userdata);
}

/// The broker hooks needed for the callbacks the plugin registered
unsigned
MosquittoPlugin::hooks(void) const
{
  unsigned h = 0;
  for (auto const &c : m_callbacks) {
    switch (c.event) {
      case MOSQ_EVT_MESSAGE:
        h |= HOOK_MESSAGE_IN;
        break;
      case MOSQ_EVT_DISCONNECT:
        h |= HOOK_DISCONNECT;
        break;
      case MOSQ_EVT_TICK:
        h |= HOOK_TICK;
        break;
      case MOSQ_EVT_RELOAD:
        h |= HOOK_RELOAD;
        break;
      case MOSQ_EVT_EXT_AUTH_START:
      case MOSQ_EVT_EXT_AUTH_CONTINUE:
        h |= HOOK_EXT_AUTH;
        break;
      case MOSQ_EVT_PSK_KEY:
        h |= HOOK_PSK;
        break;
    }
  }
  return h;
}

/*!
  MOSQ_EVT_BASIC_AUTH: the first callback that does not defer decides. The
  user name and password are passed as malloc'd copies, as in Mosquitto.
*/
ExtDecision
MosquittoPlugin::authenticate(const std::string &clientId,
                              const std::string &username,
                              const std::optional<std::string> &password,
                              const std::string &address,
                              BrokerUserPtr &user)
{
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_BASIC_AUTH) {
      continue;
    }
    MosqClient mc;
    mc.clientId = clientId;
    mc.username = username;
    mc.address  = address;
    evt_basic_auth ev;
    memset(&ev, 0, sizeof(ev));
    ev.client   = asMosq(mc);
    ev.username = dupOrNull(username, true);
    ev.password = password ? dupOrNull(*password, false) : nullptr;
    int rc      = call(cb, MOSQ_EVT_BASIC_AUTH, &ev);
    free(ev.username);
    free(ev.password);
    if (rc == MOSQ_ERR_PLUGIN_DEFER) {
      continue;
    }
    if (rc == MOSQ_ERR_SUCCESS) {
      if (!username.empty()) {
        user = makeExtensionUser(username, m_rights, userSource());
      }
      return EXT_ALLOW;
    }
    return EXT_DENY;
  }
  return EXT_DEFER;
}

/*!
  MOSQ_EVT_ACL_CHECK: the first callback that does not defer decides.
*/
ExtDecision
MosquittoPlugin::aclCheck(const BrokerUser *user,
                          const std::string &username,
                          const std::string &clientId,
                          const std::string &topic,
                          uint8_t access)
{
  bool deferred = false;
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_ACL_CHECK) {
      continue;
    }
    MosqClient mc;
    mc.clientId = clientId;
    mc.username = username;
    evt_acl_check ev;
    memset(&ev, 0, sizeof(ev));
    ev.client = asMosq(mc);
    ev.topic  = topic.c_str();
    ev.access = access & (ACL_READ | ACL_WRITE | ACL_SUBSCRIBE | ACL_UNSUBSCRIBE);
    int rc    = call(cb, MOSQ_EVT_ACL_CHECK, &ev);
    if (rc == MOSQ_ERR_PLUGIN_DEFER) {
      deferred = true;
      continue;
    }
    return rc == MOSQ_ERR_SUCCESS ? EXT_ALLOW : EXT_DENY;
  }
  // As in Mosquitto, where a check all plugins defer is a denial: for the
  // clients this plugin logged in. Others go on to the broker's own ACLs.
  if (deferred && user && user->source == userSource()) {
    return EXT_DENY;
  }
  return EXT_DEFER;
}

/*!
  MOSQ_EVT_EXT_AUTH_START / _CONTINUE: MQTT 5 enhanced authentication for
  the methods the plugin handles. Data the plugin returns (data_out,
  malloc'd by the plugin) is the next AUTH packet's data.
*/
ExtAuthResult
MosquittoPlugin::extendedAuth(bool start,
                              const ExtClient &client,
                              const std::string &method,
                              const std::string &dataIn,
                              std::string &dataOut,
                              BrokerUserPtr &user)
{
  int event = start ? MOSQ_EVT_EXT_AUTH_START : MOSQ_EVT_EXT_AUTH_CONTINUE;
  for (auto const &cb : m_callbacks) {
    if (cb.event != event || (!cb.data.empty() && cb.data != method)) {
      continue;
    }
    MosqClient mc = fromExt(client);
    evt_extended_auth ev;
    memset(&ev, 0, sizeof(ev));
    ev.client      = asMosq(mc);
    ev.data_in     = dataIn.empty() ? nullptr : dataIn.data();
    ev.data_in_len = (uint16_t) std::min<size_t>(dataIn.size(), 65535);
    ev.auth_method = method.c_str();
    int rc         = call(cb, event, &ev);
    if (ev.data_out) {
      dataOut.assign((const char *) ev.data_out, ev.data_out_len);
      free(ev.data_out);
    }
    if (rc == MOSQ_ERR_NOT_SUPPORTED || rc == MOSQ_ERR_PLUGIN_DEFER) {
      dataOut.clear();
      continue;
    }
    if (rc == MOSQ_ERR_AUTH_CONTINUE) {
      return EXT_AUTH_CONTINUE;
    }
    if (rc == MOSQ_ERR_SUCCESS) {
      if (!client.username.empty()) {
        user = makeExtensionUser(client.username, m_rights, userSource());
      }
      return EXT_AUTH_SUCCESS;
    }
    return EXT_AUTH_FAIL;
  }
  return EXT_AUTH_NOT_SUPPORTED;
}

/*!
  MOSQ_EVT_PSK_KEY: the pre-shared key for a TLS-PSK identity. The plugin
  writes the key as hex text; it is returned as raw bytes.
  @return true if a callback gave a valid key
*/
bool
MosquittoPlugin::pskKey(const std::string &hint, const std::string &identity, std::string &key)
{
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_PSK_KEY) {
      continue;
    }
    MosqClient mc;
    char hex[1025];
    memset(hex, 0, sizeof(hex));
    evt_psk_key ev;
    memset(&ev, 0, sizeof(ev));
    ev.client      = asMosq(mc);
    ev.hint        = hint.c_str();
    ev.identity    = identity.c_str();
    ev.key         = hex;
    ev.max_key_len = (int) sizeof(hex) - 1;
    int rc         = call(cb, MOSQ_EVT_PSK_KEY, &ev);
    if (rc == MOSQ_ERR_PLUGIN_DEFER) {
      continue;
    }
    if (rc != MOSQ_ERR_SUCCESS) {
      return false;
    }
    std::string h(hex);
    if (h.empty() || h.size() % 2 || h.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
      spdlog::warn("MQTT broker: Mosquitto plugin {} gave a PSK key that is not hex", m_path);
      return false;
    }
    key.clear();
    for (size_t i = 0; i < h.size(); i += 2) {
      key.push_back((char) strtol(h.substr(i, 2).c_str(), nullptr, 16));
    }
    return true;
  }
  return false;
}

/*!
  MOSQ_EVT_MESSAGE: every message callback is called in turn until one
  refuses the message. A callback may replace the topic and payload with
  memory it allocated, and change QoS and retain; the changes are copied
  back to the message and all buffers are freed here, as Mosquitto does.
*/
ExtDecision
MosquittoPlugin::messageIn(const ExtClient &client, ExtMessage &msg)
{
  bool any = false;
  for (auto const &cb : m_callbacks) {
    any = any || cb.event == MOSQ_EVT_MESSAGE;
  }
  if (!any) {
    return EXT_DEFER;
  }
  MosqClient mc = fromExt(client);
  const Message &m = msg.msg();
  evt_message ev;
  memset(&ev, 0, sizeof(ev));
  ev.client       = asMosq(mc);
  char *topic     = dupOrNull(m.topic, false);
  void *payload   = m.payload.empty() ? nullptr : malloc(m.payload.size());
  if (payload) {
    memcpy(payload, m.payload.data(), m.payload.size());
  }
  ev.topic      = topic;
  ev.payload    = payload;
  ev.payloadlen = (uint32_t) m.payload.size();
  ev.qos        = m.qos;
  ev.retain     = m.retain;
  int rc        = MOSQ_ERR_SUCCESS;
  for (auto const &cb : m_callbacks) {
    if (cb.event == MOSQ_EVT_MESSAGE) {
      rc = call(cb, MOSQ_EVT_MESSAGE, &ev);
      if (rc != MOSQ_ERR_SUCCESS) {
        break;
      }
    }
  }
  // The plugin may have replaced the topic and payload (with mosquitto_malloc'd
  // memory). What it gives back is checked as a client's PUBLISH would be: a
  // wildcard or non UTF-8 topic, a QoS above 2 or a payload too big for a
  // packet would be sent on as a broken packet, so the message is dropped.
  if (rc == MOSQ_ERR_SUCCESS) {
    if ((ev.topic != topic && (!ev.topic || !isValidTopicName(ev.topic))) || (ev.qos > 2) ||
        ((ev.payload != payload || ev.payloadlen != m.payload.size()) &&
         ((ev.payloadlen > MAX_PLUGIN_PAYLOAD) || (ev.payloadlen && !ev.payload)))) {
      spdlog::warn("MQTT broker: Mosquitto plugin returned an invalid message (topic, QoS or payload); dropped");
      rc = MOSQ_ERR_INVAL;
    }
  }
  if (rc == MOSQ_ERR_SUCCESS) {
    if (ev.topic != topic && ev.topic) {
      msg.setTopic(ev.topic);
    }
    if (ev.payload != payload || ev.payloadlen != m.payload.size()) {
      msg.setPayload(ev.payload ? std::string((const char *) ev.payload, ev.payloadlen) : std::string());
    }
    if (ev.qos != msg.qos()) {
      msg.setQos(ev.qos);
    }
    if (ev.retain != msg.retain()) {
      msg.setRetain(ev.retain);
    }
  }
  if (ev.topic != topic) {
    free(ev.topic);
  }
  if (ev.payload != payload) {
    free(ev.payload);
  }
  free(topic);
  free(payload);
  free(ev.reason_string);
  if (ev.properties) {
    mosquitto_property_free_all(&ev.properties);
  }
  return rc == MOSQ_ERR_SUCCESS ? EXT_DEFER : EXT_DENY;
}

/// MOSQ_EVT_DISCONNECT: a client went away (normally or lost)
void
MosquittoPlugin::disconnected(const ExtClient &client, int reason)
{
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_DISCONNECT) {
      continue;
    }
    MosqClient mc = fromExt(client);
    evt_disconnect ev;
    memset(&ev, 0, sizeof(ev));
    ev.client = asMosq(mc);
    ev.reason = reason == EXT_DISCONNECT_NORMAL ? MOSQ_ERR_SUCCESS : MOSQ_ERR_CONN_LOST;
    call(cb, MOSQ_EVT_DISCONNECT, &ev);
  }
}

/// MOSQ_EVT_TICK, called about once a second
void
MosquittoPlugin::tick(int64_t nowMs)
{
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_TICK) {
      continue;
    }
    evt_tick ev;
    memset(&ev, 0, sizeof(ev));
    ev.now_s   = (time_t) (nowMs / 1000);
    ev.now_ns  = (long) ((nowMs % 1000) * 1000000);
    ev.next_s  = ev.now_s;
    ev.next_ns = ev.now_ns + 100000000;
    call(cb, MOSQ_EVT_TICK, &ev);
  }
}

/// MOSQ_EVT_RELOAD (SIGHUP), with the plugin's options
void
MosquittoPlugin::reload(void)
{
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_RELOAD) {
      continue;
    }
    evt_reload ev;
    memset(&ev, 0, sizeof(ev));
    ev.options      = m_opts.empty() ? nullptr : (struct mosquitto_opt *) m_opts.data();
    ev.option_count = (int) m_opts.size();
    call(cb, MOSQ_EVT_RELOAD, &ev);
  }
}

/// The $CONTROL topics the plugin handles (for mosquitto_ctrl)
std::vector<std::string>
MosquittoPlugin::controlTopics(void) const
{
  std::vector<std::string> topics;
  for (auto const &cb : m_callbacks) {
    if (cb.event == MOSQ_EVT_CONTROL) {
      topics.push_back(cb.data);
    }
  }
  return topics;
}

/*!
  MOSQ_EVT_CONTROL: a message to one of the plugin's $CONTROL topics. The
  broker checks beforehand that the client may use it.
*/
void
MosquittoPlugin::control(const ExtClient &client, const std::string &topic, const std::string &payload)
{
  for (auto const &cb : m_callbacks) {
    if (cb.event != MOSQ_EVT_CONTROL || cb.data != topic) {
      continue;
    }
    MosqClient mc = fromExt(client);
    evt_control ev;
    memset(&ev, 0, sizeof(ev));
    ev.client     = asMosq(mc);
    ev.topic      = topic.c_str();
    ev.payload    = payload.data();
    ev.payloadlen = (uint32_t) payload.size();
    call(cb, MOSQ_EVT_CONTROL, &ev);
    free(ev.reason_string);
  }
}

} // namespace vscpbroker

///////////////////////////////////////////////////////////////////////////////
// The functions of mosquitto_broker.h. The daemon exports them, so the
// plugin finds them when it is loaded.
//

#define MOSQ_API extern "C" __attribute__((visibility("default")))

/// Register an event callback; identifier is the MosquittoPlugin
MOSQ_API int
mosquitto_callback_register(mosquitto_plugin_id_t *identifier,
                            int event,
                            generic_callback_t cb_func,
                            const void *event_data,
                            void *userdata)
{
  if (!identifier) {
    return MOSQ_ERR_INVAL;
  }
  return reinterpret_cast<vscpbroker::MosquittoPlugin *>(identifier)->registerCallback(event,
                                                                                       (void *) cb_func,
                                                                                       event_data,
                                                                                       userdata);
}

/// Remove an event callback
MOSQ_API int
mosquitto_callback_unregister(mosquitto_plugin_id_t *identifier,
                              int event,
                              generic_callback_t cb_func,
                              const void *event_data)
{
  if (!identifier) {
    return MOSQ_ERR_INVAL;
  }
  return reinterpret_cast<vscpbroker::MosquittoPlugin *>(identifier)->unregisterCallback(event,
                                                                                         (void *) cb_func,
                                                                                         event_data);
}

// Memory functions: plain C allocation, so memory can pass between plugin and broker
MOSQ_API void *
mosquitto_calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}

MOSQ_API void
mosquitto_free(void *mem)
{
  free(mem);
}

MOSQ_API void *
mosquitto_malloc(size_t size)
{
  return malloc(size);
}

MOSQ_API void *
mosquitto_realloc(void *ptr, size_t size)
{
  return realloc(ptr, size);
}

MOSQ_API char *
mosquitto_strdup(const char *s)
{
  return s ? strdup(s) : nullptr;
}

/// Log a printf style message (at most 1023 characters) at a MOSQ_LOG_xxx level
MOSQ_API void
mosquitto_log_printf(int level, const char *fmt, ...)
{
  if (!fmt) {
    return;
  }
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (level & MOSQ_LOG_ERR) {
    spdlog::error("MQTT broker plugin: {}", buf);
  }
  else if (level & MOSQ_LOG_WARNING) {
    spdlog::warn("MQTT broker plugin: {}", buf);
  }
  else if (level & (MOSQ_LOG_INFO | MOSQ_LOG_NOTICE)) {
    spdlog::info("MQTT broker plugin: {}", buf);
  }
  else {
    spdlog::debug("MQTT broker plugin: {}", buf);
  }
}

// Client information for the "struct mosquitto *" of a callback. All
// accept a null client.
MOSQ_API const char *
mosquitto_client_address(const struct mosquitto *client)
{
  return client ? fromMosq(client)->address.c_str() : nullptr;
}

MOSQ_API bool
mosquitto_client_clean_session(const struct mosquitto *client)
{
  return client ? fromMosq(client)->cleanStart : true;
}

MOSQ_API const char *
mosquitto_client_id(const struct mosquitto *client)
{
  return client ? fromMosq(client)->clientId.c_str() : nullptr;
}

MOSQ_API int
mosquitto_client_keepalive(const struct mosquitto *client)
{
  return client ? fromMosq(client)->keepalive : -1;
}

MOSQ_API void *
mosquitto_client_certificate(const struct mosquitto * /*client*/)
{
  return nullptr; // Not available to plugins
}

MOSQ_API int
mosquitto_client_protocol(const struct mosquitto *client)
{
  return client && fromMosq(client)->websocket ? mp_websockets : mp_mqtt;
}

MOSQ_API int
mosquitto_client_protocol_version(const struct mosquitto *client)
{
  return client ? fromMosq(client)->protocolVersion : 0;
}

MOSQ_API int
mosquitto_client_sub_count(const struct mosquitto *client)
{
  return client ? fromMosq(client)->subCount : 0;
}

MOSQ_API const char *
mosquitto_client_username(const struct mosquitto *client)
{
  if (!client || fromMosq(client)->username.empty()) {
    return nullptr;
  }
  return fromMosq(client)->username.c_str();
}

/// Changing the user name from a Mosquitto plugin is not supported
MOSQ_API int
mosquitto_set_username(struct mosquitto * /*client*/, const char * /*username*/)
{
  return MOSQ_ERR_NOT_SUPPORTED;
}

/// Disconnect a client (with_will is ignored: the will is sent as for a lost connection)
MOSQ_API int
mosquitto_kick_client_by_clientid(const char *clientid, bool /*with_will*/)
{
  return vscpbroker::PluginHost::kickClient(clientid ? clientid : "") ? MOSQ_ERR_SUCCESS : MOSQ_ERR_INVAL;
}

/// Disconnect every client of a user
MOSQ_API int
mosquitto_kick_client_by_username(const char *username, bool /*with_will*/)
{
  return vscpbroker::PluginHost::kickUser(username ? username : "") ? MOSQ_ERR_SUCCESS : MOSQ_ERR_INVAL;
}

namespace {

/*!
  Common part of mosquitto_broker_publish and _copy: publish to everyone,
  or with a client identifier to that client only (never retained). MQTT 5
  properties are not used and are freed, as the broker takes ownership of
  them on success.
*/
int
brokerPublish(const char *clientid,
              const char *topic,
              int payloadlen,
              const void *payload,
              int qos,
              bool retain,
              mosquitto_property *properties)
{
  if (!topic || payloadlen < 0 || (payloadlen > 0 && !payload) || qos < 0 || qos > 2 ||
      (size_t) payloadlen > vscpbroker::MAX_PLUGIN_PAYLOAD || !vscpbroker::isValidTopicName(topic)) {
    return MOSQ_ERR_INVAL;
  }
  vscpbroker::Message m;
  m.topic   = topic;
  m.payload = std::string((const char *) payload, (size_t) payloadlen);
  m.qos     = (uint8_t) qos;
  m.retain  = retain && !clientid;
  bool ok   = clientid ? vscpbroker::PluginHost::publishTo(clientid, m) : vscpbroker::PluginHost::publish(m);
  if (!ok) {
    return MOSQ_ERR_INVAL;
  }
  if (properties) {
    mosquitto_property_free_all(&properties);
  }
  return MOSQ_ERR_SUCCESS;
}

} // namespace

/// Publish, taking ownership of the payload (freed on success)
MOSQ_API int
mosquitto_broker_publish(const char *clientid,
                         const char *topic,
                         int payloadlen,
                         void *payload,
                         int qos,
                         bool retain,
                         mosquitto_property *properties)
{
  int rc = brokerPublish(clientid, topic, payloadlen, payload, qos, retain, properties);
  if (rc == MOSQ_ERR_SUCCESS) {
    free(payload); // The broker owns it now
  }
  return rc;
}

/// Publish a copy of the payload; the caller keeps it
MOSQ_API int
mosquitto_broker_publish_copy(const char *clientid,
                              const char *topic,
                              int payloadlen,
                              const void *payload,
                              int qos,
                              bool retain,
                              mosquitto_property *properties)
{
  return brokerPublish(clientid, topic, payloadlen, payload, qos, retain, properties);
}

#endif // WIN32

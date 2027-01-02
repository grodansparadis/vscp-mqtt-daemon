// mqtt_plugin.cpp
//
// Loads a broker plugin (see vscp_broker_plugin.h).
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

// Native broker plugins (shared libraries with the C interface in
// vscp_broker_plugin.h, versions 1 and 2) and the API the broker offers
// them.
//
// A plugin exports vscp_broker_plugin_version() and any of the hook
// functions; the hooks it has decide which broker events it is called for.
// Hooks get C views (vscp_broker_client, vscp_broker_message) of the
// broker's own objects. The views point into those objects and are valid
// only during the call. Their "internal" field leads back to the C++
// object, which is how the API functions (set topic, set payload, ...)
// change a message in place.
//

#ifdef WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "mqtt_plugin.h"
#include "mqtt_packet.h"
#include "mqtt_broker.h"
#include "mqtt_template.h"
#include "mqtt_topic.h"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

namespace vscpbroker {

///////////////////////////////////////////////////////////////////////////////
// PluginHost
//

// PluginHost lets plugins act on the running broker from any thread. The
// broker pointer is set when the broker starts and cleared before it is
// destroyed; every action is posted to the broker thread.
std::mutex PluginHost::s_mutex;
Broker *PluginHost::s_broker = nullptr;

/// Set the broker plugins act on (nullptr while there is none)
void
PluginHost::set(Broker *broker)
{
  std::lock_guard<std::mutex> lock(s_mutex);
  s_broker = broker;
}

/*!
  Publish a message as the broker (no client, no ACL check).
  @return false for an invalid topic or when no broker is running
*/
bool
PluginHost::publish(const Message &msg)
{
  if (msg.topic.empty() || !isValidTopicName(msg.topic)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(s_mutex);
  if (!s_broker) {
    return false;
  }
  Broker *b = s_broker;
  b->post([b, msg]() { b->publish(msg); });
  return true;
}

/// Send a message to one client only, if it is connected
bool
PluginHost::publishTo(const std::string &clientId, const Message &msg)
{
  if (msg.topic.empty() || !isValidTopicName(msg.topic)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(s_mutex);
  if (!s_broker) {
    return false;
  }
  Broker *b = s_broker;
  b->post([b, clientId, msg]() { b->publishToClient(clientId, msg); });
  return true;
}

/// Disconnect a client by client identifier
bool
PluginHost::kickClient(const std::string &clientId)
{
  std::lock_guard<std::mutex> lock(s_mutex);
  if (!s_broker) {
    return false;
  }
  Broker *b = s_broker;
  b->post([b, clientId]() { b->disconnectClient(clientId); });
  return true;
}

/// Disconnect every client logged in as a user
bool
PluginHost::kickUser(const std::string &username)
{
  std::lock_guard<std::mutex> lock(s_mutex);
  if (!s_broker) {
    return false;
  }
  Broker *b = s_broker;
  b->post([b, username]() { b->disconnectUser(username); });
  return true;
}

/*!
  The hook bit for a hook name in a plugin's "hooks" configuration list.
  @return The HOOK_xxx bit, 0 for an unknown name
*/
unsigned
pluginHookBit(const std::string &name)
{
  static const std::map<std::string, unsigned> bits = {
    { "connecting", HOOK_CONNECTING }, { "connected", HOOK_CONNECTED },     { "disconnected", HOOK_DISCONNECT },
    { "subscribe", HOOK_SUBSCRIBE },   { "unsubscribe", HOOK_UNSUBSCRIBE }, { "message_in", HOOK_MESSAGE_IN },
    { "message_out", HOOK_MESSAGE_OUT }, { "tick", HOOK_TICK },             { "reload", HOOK_RELOAD },
  };
  auto it = bits.find(name);
  return it == bits.end() ? 0 : it->second;
}

///////////////////////////////////////////////////////////////////////////////
// The C structures the hooks get
//

namespace {

/*!
  A client as a plugin sees it, together with the C++ object it was made
  from. editable is set only in the connecting hook, where the plugin may
  change the user name.
*/
struct ClientBox {
  vscp_broker_client c;
  const ExtClient *ec = nullptr;
  ExtClient *editable = nullptr; // Connecting only
};

/*!
  A message as a plugin sees it. em is set in the message hooks, where the
  plugin may change the message; ro is used for a read-only message.
*/
struct MessageBox {
  vscp_broker_message m;
  ExtMessage *em = nullptr; // In the message hooks: may be changed
  const Message *ro = nullptr;
};

/// Fill a client view; the strings point into ec, which must outlive the call
void
fillClient(ClientBox &box, const ExtClient &ec)
{
  memset(&box.c, 0, sizeof(box.c));
  box.ec                  = &ec;
  box.c.clientid          = ec.clientId.c_str();
  box.c.username          = ec.username.c_str();
  box.c.address           = ec.address.c_str();
  box.c.listener          = ec.listener.c_str();
  box.c.protocol_version  = ec.protocolVersion;
  box.c.keepalive         = ec.keepAlive;
  box.c.clean_start       = ec.cleanStart ? 1 : 0;
  box.c.websocket         = ec.websocket ? 1 : 0;
  box.c.bridge            = ec.bridge ? 1 : 0;
  box.c.vscp_rights       = ec.rights;
  box.c.subscriptions     = (int) ec.subscriptions;
  box.c.internal          = &box;
}

/// (Re)point a message view at the message, after it was created or changed
void
refreshMessage(MessageBox &box)
{
  const Message &m          = box.em ? box.em->msg() : *box.ro;
  box.m.topic               = m.topic.c_str();
  box.m.payload             = m.payload.data();
  box.m.payloadlen          = (int) m.payload.size();
  box.m.qos                 = m.qos;
  box.m.retain              = m.retain ? 1 : 0;
  box.m.origin_clientid     = m.originClientId.c_str();
  box.m.internal            = &box;
}

/// Fill a message view for an editable message
void
fillMessage(MessageBox &box, ExtMessage &em)
{
  memset(&box.m, 0, sizeof(box.m));
  box.em = &em;
  refreshMessage(box);
}

/// The box behind a message view, if the message may be changed in this hook
MessageBox *
editableBox(vscp_broker_message *msg)
{
  if (!msg || !msg->internal) {
    return nullptr;
  }
  MessageBox *box = (MessageBox *) msg->internal;
  return box->em ? box : nullptr;
}

// The API functions (vscp_broker_api). Each checks its arguments, as they
// come from plugin code; -1 means refused.

/// Write a line to the daemon log at a VSCP_BROKER_LOG_xxx level
void
apiLog(int level, const char *text)
{
  if (!text) {
    return;
  }
  switch (level) {
    case VSCP_BROKER_LOG_DEBUG:
      spdlog::debug("MQTT broker plugin: {}", text);
      break;
    case VSCP_BROKER_LOG_WARNING:
      spdlog::warn("MQTT broker plugin: {}", text);
      break;
    case VSCP_BROKER_LOG_ERROR:
      spdlog::error("MQTT broker plugin: {}", text);
      break;
    default:
      spdlog::info("MQTT broker plugin: {}", text);
  }
}

/// Publish a message as the broker; the QoS is clamped to 0-2
int
apiPublish(const char *topic, const void *payload, int len, int qos, int retain)
{
  if (!topic || len < 0 || (len && !payload) || (size_t) len > MAX_PLUGIN_PAYLOAD) {
    return -1;
  }
  Message m;
  m.topic   = topic;
  m.payload = std::string((const char *) payload, (size_t) len);
  m.qos     = (uint8_t) (qos < 0 ? 0 : (qos > 2 ? 2 : qos));
  m.retain  = retain != 0;
  return PluginHost::publish(m) ? 0 : -1;
}

/// Disconnect a client by client identifier
int
apiKickClient(const char *clientId)
{
  return clientId && PluginHost::kickClient(clientId) ? 0 : -1;
}

/// Disconnect all clients of a user
int
apiKickUser(const char *username)
{
  return username && PluginHost::kickUser(username) ? 0 : -1;
}

/// Change the topic of the message in a message hook
int
apiSetTopic(vscp_broker_message *msg, const char *topic)
{
  MessageBox *box = editableBox(msg);
  if (!box || !topic || !*topic || !isValidTopicName(topic)) {
    return -1;
  }
  box->em->setTopic(topic);
  refreshMessage(*box);
  return 0;
}

/// Change the payload of the message in a message hook
int
apiSetPayload(vscp_broker_message *msg, const void *payload, int len)
{
  MessageBox *box = editableBox(msg);
  if (!box || len < 0 || (len && !payload) || (size_t) len > MAX_PLUGIN_PAYLOAD) {
    return -1;
  }
  box->em->setPayload(std::string((const char *) payload, (size_t) len));
  refreshMessage(*box);
  return 0;
}

/// Change the QoS of the message in a message hook
int
apiSetQos(vscp_broker_message *msg, int qos)
{
  MessageBox *box = editableBox(msg);
  if (!box || qos < 0 || qos > 2) {
    return -1;
  }
  box->em->setQos((uint8_t) qos);
  refreshMessage(*box);
  return 0;
}

/// Change the retain flag of the message in a message hook
int
apiSetRetain(vscp_broker_message *msg, int retain)
{
  MessageBox *box = editableBox(msg);
  if (!box) {
    return -1;
  }
  box->em->setRetain(retain != 0);
  refreshMessage(*box);
  return 0;
}

/// Change the user name of a client in the connecting hook (UTF-8, at most
/// 65535 bytes, as a user name in CONNECT)
int
apiSetUsername(vscp_broker_client *client, const char *username)
{
  if (!client || !client->internal || !username) {
    return -1;
  }
  std::string name(username);
  if ((name.size() > 65535) || !isValidUtf8(name)) {
    return -1;
  }
  ClientBox *box = (ClientBox *) client->internal;
  if (!box->editable || !box->editable->newUsername) {
    return -1;
  }
  *box->editable->newUsername = username;
  return 0;
}

/// Set a template variable; a null value removes it
int
apiSetVariable(const char *name, const char *value)
{
  if (!name || !*name) {
    return -1;
  }
  if (value) {
    TemplateVariables::instance().set(name, value);
  }
  else {
    TemplateVariables::instance().erase(name);
  }
  return 0;
}

/*!
  Get a template variable into buf (truncated and NUL terminated).
  @return The full length of the value, or -1 if it is not set
*/
int
apiGetVariable(const char *name, char *buf, int buflen)
{
  std::string v;
  if (!name || !TemplateVariables::instance().get(name, v)) {
    return -1;
  }
  if (buf && buflen > 0) {
    size_t n = std::min(v.size(), (size_t) buflen - 1);
    memcpy(buf, v.data(), n);
    buf[n] = 0;
  }
  return (int) v.size();
}

/*!
  Compile a template for the plugin. Free it with apiTemplateFree().
  @return The template, or null (the error text in error)
*/
vscp_broker_template *
apiTemplateCompile(const char *text, char *error, int errorlen)
{
  auto *t = new Template();
  std::string err;
  if (!text || !t->compile(text, err)) {
    if (error && errorlen > 0) {
      snprintf(error, (size_t) errorlen, "%s", text ? err.c_str() : "No template");
    }
    delete t;
    return nullptr;
  }
  return (vscp_broker_template *) t;
}

/// Free a template from apiTemplateCompile()
void
apiTemplateFree(vscp_broker_template *tpl)
{
  delete (Template *) tpl;
}

/*!
  Render a template for a client and message (either may be null). The
  result lives in a per-thread buffer, valid until the next call in the same
  thread.
  @param len Receives the length (the result may contain NUL bytes)
*/
const char *
apiTemplateRender(const vscp_broker_template *tpl,
                  const vscp_broker_client *client,
                  const vscp_broker_message *msg,
                  int *len)
{
  thread_local std::string out;
  out.clear();
  if (tpl) {
    const ExtClient *ec = (client && client->internal) ? ((const ClientBox *) client->internal)->ec : nullptr;
    const Message *m    = nullptr;
    if (msg && msg->internal) {
      const MessageBox *box = (const MessageBox *) msg->internal;
      m                     = box->em ? &box->em->msg() : box->ro;
    }
    MessageContext ctx(ec, m);
    ((const Template *) tpl)->render(ctx, out);
  }
  if (len) {
    *len = (int) out.size();
  }
  return out.c_str();
}

/// The API table given to version 2 plugins at init
const vscp_broker_api g_api = {
  2,
  apiLog,
  apiPublish,
  apiKickClient,
  apiKickUser,
  apiSetTopic,
  apiSetPayload,
  apiSetQos,
  apiSetRetain,
  apiSetUsername,
  apiSetVariable,
  apiGetVariable,
  apiTemplateCompile,
  apiTemplateFree,
  apiTemplateRender,
};

/// Map a plugin return code to an extension decision
ExtDecision
toDecision(int rc)
{
  if (rc == VSCP_BROKER_PLUGIN_ALLOW) {
    return EXT_ALLOW;
  }
  if (rc == VSCP_BROKER_PLUGIN_DENY) {
    return EXT_DENY;
  }
  return EXT_DEFER;
}

} // namespace

/// The API table (for the Mosquitto plugin adapter and the tests)
const vscp_broker_api *
Plugin::api(void)
{
  return &g_api;
}

///////////////////////////////////////////////////////////////////////////////
// Plugin
//

/// Calls the plugin's cleanup (only if its init succeeded) and unloads it
Plugin::~Plugin()
{
  if (m_cleanup) {
    m_cleanup(m_userdata);
  }
  if (m_handle) {
#ifdef WIN32
    FreeLibrary((HMODULE) m_handle);
#else
    dlclose(m_handle);
#endif
  }
}

/// Look up an exported function of the plugin
void *
Plugin::symbol(const char *name)
{
#ifdef WIN32
  return (void *) GetProcAddress((HMODULE) m_handle, name);
#else
  return dlsym(m_handle, name);
#endif
}

/// The configured options as the key/value array the plugin gets
std::vector<vscp_broker_plugin_opt>
Plugin::optionList(void) const
{
  std::vector<vscp_broker_plugin_opt> opts;
  for (auto const &o : m_options) {
    opts.push_back({ o.first.c_str(), o.second.c_str() });
  }
  return opts;
}

/*!
  Load a plugin library and initialize it.

  The interface version must be 1 or 2. The hooks the library exports,
  limited to hookMask (the "hooks" configuration), decide which events it
  is called for. init() gets the options (and, for version 2, the API
  table); cleanup() is called later only if init() succeeded.
  @param path Path of the shared library
  @param options Options from the configuration
  @param rights VSCP rights of the users the plugin logs in
  @param hookMask The hooks the plugin may use
  @param error Receives a description on failure
  @return true if the plugin was loaded and initialized
*/
bool
Plugin::load(const std::string &path,
             const std::map<std::string, std::string> &options,
             uint32_t rights,
             unsigned hookMask,
             std::string &error)
{
  m_path    = path;
  m_rights  = rights;
  m_options = options;
#ifdef WIN32
  std::string winPath = path;
  std::replace(winPath.begin(), winPath.end(), '/', '\\'); // LoadLibrary wants backslashes
  m_handle = (void *) LoadLibraryA(winPath.c_str());
  if (!m_handle) {
    error = "Can not load plugin " + path + " (error " + std::to_string(GetLastError()) + ")";
    return false;
  }
#else
  m_handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!m_handle) {
    const char *e = dlerror();
    error         = "Can not load plugin " + path + ": " + (e ? e : "unknown error");
    return false;
  }
#endif
  auto version = (vscp_broker_plugin_version_t) symbol("vscp_broker_plugin_version");
  if (!version) {
    error = "Plugin " + path + " has no vscp_broker_plugin_version";
    return false;
  }
  m_version = version();
  if (m_version != 1 && m_version != 2) {
    error = "Plugin " + path + " is for interface version " + std::to_string(m_version) +
            ", the broker has 1 and 2";
    return false;
  }
  m_basicAuth   = (vscp_broker_plugin_basic_auth_t) symbol("vscp_broker_plugin_basic_auth");
  m_aclCheck    = (vscp_broker_plugin_acl_check_t) symbol("vscp_broker_plugin_acl_check");
  m_message     = (vscp_broker_plugin_message_t) symbol("vscp_broker_plugin_message");
  m_clientEvent = (vscp_broker_plugin_client_event_t) symbol("vscp_broker_plugin_client_event");
  if (m_version >= 2) {
    m_onConnecting   = (vscp_broker_plugin_on_connecting_t) symbol("vscp_broker_plugin_on_connecting");
    m_onConnected    = (vscp_broker_plugin_on_connected_t) symbol("vscp_broker_plugin_on_connected");
    m_onSubscribe    = (vscp_broker_plugin_on_subscribe_t) symbol("vscp_broker_plugin_on_subscribe");
    m_onUnsubscribe  = (vscp_broker_plugin_on_unsubscribe_t) symbol("vscp_broker_plugin_on_unsubscribe");
    m_onMessageIn    = (vscp_broker_plugin_on_message_in_t) symbol("vscp_broker_plugin_on_message_in");
    m_onMessageOut   = (vscp_broker_plugin_on_message_out_t) symbol("vscp_broker_plugin_on_message_out");
    m_onDisconnected = (vscp_broker_plugin_on_disconnected_t) symbol("vscp_broker_plugin_on_disconnected");
    m_onTick         = (vscp_broker_plugin_on_tick_t) symbol("vscp_broker_plugin_on_tick");
    m_onReload       = (vscp_broker_plugin_on_reload_t) symbol("vscp_broker_plugin_on_reload");
  }
  // The hooks the library has, as far as the configuration lets it
  unsigned h = 0;
  h |= m_onConnecting ? HOOK_CONNECTING : 0;
  h |= (m_onConnected || m_clientEvent) ? HOOK_CONNECTED : 0;
  h |= (m_onDisconnected || m_clientEvent) ? HOOK_DISCONNECT : 0;
  h |= m_onSubscribe ? HOOK_SUBSCRIBE : 0;
  h |= m_onUnsubscribe ? HOOK_UNSUBSCRIBE : 0;
  h |= (m_onMessageIn || m_message) ? HOOK_MESSAGE_IN : 0;
  h |= m_onMessageOut ? HOOK_MESSAGE_OUT : 0;
  h |= m_onTick ? HOOK_TICK : 0;
  h |= m_onReload ? HOOK_RELOAD : 0;
  m_hooks = h & hookMask;

  std::vector<vscp_broker_plugin_opt> opts = optionList();
  if (m_version >= 2) {
    auto init = (vscp_broker_plugin_init_t) symbol("vscp_broker_plugin_init");
    if (init) {
      int rc = init(&m_userdata, opts.empty() ? nullptr : opts.data(), (int) opts.size(), &g_api);
      if (rc != 0) {
        error = "Plugin " + path + " init failed (" + std::to_string(rc) + ")";
        return false;
      }
    }
  }
  else {
    auto init = (vscp_broker_plugin_init_v1_t) symbol("vscp_broker_plugin_init");
    if (init) {
      int rc = init(&m_userdata, opts.empty() ? nullptr : opts.data(), (int) opts.size());
      if (rc != 0) {
        error = "Plugin " + path + " init failed (" + std::to_string(rc) + ")";
        return false;
      }
    }
  }
  // Only after a successful init
  m_cleanup = (vscp_broker_plugin_cleanup_t) symbol("vscp_broker_plugin_cleanup");
  return true;
}

/*!
  Ask the plugin's basic_auth hook about a login. A user the plugin allows
  gets the plugin's configured rights.
*/
ExtDecision
Plugin::authenticate(const std::string &clientId,
                     const std::string &username,
                     const std::optional<std::string> &password,
                     const std::string &address,
                     BrokerUserPtr &user)
{
  if (!m_basicAuth) {
    return EXT_DEFER;
  }
  ExtDecision d = toDecision(m_basicAuth(m_userdata,
                                         clientId.c_str(),
                                         username.c_str(),
                                         password ? password->c_str() : nullptr,
                                         address.c_str()));
  if (d == EXT_ALLOW && !username.empty()) {
    user = makeExtensionUser(username, m_rights, "plugin");
  }
  return d;
}

/// Ask the plugin's acl_check hook about access to a topic
ExtDecision
Plugin::aclCheck(const BrokerUser * /*user*/,
                 const std::string &username,
                 const std::string &clientId,
                 const std::string &topic,
                 uint8_t access)
{
  if (!m_aclCheck) {
    return EXT_DEFER;
  }
  int a = VSCP_BROKER_ACL_READ;
  if (access & ACL_WRITE) {
    a = VSCP_BROKER_ACL_WRITE;
  }
  else if (access & ACL_SUBSCRIBE) {
    a = VSCP_BROKER_ACL_SUBSCRIBE;
  }
  else if (access & ACL_UNSUBSCRIBE) {
    a = VSCP_BROKER_ACL_UNSUBSCRIBE;
  }
  return toDecision(m_aclCheck(m_userdata, clientId.c_str(), username.c_str(), topic.c_str(), a));
}

/// on_connecting hook: may refuse the client or change its user name
ExtDecision
Plugin::connecting(ExtClient &client)
{
  if (!m_onConnecting) {
    return EXT_DEFER;
  }
  ClientBox box;
  fillClient(box, client);
  box.editable = &client;
  return m_onConnecting(m_userdata, &box.c) == VSCP_BROKER_PLUGIN_DENY ? EXT_DENY : EXT_DEFER;
}

/// on_connected (version 2) and client_event (version 1) hooks
void
Plugin::connected(const ExtClient &client)
{
  if (m_onConnected) {
    ClientBox box;
    fillClient(box, client);
    m_onConnected(m_userdata, &box.c);
  }
  if (m_clientEvent) {
    m_clientEvent(m_userdata, VSCP_BROKER_EVENT_CONNECTED, client.clientId.c_str(), client.username.c_str());
  }
}

/// on_disconnected (version 2) and client_event (version 1) hooks
void
Plugin::disconnected(const ExtClient &client, int reason)
{
  if (m_onDisconnected) {
    ClientBox box;
    fillClient(box, client);
    m_onDisconnected(m_userdata,
                     &box.c,
                     reason == EXT_DISCONNECT_NORMAL ? VSCP_BROKER_DISCONNECT_NORMAL : VSCP_BROKER_DISCONNECT_LOST);
  }
  if (m_clientEvent) {
    m_clientEvent(m_userdata, VSCP_BROKER_EVENT_DISCONNECTED, client.clientId.c_str(), client.username.c_str());
  }
}

/// on_subscribe hook: may refuse a subscription
ExtDecision
Plugin::subscribe(const ExtClient &client, const std::string &filter, uint8_t qos)
{
  if (!m_onSubscribe) {
    return EXT_DEFER;
  }
  ClientBox box;
  fillClient(box, client);
  return m_onSubscribe(m_userdata, &box.c, filter.c_str(), qos) == VSCP_BROKER_PLUGIN_DENY ? EXT_DENY : EXT_DEFER;
}

/// on_unsubscribe hook: may refuse an unsubscription
ExtDecision
Plugin::unsubscribe(const ExtClient &client, const std::string &filter)
{
  if (!m_onUnsubscribe) {
    return EXT_DEFER;
  }
  ClientBox box;
  fillClient(box, client);
  return m_onUnsubscribe(m_userdata, &box.c, filter.c_str()) == VSCP_BROKER_PLUGIN_DENY ? EXT_DENY : EXT_DEFER;
}

/*!
  A message from a client. A version 1 message hook may only drop it; the
  version 2 on_message_in hook may also change it.
*/
ExtDecision
Plugin::messageIn(const ExtClient &client, ExtMessage &msg)
{
  if (m_message) {
    // Version 1: allow or drop only
    const Message &m = msg.msg();
    if (m_message(m_userdata,
                  client.clientId.c_str(),
                  client.username.c_str(),
                  m.topic.c_str(),
                  m.payload.data(),
                  (int) m.payload.size(),
                  m.qos,
                  m.retain ? 1 : 0) == VSCP_BROKER_PLUGIN_DENY) {
      return EXT_DENY;
    }
  }
  if (!m_onMessageIn) {
    return EXT_DEFER;
  }
  ClientBox cbox;
  fillClient(cbox, client);
  MessageBox mbox;
  fillMessage(mbox, msg);
  return m_onMessageIn(m_userdata, &cbox.c, &mbox.m) == VSCP_BROKER_PLUGIN_DENY ? EXT_DENY : EXT_DEFER;
}

/// on_message_out hook: may change or drop the copy for one receiver
ExtDecision
Plugin::messageOut(const ExtClient &receiver, ExtMessage &msg)
{
  if (!m_onMessageOut) {
    return EXT_DEFER;
  }
  ClientBox cbox;
  fillClient(cbox, receiver);
  MessageBox mbox;
  fillMessage(mbox, msg);
  return m_onMessageOut(m_userdata, &cbox.c, &mbox.m) == VSCP_BROKER_PLUGIN_DENY ? EXT_DENY : EXT_DEFER;
}

/// on_tick hook, called about once a second
void
Plugin::tick(int64_t nowMs)
{
  if (m_onTick) {
    m_onTick(m_userdata, nowMs);
  }
}

/// on_reload hook (SIGHUP), with the options as they are now
void
Plugin::reload(void)
{
  if (m_onReload) {
    std::vector<vscp_broker_plugin_opt> opts = optionList();
    m_onReload(m_userdata, opts.empty() ? nullptr : opts.data(), (int) opts.size());
  }
}

} // namespace vscpbroker

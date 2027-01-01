// mqtt_plugin.h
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

#ifndef VSCP_BROKER_MQTT_PLUGIN_H
#define VSCP_BROKER_MQTT_PLUGIN_H

#include "mqtt_auth.h"
#include "mqtt_ext.h"
#include "vscp_broker_plugin.h"

#include <map>
#include <mutex>
#include <set>
#include <string>

namespace vscpbroker {

class Broker;

/*!
  What plugins reach of the running broker (publish, disconnect). The
  service sets it when the broker starts and clears it when it stops.
*/
class PluginHost {
public:
  static void set(Broker *broker);
  /// Publish (routed on the broker thread, after the current call)
  static bool publish(const Message &msg);
  /// Publish to one client only
  static bool publishTo(const std::string &clientId, const Message &msg);
  static bool kickClient(const std::string &clientId);
  static bool kickUser(const std::string &username);

private:
  static std::mutex s_mutex;
  static Broker *s_broker;
};

/// Hook names of the configuration's "hooks" list, as ExtHook bits (0: unknown)
unsigned pluginHookBit(const std::string &name);

/*!
  A plugin with our interface (vscp_broker_plugin.h), version 1 or 2.
*/
class Plugin : public AuthExtension {
public:
  ~Plugin();

  /*!
    Load the library and call its init. rights are the VSCP rights of the
    users the plugin lets in. hookMask limits the hooks (HOOK_ALL: all the
    library has).
  */
  bool load(const std::string &path,
            const std::map<std::string, std::string> &options,
            uint32_t rights,
            unsigned hookMask,
            std::string &error);

  std::string name(void) const override { return m_path; }
  std::string version(void) const override { return "vscp-plugin-" + std::to_string(m_version); }
  unsigned hooks(void) const override { return m_hooks; }

  ExtDecision authenticate(const std::string &clientId,
                           const std::string &username,
                           const std::optional<std::string> &password,
                           const std::string &address,
                           BrokerUserPtr &user) override;
  ExtDecision aclCheck(const BrokerUser *user,
                       const std::string &username,
                       const std::string &clientId,
                       const std::string &topic,
                       uint8_t access) override;
  ExtDecision connecting(ExtClient &client) override;
  void connected(const ExtClient &client) override;
  void disconnected(const ExtClient &client, int reason) override;
  ExtDecision subscribe(const ExtClient &client, const std::string &filter, uint8_t qos) override;
  ExtDecision unsubscribe(const ExtClient &client, const std::string &filter) override;
  ExtDecision messageIn(const ExtClient &client, ExtMessage &msg) override;
  ExtDecision messageOut(const ExtClient &receiver, ExtMessage &msg) override;
  void tick(int64_t nowMs) override;
  void reload(void) override;

  /// The API given to version 2 plugins
  static const vscp_broker_api *api(void);

private:
  void *symbol(const char *name);
  std::vector<vscp_broker_plugin_opt> optionList(void) const;

  std::string m_path;
  int m_version     = 0;
  void *m_handle    = nullptr;
  void *m_userdata  = nullptr;
  uint32_t m_rights = RIGHTS_USER;
  unsigned m_hooks  = 0;
  std::map<std::string, std::string> m_options;
  vscp_broker_plugin_cleanup_t m_cleanup                = nullptr;
  vscp_broker_plugin_basic_auth_t m_basicAuth           = nullptr;
  vscp_broker_plugin_acl_check_t m_aclCheck             = nullptr;
  vscp_broker_plugin_message_t m_message                = nullptr;
  vscp_broker_plugin_client_event_t m_clientEvent       = nullptr;
  vscp_broker_plugin_on_connecting_t m_onConnecting     = nullptr;
  vscp_broker_plugin_on_connected_t m_onConnected       = nullptr;
  vscp_broker_plugin_on_subscribe_t m_onSubscribe       = nullptr;
  vscp_broker_plugin_on_unsubscribe_t m_onUnsubscribe   = nullptr;
  vscp_broker_plugin_on_message_in_t m_onMessageIn      = nullptr;
  vscp_broker_plugin_on_message_out_t m_onMessageOut    = nullptr;
  vscp_broker_plugin_on_disconnected_t m_onDisconnected = nullptr;
  vscp_broker_plugin_on_tick_t m_onTick                 = nullptr;
  vscp_broker_plugin_on_reload_t m_onReload             = nullptr;
};

} // namespace vscpbroker

#endif

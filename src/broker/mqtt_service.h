// mqtt_service.h
//
// The internal MQTT broker of the VSCP MQTT daemon as one service: reads
// the "broker" configuration object, owns the users, the broker core, the
// listeners and the bridges, saves its state, and connects the daemon's
// own MQTT clients to it.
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

#ifndef VSCP_BROKER_MQTT_SERVICE_H
#define VSCP_BROKER_MQTT_SERVICE_H

#include "mqtt_auth.h"
#include "mqtt_bridge.h"
#include "mqtt_broker.h"
#include "mqtt_dynsec.h"
#include "mqtt_ext.h"
#include "mqtt_rewrite.h"
#include "mqtt_server.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace vscpbroker {

/// "3600", 3600, "2h", "14d", "1w", "1m" (30 days), "1y" in seconds; false on a bad value
bool
parseDuration(const nlohmann::json &value, uint32_t &seconds);

class BrokerService {
public:
  BrokerService();
  ~BrokerService();

  /*!
    Read the configuration. broker is the "broker" object, remoteUsers the
    daemon's "remoteuser" array (may be null). Returns false with error set
    on a bad configuration.
  */
  bool configure(const nlohmann::json &broker, const nlohmann::json &remoteUsers, std::string &error);

  bool isEnabled(void) const { return m_enabled; }

  /// Shown in $SYS/broker/version
  void setVersionString(const std::string &version);

  bool start(std::string &error);

  /*!
    Reload while running (SIGHUP): users, password and PSK files, ACLs and
    anonymous access, for the broker and each listener. Connected clients
    get their new rights; those whose user is gone are disconnected. Other
    changes (listeners, bridges, limits) need a restart and are reported in
    changes. Returns false with error set on a bad configuration; the old
    one is kept then.
  */
  bool reload(const nlohmann::json &broker,
              const nlohmann::json &remoteUsers,
              std::string &error,
              std::vector<std::string> *changes = nullptr);
  void stop(void);
  bool isRunning(void) const { return m_server && m_server->isRunning(); }

  /// Port of the plain listener the daemon's own clients use
  uint16_t internalPort(void) const;
  const std::string &internalUser(void) const { return m_internalUser; }
  const std::string &internalSecret(void) const { return m_internalSecret; }

  /// Does an MQTT client configuration point at the internal broker ("host" empty or "internal")?
  static bool wantsInternal(const nlohmann::json &clientConfig);

  /*!
    The connection keys that point an already configured MQTT client at
    the internal broker: host and port of the internal listener, no TLS,
    and the internal user unless the client has a user of its own.
  */
  nlohmann::json internalClientConfig(const nlohmann::json &clientConfig) const;

  Broker *broker(void) { return m_broker.get(); }
  AuthManager &auth(void) { return m_auth; }
  DynamicSecurity *dynamicSecurity(void) { return m_dynsec.get(); }
  /// The extensions in their order (dynamic security, rewrite rules, plugins)
  const std::vector<AuthExtensionPtr> &extensions(void) const { return m_extensions; }

  /// The answer to a $CONTROL/broker/v1 request (listPlugins, listListeners)
  std::string brokerControl(const std::string &payload) const;
  const std::vector<std::unique_ptr<Bridge>> &bridges(void) const { return m_bridges; }
  const BrokerSettings &settings(void) const { return m_settings; }

private:
  void tickHook(void);
  /// A message to a $CONTROL/... topic. Broker thread.
  void handleControl(const BrokerUserPtr &user,
                     const std::string &username,
                     const std::string &clientId,
                     const std::string &topic,
                     const std::string &payload);
  bool controlAllowed(const BrokerUser *user,
                      const std::string &username,
                      const std::string &clientId,
                      const std::string &topic) const;
  /// The variables of the configuration into TemplateVariables
  void applyVariables(void);
  bool loadAuth(const nlohmann::json &primary,
                const nlohmann::json &fallback,
                const nlohmann::json &remoteUsers,
                AuthManager &am,
                std::string &error);
  bool parseBridge(const nlohmann::json &jb, BridgeConfig &br, std::string &error);
  static nlohmann::json restartOnlyPart(const nlohmann::json &broker);

  bool m_enabled = false;
  BrokerSettings m_settings;
  AuthManager m_auth;
  std::vector<ListenerConfig> m_listenerConfigs;
  std::vector<BridgeConfig> m_bridgeConfigs;
  std::unique_ptr<Broker> m_broker;
  std::unique_ptr<MqttServer> m_server;
  std::vector<std::unique_ptr<Bridge>> m_bridges;
  nlohmann::json m_restartOnly;   // The settings a reload can not change

  // Per-listener users and ACLs (per-listener-settings), by listener index
  bool m_perListener = false;
  std::vector<std::unique_ptr<AuthManager>> m_listenerAuth;

  // Extensions
  bool m_dynsecEnabled = false;
  std::string m_dynsecFile, m_dynsecAdminUser, m_dynsecAdminPassword;
  std::shared_ptr<DynamicSecurity> m_dynsec;
  struct PluginConfig {
    std::string type = "vscp"; // "vscp" or "mosquitto"
    std::string path;
    std::map<std::string, std::string> options;
    uint32_t rights = RIGHTS_USER;
    unsigned hooks  = HOOK_ALL;
  };
  std::vector<PluginConfig> m_pluginConfigs;
  std::vector<AuthExtensionPtr> m_extensions;
  std::shared_ptr<Rewriter> m_rewriter;      // Built by configure, so reload can replace it
  std::map<std::string, std::string> m_variables;
  std::set<std::string> m_appliedVariables;  // Set by applyVariables (removed on the next)
  std::atomic<bool> m_controlApi{ false };   // $CONTROL/broker/v1 (read on the broker thread)
  int64_t m_lastTick = 0;

  bool m_persistence = false;
  std::string m_persistenceFile;
  uint32_t m_autosaveInterval = 1800;
  int64_t m_lastSave          = 0;

  std::string m_internalUser = "mqttvscpd-internal";
  std::string m_internalSecret;
  int m_internalListener = -1;
};

} // namespace vscpbroker

#endif

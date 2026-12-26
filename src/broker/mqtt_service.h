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
// Copyright © 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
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
#include "mqtt_server.h"

#include <nlohmann/json.hpp>

#include <memory>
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
  const BrokerSettings &settings(void) const { return m_settings; }

private:
  void tickHook(void);

  bool m_enabled = false;
  BrokerSettings m_settings;
  AuthManager m_auth;
  std::vector<ListenerConfig> m_listenerConfigs;
  std::vector<BridgeConfig> m_bridgeConfigs;
  std::unique_ptr<Broker> m_broker;
  std::unique_ptr<MqttServer> m_server;
  std::vector<std::unique_ptr<Bridge>> m_bridges;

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

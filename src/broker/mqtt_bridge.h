// mqtt_bridge.h
//
// Bridges from the internal broker to other MQTT brokers, as Mosquitto
// bridges: topics are sent out, taken in, or both, with local and remote
// prefixes. Uses the libmosquitto client.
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

#ifndef VSCP_BROKER_MQTT_BRIDGE_H
#define VSCP_BROKER_MQTT_BRIDGE_H

#include "mqtt_broker.h"

#include <atomic>
#include <string>
#include <vector>

struct mosquitto;
struct mosquitto_message;

namespace vscpbroker {

struct BridgeTopic {
  enum Direction { DIR_OUT, DIR_IN, DIR_BOTH }; // (IN and OUT are macros on Windows)
  std::string pattern;
  Direction direction = DIR_OUT;
  uint8_t qos         = 0;
  std::string localPrefix;
  std::string remotePrefix;
};

struct BridgeConfig {
  std::string name;
  std::string address;
  uint16_t port           = 1883;
  int protocolVersion     = 311; // 31, 311 or 5
  std::string clientId;          // Default: <hostname>.<name>
  std::string username;
  std::string password;
  uint16_t keepalive      = 60;
  bool cleanSession       = true;
  bool outgoingRetain     = true;  // Forward the retain flag
  bool notifications      = true;  // Connection state on <notification-topic>
  std::string notificationTopic;   // Default $SYS/broker/connection/<clientid>/state
  uint32_t restartTimeout = 5;     // Seconds between reconnect attempts
  uint32_t restartTimeoutMax = 60;
  // TLS
  bool tls                = false;
  std::string caFile, caPath, certFile, keyFile, tlsVersion, ciphers;
  bool insecure           = false;
  std::vector<BridgeTopic> topics;
};

class Bridge {
public:
  Bridge(Broker &broker, const BridgeConfig &cfg);
  ~Bridge();

  bool start(std::string &error);
  void stop(void);

  /// A message routed in the local broker (broker thread)
  void localMessage(const MessagePtr &msg);

  bool isConnected(void) const { return m_connected; }
  const BridgeConfig &config(void) const { return m_cfg; }

private:
  static void onConnect(struct mosquitto *m, void *obj, int rc);
  static void onDisconnect(struct mosquitto *m, void *obj, int rc);
  static void onMessage(struct mosquitto *m, void *obj, const struct mosquitto_message *msg);

  void notify(bool up);

  Broker &m_broker;
  BridgeConfig m_cfg;
  struct mosquitto *m_mosq = nullptr;
  std::atomic<bool> m_connected{ false };
  bool m_started = false;
};

} // namespace vscpbroker

#endif

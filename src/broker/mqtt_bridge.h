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

#ifndef VSCP_BROKER_MQTT_BRIDGE_H
#define VSCP_BROKER_MQTT_BRIDGE_H

#include "mqtt_broker.h"

#include <atomic>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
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

struct BridgeAddress {
  std::string host;
  uint16_t port = 1883;
};

struct BridgeConfig {
  enum StartType { START_AUTOMATIC, START_LAZY, START_ONCE };
  std::string name;
  std::vector<BridgeAddress> addresses; // Tried in turn
  bool roundRobin         = false;  // false: back to the first address after a lost connection, and
                                    // while on another address, check the first every primaryRetry seconds
  uint32_t primaryRetry   = 5;      // Seconds (0: do not check)
  StartType startType     = START_AUTOMATIC;
  uint32_t threshold      = 10;     // Lazy: connect when this many messages wait
  uint32_t idleTimeout    = 60;     // Lazy: disconnect after this many seconds without messages
  uint32_t queueSize      = 1000;   // Messages kept while the bridge is down (oldest dropped)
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
  std::string pskIdentity, psk;    // TLS-PSK instead of certificates (psk in hex)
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
  /// The address in use or tried next
  BridgeAddress currentAddress(void) const;
  size_t queued(void) const;

private:
  static void onConnect(struct mosquitto *m, void *obj, int rc);
  static void onDisconnect(struct mosquitto *m, void *obj, int rc);
  static void onMessage(struct mosquitto *m, void *obj, const struct mosquitto_message *msg);

  void run(void);
  bool shouldConnect(int64_t now);
  void sendQueued(void);
  void notify(bool up);
  /// Without round robin, on another address: is the first address back?
  void checkPrimary(int64_t now);
  void closeProbe(void);

  Broker &m_broker;
  BridgeConfig m_cfg;
  struct mosquitto *m_mosq = nullptr;
  std::atomic<bool> m_connected{ false };
  std::atomic<bool> m_quit{ false };
  std::thread m_thread;

  // Loop thread state
  size_t m_addrIndex      = 0;
  bool m_socketOpen       = false;
  bool m_everConnected    = false;  // start type once: no reconnect after that
  bool m_gaveUp           = false;
  uint32_t m_backoff      = 0;
  int64_t m_nextAttempt   = 0;      // ms
  std::atomic<int64_t> m_lastActivity{ 0 }; // ms, for the lazy idle timeout
  intptr_t m_probeSock    = -1;     // Connect test of the first address
  int64_t m_probeStarted  = 0;      // ms
  int64_t m_nextProbe     = 0;      // ms

  struct Out {
    std::string topic;
    std::string payload;
    int qos;
    bool retain;
  };
  mutable std::mutex m_queueMutex;
  std::deque<Out> m_queue;
  uint64_t m_dropped = 0;
};

} // namespace vscpbroker

#endif

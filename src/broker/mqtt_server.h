// mqtt_server.h
//
// The network side of the internal broker: listeners (MQTT over TCP, TLS,
// WebSockets, secure WebSockets and Unix sockets) and the event loop
// thread that feeds the broker core.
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

#ifndef VSCP_BROKER_MQTT_SERVER_H
#define VSCP_BROKER_MQTT_SERVER_H

#include "mqtt_broker.h"

#include <atomic>
#include <functional>
#include <list>
#include <memory>
#include <string>
#include <thread>
#include <vector>

typedef struct ssl_ctx_st SSL_CTX;

namespace vscpbroker {

struct TlsSettings {
  std::string certFile;
  std::string keyFile;
  std::string keyPassword;
  std::string caFile;
  std::string caPath;
  std::string crlFile;
  std::string ciphers;         // TLS 1.2 and below (OpenSSL cipher list)
  std::string ciphersuites;    // TLS 1.3
  std::string minVersion = "tlsv1.2"; // tlsv1.2 or tlsv1.3
  bool requireCertificate = false;
  std::string identityField = "cn";   // "cn" or "subject" (use-identity-as-username)
  std::string pskHint;         // TLS-PSK: set to enable PSK (keys from the psk-file)
};

struct ListenerConfig {
  enum Type { MQTT, MQTTS, WS, WSS, UNIX };
  Type type = MQTT;
  std::string address;         // "" = all interfaces
  uint16_t port = 1883;
  std::string socketPath;      // UNIX
  std::string wsPath;          // WS/WSS: request path to accept ("" = any)
  std::string bindInterface;   // Linux: SO_BINDTODEVICE
  bool tcpNoDelay = false;
  TlsSettings tls;
  ListenerSettings settings;
  bool internal = false;       // Added by the daemon for its own clients
};

class MqttServer {
public:
  explicit MqttServer(Broker &broker);
  ~MqttServer();

  MqttServer(const MqttServer &)            = delete;
  MqttServer &operator=(const MqttServer &) = delete;

  void addListener(const ListenerConfig &cfg);

  /// Open the listeners and start the event loop thread
  bool start(std::string &error);
  /// Disconnect the clients and stop
  void stop(void);

  bool isRunning(void) const { return m_running; }

  /// The port a listener got (useful with port 0)
  uint16_t boundPort(size_t listenerIndex) const;
  size_t listenerCount(void) const { return m_listeners.size(); }
  const ListenerConfig &listenerConfig(size_t i) const;

  /// Called on the loop thread about every 100 ms
  void setTickHook(std::function<void()> fn) { m_tickHook = fn; }

  /// Wake the loop (thread safe)
  void wakeup(void);

  struct Listener;
  struct Conn;

private:
  void run(void);
  bool openListener(Listener &l, std::string &error);
  void acceptOn(Listener &l, intptr_t fd);
  void handleRead(Conn *c);
  void handleWrite(Conn *c);
  void flush(Conn *c);
  void destroy(Conn *c);

  Broker &m_broker;
  std::vector<std::unique_ptr<Listener>> m_listeners;
  std::list<std::unique_ptr<Conn>> m_conns;
  std::thread m_thread;
  std::atomic<bool> m_quit{ false };
  std::atomic<bool> m_running{ false };
  intptr_t m_wakeRead  = -1;
  intptr_t m_wakeWrite = -1;
  std::function<void()> m_tickHook;
};

} // namespace vscpbroker

#endif

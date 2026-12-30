// mqtt_bridge.cpp
//
// Bridges from the internal broker to other MQTT brokers.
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


// Bridges: connections from the built-in broker to other MQTT brokers,
// configured in the "bridges" array. Each bridge is a libmosquitto client
// with a thread of its own that connects, reconnects with back-off and
// moves between the configured addresses. Messages that match the bridge's
// "out" topics are sent to the remote broker; messages the remote broker
// sends for the "in" topics are published locally. Topic prefixes are
// swapped on the way (local-prefix <-> remote-prefix).
//
// Threads: run() and the libmosquitto callbacks run in the bridge thread;
// localMessage() is called in the broker thread. Messages for the local
// broker are posted to the broker thread with Broker::post().
//
#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "mqtt_bridge.h"

#include <mosquitto.h>
#include <mqtt_protocol.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <chrono>

namespace vscpbroker {

namespace {

/// Monotonic time in milliseconds (not affected by changes of the wall clock)
int64_t
nowMs(void)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
    .count();
}

/*!
  Map a topic that matched from + pattern to the same topic under to.

  Normally the topic starts with from and the rest is kept. A pattern of
  "#" also matches the parent level, so "r/#" matches "r", which is
  shorter than the prefix "r/": it is mapped to the parent level of to
  ("l/" gives "l"). Cutting the prefix off such a topic used to throw
  std::out_of_range and end the daemon.
  @param topic The matched topic
  @param from The prefix of the side the topic comes from
  @param to The prefix of the side it goes to
  @return The mapped topic; empty if it maps to nothing (the caller drops it)
*/
std::string
remapTopic(const std::string &topic, const std::string &from, const std::string &to)
{
  if (topic.size() >= from.size()) {
    return to + topic.substr(from.size());
  }
  std::string parent = to;
  if (!parent.empty() && parent.back() == '/') {
    parent.pop_back();
  }
  return parent;
}

} // namespace

/*!
  Create a bridge (not started). Fills in the defaults: the notification
  topic "$SYS/broker/connection/{clientid}/state" and a restart timeout of
  at least one second.
*/
Bridge::Bridge(Broker &broker, const BridgeConfig &cfg) : m_broker(broker), m_cfg(cfg)
{
  if (m_cfg.notificationTopic.empty()) {
    m_cfg.notificationTopic = "$SYS/broker/connection/" + m_cfg.clientId + "/state";
  }
  if (!m_cfg.restartTimeout) {
    m_cfg.restartTimeout = 1;
  }
  m_cfg.restartTimeoutMax = std::max(m_cfg.restartTimeoutMax, m_cfg.restartTimeout);
}

/// Stops the thread and frees the libmosquitto client
Bridge::~Bridge()
{
  stop();
}

/*!
  Set up the libmosquitto client (protocol version, credentials, TLS with
  certificates or a pre-shared key, the last will that marks the bridge as
  down) and start the bridge thread. The connection itself is made by the
  thread.
  @param error Receives a description on failure
  @return true if the thread was started
*/
bool
Bridge::start(std::string &error)
{
  if (m_cfg.addresses.empty() || m_cfg.addresses[0].host.empty()) {
    error = "Bridge " + m_cfg.name + " has no address";
    return false;
  }
  mosquitto_lib_init();
  m_mosq = mosquitto_new(m_cfg.clientId.c_str(), m_cfg.cleanSession, this);
  if (!m_mosq) {
    error = "Bridge " + m_cfg.name + ": mosquitto_new failed";
    return false;
  }
  // The bridge thread runs mosquitto_loop() and the broker thread publishes
  // (localMessage): libmosquitto must know, or a publish writes to the socket
  // from the broker thread while the bridge thread writes too, which can send
  // a packet twice or corrupt the stream (and the remote drops the connection)
  mosquitto_threaded_set(m_mosq, true);
  int version = MQTT_PROTOCOL_V311;
  if (m_cfg.protocolVersion == 5) {
    version = MQTT_PROTOCOL_V5;
  }
  else if (m_cfg.protocolVersion == 31) {
    version = MQTT_PROTOCOL_V31;
  }
  mosquitto_int_option(m_mosq, MOSQ_OPT_PROTOCOL_VERSION, version);
  if (!m_cfg.username.empty()) {
    mosquitto_username_pw_set(m_mosq,
                              m_cfg.username.c_str(),
                              m_cfg.password.empty() ? nullptr : m_cfg.password.c_str());
  }
  if (m_cfg.tls) {
    int rc;
    if (!m_cfg.psk.empty()) {
      rc = mosquitto_tls_psk_set(m_mosq,
                                 m_cfg.psk.c_str(),
                                 m_cfg.pskIdentity.c_str(),
                                 m_cfg.ciphers.empty() ? nullptr : m_cfg.ciphers.c_str());
    }
    else {
      rc = mosquitto_tls_set(m_mosq,
                             m_cfg.caFile.empty() ? nullptr : m_cfg.caFile.c_str(),
                             m_cfg.caPath.empty() ? nullptr : m_cfg.caPath.c_str(),
                             m_cfg.certFile.empty() ? nullptr : m_cfg.certFile.c_str(),
                             m_cfg.keyFile.empty() ? nullptr : m_cfg.keyFile.c_str(),
                             nullptr);
    }
    if (rc != MOSQ_ERR_SUCCESS) {
      error = "Bridge " + m_cfg.name + ": TLS setup failed: " + mosquitto_strerror(rc);
      mosquitto_destroy(m_mosq);
      m_mosq = nullptr;
      return false;
    }
    if (m_cfg.psk.empty()) {
      mosquitto_tls_opts_set(m_mosq,
                             1,
                             m_cfg.tlsVersion.empty() ? nullptr : m_cfg.tlsVersion.c_str(),
                             m_cfg.ciphers.empty() ? nullptr : m_cfg.ciphers.c_str());
      mosquitto_tls_insecure_set(m_mosq, m_cfg.insecure);
    }
  }
  if (m_cfg.notifications) {
    // The remote broker publishes "0" for us if the connection is lost
    mosquitto_will_set(m_mosq, m_cfg.notificationTopic.c_str(), 1, "0", 1, true);
  }
  mosquitto_connect_callback_set(m_mosq, &Bridge::onConnect);
  mosquitto_disconnect_callback_set(m_mosq, &Bridge::onDisconnect);
  mosquitto_message_callback_set(m_mosq, &Bridge::onMessage);

  m_quit         = false;
  m_lastActivity = nowMs();
  notify(false);
  m_thread = std::thread(&Bridge::run, this);
  return true;
}

/*!
  Stop the bridge thread (it disconnects cleanly) and free the client.
  Safe to call more than once.
*/
void
Bridge::stop(void)
{
  if (m_thread.joinable()) {
    m_quit = true;
    m_thread.join();
  }
  closeProbe();
  if (m_mosq) {
    mosquitto_destroy(m_mosq);
    m_mosq = nullptr;
  }
  m_connected = false;
}

/// The address the bridge is connected to, or will try next
BridgeAddress
Bridge::currentAddress(void) const
{
  return m_cfg.addresses.empty() ? BridgeAddress() : m_cfg.addresses[m_addrIndex % m_cfg.addresses.size()];
}

/// Number of outgoing messages waiting for a connection
size_t
Bridge::queued(void) const
{
  std::lock_guard<std::mutex> lock(m_queueMutex);
  return m_queue.size();
}

/*!
  Decide whether the bridge should be connected now, by start type:
  automatic always; once until the first connection is lost; lazy when
  at least "threshold" messages are queued, staying connected until
  "idle-timeout" seconds pass without traffic.
*/
bool
Bridge::shouldConnect(int64_t now)
{
  switch (m_cfg.startType) {
    case BridgeConfig::START_ONCE:
      return !m_gaveUp;
    case BridgeConfig::START_LAZY:
      if (m_socketOpen) {
        // Stay up until idle-timeout seconds without messages
        return !m_cfg.idleTimeout || now - m_lastActivity < (int64_t) m_cfg.idleTimeout * 1000;
      }
      return queued() >= std::max<uint32_t>(m_cfg.threshold, 1);
    default:
      return true;
  }
}

/*!
  The bridge thread. Each turn it connects or disconnects as
  shouldConnect() says, sends the queued messages, checks whether the
  primary address is back and runs one libmosquitto network step (at most
  100 ms). After a failed connection attempt or a lost connection the next
  attempt waits restart-timeout seconds, doubled each time up to
  restart-timeout-max. On the way out the bridge marks itself as down and
  disconnects cleanly.
*/
void
Bridge::run(void)
{
  while (!m_quit) {
    int64_t now = nowMs();

    if (!shouldConnect(now)) {
      if (m_socketOpen) {
        spdlog::info("MQTT broker: bridge {} idle, disconnecting", m_cfg.name);
        if (m_connected && m_cfg.notifications) {
          mosquitto_publish(m_mosq, nullptr, m_cfg.notificationTopic.c_str(), 1, "0", 1, true);
        }
        mosquitto_disconnect(m_mosq);
        mosquitto_loop(m_mosq, 100, 1); // Sends the DISCONNECT and calls onDisconnect
        m_socketOpen = false;
        m_connected  = false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      continue;
    }

    if (!m_socketOpen) {
      if (now < m_nextAttempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        continue;
      }
      BridgeAddress a = currentAddress();
      int rc          = mosquitto_connect(m_mosq, a.host.c_str(), a.port, m_cfg.keepalive);
      if (rc != MOSQ_ERR_SUCCESS) {
        spdlog::warn("MQTT broker: bridge {} can not connect to {}:{}: {}",
                     m_cfg.name,
                     a.host,
                     a.port,
                     mosquitto_strerror(rc));
        m_addrIndex   = (m_addrIndex + 1) % m_cfg.addresses.size();
        m_backoff     = m_backoff ? std::min(m_backoff * 2, m_cfg.restartTimeoutMax) : m_cfg.restartTimeout;
        m_nextAttempt = now + (int64_t) m_backoff * 1000;
        if (m_cfg.startType == BridgeConfig::START_ONCE && m_everConnected) {
          m_gaveUp = true;
        }
        continue;
      }
      m_socketOpen   = true;
      m_lastActivity = now;
    }

    if (m_connected) {
      sendQueued();
      checkPrimary(now);
      if (!m_socketOpen) {
        continue; // Going back to the first address
      }
    }
    int rc = mosquitto_loop(m_mosq, 100, 1);
    if (rc != MOSQ_ERR_SUCCESS) {
      bool wasConnected = m_connected;
      m_socketOpen      = false;
      if (m_connected) {
        m_connected = false;
        notify(false);
      }
      if (m_cfg.startType == BridgeConfig::START_ONCE && m_everConnected) {
        spdlog::info("MQTT broker: bridge {} (start type once) is not restarted", m_cfg.name);
        m_gaveUp = true;
        continue;
      }
      // The next address: round robin, or the first again after a lost connection
      if (m_cfg.roundRobin || !wasConnected) {
        m_addrIndex = (m_addrIndex + 1) % m_cfg.addresses.size();
      }
      else {
        m_addrIndex = 0;
      }
      m_backoff     = m_backoff ? std::min(m_backoff * 2, m_cfg.restartTimeoutMax) : m_cfg.restartTimeout;
      m_nextAttempt = nowMs() + (int64_t) m_backoff * 1000;
    }
  }

  if (m_socketOpen) {
    if (m_connected && m_cfg.notifications) {
      mosquitto_publish(m_mosq, nullptr, m_cfg.notificationTopic.c_str(), 1, "0", 1, true);
      mosquitto_loop(m_mosq, 50, 1);
    }
    mosquitto_disconnect(m_mosq);
    mosquitto_loop(m_mosq, 50, 1);
    m_socketOpen = false;
  }
}

/*!
  Send the messages queued while the bridge was not connected, oldest
  first. The queue lock is held while sending so a message from
  localMessage() can not overtake the queue.
*/
void
Bridge::sendQueued(void)
{
  // Under the lock so that localMessage does not overtake the queue
  std::lock_guard<std::mutex> lock(m_queueMutex);
  if (m_queue.empty()) {
    return;
  }
  for (auto const &o : m_queue) {
    mosquitto_publish(m_mosq, nullptr, o.topic.c_str(), (int) o.payload.size(), o.payload.data(), o.qos, o.retain);
  }
  m_queue.clear();
  m_lastActivity = nowMs();
}

/// Close the test connection to the primary address, if one is open
void
Bridge::closeProbe(void)
{
  if (m_probeSock >= 0) {
#ifdef WIN32
    closesocket((SOCKET) m_probeSock);
#else
    close((int) m_probeSock);
#endif
    m_probeSock = -1;
  }
}

/*!
  When connected to a secondary address (and not round robin), test every
  primary-retry seconds whether the first address accepts a TCP
  connection. The test is a non-blocking connect() polled on later turns,
  so the bridge thread never waits for it; an attempt that has not
  completed after five seconds is given up. When the first address answers
  the bridge disconnects and reconnects there.
*/
void
Bridge::checkPrimary(int64_t now)
{
  if (m_cfg.roundRobin || !m_cfg.primaryRetry || m_addrIndex == 0 || m_cfg.addresses.size() < 2) {
    closeProbe();
    return;
  }
  bool back = false;
  if (m_probeSock < 0) {
    if (now < m_nextProbe) {
      return;
    }
    m_nextProbe = now + (int64_t) m_cfg.primaryRetry * 1000;
    // A non-blocking TCP connect to the first address
    const BridgeAddress &a = m_cfg.addresses[0];
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (getaddrinfo(a.host.c_str(), std::to_string(a.port).c_str(), &hints, &res) != 0 || !res) {
      return;
    }
#ifdef WIN32
    SOCKET fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd == INVALID_SOCKET) {
      freeaddrinfo(res);
      return;
    }
    u_long nb = 1;
    ioctlsocket(fd, FIONBIO, &nb);
    int rc     = connect(fd, res->ai_addr, (int) res->ai_addrlen);
    bool now_  = rc == 0;
    bool going = rc != 0 && WSAGetLastError() == WSAEWOULDBLOCK;
#else
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
      freeaddrinfo(res);
      return;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    int rc     = connect(fd, res->ai_addr, res->ai_addrlen);
    bool now_  = rc == 0;
    bool going = rc != 0 && errno == EINPROGRESS;
#endif
    freeaddrinfo(res);
    m_probeSock    = (intptr_t) fd;
    m_probeStarted = now;
    if (now_) {
      back = true;
    }
    else if (!going) {
      closeProbe();
      return;
    }
  }
  if (!back) {
#ifdef WIN32
    WSAPOLLFD pfd;
    pfd.fd     = (SOCKET) m_probeSock;
    pfd.events = POLLOUT;
    int n      = WSAPoll(&pfd, 1, 0);
#else
    struct pollfd pfd;
    pfd.fd     = (int) m_probeSock;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int n      = poll(&pfd, 1, 0);
#endif
    if (n == 0) {
      if (now - m_probeStarted > 5000) {
        closeProbe(); // No answer: try again later
      }
      return;
    }
    int err       = 0;
    socklen_t len = sizeof(err);
    if (n < 0 || getsockopt((decltype(pfd.fd)) m_probeSock, SOL_SOCKET, SO_ERROR, (char *) &err, &len) != 0 || err != 0) {
      closeProbe();
      return;
    }
    back = true;
  }
  closeProbe();

  // The first address answers: leave this one and connect to it
  spdlog::info("MQTT broker: bridge {}: {}:{} is reachable again, moving back to it",
               m_cfg.name,
               m_cfg.addresses[0].host,
               m_cfg.addresses[0].port);
  if (m_cfg.notifications) {
    mosquitto_publish(m_mosq, nullptr, m_cfg.notificationTopic.c_str(), 1, "0", 1, true);
  }
  mosquitto_disconnect(m_mosq);
  mosquitto_loop(m_mosq, 100, 1); // Sends the DISCONNECT and calls onDisconnect
  if (m_connected) {
    m_connected = false;
    notify(false);
  }
  m_socketOpen  = false;
  m_addrIndex   = 0;
  m_backoff     = 0;
  m_nextAttempt = now;
}

/*!
  Publish the bridge state ("1" up, "0" down) on the notification topic of
  the local broker, retained. The remote broker gets the same through the
  bridge's own messages and last will.
*/
void
Bridge::notify(bool up)
{
  if (!m_cfg.notifications) {
    return;
  }
  Message m;
  m.topic        = m_cfg.notificationTopic;
  m.payload      = up ? "1" : "0";
  m.retain       = true;
  m.qos          = 1;
  m.originBridge = m_cfg.name;
  m_broker.post([this, m]() { m_broker.publish(m); });
}

/*!
  libmosquitto connect callback (bridge thread). On success: subscribe to
  the "in" topics on the remote broker (MQTT 5 with No Local, so what the
  bridge sends is not echoed back) and publish the "up" notifications.
*/
void
Bridge::onConnect(struct mosquitto *m, void *obj, int rc)
{
  Bridge *self = static_cast<Bridge *>(obj);
  BridgeAddress a = self->currentAddress();
  if (rc != 0) {
    spdlog::warn("MQTT broker: bridge {} refused by {}: {}", self->m_cfg.name, a.host, mosquitto_connack_string(rc));
    return;
  }
  spdlog::info("MQTT broker: bridge {} connected to {}:{}", self->m_cfg.name, a.host, a.port);
  self->m_connected     = true;
  self->m_everConnected = true;
  self->m_backoff       = 0;
  self->m_lastActivity  = nowMs();
  for (auto const &t : self->m_cfg.topics) {
    if (t.direction == BridgeTopic::DIR_OUT) {
      continue;
    }
    std::string remote = t.remotePrefix + t.pattern;
    if (self->m_cfg.protocolVersion == 5) {
      // No Local: what the bridge sends out does not come back
      mosquitto_subscribe_v5(m, nullptr, remote.c_str(), t.qos, MQTT_SUB_OPT_NO_LOCAL, nullptr);
    }
    else {
      mosquitto_subscribe(m, nullptr, remote.c_str(), t.qos);
    }
  }
  if (self->m_cfg.notifications) {
    mosquitto_publish(m, nullptr, self->m_cfg.notificationTopic.c_str(), 1, "1", 1, true);
  }
  self->notify(true);
}

/// libmosquitto disconnect callback (bridge thread): publish the "down" notification
void
Bridge::onDisconnect(struct mosquitto * /*m*/, void *obj, int rc)
{
  Bridge *self = static_cast<Bridge *>(obj);
  if (self->m_connected) {
    spdlog::info("MQTT broker: bridge {} disconnected ({})", self->m_cfg.name, rc);
    self->m_connected = false;
    self->notify(false);
  }
}

/*!
  libmosquitto message callback (bridge thread): a message from the remote
  broker. The first "in" topic that matches maps it to the local prefix,
  limits the QoS to the topic's QoS and hands it to the broker thread. The
  message is marked with the bridge name so it is not sent back out.
*/
void
Bridge::onMessage(struct mosquitto * /*m*/, void *obj, const struct mosquitto_message *msg)
{
  Bridge *self         = static_cast<Bridge *>(obj);
  self->m_lastActivity = nowMs();
  std::string topic(msg->topic);
  for (auto const &t : self->m_cfg.topics) {
    if (t.direction == BridgeTopic::DIR_OUT) {
      continue;
    }
    if (!topicMatches(t.remotePrefix + t.pattern, topic)) {
      continue;
    }
    Message lm;
    lm.topic        = remapTopic(topic, t.remotePrefix, t.localPrefix);
    lm.payload      = std::string((const char *) msg->payload, (size_t) msg->payloadlen);
    lm.qos          = (uint8_t) std::min(msg->qos, (int) t.qos);
    lm.retain       = msg->retain;
    lm.originBridge = self->m_cfg.name;
    if (!isValidTopicName(lm.topic)) {
      return;
    }
    self->m_broker.post([self, lm]() { self->m_broker.publish(lm); });
    return;
  }
}

/*!
  Called in the broker thread for every message routed locally. The first
  "out" topic that matches maps it to the remote prefix. When connected and
  nothing is queued it is published at once; otherwise it is queued, and
  the oldest messages are dropped when the queue is over queue-size.
*/
void
Bridge::localMessage(const MessagePtr &msg)
{
  if (!m_mosq || msg->originBridge == m_cfg.name) {
    return; // Came in through this bridge
  }
  for (auto const &t : m_cfg.topics) {
    if (t.direction == BridgeTopic::DIR_IN) {
      continue;
    }
    if (!topicMatches(t.localPrefix + t.pattern, msg->topic)) {
      continue;
    }
    Out o;
    o.topic = remapTopic(msg->topic, t.localPrefix, t.remotePrefix);
    if (!isValidTopicName(o.topic)) {
      return; // Maps to no topic, or to one too long
    }
    o.payload = msg->payload;
    o.qos    = std::min((int) msg->qos, (int) t.qos);
    o.retain = m_cfg.outgoingRetain && msg->retain;
    std::lock_guard<std::mutex> lock(m_queueMutex);
    if (m_connected && m_queue.empty()) {
      // libmosquitto is thread safe: straight out, in order
      mosquitto_publish(m_mosq, nullptr, o.topic.c_str(), (int) o.payload.size(), o.payload.data(), o.qos, o.retain);
      m_lastActivity = nowMs();
      return;
    }
    m_queue.push_back(std::move(o));
    while (m_cfg.queueSize && m_queue.size() > m_cfg.queueSize) {
      m_queue.pop_front();
      if ((m_dropped++ % 1000) == 0) {
        spdlog::warn("MQTT broker: bridge {} queue full, oldest messages dropped", m_cfg.name);
      }
    }
    return;
  }
}

} // namespace vscpbroker

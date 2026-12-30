// mqtt_broker.h
//
// The MQTT broker core of the VSCP MQTT daemon: sessions, subscriptions,
// QoS 0/1/2 delivery, retained messages, wills, MQTT 5 features, $SYS
// statistics and persistence. It does no I/O itself: the network layer
// (mqtt_server.h) hands it the bytes of each connection and sends what it
// writes to a ClientLink. All calls but post() come from one thread.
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

// The protocol core of the built-in MQTT broker: sessions, routing,
// retained messages, wills, QoS flows and $SYS, independent of the network
// (see mqtt_server.h for that side).
//
#ifndef VSCP_BROKER_MQTT_BROKER_H
#define VSCP_BROKER_MQTT_BROKER_H

#include "mqtt_auth.h"
#include "mqtt_packet.h"
#include "mqtt_scram.h"
#include "mqtt_topic.h"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace vscpbroker {

/// Broker wide settings (the "broker" object of the configuration)
struct BrokerSettings {
  bool allowZeroLengthClientId     = true;
  std::string autoIdPrefix         = "auto-";
  uint16_t maxKeepalive            = 65535;   // Largest keep alive a v5 client gets
  uint32_t maxPacketSize           = 0;       // 0: the protocol limit
  uint32_t messageSizeLimit        = 0;       // Largest payload, 0: no limit
  uint16_t maxInflightMessages     = 20;      // Unacknowledged QoS 1/2 messages per client, both ways
  uint32_t maxQueuedMessages       = 1000;    // Per client, 0: no limit
  uint64_t maxQueuedBytes          = 0;       // Per client, 0: no limit
  bool queueQos0Messages           = false;   // Queue QoS 0 for offline persistent clients
  uint8_t maxQos                   = 2;
  bool retainAvailable             = true;
  uint16_t maxTopicAlias           = 10;
  uint32_t persistentClientExpiration = 0;    // Seconds a v3 persistent session lives offline, 0: for ever
  int maxConnections               = -1;      // -1: no limit
  bool upgradeOutgoingQos          = false;
  bool wildcardSubscriptionAvailable = true;
  bool subscriptionIdentifiersAvailable = true;
  bool sharedSubscriptionsAvailable = true;
  uint32_t sysInterval             = 10;      // Seconds between $SYS updates, 0: off
  uint32_t connectTimeout          = 20;      // Seconds to wait for CONNECT
  uint32_t maxRetainedMessages     = 0;       // 0: no limit
  std::string versionString        = "vscp-mqtt-broker";
  bool checkVscpRights             = true;    // Apply VSCP event rights to VSCP event payloads
};

/// Per listener settings the core needs
struct ListenerSettings {
  std::string name;
  std::string mountPoint;               // Prefix for every topic of the listener's clients
  bool useUsernameAsClientId  = false;
  bool useIdentityAsUsername  = false;  // TLS: the certificate's CN is the user name
  int maxConnections          = -1;
  bool websocket              = false;
  bool tls                    = false;
  int connections             = 0;      // Kept by the core
  AuthManager *auth           = nullptr; // Users and ACLs of this listener (null: the broker's)
};

/// The network side of a connection
class ClientLink {
public:
  virtual ~ClientLink() {}
  virtual void send(const std::string &bytes) = 0;
  /// Close after the queued bytes are sent
  virtual void close(void) = 0;
  virtual std::string remoteAddress(void) const = 0;
  /// TLS: the client certificate's identity ("" without one)
  virtual std::string certificateIdentity(void) const { return ""; }
  /*!
    True when at least maxPackets packets, or maxBytes bytes, are still
    waiting to be sent to the client after trying to send them now (0: no
    limit). QoS 0 messages to the client are dropped then, as Mosquitto does.
  */
  virtual bool backlogFull(size_t maxPackets, size_t maxBytes)
  {
    (void) maxPackets;
    (void) maxBytes;
    return false;
  }
};

/// Counters published under $SYS
struct BrokerStats {
  uint64_t messagesReceived  = 0; // All packets
  uint64_t messagesSent      = 0;
  uint64_t publishReceived   = 0;
  uint64_t publishSent       = 0;
  uint64_t publishDropped    = 0;
  uint64_t bytesReceived     = 0;
  uint64_t bytesSent         = 0;
  uint64_t clientsTotal      = 0; // Sessions
  uint64_t clientsConnected  = 0;
  uint64_t clientsMaximum    = 0;
  uint64_t clientsExpired    = 0;
  uint64_t connectionsTotal  = 0;
  uint64_t authFailures      = 0;
};

/*!
  The MQTT broker. Not thread safe: every call is made from one thread (the
  network thread), except post(), which other threads use to run work in
  that thread.
*/
class Broker {
public:
  Broker(const BrokerSettings &settings, AuthManager &auth);
  ~Broker();

  Broker(const Broker &)            = delete;
  Broker &operator=(const Broker &) = delete;

  struct Connection;

  /// A new network connection
  Connection *connectionOpened(ClientLink *link, ListenerSettings *listener);
  /// Bytes from the network
  void dataReceived(Connection *conn, const char *data, size_t len);
  /// The network connection is gone (the link must not be used after)
  void connectionClosed(Connection *conn);

  /// Timers: keep alive, will delay, session and message expiry, $SYS. Call often.
  void tick(void);

  /// Publish a message into the broker (bridges, the daemon). Thread safe through post().
  void publish(const Message &msg);
  /// Publish to one client only (no retain). Broker thread.
  bool publishToClient(const std::string &clientId, const Message &msg);

  /// Run fn on the broker thread at the next processPosted() (thread safe)
  void post(std::function<void()> fn);
  /// Run posted functions (broker thread)
  void processPosted(void);
  /// Called when something is posted, to wake the network loop
  void setWakeup(std::function<void()> fn) { m_wakeup = fn; }

  /// Called for every message routed to subscribers (for bridges)
  void setRouteHook(std::function<void(const MessagePtr &)> fn) { m_routeHook = fn; }

  /// Disconnect every client (v5 clients get Server shutting down)
  void shutdown(void);

  /*!
    After the users were reloaded: give each client its user as it is now,
    and disconnect the clients whose user is gone or may no longer connect
    from where it is. Broker thread.
  */
  void refreshUsers(void);

  /// Disconnect the clients of a user (dynamic security). Broker thread.
  size_t disconnectUser(const std::string &username, uint8_t reason = 0x98);
  /// Disconnect a client by its client id (plugins; "" for all). Broker thread.
  size_t disconnectClient(const std::string &clientId, uint8_t reason = 0x98);

  /*!
    Messages to "$CONTROL/..." topics go to this handler (dynamic security)
    and not to subscribers. It returns false for topics it does not serve.
    user is the publisher's user (null for anonymous).
  */
  using ControlHandler = std::function<bool(const BrokerUserPtr &user,
                                            const std::string &username,
                                            const std::string &clientId,
                                            const std::string &topic,
                                            const std::string &payload)>;
  void setControlHandler(ControlHandler fn) { m_controlHandler = fn; }

  /// The users and ACLs for a session read from the state file (by listener name)
  void setAuthResolver(std::function<AuthManager *(const std::string &listener)> fn) { m_authResolver = fn; }

  /// Persistence (JSON): retained messages and persistent sessions
  bool saveState(const std::string &path, std::string &error);
  bool loadState(const std::string &path, std::string &error);

  const BrokerStats &stats(void) const { return m_stats; }
  size_t sessionCount(void) const { return m_sessions.size(); }
  size_t retainedCount(void) const { return m_retained.size(); }
  size_t subscriptionCount(void) const { return m_tree.size(); }
  const BrokerSettings &settings(void) const { return m_settings; }
  /// The broker's users and ACLs (listeners may have their own)
  AuthManager &auth(void) { return m_auth; }

  /// Current time sources (overridable for tests)
  std::function<int64_t()> nowMs;   // Monotonic milliseconds
  std::function<int64_t()> nowWall; // Unix seconds

  /// A subscription of a session
  struct Subscription {
    std::string fullFilter; // As subscribed, with "$share/group/" and mount point
    std::string filter;     // Without the share prefix
    std::string shareGroup;
    uint8_t qos            = 0;
    bool noLocal           = false;
    bool retainAsPublished = false;
    uint8_t retainHandling = 0;
    uint32_t subscriptionId = 0;
  };

  /// A QoS 1 or 2 message sent to a client and not yet acknowledged
  struct Inflight {
    enum State { WAIT_PUBACK, WAIT_PUBREC, WAIT_PUBCOMP };
    State state = WAIT_PUBACK;
    MessagePtr msg;
    uint8_t qos = 1;
    bool retain = false;
    std::vector<uint32_t> subIds;
  };

  /// A message waiting for an offline or busy client
  struct Queued {
    MessagePtr msg;
    uint8_t qos = 0;
    bool retain = false;
    std::vector<uint32_t> subIds;
  };

  /// The state of a client identifier that outlives a connection
  /// (persistent sessions) or ends with it (expiry 0)
  struct Session {
    std::string clientId;
    AuthManager *auth = nullptr;   // Users and ACLs (the listener's)
    std::string listenerName;
    std::string username;
    BrokerUserPtr user;
    std::string mountPoint;
    uint8_t version        = MQTT_V311;
    uint32_t expiryInterval = 0;        // Seconds, UINT32_MAX: never
    int64_t disconnectedAt  = 0;        // Unix seconds when it went offline
    std::map<std::string, Subscription> subs;
    std::deque<Queued> queue;
    uint64_t queuedBytes = 0;
    std::map<uint16_t, Inflight> inflight;
    std::set<uint16_t> awaitingRel;     // QoS 2 from the client
    uint16_t nextPacketId = 1;
    Connection *conn      = nullptr;
    // A will waiting for its delay
    std::optional<Message> pendingWill;
    int64_t willAt = 0;                 // Unix seconds
    bool isBridge  = false;             // Connected as a Mosquitto bridge (try_private)
  };

  /// One network connection, from accept to close
  struct Connection {
    ClientLink *link          = nullptr;
    ListenerSettings *listener = nullptr;
    FrameDecoder decoder;
    bool connected            = false;  // CONNECT accepted
    bool closing              = false;
    uint8_t version           = MQTT_V311;
    std::string clientId;
    std::string username;
    BrokerUserPtr user;
    Session *session          = nullptr;
    uint16_t keepAlive        = 0;
    int64_t openedAt          = 0;
    int64_t lastReceived      = 0;
    uint16_t clientReceiveMax = 65535;
    uint32_t clientMaxPacket  = 0;
    uint16_t clientTopicAliasMax = 0;
    std::map<std::string, uint16_t> outAliases;
    std::map<uint16_t, std::string> inAliases;
    bool requestProblemInfo   = true;
    std::optional<Will> will;
    uint32_t sessionExpiry    = 0;
    bool isBridge             = false;  // A Mosquitto bridge (protocol level with 0x80)
    // MQTT 5 enhanced authentication
    std::string authMethod;
    std::shared_ptr<ScramServer> scram;
    std::optional<ConnectPacket> pendingConnect;
    BrokerUserPtr scramUser;
    bool reauthenticating     = false;
    bool extAuth              = false;  // authMethod is an extension's (not SCRAM)
    std::string address;                // The link's remote address, kept for the hooks
  };

private:
  // Packet handlers
  void handlePacket(Connection *c, const RawPacket &raw);
  void handleConnect(Connection *c, const RawPacket &raw);
  void handlePublish(Connection *c, const RawPacket &raw);
  void handleAck(Connection *c, const RawPacket &raw);
  void handleSubscribe(Connection *c, const RawPacket &raw);
  void handleUnsubscribe(Connection *c, const RawPacket &raw);
  void handleDisconnect(Connection *c, const RawPacket &raw);
  void handleAuth(Connection *c, const RawPacket &raw);
  void continueConnect(Connection *c, ConnectPacket &pkt, const AuthResult &auth, const std::string &username, const Properties &authProps);
  AuthManager &authOf(const Connection *c) const { return (c->listener && c->listener->auth) ? *c->listener->auth : m_auth; }
  AuthManager &authOf(const Session *s) const { return s->auth ? *s->auth : m_auth; }
  /// The client as the extension hooks see it
  ExtClient extClient(const Connection *c, const std::string &clientId, const std::string &username) const;
  ExtClient extClient(const Session *s) const;
  /// Extended authentication with an extension's method (CONNECT and AUTH)
  void extendedAuthStep(Connection *c, bool start, const std::string &method, const std::string &dataIn);

  void sendConnackError(Connection *c, uint8_t version, uint8_t reason, const std::string &text);
  void protocolClose(Connection *c, uint8_t reason, const std::string &text);
  void write(Connection *c, const std::string &bytes);

  // Delivery
  size_t route(const MessagePtr &msg);
  void deliverTo(Session *s, const MessagePtr &msg, uint8_t qos, bool retain, const std::vector<uint32_t> &subIds);
  bool sendPublish(Session *s, const MessagePtr &msg, uint8_t qos, bool retain,
                   const std::vector<uint32_t> &subIds, uint16_t packetId, bool dup);
  void pumpQueue(Session *s);
  uint16_t allocPacketId(Session *s);
  bool readAllowed(Session *s, const std::string &topic, const std::string &payload);
  void sendRetained(Session *s, const Subscription &sub);
  void storeRetained(const MessagePtr &msg);

  // Sessions
  void endConnection(Connection *c, bool publishWill);
  void removeSession(const std::string &clientId);
  void publishWill(Session *s, Connection *c);
  bool buildWill(Session *s, Connection *c, Message &w, uint32_t &delay);
  void scheduleOrPublishWill(Session *s, const Message &will, uint32_t delay);
  std::string clientTopic(const Session *s, const std::string &topic) const;

  void updateSys(void);
  void sysPublish(const std::string &topic, const std::string &value);

  BrokerSettings m_settings;
  AuthManager &m_auth;
  ControlHandler m_controlHandler;
  std::function<AuthManager *(const std::string &)> m_authResolver;
  std::set<Connection *> m_connections;
  std::map<std::string, std::unique_ptr<Session>> m_sessions;
  SubscriptionTree m_tree;
  std::map<std::string, MessagePtr> m_retained;
  std::map<std::string, size_t> m_shareCursor;
  BrokerStats m_stats;
  std::function<void(const MessagePtr &)> m_routeHook;
  std::function<void()> m_wakeup;
  std::mutex m_postMutex;
  std::vector<std::function<void()>> m_posted;
  int64_t m_startWall   = 0;
  int64_t m_lastSys     = 0;
  int64_t m_lastExpiry  = 0;
  uint64_t m_autoId     = 0;
  std::map<std::string, std::string> m_sysLast;
  // Load averages ($SYS/broker/load/...)
  struct Load {
    double m1 = 0, m5 = 0, m15 = 0;
    uint64_t last = 0;
  };
  std::map<std::string, Load> m_loads;
  int64_t m_lastLoad = 0;
};

} // namespace vscpbroker

#endif

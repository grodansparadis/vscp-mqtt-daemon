// mqtt_broker.cpp
//
// The MQTT broker core of the VSCP MQTT daemon.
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

// Broker: the MQTT 3.1, 3.1.1 and 5 protocol engine of the built-in broker.
// It knows nothing about sockets: MqttServer gives it the bytes of each
// connection and it answers through the connection's ClientLink. It keeps
// the sessions (subscriptions, messages in flight and queued), routes
// messages through the subscription tree, keeps retained messages and
// wills, checks every step with the AuthManager and its extensions, and
// publishes $SYS statistics. Everything runs in the network thread; other
// threads hand work over with post().
//
#include "mqtt_broker.h"
#include "mqtt_file.h"
#include "mqtt_crypto.h"

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <fstream>

namespace vscpbroker {

namespace {

// Session expiry that means "never", and the largest packet the protocol allows
const uint32_t SESSION_NEVER_EXPIRES = 0xFFFFFFFF;
const uint32_t PROTOCOL_MAX_PACKET   = 268435460; // 1 + 4 + 268435455

/// Base64 encode (binary payloads in the state file)
std::string
b64encode(const std::string &in)
{
  static const char *chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  uint32_t val = 0;
  int bits     = -6;
  for (unsigned char c : in) {
    val = (val << 8) + c;
    bits += 8;
    while (bits >= 0) {
      out.push_back(chars[(val >> bits) & 0x3F]);
      bits -= 6;
    }
  }
  if (bits > -6) {
    out.push_back(chars[((val << 8) >> (bits + 8)) & 0x3F]);
  }
  while (out.size() % 4) {
    out.push_back('=');
  }
  return out;
}

/// Base64 decode; invalid characters are skipped
std::string
b64decode(const std::string &in)
{
  static const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  uint32_t val = 0;
  int bits     = -8;
  for (char c : in) {
    size_t pos = chars.find(c);
    if (pos == std::string::npos) {
      continue;
    }
    val = (val << 6) + (uint32_t) pos;
    bits += 6;
    if (bits >= 0) {
      out.push_back((char) ((val >> bits) & 0xFF));
      bits -= 8;
    }
  }
  return out;
}

/// n random hex digits (assigned client identifiers)
std::string
randomHex(size_t n)
{
  // From the cryptographic generator: with a predictable generator a client
  // could work out the identifiers given to others and take them over
  static const char *hex = "0123456789abcdef";
  std::string bytes      = crypto::randomBytes(n);
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s.push_back(hex[(unsigned char) bytes[i] & 0x0F]);
  }
  return s;
}

/// A message as JSON for the state file
nlohmann::json
messageToJson(const Message &m)
{
  nlohmann::json j;
  j["topic"]   = m.topic;
  j["payload"] = b64encode(m.payload);
  j["qos"]     = m.qos;
  j["retain"]  = m.retain;
  if (m.payloadFormat) {
    j["payload-format"] = *m.payloadFormat;
  }
  if (m.contentType) {
    j["content-type"] = *m.contentType;
  }
  if (m.responseTopic) {
    j["response-topic"] = *m.responseTopic;
  }
  if (m.correlationData) {
    j["correlation-data"] = b64encode(*m.correlationData);
  }
  if (!m.userProperties.empty()) {
    nlohmann::json up = nlohmann::json::array();
    for (auto const &p : m.userProperties) {
      up.push_back({ p.first, p.second });
    }
    j["user-properties"] = up;
  }
  if (m.expiresAt) {
    j["expires-at"] = m.expiresAt;
  }
  if (!m.originClientId.empty()) {
    j["origin"] = m.originClientId;
  }
  return j;
}

/// A message from the state file (throws on values of the wrong type; the
/// caller catches)
MessagePtr
messageFromJson(const nlohmann::json &j)
{
  auto m     = std::make_shared<Message>();
  m->topic   = j.value("topic", "");
  m->payload = b64decode(j.value("payload", ""));
  m->qos     = j.value("qos", 0);
  m->retain  = j.value("retain", false);
  if (j.contains("payload-format")) {
    m->payloadFormat = j["payload-format"].get<uint8_t>();
  }
  if (j.contains("content-type")) {
    m->contentType = j["content-type"].get<std::string>();
  }
  if (j.contains("response-topic")) {
    m->responseTopic = j["response-topic"].get<std::string>();
  }
  if (j.contains("correlation-data")) {
    m->correlationData = b64decode(j["correlation-data"].get<std::string>());
  }
  if (j.contains("user-properties")) {
    for (auto const &p : j["user-properties"]) {
      if (p.is_array() && p.size() == 2) {
        m->userProperties.emplace_back(p[0].get<std::string>(), p[1].get<std::string>());
      }
    }
  }
  m->expiresAt      = j.value("expires-at", (int64_t) 0);
  m->originClientId = j.value("origin", "");
  return m;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Construction
//

/*!
  @param settings The broker settings (copied)
  @param auth The users and ACLs of listeners that have none of their own
*/
Broker::Broker(const BrokerSettings &settings, AuthManager &auth) : m_settings(settings), m_auth(auth)
{
  nowMs = []() {
    return (int64_t) std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
  };
  nowWall = []() {
    return (int64_t) std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
  };
  m_startWall = nowWall();
}

/// Frees the connections that are still registered
Broker::~Broker()
{
  for (auto c : m_connections) {
    delete c;
  }
}

///////////////////////////////////////////////////////////////////////////////
// Connections
//

/*!
  A new network connection (network thread). A listener that already has
  its maximum number of connections closes it at once.
  @param link How the broker sends to and closes the connection
  @param listener The listener it came in on (may be null in tests)
  @return The broker's state for the connection; give it to dataReceived()
          and connectionClosed()
*/
Broker::Connection *
Broker::connectionOpened(ClientLink *link, ListenerSettings *listener)
{
  Connection *c = new Connection;
  c->link       = link;
  c->listener   = listener;
  c->address    = link->remoteAddress();
  c->decoder.setMaxPacketSize(m_settings.maxPacketSize ? m_settings.maxPacketSize : PROTOCOL_MAX_PACKET);
  c->openedAt     = nowMs();
  c->lastReceived = c->openedAt;
  m_connections.insert(c);
  m_stats.connectionsTotal++;
  if (listener) {
    listener->connections++;
    if (listener->maxConnections >= 0 && listener->connections > listener->maxConnections) {
      spdlog::info("MQTT broker: listener {} is full, connection from {} refused",
                   listener->name,
                   link->remoteAddress());
      c->closing = true;
      link->close();
    }
  }
  return c;
}

/*!
  Bytes from a connection: split into packets and handle each. A malformed
  or too large packet closes the connection.
*/
void
Broker::dataReceived(Connection *c, const char *data, size_t len)
{
  if (c->closing) {
    return;
  }
  m_stats.bytesReceived += len;
  c->decoder.append(data, len);
  for (;;) {
    RawPacket raw;
    FrameDecoder::Result r = c->decoder.next(raw);
    if (r == FrameDecoder::NEED_MORE) {
      break;
    }
    if (r == FrameDecoder::MALFORMED) {
      protocolClose(c, RC_MALFORMED_PACKET, "Malformed packet");
      break;
    }
    if (r == FrameDecoder::TOO_LARGE) {
      protocolClose(c, RC_PACKET_TOO_LARGE, "Packet too large");
      break;
    }
    m_stats.messagesReceived++;
    c->lastReceived = nowMs();
    handlePacket(c, raw);
    if (c->closing) {
      break;
    }
  }
}

/*!
  The network connection is gone. Without a DISCONNECT before, the will is
  published. The Connection is freed here.
*/
void
Broker::connectionClosed(Connection *c)
{
  if (!m_connections.count(c)) {
    return;
  }
  if (c->session) {
    // Closed without DISCONNECT (or after a protocol error): the will is published
    endConnection(c, true);
  }
  if (c->listener) {
    c->listener->connections--;
  }
  m_connections.erase(c);
  delete c;
}

/// Send an encoded packet and count it
void
Broker::write(Connection *c, const std::string &bytes)
{
  if (!c || !c->link) {
    return;
  }
  m_stats.messagesSent++;
  m_stats.bytesSent += bytes.size();
  c->link->send(bytes);
}

/*!
  Close a connection because of an error or an administrative action. An
  MQTT 5 client gets a DISCONNECT with the reason (and the text, if it asked
  for problem information).
*/
void
Broker::protocolClose(Connection *c, uint8_t reason, const std::string &text)
{
  if (c->closing) {
    return;
  }
  spdlog::debug("MQTT broker: closing {} ({}): {}", c->clientId, c->link->remoteAddress(), text);
  if (c->connected && c->version == MQTT_V5) {
    Properties props;
    if (c->requestProblemInfo && !text.empty()) {
      props.reasonString = text;
    }
    write(c, encodeDisconnect(MQTT_V5, reason, props));
  }
  c->closing = true;
  c->link->close();
}

/*!
  Refuse a CONNECT: send CONNACK with the reason and close. The text is
  logged; to the client only a generic text is sent for refused logins.
*/
void
Broker::sendConnackError(Connection *c, uint8_t version, uint8_t reason, const std::string &text)
{
  spdlog::info("MQTT broker: connection from {} refused: {}", c->link->remoteAddress(), text);
  Properties props;
  if (version == MQTT_V5 && !text.empty()) {
    // The detailed text of an authentication refusal ("Unknown user x",
    // "Wrong password for user x", "User x is not allowed to connect from
    // ...") is for the log only. Sent to a client that has not logged in,
    // it would tell which user names exist.
    if (reason == RC_BAD_USERNAME_OR_PASSWORD) {
      props.reasonString = "Bad user name or password";
    }
    else if (reason == RC_NOT_AUTHORIZED) {
      props.reasonString = "Not authorized";
    }
    else {
      props.reasonString = text;
    }
  }
  write(c, encodeConnack(version, false, reason, props));
  c->closing = true;
  c->link->close();
}

///////////////////////////////////////////////////////////////////////////////
// handlePacket
//

/*!
  Dispatch a packet. Before CONNACK only CONNECT (and AUTH during enhanced
  authentication) is allowed; after it every client packet type except
  CONNECT.
*/
void
Broker::handlePacket(Connection *c, const RawPacket &raw)
{
  if (!c->connected) {
    if (raw.type == AUTH && c->pendingConnect) {
      handleAuth(c, raw);
      return;
    }
    if (c->pendingConnect) {
      protocolClose(c, RC_PROTOCOL_ERROR, "Only AUTH is allowed during authentication");
      return;
    }
    if (raw.type != CONNECT) {
      protocolClose(c, RC_PROTOCOL_ERROR, "First packet is not CONNECT");
      return;
    }
    handleConnect(c, raw);
    return;
  }
  switch (raw.type) {
    case CONNECT:
      protocolClose(c, RC_PROTOCOL_ERROR, "Second CONNECT");
      break;
    case PUBLISH:
      handlePublish(c, raw);
      break;
    case PUBACK:
    case PUBREC:
    case PUBREL:
    case PUBCOMP:
      handleAck(c, raw);
      break;
    case SUBSCRIBE:
      handleSubscribe(c, raw);
      break;
    case UNSUBSCRIBE:
      handleUnsubscribe(c, raw);
      break;
    case PINGREQ:
      if (raw.flags != 0 || !raw.body.empty()) {
        protocolClose(c, RC_MALFORMED_PACKET, "Bad PINGREQ");
        break;
      }
      write(c, encodePingresp());
      break;
    case DISCONNECT:
      handleDisconnect(c, raw);
      break;
    case AUTH:
      if (c->version != MQTT_V5) {
        protocolClose(c, RC_PROTOCOL_ERROR, "AUTH in MQTT 3");
      }
      else {
        handleAuth(c, raw);
      }
      break;
    default:
      protocolClose(c, RC_PROTOCOL_ERROR, "Packet type not allowed from a client");
      break;
  }
}

///////////////////////////////////////////////////////////////////////////////
// Extension hooks
//

namespace {
const std::string g_empty;
} // namespace

/// What the extensions learn about a client: from its connection
ExtClient
Broker::extClient(const Connection *c, const std::string &clientId, const std::string &username) const
{
  ExtClient ec(clientId, username, c->address, c->listener ? c->listener->name : g_empty);
  ec.protocolVersion = c->version;
  ec.keepAlive       = c->keepAlive;
  ec.websocket       = c->listener && c->listener->websocket;
  ec.bridge          = c->isBridge;
  ec.user            = c->user.get();
  ec.rights          = c->user ? c->user->rights : (c->connected ? authOf(c).anonymousRights() : 0);
  ec.subscriptions   = c->session ? c->session->subs.size() : 0;
  return ec;
}

/// What the extensions learn about a client: from its session
ExtClient
Broker::extClient(const Session *s) const
{
  ExtClient ec(s->clientId, s->username, s->conn ? s->conn->address : g_empty, s->listenerName);
  ec.protocolVersion = s->version;
  ec.keepAlive       = s->conn ? s->conn->keepAlive : 0;
  ec.websocket       = s->conn && s->conn->listener && s->conn->listener->websocket;
  ec.bridge          = s->isBridge;
  ec.user            = s->user.get();
  ec.rights          = s->user ? s->user->rights : authOf(s).anonymousRights();
  ec.subscriptions   = s->subs.size();
  return ec;
}

///////////////////////////////////////////////////////////////////////////////
// CONNECT
//

/*!
  CONNECT: decode, apply the connection limit, let extensions refuse the
  client or change its user name, then authenticate: an extension's MQTT 5
  method, SCRAM-SHA-512 (continued in handleAuth), or user name and
  password (or the client certificate). On success continueConnect() sets
  up the session.
*/
void
Broker::handleConnect(Connection *c, const RawPacket &raw)
{
  ConnectPacket pkt;
  DecodeError err;
  if (!decodeConnect(raw, pkt, err)) {
    if (err.reason == RC_UNSUPPORTED_PROTOCOL_VERSION) {
      sendConnackError(c, pkt.version == MQTT_V5 ? MQTT_V5 : MQTT_V311, err.reason, err.text);
    }
    else if (pkt.version == MQTT_V5 && err.reason == RC_CLIENT_ID_NOT_VALID) {
      sendConnackError(c, MQTT_V5, err.reason, err.text);
    }
    else if (pkt.version == MQTT_V5) {
      sendConnackError(c, MQTT_V5, err.reason, err.text);
    }
    else {
      spdlog::info("MQTT broker: bad CONNECT from {}: {}", c->link->remoteAddress(), err.text);
      c->closing = true;
      c->link->close();
    }
    return;
  }
  c->version = pkt.version;
  uint8_t v  = pkt.version;

  // Connection limit
  if (m_settings.maxConnections >= 0 && (int) m_stats.clientsConnected >= m_settings.maxConnections) {
    sendConnackError(c, v, v == MQTT_V5 ? RC_SERVER_BUSY : RC_SERVER_UNAVAILABLE, "Too many connections");
    return;
  }

  // Extensions may refuse the client or change its user name
  if (authOf(c).hasHook(HOOK_CONNECTING)) {
    std::string newUsername;
    std::string username = pkt.username.value_or("");
    ExtClient ec         = extClient(c, pkt.clientId, username);
    ec.cleanStart        = pkt.cleanStart;
    ec.keepAlive         = pkt.keepAlive;
    ec.protocolVersion   = pkt.version;
    ec.newUsername       = &newUsername;
    if (authOf(c).connecting(ec) == EXT_DENY) {
      m_stats.authFailures++;
      sendConnackError(c, v, RC_NOT_AUTHORIZED, "Refused by an extension");
      return;
    }
    if (!newUsername.empty()) {
      pkt.username = newUsername;
    }
  }

  // MQTT 5 enhanced authentication with an extension's method
  if (pkt.props.authMethod && *pkt.props.authMethod != SCRAM_SHA_512 &&
      authOf(c).hasHook(HOOK_EXT_AUTH) && !(c->listener && c->listener->useIdentityAsUsername)) {
    c->pendingConnect = pkt;
    c->authMethod     = *pkt.props.authMethod;
    c->extAuth        = true;
    extendedAuthStep(c, true, c->authMethod, pkt.props.authData.value_or(""));
    return;
  }

  // MQTT 5 enhanced authentication: SCRAM-SHA-512
  if (pkt.props.authMethod) {
    if (*pkt.props.authMethod != SCRAM_SHA_512 || (c->listener && c->listener->useIdentityAsUsername)) {
      sendConnackError(c,
                       v,
                       RC_BAD_AUTHENTICATION_METHOD,
                       "Authentication method " + *pkt.props.authMethod + " is not supported");
      return;
    }
    if (pkt.password) {
      sendConnackError(c, v, RC_BAD_AUTHENTICATION_METHOD, "A password together with SCRAM");
      return;
    }
    AuthManager &am = authOf(c);
    auto scram      = std::make_shared<ScramServer>();
    BrokerUserPtr scramUser;
    std::string serverFirst, error;
    bool ok = scram->start(
      pkt.props.authData.value_or(""),
      [&](const std::string &user, std::string &salt, int &iter, std::string &salted) {
        return am.scramCredentials(user, salt, iter, salted, scramUser);
      },
      serverFirst,
      error);
    if (!ok || (pkt.username && *pkt.username != scram->username())) {
      m_stats.authFailures++;
      sendConnackError(c, v, RC_NOT_AUTHORIZED, ok ? "SCRAM user is not the CONNECT user name" : error);
      return;
    }
    c->authMethod     = SCRAM_SHA_512;
    c->scram          = scram;
    c->scramUser      = scramUser;
    c->pendingConnect = pkt;
    Properties props;
    props.authMethod = SCRAM_SHA_512;
    props.authData   = serverFirst;
    write(c, encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
    return;
  }

  // Authentication
  std::string certUser;
  if (c->listener && c->listener->useIdentityAsUsername) {
    certUser = c->link->certificateIdentity();
    if (certUser.empty()) {
      sendConnackError(c, v, RC_NOT_AUTHORIZED, "No client certificate");
      return;
    }
  }
  AuthResult auth =
    authOf(c).authenticate(pkt.username, pkt.password, c->link->remoteAddress(), certUser, pkt.clientId);
  if (!auth.ok) {
    m_stats.authFailures++;
    sendConnackError(c, v, auth.reason, auth.text);
    return;
  }
  continueConnect(c, pkt, auth, certUser.empty() ? pkt.username.value_or("") : certUser, Properties());
}

/*!
  The client is authenticated: check its client identifier and will, take
  over an existing connection with the same identifier, resume or create
  the session, send CONNACK, and resend what was in flight.
  @param c The connection
  @param pkt The CONNECT packet (the client identifier may be assigned)
  @param auth The authentication result (the user)
  @param username The user name the client is known by
  @param authProps Properties for the CONNACK (the last SCRAM message)
*/
void
Broker::continueConnect(Connection *c,
                        ConnectPacket &pkt,
                        const AuthResult &auth,
                        const std::string &username,
                        const Properties &authProps)
{
  uint8_t v   = pkt.version;
  c->user     = auth.user;
  c->username = username;
  c->isBridge = pkt.bridge;

  // Client identifier
  bool assigned = false;
  if (c->listener && c->listener->useUsernameAsClientId && !c->username.empty()) {
    pkt.clientId = c->username;
  }
  if (pkt.clientId.empty()) {
    if (v == MQTT_V31 || !m_settings.allowZeroLengthClientId || (v == MQTT_V311 && !pkt.cleanStart)) {
      sendConnackError(c, v, RC_CLIENT_ID_NOT_VALID, "Empty client identifier");
      return;
    }
    pkt.clientId = m_settings.autoIdPrefix + randomHex(16);
    assigned     = true;
  }

  // Will
  if (pkt.will) {
    // The mount point is added to the will topic: it must still fit
    std::string mountPoint = c->listener ? c->listener->mountPoint : "";
    if (!isValidTopicName(pkt.will->topic) || mountPoint.size() + pkt.will->topic.size() > MAX_TOPIC_LENGTH) {
      sendConnackError(c, v, RC_TOPIC_NAME_INVALID, "Invalid will topic");
      return;
    }
    if (pkt.will->qos > m_settings.maxQos) {
      sendConnackError(c, v, RC_QOS_NOT_SUPPORTED, "Will QoS not supported");
      return;
    }
    if (pkt.will->retain && !m_settings.retainAvailable) {
      sendConnackError(c, v, RC_RETAIN_NOT_SUPPORTED, "Retain not supported");
      return;
    }
    if (pkt.will->props.payloadFormat && *pkt.will->props.payloadFormat == 1 &&
        !isValidUtf8(pkt.will->payload)) {
      sendConnackError(c, v, RC_PAYLOAD_FORMAT_INVALID, "Will payload is not UTF-8");
      return;
    }
  }

  // Session expiry
  uint32_t expiry = 0;
  if (v == MQTT_V5) {
    expiry = pkt.props.sessionExpiry.value_or(0);
  }
  else if (!pkt.cleanStart) {
    expiry = m_settings.persistentClientExpiration ? m_settings.persistentClientExpiration : SESSION_NEVER_EXPIRES;
  }

  // An existing connection with the same client identifier is taken over
  bool sessionPresent = false;
  auto it             = m_sessions.find(pkt.clientId);

  // A session is resumed only by the user that made it: another user would
  // get its subscriptions and the messages queued for it. For another user
  // the old session ends and a new one starts, as with clean start.
  if (it != m_sessions.end() && !pkt.cleanStart && it->second->username != c->username) {
    spdlog::info("MQTT broker: client {} (user '{}') can not resume the session of user '{}', a new session is started",
                 pkt.clientId,
                 c->username,
                 it->second->username);
    pkt.cleanStart = true;
  }
  if (it != m_sessions.end()) {
    Session *old = it->second.get();
    if (old->conn) {
      Connection *oc = old->conn;
      spdlog::debug("MQTT broker: client {} taken over", pkt.clientId);
      if (oc->version == MQTT_V5) {
        write(oc, encodeDisconnect(MQTT_V5, RC_SESSION_TAKEN_OVER, Properties()));
      }
      // The old connection's will: published now unless it has a delay and the session goes on
      bool resume = !pkt.cleanStart;
      if (oc->will && !(resume && oc->will->props.willDelay.value_or(0) > 0)) {
        publishWill(old, oc);
      }
      oc->will.reset();
      endConnection(oc, false);
      oc->closing = true;
      oc->link->close();
    }
  }
  // Ending the old connection may have removed a session without expiry
  it = m_sessions.find(pkt.clientId);
  if (it != m_sessions.end()) {
    Session *old = it->second.get();
    if (pkt.cleanStart) {
      if (old->pendingWill) {
        Message w        = *old->pendingWill;
        old->pendingWill.reset();
        publish(w);
      }
      removeSession(pkt.clientId);
    }
    else {
      sessionPresent = true;
      old->pendingWill.reset(); // A new connection before the will delay ran out
    }
  }

  Session *s = nullptr;
  it         = m_sessions.find(pkt.clientId);
  if (it == m_sessions.end()) {
    auto ns       = std::make_unique<Session>();
    ns->clientId  = pkt.clientId;
    s             = ns.get();
    m_sessions[pkt.clientId] = std::move(ns);
  }
  else {
    s = it->second.get();
  }
  s->version        = v;
  s->username       = c->username;
  s->user           = c->user;
  s->mountPoint     = c->listener ? c->listener->mountPoint : "";
  s->auth           = c->listener ? c->listener->auth : nullptr;
  s->listenerName   = c->listener ? c->listener->name : "";
  s->isBridge       = c->isBridge;
  s->expiryInterval = expiry;
  s->conn           = c;

  c->clientId        = pkt.clientId;
  c->session         = s;
  c->connected       = true;
  c->keepAlive       = pkt.keepAlive;
  c->sessionExpiry   = expiry;
  c->will            = pkt.will;
  c->clientReceiveMax = pkt.props.receiveMaximum.value_or(65535);
  c->clientMaxPacket  = pkt.props.maximumPacketSize.value_or(0);
  c->clientTopicAliasMax = pkt.props.topicAliasMaximum.value_or(0);
  c->requestProblemInfo  = pkt.props.requestProblemInfo.value_or(1) != 0;

  m_stats.clientsConnected++;
  m_stats.clientsMaximum = std::max(m_stats.clientsMaximum, m_stats.clientsConnected);

  // CONNACK
  Properties props = authProps;
  if (v == MQTT_V5) {
    if (assigned) {
      props.assignedClientId = pkt.clientId;
    }
    if (m_settings.maxKeepalive && (pkt.keepAlive == 0 || pkt.keepAlive > m_settings.maxKeepalive) &&
        m_settings.maxKeepalive < 65535) {
      props.serverKeepAlive = m_settings.maxKeepalive;
      c->keepAlive          = m_settings.maxKeepalive;
    }
    if (m_settings.maxInflightMessages && m_settings.maxInflightMessages < 65535) {
      props.receiveMaximum = m_settings.maxInflightMessages;
    }
    if (m_settings.maxQos < 2) {
      props.maximumQos = m_settings.maxQos;
    }
    if (!m_settings.retainAvailable) {
      props.retainAvailable = 0;
    }
    if (m_settings.maxPacketSize) {
      props.maximumPacketSize = m_settings.maxPacketSize;
    }
    if (m_settings.maxTopicAlias) {
      props.topicAliasMaximum = m_settings.maxTopicAlias;
    }
    if (!m_settings.wildcardSubscriptionAvailable) {
      props.wildcardSubAvailable = 0;
    }
    if (!m_settings.subscriptionIdentifiersAvailable) {
      props.subIdAvailable = 0;
    }
    if (!m_settings.sharedSubscriptionsAvailable) {
      props.sharedSubAvailable = 0;
    }
  }
  write(c, encodeConnack(v, sessionPresent, RC_SUCCESS, props));
  spdlog::debug("MQTT broker: client {} connected from {} (MQTT {}, user '{}')",
                pkt.clientId,
                c->link->remoteAddress(),
                v == MQTT_V5 ? "5" : (v == MQTT_V311 ? "3.1.1" : "3.1"),
                c->username);
  if (authOf(c).hasHook(HOOK_CONNECTED)) {
    ExtClient ec  = extClient(c, pkt.clientId, c->username);
    ec.cleanStart = pkt.cleanStart;
    authOf(c).connected(ec);
  }

  // A resumed session: resend what was not acknowledged, then the queue
  if (sessionPresent) {
    for (auto &f : s->inflight) {
      if (f.second.state == Inflight::WAIT_PUBCOMP) {
        AckPacket rel;
        rel.type     = PUBREL;
        rel.packetId = f.first;
        write(c, encodeAck(v, rel));
      }
      else {
        sendPublish(s, f.second.msg, f.second.qos, f.second.retain, f.second.subIds, f.first, true);
      }
    }
  }
  pumpQueue(s);
}

///////////////////////////////////////////////////////////////////////////////
// PUBLISH
//

/*!
  PUBLISH from a client: resolve the topic alias, check the topic, QoS,
  retain, size and payload format, hand $CONTROL topics to the control
  handler, check the ACL and VSCP rights, let extensions change or drop the
  message, then store it if retained, route it and acknowledge it. A QoS 2
  message is routed once; a resend before PUBREL is only acknowledged.
*/
void
Broker::handlePublish(Connection *c, const RawPacket &raw)
{
  PublishPacket pkt;
  DecodeError err;
  if (!decodePublish(raw, c->version, pkt, err)) {
    protocolClose(c, err.reason, err.text);
    return;
  }
  uint8_t v = c->version;

  // Topic alias
  if (v == MQTT_V5 && pkt.props.topicAlias) {
    uint16_t alias = *pkt.props.topicAlias;
    if (alias == 0 || alias > m_settings.maxTopicAlias) {
      protocolClose(c, RC_TOPIC_ALIAS_INVALID, "Topic alias out of range");
      return;
    }
    if (!pkt.topic.empty()) {
      c->inAliases[alias] = pkt.topic;
    }
    else {
      auto it = c->inAliases.find(alias);
      if (it == c->inAliases.end()) {
        protocolClose(c, RC_PROTOCOL_ERROR, "Unknown topic alias");
        return;
      }
      pkt.topic = it->second;
    }
  }
  if (!isValidTopicName(pkt.topic)) {
    protocolClose(c, v == MQTT_V5 ? RC_TOPIC_NAME_INVALID : RC_MALFORMED_PACKET, "Invalid topic name");
    return;
  }
  if (pkt.qos > m_settings.maxQos) {
    protocolClose(c, RC_QOS_NOT_SUPPORTED, "QoS not supported");
    return;
  }
  if (pkt.retain && !m_settings.retainAvailable) {
    protocolClose(c, RC_RETAIN_NOT_SUPPORTED, "Retain not supported");
    return;
  }
  if (pkt.qos == 2 && !c->session->awaitingRel.count(pkt.packetId) && m_settings.maxInflightMessages &&
      c->session->awaitingRel.size() >= m_settings.maxInflightMessages) {
    protocolClose(c, RC_RECEIVE_MAXIMUM_EXCEEDED, "Receive maximum exceeded");
    return;
  }
  m_stats.publishReceived++;

  auto ack = [&](uint8_t reason) {
    if (pkt.qos == 0) {
      return;
    }
    AckPacket a;
    a.type     = (pkt.qos == 1) ? PUBACK : PUBREC;
    a.packetId = pkt.packetId;
    a.reason   = (v == MQTT_V5) ? reason : (uint8_t) RC_SUCCESS;
    write(c, encodeAck(v, a));
  };

  // A QoS 2 message already received (the PUBREC was lost): acknowledge only
  if (pkt.qos == 2 && c->session->awaitingRel.count(pkt.packetId)) {
    ack(RC_SUCCESS);
    return;
  }

  if (m_settings.messageSizeLimit && pkt.payload.size() > m_settings.messageSizeLimit) {
    m_stats.publishDropped++;
    ack(RC_PACKET_TOO_LARGE);
    return;
  }
  if (pkt.props.payloadFormat && *pkt.props.payloadFormat == 1 && !isValidUtf8(pkt.payload)) {
    ack(RC_PAYLOAD_FORMAT_INVALID);
    return;
  }

  std::string topic = c->session->mountPoint + pkt.topic;
  // With the mount point the topic may be longer than a topic can be, and
  // would be written with a wrong length to clients without the mount point
  if (topic.size() > MAX_TOPIC_LENGTH) {
    protocolClose(c, v == MQTT_V5 ? RC_TOPIC_NAME_INVALID : RC_MALFORMED_PACKET, "Topic too long with the mount point");
    return;
  }
  // $CONTROL: requests to the broker (dynamic security), not routed
  if (m_controlHandler && topic.compare(0, 9, "$CONTROL/") == 0 &&
      m_controlHandler(c->user, c->username, c->clientId, topic, pkt.payload)) {
    if (pkt.qos == 2) {
      c->session->awaitingRel.insert(pkt.packetId);
    }
    ack(RC_SUCCESS);
    return;
  }

  if (!authOf(c).aclCheck(c->user, c->username, c->clientId, topic, ACL_WRITE) ||
      (m_settings.checkVscpRights &&
       !AuthManager::vscpPublishAllowed(c->user.get(), authOf(c).anonymousRights(), pkt.payload))) {
    spdlog::debug("MQTT broker: {} may not publish to {}", c->clientId, topic);
    m_stats.publishDropped++;
    ack(RC_NOT_AUTHORIZED);
    return;
  }

  auto m             = std::make_shared<Message>();
  m->topic           = topic;
  m->payload         = std::move(pkt.payload);
  m->qos             = pkt.qos;
  m->retain          = pkt.retain;
  m->payloadFormat   = pkt.props.payloadFormat;
  m->contentType     = pkt.props.contentType;
  m->responseTopic   = pkt.props.responseTopic;
  m->correlationData = pkt.props.correlationData;
  m->userProperties  = pkt.props.userProperties;
  if (pkt.props.messageExpiry) {
    m->expiresAt = nowWall() + *pkt.props.messageExpiry;
  }
  m->originClientId = c->clientId;

  // Extensions may change the message or drop it
  MessagePtr routed = m;
  if (authOf(c).hasHook(HOOK_MESSAGE_IN)) {
    ExtMessage em(*m);
    if (!authOf(c).messageIn(extClient(c, c->clientId, c->username), em)) {
      spdlog::debug("MQTT broker: a message from {} to {} was dropped by an extension", c->clientId, topic);
      m_stats.publishDropped++;
      ack(RC_NOT_AUTHORIZED);
      return;
    }
    if (em.modified()) {
      if (em.topic().empty() || !isValidTopicName(em.topic())) {
        spdlog::warn("MQTT broker: an extension gave the invalid topic '{}', message dropped", em.topic());
        m_stats.publishDropped++;
        ack(RC_TOPIC_NAME_INVALID);
        return;
      }
      routed = em.changed();
    }
  }

  if (routed->retain) {
    storeRetained(routed);
  }
  if (pkt.qos == 2) {
    c->session->awaitingRel.insert(pkt.packetId);
  }
  size_t receivers = route(routed);
  ack(receivers ? RC_SUCCESS : RC_NO_MATCHING_SUBSCRIBERS);
}

/// Publish a message from the daemon itself (no ACL check)
void
Broker::publish(const Message &msg)
{
  auto m = std::make_shared<Message>(msg);
  if (m->retain) {
    storeRetained(m);
  }
  route(m);
}

/// Send a message to one client only (no retain). False if there is no
/// such session.
bool
Broker::publishToClient(const std::string &clientId, const Message &msg)
{
  auto it = m_sessions.find(clientId);
  if (it == m_sessions.end()) {
    return false;
  }
  auto m    = std::make_shared<Message>(msg);
  m->retain = false;
  deliverTo(it->second.get(), m, m->qos, false, {});
  return true;
}

/// Keep a retained message; an empty payload removes it. New topics are
/// not kept when max-retained-messages is reached.
void
Broker::storeRetained(const MessagePtr &msg)
{
  if (msg->payload.empty()) {
    m_retained.erase(msg->topic);
    return;
  }
  if (m_settings.maxRetainedMessages && !m_retained.count(msg->topic) &&
      m_retained.size() >= m_settings.maxRetainedMessages) {
    spdlog::warn("MQTT broker: retained message limit reached, {} not retained", msg->topic);
    return;
  }
  m_retained[msg->topic] = msg;
}

///////////////////////////////////////////////////////////////////////////////
// Routing
//

/*!
  Deliver a message to every matching subscription. A client with several
  matching subscriptions gets the message once, with the highest QoS and
  all subscription identifiers. Each shared subscription group gets it
  once, round robin over its connected members.
  @return The number of receivers (clients and groups)
*/
size_t
Broker::route(const MessagePtr &msg)
{
  if (m_routeHook) {
    m_routeHook(msg);
  }

  std::vector<SubscriptionTree::Key> keys;
  m_tree.match(msg->topic, keys);
  if (keys.empty()) {
    return 0;
  }

  struct Agg {
    uint8_t qos  = 0;
    bool rap     = false;
    std::vector<uint32_t> ids;
  };
  std::map<Session *, Agg> aggs;
  std::map<std::string, std::vector<std::pair<Session *, const Subscription *>>> shared;

  for (auto const &k : keys) {
    auto sit = m_sessions.find(k.clientId);
    if (sit == m_sessions.end()) {
      continue;
    }
    Session *s = sit->second.get();
    auto sub   = s->subs.find(k.fullFilter);
    if (sub == s->subs.end()) {
      continue;
    }
    const Subscription &sb = sub->second;
    if (!sb.shareGroup.empty()) {
      shared[sb.shareGroup + '\n' + sb.filter].emplace_back(s, &sb);
      continue;
    }
    if (sb.noLocal && msg->originClientId == s->clientId) {
      continue;
    }
    Agg &a = aggs[s];
    a.qos  = std::max(a.qos, sb.qos);
    a.rap  = a.rap || sb.retainAsPublished;
    if (sb.subscriptionId) {
      a.ids.push_back(sb.subscriptionId);
    }
  }

  for (auto const &a : aggs) {
    uint8_t qos = m_settings.upgradeOutgoingQos ? a.second.qos : std::min(msg->qos, a.second.qos);
    bool retain = msg->retain && (a.first->version == MQTT_V5 || a.first->isBridge) && a.second.rap;
    deliverTo(a.first, msg, qos, retain, a.second.ids);
  }

  // One member of each shared group gets the message, connected members first
  for (auto &g : shared) {
    auto &members = g.second;
    std::vector<size_t> online;
    for (size_t i = 0; i < members.size(); i++) {
      if (members[i].first->conn) {
        online.push_back(i);
      }
    }
    size_t &cursor = m_shareCursor[g.first];
    size_t pick;
    if (!online.empty()) {
      pick = online[cursor % online.size()];
    }
    else {
      pick = cursor % members.size();
    }
    cursor++;
    Session *s                = members[pick].first;
    const Subscription *sb    = members[pick].second;
    uint8_t qos               = m_settings.upgradeOutgoingQos ? sb->qos : std::min(msg->qos, sb->qos);
    std::vector<uint32_t> ids;
    if (sb->subscriptionId) {
      ids.push_back(sb->subscriptionId);
    }
    deliverTo(s, msg, qos, msg->retain && sb->retainAsPublished && s->version == MQTT_V5, ids);
  }
  return aggs.size() + shared.size();
}

/// May the session's user read this message (ACL and VSCP rights)?
bool
Broker::readAllowed(Session *s, const std::string &topic, const std::string &payload)
{
  if (!authOf(s).aclCheck(s->user, s->username, s->clientId, topic, ACL_READ)) {
    return false;
  }
  if (m_settings.checkVscpRights &&
      !AuthManager::vscpDeliveryAllowed(s->user.get(), authOf(s).anonymousRights(), payload)) {
    return false;
  }
  return true;
}

/// The topic as the client sees it: without its mount point
std::string
Broker::clientTopic(const Session *s, const std::string &topic) const
{
  if (s->mountPoint.empty()) {
    return topic;
  }
  return topic.substr(s->mountPoint.size());
}

/*!
  Deliver to one session: check the mount point, expiry and read rights,
  let extensions change or drop the message, then send it, put it in flight
  or queue it. With a full send buffer, QoS 0 messages to a connected
  client are dropped; queues are limited by max-queued-messages and -bytes.
*/
void
Broker::deliverTo(Session *s, const MessagePtr &original, uint8_t qos, bool retain, const std::vector<uint32_t> &subIds)
{
  if (!s->mountPoint.empty() && original->topic.compare(0, s->mountPoint.size(), s->mountPoint) != 0) {
    return;
  }
  if (original->expiresAt && original->expiresAt <= nowWall()) {
    return;
  }
  if (!readAllowed(s, original->topic, original->payload)) {
    return;
  }
  // Extensions may change the message for this client, or drop it
  MessagePtr msg = original;
  if (authOf(s).hasHook(HOOK_MESSAGE_OUT)) {
    ExtMessage em(*original);
    if (!authOf(s).messageOut(extClient(s), em)) {
      return;
    }
    if (em.modified()) {
      if (em.topic().empty() || !isValidTopicName(em.topic()) ||
          (!s->mountPoint.empty() && em.topic().compare(0, s->mountPoint.size(), s->mountPoint) != 0)) {
        spdlog::warn("MQTT broker: an extension gave the invalid topic '{}' for {}", em.topic(), s->clientId);
        return;
      }
      qos    = std::min(qos, em.qos());
      retain = retain && em.retain();
      msg    = em.changed();
    }
  }
  if (qos > m_settings.maxQos) {
    qos = m_settings.maxQos;
  }

  Connection *c = s->conn;
  bool online   = c && c->connected && !c->closing;
  if (online && s->queue.empty()) {
    if (qos == 0) {
      // A client that reads slower than messages come: drop QoS 0 messages
      // instead of letting its send buffer grow (Mosquitto does the same)
      if ((m_settings.maxQueuedMessages || m_settings.maxQueuedBytes) &&
          c->link->backlogFull(m_settings.maxQueuedMessages, m_settings.maxQueuedBytes)) {
        m_stats.publishDropped++;
        return;
      }
      sendPublish(s, msg, 0, retain, subIds, 0, false);
      return;
    }
    size_t limit = std::min<size_t>(c->clientReceiveMax,
                                    m_settings.maxInflightMessages ? m_settings.maxInflightMessages : 65535);
    if (s->inflight.size() < limit) {
      uint16_t pid = allocPacketId(s);
      Inflight f;
      f.state  = (qos == 1) ? Inflight::WAIT_PUBACK : Inflight::WAIT_PUBREC;
      f.msg    = msg;
      f.qos    = qos;
      f.retain = retain;
      f.subIds = subIds;
      s->inflight[pid] = f;
      if (!sendPublish(s, msg, qos, retain, subIds, pid, false)) {
        s->inflight.erase(pid);
      }
      return;
    }
  }
  if (!online && qos == 0 && !m_settings.queueQos0Messages) {
    return;
  }
  if ((m_settings.maxQueuedMessages && s->queue.size() >= m_settings.maxQueuedMessages) ||
      (m_settings.maxQueuedBytes && s->queuedBytes + msg->payload.size() > m_settings.maxQueuedBytes)) {
    m_stats.publishDropped++;
    return;
  }
  Queued q;
  q.msg    = msg;
  q.qos    = qos;
  q.retain = retain;
  q.subIds = subIds;
  s->queue.push_back(q);
  s->queuedBytes += msg->payload.size();
}

/*!
  Encode and send a PUBLISH to a session's connection: properties for MQTT
  5, the remaining message expiry, the client's maximum packet size (a
  message too large for it is dropped) and topic aliases towards it.
  @return false if nothing was sent
*/
bool
Broker::sendPublish(Session *s,
                    const MessagePtr &msg,
                    uint8_t qos,
                    bool retain,
                    const std::vector<uint32_t> &subIds,
                    uint16_t packetId,
                    bool dup)
{
  Connection *c = s->conn;
  if (!c || c->closing) {
    return false;
  }
  PublishPacket p;
  p.topic    = clientTopic(s, msg->topic);
  p.qos      = qos;
  p.retain   = retain;
  p.dup      = dup;
  p.packetId = packetId;
  p.payload  = msg->payload;
  if (c->version == MQTT_V5) {
    p.props.payloadFormat   = msg->payloadFormat;
    p.props.contentType     = msg->contentType;
    p.props.responseTopic   = msg->responseTopic;
    p.props.correlationData = msg->correlationData;
    p.props.userProperties  = msg->userProperties;
    p.props.subscriptionIds = subIds;
    if (msg->expiresAt) {
      int64_t left = msg->expiresAt - nowWall();
      if (left <= 0) {
        return false;
      }
      p.props.messageExpiry = (uint32_t) left;
    }
  }
  if (c->clientMaxPacket && publishPacketSize(c->version, p) > c->clientMaxPacket) {
    m_stats.publishDropped++;
    return false; // Too large for the client: discarded as the specification says
  }
  // Topic alias towards the client
  if (c->version == MQTT_V5 && c->clientTopicAliasMax && !dup) {
    auto it = c->outAliases.find(p.topic);
    if (it != c->outAliases.end()) {
      p.props.topicAlias = it->second;
      p.topic.clear();
    }
    else if (c->outAliases.size() < c->clientTopicAliasMax) {
      uint16_t alias = (uint16_t) (c->outAliases.size() + 1);
      c->outAliases[p.topic] = alias;
      p.props.topicAlias     = alias;
    }
  }
  write(c, encodePublish(c->version, p));
  m_stats.publishSent++;
  return true;
}

/// A packet identifier not in flight (0 if all are)
uint16_t
Broker::allocPacketId(Session *s)
{
  for (int i = 0; i < 65536; i++) {
    uint16_t id = s->nextPacketId++;
    if (s->nextPacketId == 0) {
      s->nextPacketId = 1;
    }
    if (id != 0 && !s->inflight.count(id)) {
      return id;
    }
  }
  return 0;
}

/// Send queued messages while the client's receive maximum allows; expired
/// messages are dropped
void
Broker::pumpQueue(Session *s)
{
  Connection *c = s->conn;
  if (!c || !c->connected || c->closing) {
    return;
  }
  size_t limit =
    std::min<size_t>(c->clientReceiveMax, m_settings.maxInflightMessages ? m_settings.maxInflightMessages : 65535);
  while (!s->queue.empty()) {
    Queued &q = s->queue.front();
    if (q.qos > 0 && s->inflight.size() >= limit) {
      break;
    }
    Queued item = q;
    s->queue.pop_front();
    s->queuedBytes -= std::min<uint64_t>(s->queuedBytes, item.msg->payload.size());
    if (item.msg->expiresAt && item.msg->expiresAt <= nowWall()) {
      continue;
    }
    if (item.qos == 0) {
      sendPublish(s, item.msg, 0, item.retain, item.subIds, 0, false);
      continue;
    }
    uint16_t pid = allocPacketId(s);
    Inflight f;
    f.state  = (item.qos == 1) ? Inflight::WAIT_PUBACK : Inflight::WAIT_PUBREC;
    f.msg    = item.msg;
    f.qos    = item.qos;
    f.retain = item.retain;
    f.subIds = item.subIds;
    s->inflight[pid] = f;
    if (!sendPublish(s, item.msg, item.qos, item.retain, item.subIds, pid, false)) {
      s->inflight.erase(pid);
    }
  }
}

///////////////////////////////////////////////////////////////////////////////
// Acknowledgements
//

/*!
  PUBACK, PUBREC, PUBREL and PUBCOMP: the QoS 1 and 2 flows. A finished
  flow frees its place, so the next queued message is sent.
*/
void
Broker::handleAck(Connection *c, const RawPacket &raw)
{
  AckPacket pkt;
  DecodeError err;
  if (!decodeAck(raw, c->version, pkt, err)) {
    protocolClose(c, err.reason, err.text);
    return;
  }
  Session *s = c->session;
  uint8_t v  = c->version;
  auto it    = s->inflight.find(pkt.packetId);

  switch (pkt.type) {
    case PUBACK:
      if (it != s->inflight.end() && it->second.state == Inflight::WAIT_PUBACK) {
        s->inflight.erase(it);
        pumpQueue(s);
      }
      break;

    case PUBREC: {
      AckPacket rel;
      rel.type     = PUBREL;
      rel.packetId = pkt.packetId;
      if (it == s->inflight.end()) {
        rel.reason = RC_PACKET_ID_NOT_FOUND;
        write(c, encodeAck(v, rel));
        break;
      }
      if (v == MQTT_V5 && pkt.reason >= 0x80) {
        s->inflight.erase(it); // The client refused it: done
        pumpQueue(s);
        break;
      }
      it->second.state = Inflight::WAIT_PUBCOMP;
      write(c, encodeAck(v, rel));
      break;
    }

    case PUBCOMP:
      if (it != s->inflight.end() && it->second.state == Inflight::WAIT_PUBCOMP) {
        s->inflight.erase(it);
        pumpQueue(s);
      }
      break;

    case PUBREL: {
      AckPacket comp;
      comp.type     = PUBCOMP;
      comp.packetId = pkt.packetId;
      if (!s->awaitingRel.erase(pkt.packetId)) {
        comp.reason = RC_PACKET_ID_NOT_FOUND;
      }
      write(c, encodeAck(v, comp));
      break;
    }
  }
}

///////////////////////////////////////////////////////////////////////////////
// SUBSCRIBE / UNSUBSCRIBE
//

/*!
  SUBSCRIBE: check each filter (validity, shared, wildcard, ACL and
  extensions), add the allowed ones, answer with SUBACK, then send the
  retained messages as each subscription's retain handling says.
*/
void
Broker::handleSubscribe(Connection *c, const RawPacket &raw)
{
  SubscribePacket pkt;
  DecodeError err;
  if (!decodeSubscribe(raw, c->version, pkt, err)) {
    protocolClose(c, err.reason, err.text);
    return;
  }
  uint8_t v  = c->version;
  Session *s = c->session;

  uint32_t subId = 0;
  if (!pkt.props.subscriptionIds.empty()) {
    if (!m_settings.subscriptionIdentifiersAvailable) {
      protocolClose(c, RC_SUB_IDS_NOT_SUPPORTED, "Subscription identifiers are not supported");
      return;
    }
    subId = pkt.props.subscriptionIds[0];
  }

  std::vector<uint8_t> codes;
  std::vector<std::pair<Subscription, bool>> added; // Subscription, new
  for (auto const &req : pkt.topics) {
    std::string group, filter;
    bool validShare = true;
    bool isShared   = parseSharedSubscription(req.filter, group, filter, validShare);
    if (!isShared) {
      filter = req.filter;
    }
    if ((isShared && !validShare) || !isValidTopicFilter(filter)) {
      codes.push_back(v == MQTT_V5 ? RC_TOPIC_FILTER_INVALID : 0x80);
      continue;
    }
    if (isShared && !m_settings.sharedSubscriptionsAvailable) {
      codes.push_back(v == MQTT_V5 ? RC_SHARED_SUBS_NOT_SUPPORTED : 0x80);
      continue;
    }
    if (isShared && req.noLocal) {
      protocolClose(c, RC_PROTOCOL_ERROR, "No Local on a shared subscription");
      return;
    }
    if (hasWildcard(filter) && !m_settings.wildcardSubscriptionAvailable) {
      codes.push_back(v == MQTT_V5 ? RC_WILDCARD_SUBS_NOT_SUPPORTED : 0x80);
      continue;
    }
    filter = s->mountPoint + filter;
    if (!authOf(c).aclCheck(c->user, c->username, c->clientId, filter, ACL_SUBSCRIBE) ||
        !authOf(c).subscribeAllowed(extClient(c, c->clientId, c->username), filter, req.qos)) {
      codes.push_back(v == MQTT_V5 ? RC_NOT_AUTHORIZED : 0x80);
      continue;
    }
    Subscription sub;
    sub.filter            = filter;
    sub.shareGroup        = isShared ? group : "";
    sub.fullFilter        = isShared ? ("$share/" + group + "/" + filter) : filter;
    sub.qos               = std::min(req.qos, m_settings.maxQos);
    // A Mosquitto bridge (try_private) gets no loops and the retain flags as published
    sub.noLocal           = req.noLocal || (c->isBridge && !isShared);
    sub.retainAsPublished = req.retainAsPublished || c->isBridge;
    sub.retainHandling    = req.retainHandling;
    sub.subscriptionId    = subId;
    bool isNew            = !s->subs.count(sub.fullFilter);
    s->subs[sub.fullFilter] = sub;
    m_tree.add(sub.filter, { s->clientId, sub.fullFilter });
    codes.push_back(sub.qos);
    added.emplace_back(sub, isNew);
  }

  write(c, encodeSuback(v, pkt.packetId, codes, Properties()));

  // Retained messages after the SUBACK (not for shared subscriptions)
  for (auto const &a : added) {
    const Subscription &sub = a.first;
    if (!sub.shareGroup.empty() || sub.retainHandling == 2 || (sub.retainHandling == 1 && !a.second)) {
      continue;
    }
    sendRetained(s, sub);
  }
}

/// Send the retained messages that match a new subscription (expired ones are removed)
void
Broker::sendRetained(Session *s, const Subscription &sub)
{
  int64_t now = nowWall();
  std::vector<MessagePtr> matches;
  for (auto it = m_retained.begin(); it != m_retained.end();) {
    if (it->second->expiresAt && it->second->expiresAt <= now) {
      it = m_retained.erase(it);
      continue;
    }
    if (topicMatches(sub.filter, it->first)) {
      matches.push_back(it->second);
    }
    ++it;
  }
  std::vector<uint32_t> ids;
  if (sub.subscriptionId) {
    ids.push_back(sub.subscriptionId);
  }
  for (auto const &m : matches) {
    uint8_t qos = m_settings.upgradeOutgoingQos ? sub.qos : std::min(m->qos, sub.qos);
    deliverTo(s, m, qos, true, ids);
  }
}

/// UNSUBSCRIBE: remove each subscription the client may remove, and answer with UNSUBACK
void
Broker::handleUnsubscribe(Connection *c, const RawPacket &raw)
{
  UnsubscribePacket pkt;
  DecodeError err;
  if (!decodeUnsubscribe(raw, c->version, pkt, err)) {
    protocolClose(c, err.reason, err.text);
    return;
  }
  Session *s = c->session;
  std::vector<uint8_t> codes;
  for (auto const &f : pkt.topics) {
    std::string group, filter;
    bool valid    = true;
    bool isShared = parseSharedSubscription(f, group, filter, valid);
    std::string full =
      isShared ? ("$share/" + group + "/" + s->mountPoint + filter) : (s->mountPoint + f);
    if (!authOf(c).aclCheck(c->user, c->username, c->clientId, isShared ? full : (s->mountPoint + f), ACL_UNSUBSCRIBE) ||
        !authOf(c).unsubscribeAllowed(extClient(c, c->clientId, c->username), isShared ? full : (s->mountPoint + f))) {
      codes.push_back(c->version == MQTT_V5 ? RC_NOT_AUTHORIZED : RC_SUCCESS);
      continue;
    }
    auto it = s->subs.find(full);
    if (it == s->subs.end()) {
      codes.push_back(RC_NO_SUBSCRIPTION_EXISTED);
      continue;
    }
    m_tree.remove(it->second.filter, { s->clientId, full });
    s->subs.erase(it);
    codes.push_back(RC_SUCCESS);
  }
  write(c, encodeUnsuback(c->version, pkt.packetId, codes, Properties()));
}

///////////////////////////////////////////////////////////////////////////////
// DISCONNECT
//

/*!
  DISCONNECT: the will is dropped (unless an MQTT 5 client asks for it), and
  an MQTT 5 client may change its session expiry, but not from 0.
*/
void
Broker::handleDisconnect(Connection *c, const RawPacket &raw)
{
  DisconnectPacket pkt;
  DecodeError err;
  if (!decodeDisconnect(raw, c->version, pkt, err)) {
    protocolClose(c, err.reason, err.text);
    return;
  }
  if (c->version == MQTT_V5 && pkt.props.sessionExpiry) {
    if (c->sessionExpiry == 0 && *pkt.props.sessionExpiry != 0) {
      protocolClose(c, RC_PROTOCOL_ERROR, "Session expiry set after 0");
      return;
    }
    c->sessionExpiry            = *pkt.props.sessionExpiry;
    c->session->expiryInterval  = c->sessionExpiry;
  }
  bool withWill = (c->version == MQTT_V5 && pkt.reason == RC_DISCONNECT_WITH_WILL);
  if (!withWill) {
    c->will.reset();
  }
  endConnection(c, withWill);
  c->closing = true;
  c->link->close();
}

///////////////////////////////////////////////////////////////////////////////
// Session end, wills
//

/*!
  Detach a connection from its session. The extensions are told, the will
  is published or scheduled if publishWillNow, and a session without
  expiry is removed.
*/
void
Broker::endConnection(Connection *c, bool publishWillNow)
{
  Session *s = c->session;
  if (!s) {
    return;
  }
  if (s->conn == c) {
    s->conn           = nullptr;
    s->disconnectedAt = nowWall();
    if (m_stats.clientsConnected) {
      m_stats.clientsConnected--;
    }
  }
  c->session = nullptr;
  if (authOf(s).hasHook(HOOK_DISCONNECT)) {
    ExtClient ec(s->clientId, s->username, c->address, s->listenerName);
    ec.protocolVersion = s->version;
    ec.user            = s->user.get();
    ec.subscriptions   = s->subs.size();
    authOf(s).disconnected(ec, publishWillNow ? EXT_DISCONNECT_LOST : EXT_DISCONNECT_NORMAL);
  }
  if (publishWillNow && c->will) {
    Message w;
    uint32_t delay = 0;
    if (buildWill(s, c, w, delay)) {
      scheduleOrPublishWill(s, w, delay);
    }
  }
  c->will.reset();
  if (s->expiryInterval == 0) {
    if (s->pendingWill) {
      Message w = *s->pendingWill;
      s->pendingWill.reset();
      publish(w);
    }
    removeSession(s->clientId);
  }
}

/*!
  Build the will message of a connection (the will is used up).
  @param w Receives the message
  @param delay Receives the will delay in seconds
  @return false if there is no will or the user may not publish it
*/
bool
Broker::buildWill(Session *s, Connection *c, Message &w, uint32_t &delay)
{
  if (!c->will) {
    return false;
  }
  w.topic           = s->mountPoint + c->will->topic;
  w.payload         = c->will->payload;
  w.qos             = c->will->qos;
  w.retain          = c->will->retain;
  w.payloadFormat   = c->will->props.payloadFormat;
  w.contentType     = c->will->props.contentType;
  w.responseTopic   = c->will->props.responseTopic;
  w.correlationData = c->will->props.correlationData;
  w.userProperties  = c->will->props.userProperties;
  if (c->will->props.messageExpiry) {
    w.expiresAt = nowWall() + *c->will->props.messageExpiry;
  }
  w.originClientId = s->clientId;
  delay            = c->will->props.willDelay.value_or(0);
  c->will.reset();
  // The ACL and VSCP rights are checked when the will is published
  return authOf(s).aclCheck(s->user, s->username, s->clientId, w.topic, ACL_WRITE) &&
         (!m_settings.checkVscpRights ||
          AuthManager::vscpPublishAllowed(s->user.get(), authOf(s).anonymousRights(), w.payload));
}

/// Publish a connection's will now
void
Broker::publishWill(Session *s, Connection *c)
{
  Message w;
  uint32_t delay = 0;
  if (buildWill(s, c, w, delay)) {
    publish(w);
  }
}

/// Publish a will after its delay, or when the session ends if that is
/// sooner
void
Broker::scheduleOrPublishWill(Session *s, const Message &will, uint32_t delay)
{
  uint32_t effective = std::min(delay, s->expiryInterval);
  if (effective == 0) {
    publish(will);
    return;
  }
  s->pendingWill = will;
  s->willAt      = nowWall() + effective;
}

/// Remove a session and its subscriptions
void
Broker::removeSession(const std::string &clientId)
{
  auto it = m_sessions.find(clientId);
  if (it == m_sessions.end()) {
    return;
  }
  Session *s = it->second.get();
  for (auto const &sub : s->subs) {
    m_tree.remove(sub.second.filter, { s->clientId, sub.first });
  }
  if (s->conn) {
    s->conn->session = nullptr;
  }
  m_sessions.erase(it);
}

/// The broker stops: tell MQTT 5 clients and close all connections (no wills)
void
Broker::shutdown(void)
{
  for (auto c : m_connections) {
    if (c->closing) {
      continue;
    }
    if (c->connected && c->version == MQTT_V5) {
      write(c, encodeDisconnect(MQTT_V5, RC_SERVER_SHUTTING_DOWN, Properties()));
    }
    c->will.reset(); // Wills are not sent because the broker stops
    c->closing = true;
    c->link->close();
  }
}

///////////////////////////////////////////////////////////////////////////////
// AUTH: SCRAM-SHA-512 at connect and re-authentication
//

/*!
  AUTH (MQTT 5): the steps of an extension's method, the second SCRAM
  message during CONNECT, and re-authentication of a connected client. A
  re-authentication must be by the same user, and gives the client the
  user's rights as they are now.
*/
void
Broker::handleAuth(Connection *c, const RawPacket &raw)
{
  AuthPacket pkt;
  DecodeError err;
  if (!decodeAuth(raw, pkt, err)) {
    if (c->pendingConnect) {
      sendConnackError(c, MQTT_V5, err.reason ? err.reason : (uint8_t) RC_MALFORMED_PACKET, err.text);
    }
    else {
      protocolClose(c, err.reason ? err.reason : (uint8_t) RC_MALFORMED_PACKET, err.text);
    }
    return;
  }
  std::string method = pkt.props.authMethod.value_or("");

  // An extension's method: the extension does each step
  if (c->extAuth) {
    if (method != c->authMethod) {
      if (c->pendingConnect) {
        c->pendingConnect.reset();
        sendConnackError(c, MQTT_V5, RC_PROTOCOL_ERROR, "AUTH with another method than CONNECT");
      }
      else {
        protocolClose(c, RC_PROTOCOL_ERROR, "AUTH with another method than CONNECT");
      }
      return;
    }
    if (pkt.reason == RC_CONTINUE_AUTHENTICATION && (c->pendingConnect || c->reauthenticating)) {
      extendedAuthStep(c, false, method, pkt.props.authData.value_or(""));
      return;
    }
    if (pkt.reason == RC_REAUTHENTICATE && !c->pendingConnect && !c->reauthenticating) {
      extendedAuthStep(c, true, method, pkt.props.authData.value_or(""));
      return;
    }
    if (c->pendingConnect) {
      c->pendingConnect.reset();
      sendConnackError(c, MQTT_V5, RC_PROTOCOL_ERROR, "Unexpected AUTH");
    }
    else {
      protocolClose(c, RC_PROTOCOL_ERROR, "Unexpected AUTH");
    }
    return;
  }

  // The client's second message during CONNECT
  if (c->pendingConnect) {
    ConnectPacket connect = *c->pendingConnect;
    c->pendingConnect.reset();
    if (pkt.reason != RC_CONTINUE_AUTHENTICATION || method != c->authMethod || !c->scram) {
      m_stats.authFailures++;
      sendConnackError(c, MQTT_V5, RC_PROTOCOL_ERROR, "Unexpected AUTH");
      return;
    }
    std::string serverFinal, error;
    if (!c->scram->finish(pkt.props.authData.value_or(""), serverFinal, error)) {
      m_stats.authFailures++;
      sendConnackError(c, MQTT_V5, RC_NOT_AUTHORIZED, error);
      return;
    }
    std::string username = c->scram->username();
    c->scram.reset();
    AuthResult auth = authOf(c).authorizeUser(c->scramUser, c->link->remoteAddress());
    c->scramUser.reset();
    if (!auth.ok) {
      m_stats.authFailures++;
      sendConnackError(c, MQTT_V5, auth.reason, auth.text);
      return;
    }
    Properties props;
    props.authMethod = SCRAM_SHA_512;
    props.authData   = serverFinal;
    continueConnect(c, connect, auth, username, props);
    return;
  }

  // Re-authentication of a connected client
  if (c->authMethod.empty() || method != c->authMethod) {
    protocolClose(c, RC_PROTOCOL_ERROR, "AUTH with another method than CONNECT");
    return;
  }
  if (pkt.reason == RC_REAUTHENTICATE && !c->reauthenticating) {
    AuthManager &am = authOf(c);
    auto scram      = std::make_shared<ScramServer>();
    BrokerUserPtr scramUser;
    std::string serverFirst, error;
    bool ok = scram->start(
      pkt.props.authData.value_or(""),
      [&](const std::string &user, std::string &salt, int &iter, std::string &salted) {
        return am.scramCredentials(user, salt, iter, salted, scramUser);
      },
      serverFirst,
      error);
    if (!ok || scram->username() != c->username) {
      m_stats.authFailures++;
      protocolClose(c, RC_NOT_AUTHORIZED, ok ? "Re-authentication as another user" : error);
      return;
    }
    c->scram            = scram;
    c->scramUser        = scramUser;
    c->reauthenticating = true;
    Properties props;
    props.authMethod = SCRAM_SHA_512;
    props.authData   = serverFirst;
    write(c, encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
    return;
  }
  if (pkt.reason == RC_CONTINUE_AUTHENTICATION && c->reauthenticating && c->scram) {
    c->reauthenticating = false;
    std::string serverFinal, error;
    bool ok = c->scram->finish(pkt.props.authData.value_or(""), serverFinal, error);
    c->scram.reset();
    AuthResult auth;
    if (ok) {
      auth = authOf(c).authorizeUser(c->scramUser, c->link->remoteAddress());
    }
    c->scramUser.reset();
    if (!ok || !auth.ok) {
      m_stats.authFailures++;
      protocolClose(c, RC_NOT_AUTHORIZED, ok ? auth.text : error);
      return;
    }
    // The user's rights as they are now
    c->user = auth.user;
    if (c->session) {
      c->session->user = auth.user;
    }
    Properties props;
    props.authMethod = SCRAM_SHA_512;
    props.authData   = serverFinal;
    write(c, encodeAuth(RC_SUCCESS, props));
    spdlog::debug("MQTT broker: client {} re-authenticated", c->clientId);
    return;
  }
  protocolClose(c, RC_PROTOCOL_ERROR, "Unexpected AUTH");
}

/*!
  One step of an extension's authentication method, at CONNECT (start) or
  later. The extension answers continue, success (connect or
  re-authenticated) or failure.
*/
void
Broker::extendedAuthStep(Connection *c, bool start, const std::string &method, const std::string &dataIn)
{
  bool connecting      = c->pendingConnect.has_value();
  std::string clientId = connecting ? c->pendingConnect->clientId : c->clientId;
  std::string username = connecting ? c->pendingConnect->username.value_or("") : c->username;
  ExtClient ec         = extClient(c, clientId, username);
  std::string dataOut;
  BrokerUserPtr user;
  ExtAuthResult r = authOf(c).extendedAuth(start, ec, method, dataIn, dataOut, user);
  Properties props;
  props.authMethod = method;
  if (!dataOut.empty()) {
    props.authData = dataOut;
  }
  if (r == EXT_AUTH_CONTINUE) {
    if (!connecting) {
      c->reauthenticating = true;
    }
    write(c, encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
    return;
  }
  if (r == EXT_AUTH_SUCCESS) {
    AuthResult auth;
    if (user) {
      auth = authOf(c).authorizeUser(user, c->address);
    }
    else {
      auth.ok = true; // An anonymous client: the anonymous rights
    }
    if (!auth.ok) {
      r = EXT_AUTH_FAIL;
    }
    else if (connecting) {
      ConnectPacket pkt = *c->pendingConnect;
      c->pendingConnect.reset();
      continueConnect(c, pkt, auth, user ? user->name : username, props);
      return;
    }
    else {
      c->reauthenticating = false;
      c->user             = auth.user;
      if (c->session) {
        c->session->user = auth.user;
      }
      write(c, encodeAuth(RC_SUCCESS, props));
      spdlog::debug("MQTT broker: client {} re-authenticated ({})", c->clientId, method);
      return;
    }
  }
  m_stats.authFailures++;
  uint8_t reason   = r == EXT_AUTH_NOT_SUPPORTED ? (uint8_t) RC_BAD_AUTHENTICATION_METHOD : (uint8_t) RC_NOT_AUTHORIZED;
  std::string text = r == EXT_AUTH_NOT_SUPPORTED ? "Authentication method " + method + " is not supported"
                                                 : "Authentication failed (" + method + ")";
  if (connecting) {
    c->pendingConnect.reset();
    sendConnackError(c, MQTT_V5, reason, text);
  }
  else {
    c->reauthenticating = false;
    protocolClose(c, reason, text);
  }
}

///////////////////////////////////////////////////////////////////////////////
// User changes
//

/*!
  The users changed (a reload): clients whose user was removed, may no
  longer connect from their address, or who are anonymous when that is no
  longer allowed are disconnected; the others get their user's new rights.
  Users of extensions are left to the extensions.
*/
void
Broker::refreshUsers(void)
{
  size_t dropped = 0;
  for (auto c : m_connections) {
    if (!c->connected || c->closing) {
      continue;
    }
    AuthManager &am = authOf(c);
    std::string why;
    BrokerUserPtr user;
    if (c->username.empty()) {
      if (!c->user && !am.allowAnonymous() && am.extensions()->empty()) {
        why = "Anonymous clients are no longer allowed";
      }
    }
    else if (c->user && (c->user->source == "plugin" || c->user->source == "dynamic-security" ||
                         c->user->source.compare(0, 17, "mosquitto-plugin:") == 0)) {
      continue; // The extension keeps its own users
    }
    else if (!(user = am.findUser(c->username))) {
      why = "User " + c->username + " was removed";
    }
    else {
      AuthResult where = am.authorizeUser(user, c->link->remoteAddress());
      if (!where.ok) {
        why = where.text;
      }
    }
    if (!why.empty()) {
      protocolClose(c, RC_ADMINISTRATIVE_ACTION, why);
      dropped++;
      continue;
    }
    if (user) {
      c->user = user;
      if (c->session) {
        c->session->user = user;
      }
    }
  }
  // Offline sessions get their user as it is now too
  for (auto &it : m_sessions) {
    Session *s = it.second.get();
    if (!s->conn && !s->username.empty()) {
      BrokerUserPtr user = authOf(s).findUser(s->username);
      if (user) {
        s->user = user;
      }
    }
  }
  if (dropped) {
    spdlog::info("MQTT broker: {} client(s) disconnected after the users changed", dropped);
  }
}

/// Disconnect all clients of a user; returns how many
size_t
Broker::disconnectUser(const std::string &username, uint8_t reason)
{
  size_t n = 0;
  for (auto c : m_connections) {
    if (c->connected && !c->closing && c->username == username) {
      protocolClose(c, reason, "Disconnected by the administrator");
      n++;
    }
  }
  return n;
}

/// Disconnect a client (all clients if clientId is empty); returns how many
size_t
Broker::disconnectClient(const std::string &clientId, uint8_t reason)
{
  size_t n = 0;
  for (auto c : m_connections) {
    if (c->connected && !c->closing && (clientId.empty() || c->clientId == clientId)) {
      protocolClose(c, reason, "Disconnected by the administrator");
      n++;
    }
  }
  return n;
}

///////////////////////////////////////////////////////////////////////////////
// Posting from other threads
//

/// Run fn in the network thread (callable from any thread)
void
Broker::post(std::function<void()> fn)
{
  {
    std::lock_guard<std::mutex> lock(m_postMutex);
    m_posted.push_back(std::move(fn));
  }
  if (m_wakeup) {
    m_wakeup();
  }
}

/// Run the posted work (network thread)
void
Broker::processPosted(void)
{
  std::vector<std::function<void()>> work;
  {
    std::lock_guard<std::mutex> lock(m_postMutex);
    work.swap(m_posted);
  }
  for (auto &fn : work) {
    fn();
  }
}

///////////////////////////////////////////////////////////////////////////////
// tick
//

/*!
  Timers, called by the network loop: connect timeout, keep alive (1.5
  times the interval), delayed wills, session and retained message expiry,
  and the $SYS update.
*/
void
Broker::tick(void)
{
  int64_t now  = nowMs();
  int64_t wall = nowWall();

  // Connect timeout and keep alive (1.5 times the keep alive)
  for (auto c : m_connections) {
    if (c->closing) {
      continue;
    }
    if (!c->connected) {
      if (m_settings.connectTimeout && now - c->openedAt > (int64_t) m_settings.connectTimeout * 1000) {
        spdlog::debug("MQTT broker: no CONNECT from {}", c->link->remoteAddress());
        c->closing = true;
        c->link->close();
      }
      continue;
    }
    if (c->keepAlive && now - c->lastReceived > (int64_t) c->keepAlive * 1500) {
      protocolClose(c, RC_KEEP_ALIVE_TIMEOUT, "Keep alive timeout");
    }
  }

  if (wall != m_lastExpiry) {
    m_lastExpiry = wall;
    // Delayed wills and expired sessions
    std::vector<std::string> expired;
    for (auto &e : m_sessions) {
      Session *s = e.second.get();
      if (s->conn) {
        continue;
      }
      if (s->pendingWill && wall >= s->willAt) {
        Message w = *s->pendingWill;
        s->pendingWill.reset();
        publish(w);
      }
      if (s->expiryInterval != SESSION_NEVER_EXPIRES &&
          wall >= s->disconnectedAt + (int64_t) s->expiryInterval) {
        expired.push_back(s->clientId);
      }
    }
    for (auto const &id : expired) {
      auto it = m_sessions.find(id);
      if (it != m_sessions.end() && it->second->pendingWill) {
        Message w = *it->second->pendingWill;
        it->second->pendingWill.reset();
        publish(w);
      }
      spdlog::debug("MQTT broker: session {} expired", id);
      removeSession(id);
      m_stats.clientsExpired++;
    }
    // Expired retained messages
    for (auto it = m_retained.begin(); it != m_retained.end();) {
      if (it->second->expiresAt && it->second->expiresAt <= wall) {
        it = m_retained.erase(it);
      }
      else {
        ++it;
      }
    }
  }

  if (m_settings.sysInterval && wall - m_lastSys >= (int64_t) m_settings.sysInterval) {
    m_lastSys = wall;
    updateSys();
  }
}

///////////////////////////////////////////////////////////////////////////////
// $SYS
//

/// Publish a retained $SYS value when it has changed
void
Broker::sysPublish(const std::string &topic, const std::string &value)
{
  auto it = m_sysLast.find(topic);
  if (it != m_sysLast.end() && it->second == value) {
    return;
  }
  m_sysLast[topic] = value;
  Message m;
  m.topic   = topic;
  m.payload = value;
  m.retain  = true;
  publish(m);
}

/// Publish the $SYS statistics (as Mosquitto's)
void
Broker::updateSys(void)
{
  int64_t wall = nowWall();
  uint64_t stored = 0;
  for (auto const &s : m_sessions) {
    stored += s.second->queue.size() + s.second->inflight.size();
  }
  stored += m_retained.size();

  auto num = [](uint64_t v) { return std::to_string(v); };
  sysPublish("$SYS/broker/version", m_settings.versionString);
  sysPublish("$SYS/broker/uptime", std::to_string(wall - m_startWall) + " seconds");
  sysPublish("$SYS/broker/clients/total", num(m_sessions.size()));
  sysPublish("$SYS/broker/clients/connected", num(m_stats.clientsConnected));
  sysPublish("$SYS/broker/clients/active", num(m_stats.clientsConnected));
  sysPublish("$SYS/broker/clients/disconnected", num(m_sessions.size() - std::min<uint64_t>(m_sessions.size(), m_stats.clientsConnected)));
  sysPublish("$SYS/broker/clients/inactive", num(m_sessions.size() - std::min<uint64_t>(m_sessions.size(), m_stats.clientsConnected)));
  sysPublish("$SYS/broker/clients/maximum", num(m_stats.clientsMaximum));
  sysPublish("$SYS/broker/clients/expired", num(m_stats.clientsExpired));
  sysPublish("$SYS/broker/messages/received", num(m_stats.messagesReceived));
  sysPublish("$SYS/broker/messages/sent", num(m_stats.messagesSent));
  sysPublish("$SYS/broker/messages/stored", num(stored));
  sysPublish("$SYS/broker/store/messages/count", num(stored));
  sysPublish("$SYS/broker/publish/messages/received", num(m_stats.publishReceived));
  sysPublish("$SYS/broker/publish/messages/sent", num(m_stats.publishSent));
  sysPublish("$SYS/broker/publish/messages/dropped", num(m_stats.publishDropped));
  sysPublish("$SYS/broker/bytes/received", num(m_stats.bytesReceived));
  sysPublish("$SYS/broker/bytes/sent", num(m_stats.bytesSent));
  sysPublish("$SYS/broker/subscriptions/count", num(m_tree.size()));
  sysPublish("$SYS/broker/retained messages/count", num(m_retained.size()));

  // Load averages, per minute, over 1, 5 and 15 minutes
  if (m_lastLoad) {
    double interval = (double) (wall - m_lastLoad);
    if (interval > 0) {
      struct Src {
        const char *name;
        uint64_t value;
      } srcs[] = { { "messages/received", m_stats.messagesReceived },
                   { "messages/sent", m_stats.messagesSent },
                   { "publish/received", m_stats.publishReceived },
                   { "publish/sent", m_stats.publishSent },
                   { "publish/dropped", m_stats.publishDropped },
                   { "bytes/received", m_stats.bytesReceived },
                   { "bytes/sent", m_stats.bytesSent },
                   { "connections", m_stats.connectionsTotal } };
      for (auto const &src : srcs) {
        Load &l     = m_loads[src.name];
        double rate = (double) (src.value - l.last) * 60.0 / interval;
        l.last      = src.value;
        l.m1 += (rate - l.m1) * (1.0 - std::exp(-interval / 60.0));
        l.m5 += (rate - l.m5) * (1.0 - std::exp(-interval / 300.0));
        l.m15 += (rate - l.m15) * (1.0 - std::exp(-interval / 900.0));
        char buf[32];
        std::string base = std::string("$SYS/broker/load/") + src.name;
        snprintf(buf, sizeof(buf), "%.2f", l.m1);
        sysPublish(base + "/1min", buf);
        snprintf(buf, sizeof(buf), "%.2f", l.m5);
        sysPublish(base + "/5min", buf);
        snprintf(buf, sizeof(buf), "%.2f", l.m15);
        sysPublish(base + "/15min", buf);
      }
    }
  }
  else {
    m_loads["messages/received"].last = m_stats.messagesReceived;
    m_loads["messages/sent"].last     = m_stats.messagesSent;
    m_loads["publish/received"].last  = m_stats.publishReceived;
    m_loads["publish/sent"].last      = m_stats.publishSent;
    m_loads["publish/dropped"].last   = m_stats.publishDropped;
    m_loads["bytes/received"].last    = m_stats.bytesReceived;
    m_loads["bytes/sent"].last        = m_stats.bytesSent;
    m_loads["connections"].last       = m_stats.connectionsTotal;
  }
  m_lastLoad = wall;
}

///////////////////////////////////////////////////////////////////////////////
// Persistence
//

/*!
  Save retained messages and persistent sessions (subscriptions, messages
  in flight and queued, delayed wills) as JSON. Written to a temporary file
  and renamed, so a crash never leaves half a file.
*/
bool
Broker::saveState(const std::string &path, std::string &error)
{
  nlohmann::json j;
  j["format"] = "vscp-mqtt-broker";
  j["version"] = 1;
  j["saved"]  = nowWall();

  nlohmann::json retained = nlohmann::json::array();
  for (auto const &r : m_retained) {
    if (r.first.compare(0, 5, "$SYS/") == 0) {
      continue;
    }
    retained.push_back(messageToJson(*r.second));
  }
  j["retained"] = retained;

  nlohmann::json sessions = nlohmann::json::array();
  int64_t wall            = nowWall();
  for (auto const &e : m_sessions) {
    const Session *s = e.second.get();
    if (s->expiryInterval == 0) {
      continue;
    }
    nlohmann::json js;
    js["client-id"]      = s->clientId;
    js["username"]       = s->username;
    js["listener"]       = s->listenerName;
    js["bridge"]         = s->isBridge;
    js["mount-point"]    = s->mountPoint;
    js["protocol"]       = s->version;
    js["expiry"]         = s->expiryInterval;
    js["disconnected-at"] = s->conn ? wall : s->disconnectedAt;
    js["next-packet-id"] = s->nextPacketId;
    nlohmann::json subs  = nlohmann::json::array();
    for (auto const &sub : s->subs) {
      nlohmann::json jsub;
      jsub["full-filter"]        = sub.second.fullFilter;
      jsub["filter"]             = sub.second.filter;
      jsub["share-group"]        = sub.second.shareGroup;
      jsub["qos"]                = sub.second.qos;
      jsub["no-local"]           = sub.second.noLocal;
      jsub["retain-as-published"] = sub.second.retainAsPublished;
      jsub["retain-handling"]    = sub.second.retainHandling;
      jsub["subscription-id"]    = sub.second.subscriptionId;
      subs.push_back(jsub);
    }
    js["subscriptions"] = subs;
    nlohmann::json inflight = nlohmann::json::array();
    for (auto const &f : s->inflight) {
      nlohmann::json jf;
      jf["packet-id"] = f.first;
      jf["state"]     = (int) f.second.state;
      jf["qos"]       = f.second.qos;
      jf["retain"]    = f.second.retain;
      jf["sub-ids"]   = f.second.subIds;
      jf["message"]   = messageToJson(*f.second.msg);
      inflight.push_back(jf);
    }
    js["inflight"] = inflight;
    nlohmann::json queue = nlohmann::json::array();
    for (auto const &q : s->queue) {
      nlohmann::json jq;
      jq["qos"]     = q.qos;
      jq["retain"]  = q.retain;
      jq["sub-ids"] = q.subIds;
      jq["message"] = messageToJson(*q.msg);
      queue.push_back(jq);
    }
    js["queue"]        = queue;
    js["awaiting-rel"] = std::vector<uint16_t>(s->awaitingRel.begin(), s->awaitingRel.end());
    if (s->pendingWill) {
      js["will"]    = messageToJson(*s->pendingWill);
      js["will-at"] = s->willAt;
    }
    sessions.push_back(js);
  }
  j["sessions"] = sessions;

  std::string tmp = path + ".new";
  {
    // The file holds queued message contents: readable by the owner only
    if (!createPrivateFile(tmp)) {
      error = "Can not create " + tmp;
      return false;
    }
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) {
      error = "Can not write " + tmp;
      return false;
    }
    out << j.dump();
    if (!out) {
      error = "Write to " + tmp + " failed";
      return false;
    }
  }
  if (!replaceFile(tmp, path)) {
    error = "Can not rename " + tmp + " to " + path;
    return false;
  }
  return true;
}

/*!
  Restore what saveState() wrote. Expired sessions and messages are
  skipped and users are looked up as configured now. A missing file is not
  an error.
*/
bool
Broker::loadState(const std::string &path, std::string &error)
{
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return true; // Nothing saved yet
  }
  nlohmann::json j = nlohmann::json::parse(in, nullptr, false);
  if (j.is_discarded() || !j.is_object() || j.value("format", "") != "vscp-mqtt-broker") {
    error = path + " is not a broker state file";
    return false;
  }
  int64_t wall = nowWall();
  try {
    for (auto const &r : j.value("retained", nlohmann::json::array())) {
      MessagePtr m = messageFromJson(r);
      if (!m->topic.empty() && !(m->expiresAt && m->expiresAt <= wall)) {
        m_retained[m->topic] = m;
      }
    }
    for (auto const &js : j.value("sessions", nlohmann::json::array())) {
      auto s            = std::make_unique<Session>();
      s->clientId       = js.value("client-id", "");
      s->username       = js.value("username", "");
      s->mountPoint     = js.value("mount-point", "");
      s->version        = js.value("protocol", MQTT_V311);
      s->expiryInterval = js.value("expiry", (uint32_t) 0);
      s->disconnectedAt = js.value("disconnected-at", wall);
      s->nextPacketId   = js.value("next-packet-id", (uint16_t) 1);
      if (s->clientId.empty() ||
          (s->expiryInterval != SESSION_NEVER_EXPIRES && wall >= s->disconnectedAt + (int64_t) s->expiryInterval)) {
        continue;
      }
      // The user as configured now (the rights may have changed)
      s->listenerName = js.value("listener", "");
      s->auth         = m_authResolver ? m_authResolver(s->listenerName) : nullptr;
      s->isBridge     = js.value("bridge", false);
      s->user         = authOf(s.get()).findUser(s->username);
      for (auto const &jsub : js.value("subscriptions", nlohmann::json::array())) {
        Subscription sub;
        sub.fullFilter        = jsub.value("full-filter", "");
        sub.filter            = jsub.value("filter", "");
        sub.shareGroup        = jsub.value("share-group", "");
        sub.qos               = jsub.value("qos", 0);
        sub.noLocal           = jsub.value("no-local", false);
        sub.retainAsPublished = jsub.value("retain-as-published", false);
        sub.retainHandling    = jsub.value("retain-handling", 0);
        sub.subscriptionId    = jsub.value("subscription-id", (uint32_t) 0);
        if (sub.fullFilter.empty() || sub.filter.empty()) {
          continue;
        }
        s->subs[sub.fullFilter] = sub;
        m_tree.add(sub.filter, { s->clientId, sub.fullFilter });
      }
      for (auto const &jf : js.value("inflight", nlohmann::json::array())) {
        Inflight f;
        f.state  = (Inflight::State) jf.value("state", 0);
        f.qos    = jf.value("qos", 1);
        f.retain = jf.value("retain", false);
        f.subIds = jf.value("sub-ids", std::vector<uint32_t>());
        f.msg    = messageFromJson(jf["message"]);
        s->inflight[jf.value("packet-id", (uint16_t) 0)] = f;
      }
      for (auto const &jq : js.value("queue", nlohmann::json::array())) {
        Queued q;
        q.qos    = jq.value("qos", 0);
        q.retain = jq.value("retain", false);
        q.subIds = jq.value("sub-ids", std::vector<uint32_t>());
        q.msg    = messageFromJson(jq["message"]);
        s->queuedBytes += q.msg->payload.size();
        s->queue.push_back(q);
      }
      for (auto pid : js.value("awaiting-rel", std::vector<uint16_t>())) {
        s->awaitingRel.insert(pid);
      }
      if (js.contains("will")) {
        MessagePtr w   = messageFromJson(js["will"]);
        s->pendingWill = *w;
        s->willAt      = js.value("will-at", wall);
      }
      std::string id  = s->clientId;
      m_sessions[id]  = std::move(s);
    }
  }
  catch (const std::exception &ex) {
    error = std::string("Bad broker state file: ") + ex.what();
    return false;
  }
  spdlog::info("MQTT broker: restored {} retained messages and {} sessions from {}",
               m_retained.size(),
               m_sessions.size(),
               path);
  return true;
}

} // namespace vscpbroker

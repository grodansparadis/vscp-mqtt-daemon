// mqtt_service.cpp
//
// The internal MQTT broker of the VSCP MQTT daemon as one service.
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

#ifdef WIN32
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include "mqtt_service.h"

#include <openssl/rand.h>
#include <spdlog/spdlog.h>

#include <cctype>
#include <chrono>

namespace vscpbroker {

using json = nlohmann::json;

bool
parseDuration(const json &value, uint32_t &seconds)
{
  if (value.is_number_unsigned() || value.is_number_integer()) {
    int64_t v = value.get<int64_t>();
    if (v < 0) {
      return false;
    }
    seconds = (uint32_t) std::min<int64_t>(v, 0xFFFFFFFE);
    return true;
  }
  if (!value.is_string()) {
    return false;
  }
  std::string s = value.get<std::string>();
  if (s.empty()) {
    seconds = 0;
    return true;
  }
  size_t pos = 0;
  while (pos < s.size() && isdigit((unsigned char) s[pos])) {
    pos++;
  }
  if (pos == 0) {
    return false;
  }
  uint64_t n = std::stoull(s.substr(0, pos));
  std::string unit = s.substr(pos);
  uint64_t mult    = 1;
  if (unit.empty() || unit == "s") {
    mult = 1;
  }
  else if (unit == "h") {
    mult = 3600;
  }
  else if (unit == "d") {
    mult = 86400;
  }
  else if (unit == "w") {
    mult = 7 * 86400;
  }
  else if (unit == "m") {
    mult = 30 * 86400;
  }
  else if (unit == "y") {
    mult = 365 * 86400;
  }
  else {
    return false;
  }
  seconds = (uint32_t) std::min<uint64_t>(n * mult, 0xFFFFFFFE);
  return true;
}

namespace {

template<typename T>
bool
getNum(const json &j, const char *key, T &out, std::string &error)
{
  if (!j.contains(key)) {
    return true;
  }
  if (!j[key].is_number()) {
    error = std::string("broker: '") + key + "' must be a number";
    return false;
  }
  out = j[key].get<T>();
  return true;
}

bool
getBool(const json &j, const char *key, bool &out, std::string &error)
{
  if (!j.contains(key)) {
    return true;
  }
  if (!j[key].is_boolean()) {
    error = std::string("broker: '") + key + "' must be true or false";
    return false;
  }
  out = j[key].get<bool>();
  return true;
}

bool
getStr(const json &j, const char *key, std::string &out, std::string &error)
{
  if (!j.contains(key)) {
    return true;
  }
  if (!j[key].is_string()) {
    error = std::string("broker: '") + key + "' must be a string";
    return false;
  }
  out = j[key].get<std::string>();
  return true;
}

std::string
randomSecret(void)
{
  unsigned char b[24];
  if (RAND_bytes(b, sizeof(b)) != 1) {
    for (auto &c : b) {
      c = (unsigned char) (std::chrono::steady_clock::now().time_since_epoch().count() * 2654435761u);
    }
  }
  static const char *hex = "0123456789abcdef";
  std::string s;
  for (unsigned char c : b) {
    s.push_back(hex[c >> 4]);
    s.push_back(hex[c & 0x0F]);
  }
  return s;
}

std::string
hostName(void)
{
  char buf[256] = { 0 };
  if (gethostname(buf, sizeof(buf) - 1) != 0 || !buf[0]) {
    return "vscp";
  }
  return buf;
}

bool
parseTls(const json &t, TlsSettings &tls, std::string &error)
{
  if (!t.is_object()) {
    error = "broker: listener 'tls' must be an object";
    return false;
  }
  return getStr(t, "certfile", tls.certFile, error) && getStr(t, "keyfile", tls.keyFile, error) &&
         getStr(t, "keyfile-password", tls.keyPassword, error) && getStr(t, "cafile", tls.caFile, error) &&
         getStr(t, "capath", tls.caPath, error) && getStr(t, "crlfile", tls.crlFile, error) &&
         getStr(t, "ciphers", tls.ciphers, error) && getStr(t, "ciphersuites", tls.ciphersuites, error) &&
         getStr(t, "tls-version", tls.minVersion, error) &&
         getBool(t, "require-certificate", tls.requireCertificate, error);
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// BrokerService
//

BrokerService::BrokerService() {}

BrokerService::~BrokerService()
{
  stop();
}

bool
BrokerService::configure(const json &b, const json &remoteUsers, std::string &error)
{
  m_enabled = false;
  m_listenerConfigs.clear();
  m_bridgeConfigs.clear();
  m_auth.clear();

  if (b.is_null()) {
    return true;
  }
  if (!b.is_object()) {
    error = "'broker' must be an object";
    return false;
  }
  if (!getBool(b, "enable", m_enabled, error)) {
    return false;
  }

  BrokerSettings &s = m_settings;
  uint32_t expiration = 0;
  if (b.contains("persistent-client-expiration") && !parseDuration(b["persistent-client-expiration"], expiration)) {
    error = "broker: bad 'persistent-client-expiration'";
    return false;
  }
  s.persistentClientExpiration = expiration;
  std::string anonymousRights = "user";
  bool usersFromConfig        = true;
  std::string passwordFile, aclFile;
  int maxQos = s.maxQos;
  if (!getBool(b, "allow-zero-length-clientid", s.allowZeroLengthClientId, error) ||
      !getStr(b, "auto-id-prefix", s.autoIdPrefix, error) || !getNum(b, "max-keepalive", s.maxKeepalive, error) ||
      !getNum(b, "max-packet-size", s.maxPacketSize, error) ||
      !getNum(b, "message-size-limit", s.messageSizeLimit, error) ||
      !getNum(b, "max-inflight-messages", s.maxInflightMessages, error) ||
      !getNum(b, "max-queued-messages", s.maxQueuedMessages, error) ||
      !getNum(b, "max-queued-bytes", s.maxQueuedBytes, error) ||
      !getBool(b, "queue-qos0-messages", s.queueQos0Messages, error) || !getNum(b, "max-qos", maxQos, error) ||
      !getBool(b, "retain-available", s.retainAvailable, error) ||
      !getNum(b, "max-topic-alias", s.maxTopicAlias, error) ||
      !getNum(b, "max-connections", s.maxConnections, error) ||
      !getBool(b, "upgrade-outgoing-qos", s.upgradeOutgoingQos, error) ||
      !getBool(b, "wildcard-subscriptions", s.wildcardSubscriptionAvailable, error) ||
      !getBool(b, "subscription-identifiers", s.subscriptionIdentifiersAvailable, error) ||
      !getBool(b, "shared-subscriptions", s.sharedSubscriptionsAvailable, error) ||
      !getNum(b, "sys-interval", s.sysInterval, error) ||
      !getNum(b, "connect-timeout", s.connectTimeout, error) ||
      !getNum(b, "max-retained-messages", s.maxRetainedMessages, error) ||
      !getBool(b, "check-vscp-rights", s.checkVscpRights, error) ||
      !getBool(b, "persistence", m_persistence, error) ||
      !getStr(b, "persistence-file", m_persistenceFile, error) ||
      !getNum(b, "autosave-interval", m_autosaveInterval, error) ||
      !getStr(b, "anonymous-rights", anonymousRights, error) ||
      !getBool(b, "users-from-config", usersFromConfig, error) ||
      !getStr(b, "password-file", passwordFile, error) || !getStr(b, "acl-file", aclFile, error)) {
    return false;
  }
  if (maxQos < 0 || maxQos > 2) {
    error = "broker: 'max-qos' must be 0, 1 or 2";
    return false;
  }
  s.maxQos = (uint8_t) maxQos;
  if (s.maxPacketSize && s.maxPacketSize < 20) {
    error = "broker: 'max-packet-size' is too small";
    return false;
  }

  // Users and access
  bool allowAnonymous = false;
  if (!getBool(b, "allow-anonymous", allowAnonymous, error)) {
    return false;
  }
  m_auth.setAllowAnonymous(allowAnonymous);
  m_auth.setAnonymousRights(parseRights(anonymousRights));
  if (usersFromConfig && !remoteUsers.is_null() && !m_auth.loadRemoteUsers(remoteUsers, error)) {
    return false;
  }
  if (!passwordFile.empty() && !m_auth.loadPasswordFile(passwordFile, error)) {
    return false;
  }
  if (b.contains("acl") && !m_auth.loadAclJson(b["acl"], error)) {
    return false;
  }
  if (!aclFile.empty() && !m_auth.loadAclFile(aclFile, error)) {
    return false;
  }

  // Listeners
  if (b.contains("listeners")) {
    if (!b["listeners"].is_array()) {
      error = "broker: 'listeners' must be an array";
      return false;
    }
    for (auto const &jl : b["listeners"]) {
      ListenerConfig l;
      std::string type = jl.value("type", "mqtt");
      if (type == "mqtt" || type == "tcp") {
        l.type = ListenerConfig::MQTT;
        l.port = 1883;
      }
      else if (type == "mqtts" || type == "tls") {
        l.type = ListenerConfig::MQTTS;
        l.port = 8883;
      }
      else if (type == "ws" || type == "websockets") {
        l.type = ListenerConfig::WS;
        l.port = 8080;
      }
      else if (type == "wss") {
        l.type = ListenerConfig::WSS;
        l.port = 8081;
      }
      else if (type == "unix") {
        l.type = ListenerConfig::UNIX;
      }
      else {
        error = "broker: unknown listener type '" + type + "'";
        return false;
      }
      std::string identity = "cn";
      if (!getStr(jl, "address", l.address, error) || !getNum(jl, "port", l.port, error) ||
          !getStr(jl, "path", l.wsPath, error) || !getStr(jl, "socket", l.socketPath, error) ||
          !getStr(jl, "bind-interface", l.bindInterface, error) ||
          !getBool(jl, "tcp-nodelay", l.tcpNoDelay, error) ||
          !getStr(jl, "name", l.settings.name, error) ||
          !getStr(jl, "mount-point", l.settings.mountPoint, error) ||
          !getNum(jl, "max-connections", l.settings.maxConnections, error) ||
          !getBool(jl, "use-username-as-clientid", l.settings.useUsernameAsClientId, error) ||
          !getBool(jl, "use-identity-as-username", l.settings.useIdentityAsUsername, error) ||
          !getStr(jl, "identity", identity, error)) {
        return false;
      }
      if (identity != "cn" && identity != "subject") {
        error = "broker: listener 'identity' must be \"cn\" or \"subject\"";
        return false;
      }
      if (jl.contains("tls") && !parseTls(jl["tls"], l.tls, error)) {
        return false;
      }
      l.tls.identityField = identity;
      if ((l.type == ListenerConfig::MQTTS || l.type == ListenerConfig::WSS) &&
          (l.tls.certFile.empty() || l.tls.keyFile.empty())) {
        error = "broker: a " + type + " listener needs tls.certfile and tls.keyfile";
        return false;
      }
      if (l.type == ListenerConfig::UNIX && l.socketPath.empty()) {
        error = "broker: a unix listener needs 'socket'";
        return false;
      }
      if (l.settings.useIdentityAsUsername && l.type != ListenerConfig::MQTTS && l.type != ListenerConfig::WSS) {
        error = "broker: 'use-identity-as-username' needs a TLS listener";
        return false;
      }
      m_listenerConfigs.push_back(l);
    }
  }
  else {
    ListenerConfig l; // Default: plain MQTT on port 1883, all interfaces
    m_listenerConfigs.push_back(l);
  }

  // The daemon's own clients: a loopback listener of their own
  {
    ListenerConfig l;
    l.type          = ListenerConfig::MQTT;
    l.address       = "127.0.0.1";
    l.port          = 0;
    l.internal      = true;
    l.settings.name = "internal";
    if (!getNum(b, "internal-port", l.port, error)) {
      return false;
    }
    m_internalListener = (int) m_listenerConfigs.size();
    m_listenerConfigs.push_back(l);
  }
  m_internalSecret = randomSecret();
  m_auth.addInternalUser(m_internalUser, m_internalSecret, RIGHTS_ADMIN);

  // Bridges
  if (b.contains("bridges")) {
    if (!b["bridges"].is_array()) {
      error = "broker: 'bridges' must be an array";
      return false;
    }
    for (auto const &jb : b["bridges"]) {
      BridgeConfig br;
      int version = br.protocolVersion;
      if (!getStr(jb, "name", br.name, error) || !getStr(jb, "address", br.address, error) ||
          !getNum(jb, "port", br.port, error) || !getNum(jb, "protocol-version", version, error) ||
          !getStr(jb, "clientid", br.clientId, error) || !getStr(jb, "username", br.username, error) ||
          !getStr(jb, "password", br.password, error) || !getNum(jb, "keepalive", br.keepalive, error) ||
          !getBool(jb, "cleansession", br.cleanSession, error) ||
          !getBool(jb, "outgoing-retain", br.outgoingRetain, error) ||
          !getBool(jb, "notifications", br.notifications, error) ||
          !getStr(jb, "notification-topic", br.notificationTopic, error) ||
          !getNum(jb, "restart-timeout", br.restartTimeout, error) ||
          !getNum(jb, "restart-timeout-max", br.restartTimeoutMax, error)) {
        return false;
      }
      if (version != 31 && version != 311 && version != 5) {
        error = "broker: bridge 'protocol-version' must be 31, 311 or 5";
        return false;
      }
      br.protocolVersion = version;
      if (br.name.empty()) {
        br.name = br.address;
      }
      if (br.clientId.empty()) {
        br.clientId = hostName() + "." + br.name;
      }
      if (jb.contains("tls")) {
        const json &t = jb["tls"];
        br.tls        = true;
        if (!getStr(t, "cafile", br.caFile, error) || !getStr(t, "capath", br.caPath, error) ||
            !getStr(t, "certfile", br.certFile, error) || !getStr(t, "keyfile", br.keyFile, error) ||
            !getStr(t, "tls-version", br.tlsVersion, error) || !getStr(t, "ciphers", br.ciphers, error) ||
            !getBool(t, "insecure", br.insecure, error)) {
          return false;
        }
      }
      if (!jb.contains("topics") || !jb["topics"].is_array() || jb["topics"].empty()) {
        error = "broker: bridge " + br.name + " needs 'topics'";
        return false;
      }
      for (auto const &jt : jb["topics"]) {
        BridgeTopic t;
        std::string dir = jt.value("direction", "out");
        if (dir == "out") {
          t.direction = BridgeTopic::DIR_OUT;
        }
        else if (dir == "in") {
          t.direction = BridgeTopic::DIR_IN;
        }
        else if (dir == "both") {
          t.direction = BridgeTopic::DIR_BOTH;
        }
        else {
          error = "broker: bridge topic 'direction' must be in, out or both";
          return false;
        }
        int qos = 0;
        if (!getStr(jt, "pattern", t.pattern, error) || !getNum(jt, "qos", qos, error) ||
            !getStr(jt, "local-prefix", t.localPrefix, error) ||
            !getStr(jt, "remote-prefix", t.remotePrefix, error)) {
          return false;
        }
        if (t.pattern.empty()) {
          t.pattern = "#";
        }
        if (qos < 0 || qos > 2 || !isValidTopicFilter(t.localPrefix + t.pattern) ||
            !isValidTopicFilter(t.remotePrefix + t.pattern)) {
          error = "broker: bad bridge topic '" + t.pattern + "'";
          return false;
        }
        t.qos = (uint8_t) qos;
        br.topics.push_back(t);
      }
      m_bridgeConfigs.push_back(br);
    }
  }

  if (m_persistence && m_persistenceFile.empty()) {
    m_persistenceFile = "/var/lib/vscp/mqttvscpd/broker.json";
  }
  return true;
}

void
BrokerService::setVersionString(const std::string &version)
{
  m_settings.versionString = version;
}

bool
BrokerService::start(std::string &error)
{
  if (!m_enabled) {
    return true;
  }
  if (m_server) {
    return true;
  }
  m_broker.reset(new Broker(m_settings, m_auth));
  if (m_persistence) {
    std::string perr;
    if (!m_broker->loadState(m_persistenceFile, perr)) {
      spdlog::error("MQTT broker: {}", perr);
    }
  }
  m_server.reset(new MqttServer(*m_broker));
  for (auto const &l : m_listenerConfigs) {
    m_server->addListener(l);
  }
  m_server->setTickHook([this]() { tickHook(); });

  for (auto const &bc : m_bridgeConfigs) {
    m_bridges.emplace_back(new Bridge(*m_broker, bc));
  }
  if (!m_bridges.empty()) {
    m_broker->setRouteHook([this](const MessagePtr &msg) {
      for (auto &b : m_bridges) {
        b->localMessage(msg);
      }
    });
  }

  if (!m_server->start(error)) {
    m_bridges.clear();
    m_server.reset();
    m_broker.reset();
    return false;
  }
  for (auto &b : m_bridges) {
    std::string berr;
    if (!b->start(berr)) {
      spdlog::error("MQTT broker: {}", berr);
    }
  }
  m_lastSave = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch())
                 .count();
  spdlog::info("MQTT broker: started ({} users, {} bridges)", m_auth.userCount() - 1, m_bridges.size());
  return true;
}

void
BrokerService::stop(void)
{
  // The network loop first: after it the broker thread no longer routes to the bridges
  if (m_server) {
    m_server->stop();
  }
  for (auto &b : m_bridges) {
    b->stop();
  }
  if (m_broker && m_persistence) {
    std::string error;
    if (!m_broker->saveState(m_persistenceFile, error)) {
      spdlog::error("MQTT broker: {}", error);
    }
  }
  m_bridges.clear();
  m_server.reset();
  m_broker.reset();
}

void
BrokerService::tickHook(void)
{
  if (!m_persistence || !m_autosaveInterval) {
    return;
  }
  int64_t now =
    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
  if (now - m_lastSave >= (int64_t) m_autosaveInterval) {
    m_lastSave = now;
    std::string error;
    if (!m_broker->saveState(m_persistenceFile, error)) {
      spdlog::error("MQTT broker: {}", error);
    }
  }
}

uint16_t
BrokerService::internalPort(void) const
{
  if (!m_server || m_internalListener < 0) {
    return 0;
  }
  return m_server->boundPort((size_t) m_internalListener);
}

bool
BrokerService::wantsInternal(const json &clientConfig)
{
  if (!clientConfig.is_object()) {
    return false;
  }
  if (!clientConfig.contains("host")) {
    return true;
  }
  if (!clientConfig["host"].is_string()) {
    return false;
  }
  std::string host = clientConfig["host"].get<std::string>();
  return host.empty() || host == "internal";
}

json
BrokerService::internalClientConfig(const json &clientConfig) const
{
  // Only the connection keys: the client is already configured, and its
  // subscribe and publish lists must not be read twice.
  json j    = json::object();
  j["host"] = "mqtt://127.0.0.1"; // Also turns TLS off
  j["port"] = internalPort();
  std::string user;
  if (clientConfig.is_object() && clientConfig.contains("user") && clientConfig["user"].is_string()) {
    user = clientConfig["user"].get<std::string>();
  }
  if (user.empty()) {
    j["user"]     = m_internalUser;
    j["password"] = m_internalSecret;
  }
  return j;
}

} // namespace vscpbroker

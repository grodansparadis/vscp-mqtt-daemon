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

// BrokerService: the built-in broker as the daemon runs it. It reads the
// "broker" part of the configuration, creates the broker, its listeners,
// bridges and extensions (dynamic security, rewrite rules, plugins),
// reloads users, ACLs, variables and rewrite rules on SIGHUP without a
// restart, and answers the $CONTROL topics. It also provides the internal
// loopback listener and user the daemon's own MQTT clients connect with.
//
#ifdef WIN32
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#include "mqtt_service.h"
#include "mqtt_crypto.h"
#include "mqtt_plugin.h"
#include "mqtt_mosquitto_plugin.h"
#include "mqtt_template.h"

#include <openssl/rand.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <chrono>

namespace vscpbroker {

using json = nlohmann::json;

/*!
  Parse a duration: a number of seconds, or a string of digits with an
  optional unit s, h, d, w, m (30 days) or y (365 days), as Mosquitto's
  persistent_client_expiration. An empty string is 0. The result is
  limited to 0xFFFFFFFE seconds.
  @param value The configuration value
  @param seconds Receives the duration in seconds
  @return false for a negative number or an invalid string
*/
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
  // Nineteen digits always fit in 64 bits; std::stoull throws on a longer
  // number. Anything longer is past the limit in any unit.
  uint64_t n = pos > 19 ? UINT64_MAX : std::stoull(s.substr(0, pos));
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
  // Saturate: n * mult could wrap
  seconds = (n > 0xFFFFFFFEULL / mult) ? 0xFFFFFFFE : (uint32_t) (n * mult);
  return true;
}

namespace {

// Configuration readers: an absent key leaves out unchanged; a key of the
// wrong type is an error with the key name in it.

/// Read a number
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

/// Read a boolean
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

/// Read a string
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

/// A random 48 character hex secret (the internal user's password)
std::string
randomSecret(void)
{
  // crypto::randomBytes() stops the daemon if there is no randomness; a
  // fallback from the clock would make the internal user's secret guessable
  std::string b = crypto::randomBytes(24);
  static const char *hex = "0123456789abcdef";
  std::string s;
  for (unsigned char c : b) {
    s.push_back(hex[c >> 4]);
    s.push_back(hex[c & 0x0F]);
  }
  return s;
}

/// The host name, or "vscp" if it can not be read
std::string
hostName(void)
{
  char buf[256] = { 0 };
  if (gethostname(buf, sizeof(buf) - 1) != 0 || !buf[0]) {
    return "vscp";
  }
  return buf;
}

/// Read the TLS settings of a listener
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

/// Stops the broker if it runs
BrokerService::~BrokerService()
{
  stop();
}

/*!
  Read the "broker" object of the configuration: limits and protocol
  options, users and ACLs, dynamic security, plugins, rewrite rules,
  variables, listeners (each may have users and ACLs of its own), the
  internal listener and bridges. Nothing is started.
  @param b The "broker" object (null: no broker)
  @param remoteUsers The daemon's "remoteuser" array, used as broker users
                     unless users-from-config is false
  @param error Receives a description of the first error
  @return true if the configuration is valid
*/
bool
BrokerService::configure(const json &b, const json &remoteUsers, std::string &error)
{
  m_enabled = false;
  m_listenerConfigs.clear();
  m_bridgeConfigs.clear();
  m_listenerAuth.clear();
  m_pluginConfigs.clear();
  m_auth.clear();
  m_restartOnly = restartOnlyPart(b);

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
      !getBool(b, "per-listener-settings", m_perListener, error)) {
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
  if (!loadAuth(b, json(), remoteUsers, m_auth, error)) {
    return false;
  }

  // Dynamic security and plugins
  m_dynsecEnabled = false;
  if (b.contains("dynamic-security")) {
    const json &ds = b["dynamic-security"];
    if (!ds.is_object()) {
      error = "broker: 'dynamic-security' must be an object";
      return false;
    }
    m_dynsecEnabled = true;
    m_dynsecFile    = "/var/lib/vscp/mqttvscpd/dynamic-security.json";
    if (!getBool(ds, "enable", m_dynsecEnabled, error) || !getStr(ds, "file", m_dynsecFile, error) ||
        !getStr(ds, "admin-username", m_dynsecAdminUser, error) ||
        !getStr(ds, "admin-password", m_dynsecAdminPassword, error)) {
      return false;
    }
  }
  // Variables for templates, rewrite rules, the broker control API
  m_variables.clear();
  if (b.contains("variables")) {
    if (!b["variables"].is_object()) {
      error = "broker: 'variables' must be an object";
      return false;
    }
    for (auto &v : b["variables"].items()) {
      m_variables[v.key()] = v.value().is_string() ? v.value().get<std::string>() : v.value().dump();
    }
  }
  m_rewriter = std::make_shared<Rewriter>();
  if (!m_rewriter->configure(b.contains("rewrite") ? b["rewrite"] : json(), error)) {
    return false;
  }
  bool controlApi = false;
  if (!getBool(b, "enable-control-api", controlApi, error)) {
    return false;
  }
  m_controlApi = controlApi;

  if (b.contains("plugins")) {
    if (!b["plugins"].is_array()) {
      error = "broker: 'plugins' must be an array";
      return false;
    }
    for (auto const &jp : b["plugins"]) {
      PluginConfig pc;
      std::string rights = "user";
      if (!jp.is_object() || !getStr(jp, "path", pc.path, error) || !getStr(jp, "vscp-rights", rights, error)) {
        if (error.empty()) {
          error = "broker: a plugin must be an object";
        }
        return false;
      }
      if (pc.path.empty()) {
        error = "broker: a plugin needs 'path'";
        return false;
      }
      bool enable = true;
      if (!getBool(jp, "enable", enable, error)) {
        return false;
      }
      if (!enable) {
        continue;
      }
      pc.rights = parseRights(rights);
      if (!getStr(jp, "type", pc.type, error)) {
        return false;
      }
      if (pc.type != "vscp" && pc.type != "mosquitto") {
        error = "broker: plugin 'type' must be \"vscp\" or \"mosquitto\"";
        return false;
      }
#ifdef WIN32
      if (pc.type == "mosquitto") {
        error = "broker: Mosquitto plugins can not be loaded on Windows";
        return false;
      }
#endif
      if (jp.contains("hooks")) {
        if (!jp["hooks"].is_array()) {
          error = "broker: plugin 'hooks' must be an array of hook names";
          return false;
        }
        pc.hooks = 0;
        for (auto const &h : jp["hooks"]) {
          unsigned bit = h.is_string() ? pluginHookBit(h.get<std::string>()) : 0;
          if (!bit) {
            error = "broker: unknown plugin hook " + h.dump();
            return false;
          }
          pc.hooks |= bit;
        }
      }
      if (jp.contains("options")) {
        if (!jp["options"].is_object()) {
          error = "broker: plugin 'options' must be an object";
          return false;
        }
        for (auto &o : jp["options"].items()) {
          pc.options[o.key()] = o.value().is_string() ? o.value().get<std::string>() : o.value().dump();
        }
      }
      m_pluginConfigs.push_back(pc);
    }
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
      if (!getStr(jl, "psk-hint", l.tls.pskHint, error) || !getStr(jl, "address", l.address, error) || !getNum(jl, "port", l.port, error) ||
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
      if (jl.contains("tls") && !getStr(jl["tls"], "psk-hint", l.tls.pskHint, error)) {
        return false;
      }
      l.tls.identityField = identity;
      if ((l.type == ListenerConfig::MQTTS || l.type == ListenerConfig::WSS) && l.tls.pskHint.empty() &&
          (l.tls.certFile.empty() || l.tls.keyFile.empty())) {
        error = "broker: a " + type + " listener needs tls.certfile and tls.keyfile (or a psk-hint)";
        return false;
      }
      if (!l.tls.pskHint.empty() && l.type != ListenerConfig::MQTTS) {
        error = "broker: 'psk-hint' needs an mqtts listener";
        return false;
      }
      // Users and ACLs of its own
      if (m_perListener) {
        std::unique_ptr<AuthManager> am(new AuthManager());
        if (!loadAuth(jl, b, remoteUsers, *am, error)) {
          error += " (listener " + (l.settings.name.empty() ? type : l.settings.name) + ")";
          return false;
        }
        l.settings.auth = am.get();
        m_listenerAuth.push_back(std::move(am));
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

  // The internal user has a random secret and may connect only from the
  // loopback address; it is kept over reloads so the daemon's clients stay
  // connected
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
  if (m_internalSecret.empty()) {
    m_internalSecret = randomSecret(); // Kept over reloads
  }
  m_auth.addInternalUser(m_internalUser, m_internalSecret, RIGHTS_ADMIN);

  // Bridges
  if (b.contains("bridges")) {
    if (!b["bridges"].is_array()) {
      error = "broker: 'bridges' must be an array";
      return false;
    }
    for (auto const &jb : b["bridges"]) {
      BridgeConfig br;
      if (!parseBridge(jb, br, error)) {
        return false;
      }
      m_bridgeConfigs.push_back(br);
    }
  }

  if (m_persistence && m_persistenceFile.empty()) {
    m_persistenceFile = "/var/lib/vscp/mqttvscpd/broker.json";
  }
  return true;
}

/*!
  The part of the broker configuration that needs a restart to change:
  everything except users, ACLs, rewrite rules and variables, which are
  reloaded in place. Used to tell the user what a reload did not apply.
*/
json
BrokerService::restartOnlyPart(const json &b)
{
  if (!b.is_object()) {
    return b;
  }
  json j = b;
  for (auto key : { "allow-anonymous", "anonymous-rights", "users-from-config", "password-file", "acl", "acl-file",
                    "psk-file", "rewrite", "variables" }) {
    j.erase(key);
  }
  if (j.contains("listeners") && j["listeners"].is_array()) {
    for (auto &l : j["listeners"]) {
      for (auto key : { "allow-anonymous", "anonymous-rights", "users-from-config", "password-file", "acl",
                        "acl-file", "psk-file" }) {
        if (l.is_object()) {
          l.erase(key);
        }
      }
    }
  }
  return j;
}

/*!
  Load users and ACLs into an AuthManager: from the "remoteuser"
  configuration, a Mosquitto password file, the "acl" array, a Mosquitto
  ACL file and a PSK file. Each key is taken from primary (a listener)
  or else from fallback (the broker).
*/
bool
BrokerService::loadAuth(const json &primary,
                        const json &fallback,
                        const json &remoteUsers,
                        AuthManager &am,
                        std::string &error)
{
  // A key of the listener, else of the broker
  auto pick = [&](const char *key) -> json {
    if (primary.is_object() && primary.contains(key)) {
      return primary[key];
    }
    if (fallback.is_object() && fallback.contains(key)) {
      return fallback[key];
    }
    return json();
  };
  json j               = json::object();
  for (auto key : { "allow-anonymous", "anonymous-rights", "users-from-config", "password-file", "acl", "acl-file",
                    "psk-file" }) {
    json v = pick(key);
    if (!v.is_null()) {
      j[key] = v;
    }
  }
  bool allowAnonymous         = false;
  bool usersFromConfig        = true;
  std::string anonymousRights = "user";
  std::string passwordFile, aclFile, pskFile;
  if (!getBool(j, "allow-anonymous", allowAnonymous, error) ||
      !getStr(j, "anonymous-rights", anonymousRights, error) ||
      !getBool(j, "users-from-config", usersFromConfig, error) ||
      !getStr(j, "password-file", passwordFile, error) || !getStr(j, "acl-file", aclFile, error) ||
      !getStr(j, "psk-file", pskFile, error)) {
    return false;
  }
  am.setAllowAnonymous(allowAnonymous);
  am.setAnonymousRights(parseRights(anonymousRights));
  if (usersFromConfig && !remoteUsers.is_null() && !am.loadRemoteUsers(remoteUsers, error)) {
    return false;
  }
  if (!passwordFile.empty() && !am.loadPasswordFile(passwordFile, error)) {
    return false;
  }
  if (j.contains("acl") && !am.loadAclJson(j["acl"], error)) {
    return false;
  }
  if (!aclFile.empty() && !am.loadAclFile(aclFile, error)) {
    return false;
  }
  if (!pskFile.empty() && !am.loadPskFile(pskFile, error)) {
    return false;
  }
  return true;
}

/*!
  Read one bridge: name, addresses, protocol, credentials, TLS, start type,
  restart timing, notifications, queue and topics. A topic's
  prefix + pattern must be a valid filter on both sides.
*/
bool
BrokerService::parseBridge(const json &jb, BridgeConfig &br, std::string &error)
{
  int version = br.protocolVersion;
  std::string address, startType = "automatic";
  uint16_t port = 1883;
  if (!getStr(jb, "name", br.name, error) || !getStr(jb, "address", address, error) ||
      !getNum(jb, "port", port, error) || !getNum(jb, "protocol-version", version, error) ||
      !getStr(jb, "clientid", br.clientId, error) || !getStr(jb, "username", br.username, error) ||
      !getStr(jb, "password", br.password, error) || !getNum(jb, "keepalive", br.keepalive, error) ||
      !getBool(jb, "cleansession", br.cleanSession, error) ||
      !getBool(jb, "outgoing-retain", br.outgoingRetain, error) ||
      !getBool(jb, "notifications", br.notifications, error) ||
      !getStr(jb, "notification-topic", br.notificationTopic, error) ||
      !getNum(jb, "restart-timeout", br.restartTimeout, error) ||
      !getNum(jb, "restart-timeout-max", br.restartTimeoutMax, error) ||
      !getBool(jb, "round-robin", br.roundRobin, error) || !getNum(jb, "primary-retry", br.primaryRetry, error) ||
      !getStr(jb, "start-type", startType, error) ||
      !getNum(jb, "threshold", br.threshold, error) || !getNum(jb, "idle-timeout", br.idleTimeout, error) ||
      !getNum(jb, "queue-size", br.queueSize, error)) {
    return false;
  }
  if (version != 31 && version != 311 && version != 5) {
    error = "broker: bridge 'protocol-version' must be 31, 311 or 5";
    return false;
  }
  br.protocolVersion = version;
  if (startType == "automatic") {
    br.startType = BridgeConfig::START_AUTOMATIC;
  }
  else if (startType == "lazy") {
    br.startType = BridgeConfig::START_LAZY;
  }
  else if (startType == "once") {
    br.startType = BridgeConfig::START_ONCE;
  }
  else {
    error = "broker: bridge 'start-type' must be automatic, lazy or once";
    return false;
  }

  // "address": "host" with "port", or "addresses": ["host:port", {"address", "port"}, ...]
  if (!address.empty()) {
    br.addresses.push_back(BridgeAddress{ address, port });
  }
  if (jb.contains("addresses")) {
    if (!jb["addresses"].is_array()) {
      error = "broker: bridge 'addresses' must be an array";
      return false;
    }
    for (auto const &ja : jb["addresses"]) {
      BridgeAddress a;
      if (ja.is_string()) {
        std::string hp = ja.get<std::string>();
        size_t colon   = hp.rfind(':');
        // "host:port" ("[v6]:port" for IPv6 with a port)
        if (colon != std::string::npos && hp.find(':') == colon) {
          a.host = hp.substr(0, colon);
          a.port = (uint16_t) atoi(hp.c_str() + colon + 1);
        }
        else if (!hp.empty() && hp[0] == '[' && hp.find("]:") != std::string::npos) {
          size_t end = hp.find("]:");
          a.host     = hp.substr(1, end - 1);
          a.port     = (uint16_t) atoi(hp.c_str() + end + 2);
        }
        else {
          a.host = hp;
          a.port = port;
        }
      }
      else if (ja.is_object()) {
        a.port = port;
        if (!getStr(ja, "address", a.host, error) || !getNum(ja, "port", a.port, error)) {
          return false;
        }
      }
      if (a.host.empty() || !a.port) {
        error = "broker: bad bridge address";
        return false;
      }
      br.addresses.push_back(a);
    }
  }
  if (br.addresses.empty()) {
    error = "broker: a bridge needs 'address' or 'addresses'";
    return false;
  }
  if (br.name.empty()) {
    br.name = br.addresses[0].host;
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
        !getBool(t, "insecure", br.insecure, error) || !getStr(t, "identity", br.pskIdentity, error) ||
        !getStr(t, "psk", br.psk, error)) {
      return false;
    }
    if (!br.psk.empty() && (br.pskIdentity.empty() || br.psk.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)) {
      error = "broker: bridge TLS-PSK needs 'identity' and 'psk' in hex";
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
        !getStr(jt, "local-prefix", t.localPrefix, error) || !getStr(jt, "remote-prefix", t.remotePrefix, error)) {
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
  return true;
}

/*!
  Reload on SIGHUP. The new configuration is read into a fresh service
  first, so an invalid configuration changes nothing. Users, ACLs,
  variables and rewrite rules are swapped in; extensions get their reload
  hook in the broker thread. Changes that need a restart are only reported.
  @param b The new "broker" object
  @param remoteUsers The new "remoteuser" array
  @param error Receives a description on failure
  @param changes Receives what changed but needs a restart (may be null)
  @return true if the configuration was valid
*/
bool
BrokerService::reload(const json &b, const json &remoteUsers, std::string &error, std::vector<std::string> *changes)
{
  BrokerService fresh;
  fresh.m_internalSecret = m_internalSecret;
  fresh.m_internalUser   = m_internalUser;
  if (!fresh.configure(b, remoteUsers, error)) {
    return false;
  }
  if (fresh.m_enabled != m_enabled) {
    if (changes) {
      changes->push_back("broker enable");
    }
    return true; // Starting or stopping the broker needs a restart
  }
  if (changes && fresh.m_restartOnly != m_restartOnly) {
    changes->push_back("listeners, bridges, plugins, dynamic security or limits");
  }
  m_auth.replaceWith(fresh.m_auth);
  if (fresh.m_listenerAuth.size() == m_listenerAuth.size()) {
    for (size_t i = 0; i < m_listenerAuth.size(); i++) {
      m_listenerAuth[i]->replaceWith(*fresh.m_listenerAuth[i]);
    }
  }
  // Variables and rewrite rules
  m_variables = fresh.m_variables;
  applyVariables();
  if (m_server) {
    std::vector<AuthExtensionPtr> ext;
    for (auto const &e : m_extensions) {
      if (e != m_rewriter) {
        ext.push_back(e);
      }
    }
    if (fresh.m_rewriter && fresh.m_rewriter->size()) {
      ext.insert(ext.begin() + (m_dynsec ? 1 : 0), fresh.m_rewriter);
    }
    m_extensions = ext;
    m_auth.setExtensions(m_extensions);
    for (auto &am : m_listenerAuth) {
      am->setExtensions(m_extensions);
    }
  }
  m_rewriter   = fresh.m_rewriter;
  m_controlApi = fresh.m_controlApi.load();
  if (m_broker) {
    Broker *broker     = m_broker.get();
    ExtensionList snap = m_auth.extensions();
    broker->post([broker, snap]() {
      broker->refreshUsers();
      for (auto const &e : *snap) {
        if (e->hooks() & HOOK_RELOAD) {
          e->reload();
        }
      }
    });
  }
  spdlog::info("MQTT broker: users, ACLs, variables and rewrite rules reloaded ({} users, {} rules)",
               m_auth.userCount() - 1,
               m_rewriter ? m_rewriter->size() : 0);
  return true;
}

/// The version reported in $SYS/broker/version
void
BrokerService::setVersionString(const std::string &version)
{
  m_settings.versionString = version;
}

/*!
  Start the broker: load the extensions in order (dynamic security, rewrite
  rules, then the plugins as configured), create the broker, restore the
  saved state, open the listeners and start the bridges. A plugin that
  fails to load stops the start, so the broker never runs without an
  access check the configuration asks for.
  @return true if started (or the broker is disabled)
*/
bool
BrokerService::start(std::string &error)
{
  if (!m_enabled) {
    return true;
  }
  if (m_server) {
    return true;
  }
  // Extensions: dynamic security, the rewrite rules, then the plugins in their order
  m_extensions.clear();
  m_dynsec.reset();
  applyVariables();
  if (m_dynsecEnabled) {
    m_dynsec = std::make_shared<DynamicSecurity>();
    if (!m_dynsec->load(m_dynsecFile, m_dynsecAdminUser, m_dynsecAdminPassword, error)) {
      m_dynsec.reset();
      return false;
    }
    m_extensions.push_back(m_dynsec);
  }
  if (m_rewriter && m_rewriter->size()) {
    m_extensions.push_back(m_rewriter);
  }
  for (auto const &pc : m_pluginConfigs) {
    AuthExtensionPtr ext;
    if (pc.type == "mosquitto") {
#ifndef WIN32
      auto mp = std::make_shared<MosquittoPlugin>();
      if (!mp->load(pc.path, pc.options, pc.rights, error)) {
        m_extensions.clear();
        m_dynsec.reset();
        return false;
      }
      ext = mp;
#endif
    }
    else {
      auto plugin = std::make_shared<Plugin>();
      if (!plugin->load(pc.path, pc.options, pc.rights, pc.hooks, error)) {
        m_extensions.clear();
        m_dynsec.reset();
        return false;
      }
      ext = plugin;
    }
    spdlog::info("MQTT broker: {} plugin {} loaded", pc.type, pc.path);
    m_extensions.push_back(ext);
  }
  m_auth.setExtensions(m_extensions);
  for (auto &am : m_listenerAuth) {
    am->setExtensions(m_extensions);
  }

  m_broker.reset(new Broker(m_settings, m_auth));
  m_broker->setAuthResolver([this](const std::string &name) -> AuthManager * {
    for (auto const &l : m_listenerConfigs) {
      if (l.settings.name == name && !name.empty()) {
        return l.settings.auth;
      }
    }
    return nullptr;
  });
  PluginHost::set(m_broker.get());
  if (m_dynsec) {
    Broker *broker = m_broker.get();
    m_dynsec->setKickHandler(
      [broker](const std::string &username) { broker->post([broker, username]() { broker->disconnectUser(username); }); });
  }
  m_broker->setControlHandler([this](const BrokerUserPtr &user,
                                     const std::string &username,
                                     const std::string &clientId,
                                     const std::string &topic,
                                     const std::string &payload) {
    handleControl(user, username, clientId, topic, payload);
    return true;
  });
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
  spdlog::info("MQTT broker: started ({} users, {} bridges, {} extensions)",
               m_auth.userCount() - 1,
               m_bridges.size(),
               m_extensions.size());
  return true;
}

/*!
  Stop the broker in an order that keeps every callback target alive: the
  network loop (and with it the broker thread) first, then the bridges,
  then the state is saved and the broker and extensions are destroyed.
*/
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
  PluginHost::set(nullptr);
  m_broker.reset();
  // After the broker: nothing calls the extensions any more
  m_auth.setExtensions({});
  for (auto &am : m_listenerAuth) {
    am->setExtensions({});
  }
  m_extensions.clear();
  m_dynsec.reset();
}

/// Make the configured variables the template variables, removing ones no longer configured
void
BrokerService::applyVariables(void)
{
  TemplateVariables &tv = TemplateVariables::instance();
  for (auto const &n : m_appliedVariables) {
    if (!m_variables.count(n)) {
      tv.erase(n);
    }
  }
  m_appliedVariables.clear();
  for (auto const &v : m_variables) {
    tv.set(v.first, v.second);
    m_appliedVariables.insert(v.first);
  }
}

/*!
  May a client publish to a $CONTROL topic? The daemon itself and VSCP
  administrators may; otherwise an extension (such as a Mosquitto dynamic
  security plugin) must allow it.
*/
bool
BrokerService::controlAllowed(const BrokerUser *user,
                              const std::string &username,
                              const std::string &clientId,
                              const std::string &topic) const
{
  if (user && (user->loopbackOnly || (user->rights & RIGHT_SHUTDOWN) != 0)) {
    return true; // The daemon or a VSCP administrator
  }
  // An extension (a Mosquitto dynamic security plugin, for one) may allow it
  for (auto const &e : *m_auth.extensions()) {
    ExtDecision d = e->aclCheck(user, username, clientId, topic, ACL_WRITE);
    if (d == EXT_ALLOW) {
      return true;
    }
    if (d == EXT_DENY) {
      return false;
    }
  }
  return false;
}

/*!
  A message to a $CONTROL topic (broker thread): dynamic security, the
  broker control API ($CONTROL/broker/v1) or a plugin's control topic. As
  in Mosquitto, a topic nobody serves gets an "endpoint not available"
  response.
*/
void
BrokerService::handleControl(const BrokerUserPtr &user,
                             const std::string &username,
                             const std::string &clientId,
                             const std::string &topic,
                             const std::string &payload)
{
  Broker *broker = m_broker.get();
  auto reply     = [broker](const std::string &t, const std::string &p, uint8_t qos) {
    Message m;
    m.topic   = t;
    m.payload = p;
    m.qos     = qos;
    broker->publish(m);
  };

  // The built-in dynamic security (it checks access itself)
  if (m_dynsec && topic == DYNSEC_TOPIC) {
    if (!m_dynsec->mayControl(user.get(), username, clientId)) {
      spdlog::info("MQTT broker: {} ({}) may not use dynamic security", clientId, username);
      return;
    }
    reply(DYNSEC_RESPONSE_TOPIC, m_dynsec->handleCommands(payload), 1);
    return;
  }

  if (!controlAllowed(user.get(), username, clientId, topic)) {
    spdlog::info("MQTT broker: {} ({}) may not publish to {}", clientId, username, topic);
    return;
  }
  if (m_controlApi && topic == "$CONTROL/broker/v1") {
    reply("$CONTROL/broker/v1/response", brokerControl(payload), 0);
    return;
  }
  for (auto const &e : *m_auth.extensions()) {
    for (auto const &t : e->controlTopics()) {
      if (t == topic) {
        static const std::string none;
        ExtClient ec(clientId, username, none, none);
        ec.user = user.get();
        e->control(ec, topic, payload);
        return;
      }
    }
  }
  // As Mosquitto: tell the client nobody serves the topic
  reply(topic + "/response", "{\"error\":\"endpoint not available\"}", 0);
}

/*!
  The broker control API, as Mosquitto's $CONTROL/broker/v1: listPlugins
  and listListeners. Every value is type checked before use.
  @return The response payload
*/
std::string
BrokerService::brokerControl(const std::string &payload) const
{
  json resp = { { "responses", json::array() } };
  auto fail = [&](const std::string &command, const std::string &err) {
    resp["responses"].push_back({ { "command", command }, { "error", err } });
  };
  json req = json::parse(payload, nullptr, false);
  if (req.is_discarded()) {
    fail("Unknown command", "Payload not valid JSON");
    return resp.dump();
  }
  if (!req.is_object() || !req.contains("commands") || !req["commands"].is_array()) {
    fail("Unknown command", "Invalid/missing commands");
    return resp.dump();
  }
  for (auto const &cmd : req["commands"]) {
    if (!cmd.is_object()) {
      fail("Unknown command", "Command not an object");
      break;
    }
    if (!cmd.contains("command") || !cmd["command"].is_string()) {
      fail("Unknown command", "Missing command");
      break;
    }
    std::string name = cmd["command"].get<std::string>();
    if (cmd.contains("correlationData") && !cmd["correlationData"].is_string()) {
      fail(name, "Invalid correlationData data type.");
      break;
    }
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return (char) tolower(c); });
    json r = { { "command", name } };
    if (lower == "listplugins") {
      json plugins = json::array();
      for (auto const &e : *m_auth.extensions()) {
        json p = { { "name", e->name() } };
        if (!e->version().empty()) {
          p["version"] = e->version();
        }
        p["control-endpoints"] = e->controlTopics();
        plugins.push_back(p);
      }
      r["data"] = { { "plugins", plugins } };
    }
    else if (lower == "listlisteners") {
      json listeners = json::array();
      for (size_t i = 0; i < m_listenerConfigs.size(); i++) {
        const ListenerConfig &l = m_listenerConfigs[i];
        if (l.internal) {
          continue;
        }
        json j;
        j["port"] = (m_server && l.type != ListenerConfig::UNIX) ? m_server->boundPort(i) : l.port;
        if (l.type == ListenerConfig::UNIX) {
          j["port"]        = 0;
          j["socket-path"] = l.socketPath;
        }
        else {
          j["protocol"] = (l.type == ListenerConfig::WS || l.type == ListenerConfig::WSS) ? "mqtt+websockets" : "mqtt";
          if (!l.address.empty()) {
            j["bind-address"] = l.address;
          }
        }
        if (l.type == ListenerConfig::UNIX) {
          j["protocol"] = "mqtt";
        }
        j["tls"] = l.type == ListenerConfig::MQTTS || l.type == ListenerConfig::WSS;
        listeners.push_back(j);
      }
      r["data"] = { { "listeners", listeners } };
    }
    else {
      r["error"] = "Unknown command";
    }
    if (cmd.contains("correlationData")) {
      r["correlationData"] = cmd["correlationData"];
    }
    resp["responses"].push_back(r);
  }
  return resp.dump();
}

/*!
  Called by the network loop (broker thread): the extensions' tick about
  ten times a second, and the periodic save of the broker state.
*/
void
BrokerService::tickHook(void)
{
  // The extensions' tick, about ten times a second
  if (m_auth.hasHook(HOOK_TICK)) {
    int64_t ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    if (ms - m_lastTick >= 100) {
      m_lastTick = ms;
      for (auto const &e : *m_auth.extensions()) {
        if (e->hooks() & HOOK_TICK) {
          e->tick(ms);
        }
      }
    }
  }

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

/// The port of the internal loopback listener (0 if not running)
uint16_t
BrokerService::internalPort(void) const
{
  if (!m_server || m_internalListener < 0) {
    return 0;
  }
  return m_server->boundPort((size_t) m_internalListener);
}

/*!
  True if a client configuration of the daemon should use the built-in
  broker: no host, an empty host or the host "internal".
*/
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

/*!
  The connection settings for a daemon client that uses the built-in
  broker: the internal listener on loopback and, unless the client has a
  user of its own, the internal user.
*/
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

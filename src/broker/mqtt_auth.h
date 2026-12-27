// mqtt_auth.h
//
// Users, passwords, allowed remote addresses, access control lists and
// VSCP event rights for the internal broker. Users are configured as for
// the VSCP TCP/IP daemon ("remoteuser": user name, argon2id password hash
// from vscp-mkpasswd, privilege, allowed_remotes, allowed_events, filter,
// mask). A Mosquitto password file and ACL file can be used as well.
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

#ifndef VSCP_BROKER_MQTT_AUTH_H
#define VSCP_BROKER_MQTT_AUTH_H

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "mqtt_ext.h"

#include <nlohmann/json.hpp>

#include <vscp.h>

namespace vscpbroker {

// User rights, the same bits as in the VSCP TCP/IP daemon
const uint32_t RIGHT_SHUTDOWN        = 0x80000000;
const uint32_t RIGHT_RESTART         = 0x40000000;
const uint32_t RIGHT_INTERFACE       = 0x20000000;
const uint32_t RIGHT_TEST            = 0x10000000;
const uint32_t RIGHT_SETGUID         = 0x08000000;
const uint32_t RIGHT_SETFILTER       = 0x04000000;
const uint32_t RIGHT_RCV_EVENT       = 0x00100000;
const uint32_t RIGHT_SEND_EVENT      = 0x00010000;
const uint32_t RIGHT_SEND_L1CTRL     = 0x00020000;
const uint32_t RIGHT_SEND_L2CTRL     = 0x00040000;
const uint32_t RIGHT_SEND_HLO        = 0x00080000;
const uint32_t RIGHT_TCPIP           = 0x00000010;
const uint32_t RIGHT_WEBSOCKET       = 0x00000020;
const uint32_t RIGHT_WEB             = 0x00000040;
const uint32_t RIGHTS_ADMIN          = 0xFFFFFFFF;
const uint32_t RIGHTS_USER  = RIGHT_TCPIP | RIGHT_WEBSOCKET | RIGHT_WEB | RIGHT_SEND_EVENT | RIGHT_RCV_EVENT |
                             RIGHT_SEND_L1CTRL | RIGHT_SEND_L2CTRL;
const uint32_t RIGHTS_DRIVER = RIGHTS_USER | RIGHT_SEND_HLO;
static_assert(RIGHT_SHUTDOWN == 0x80000000 && RIGHT_SEND_HLO == 0x00080000 && RIGHT_TCPIP == 0x10,
              "keep the VSCP_BROKER_RIGHT_* bits of vscp_broker_plugin.h the same");

/// "admin/send-events/0x100" and so on, as the TCP/IP daemon reads them
uint32_t
parseRights(const std::string &rights);

/*!
  Is an address allowed by a remote list ("+127.0.0.1,-0.0.0.0/0,+fe80::/64")?
  Entries are checked in order and the last match decides; an address no
  entry matches is allowed. A malformed entry denies.
*/
bool
isRemoteAllowed(const std::vector<std::string> &remotes, const std::string &address);

/// Verify a password against an argon2 (vscp-mkpasswd) or Mosquitto ($6$, $7$) hash
bool
verifyPasswordHash(const std::string &hash, const std::string &password);

struct BrokerUser {
  std::string name;
  std::string passwordHash;  // argon2id, $6$ or $7$
  std::string plainSecret;   // Only for the daemon's own internal user
  std::string fullname;
  std::string note;
  uint32_t rights = 0;
  std::vector<std::string> remotes;
  std::vector<std::string> allowedEvents; // "CCCC:TTTT", "CCCC:*", "*:*"; empty = all
  bool hasFilter = false;
  vscpEventFilter filter;
  uint32_t flags  = 0;
  bool loopbackOnly = false;
  std::string source;     // "config", "password-file", "internal", "dynamic-security", "plugin",
                         // "mosquitto-plugin:<path>"

  bool can(uint32_t right) const { return (rights & right) == right; }
  bool isAllowedToSendEvent(uint16_t vscpClass, uint16_t vscpType) const;
};

using BrokerUserPtr = std::shared_ptr<const BrokerUser>;

// Access types for ACL checks
enum AclAccess : uint8_t { ACL_READ = 1, ACL_WRITE = 2, ACL_SUBSCRIBE = 4, ACL_UNSUBSCRIBE = 8, ACL_DENY = 0x80 };

struct AclRule {
  enum Who { ALL, ANONYMOUS, USER, PATTERN };
  Who who = ALL;
  std::string user;
  std::string topic;
  uint8_t access = 0;
};

/// Parse "read", "write", "readwrite", "subscribe" or "deny"
bool
parseAclAccess(const std::string &str, uint8_t &access);

/// A user made by an extension (plugin, dynamic security): no filter, no remote limits
BrokerUserPtr
makeExtensionUser(const std::string &name, uint32_t rights, const std::string &source);

struct AuthResult {
  bool ok        = false;
  uint8_t reason = 0;     // MQTT 5 reason code on failure
  BrokerUserPtr user;     // Null for an anonymous client
  std::string text;
};

/*!
  Users and access rules. Thread safe: the broker thread reads, the daemon
  may reload.
*/
class AuthManager {
public:
  AuthManager();

  /// Users as in the TCP/IP daemon's "remoteuser" array
  bool loadRemoteUsers(const nlohmann::json &arr, std::string &error);

  /// A Mosquitto password file ("user:hash" lines)
  bool loadPasswordFile(const std::string &path, std::string &error);

  /// ACL rules from JSON ([{"user"|"pattern", "topic", "access"}])
  bool loadAclJson(const nlohmann::json &arr, std::string &error);

  /// A Mosquitto ACL file ("topic", "user", "pattern" lines)
  bool loadAclFile(const std::string &path, std::string &error);

  /// The daemon's own user for its client and drivers (loopback only)
  void addInternalUser(const std::string &name, const std::string &secret, uint32_t rights);

  void setAllowAnonymous(bool allow) { m_allowAnonymous = allow; }
  bool allowAnonymous(void) const { return m_allowAnonymous; }
  void setAnonymousRights(uint32_t rights) { m_anonymousRights = rights; }
  uint32_t anonymousRights(void) const { return m_anonymousRights; }

  /// Clear users and rules (before a reload)
  void clear(void);

  /*!
    Authenticate a CONNECT. remoteAddress is the client's IP address
    ("" for a Unix socket). certUser is set when the TLS listener uses the
    certificate's CN or subject as the user name (no password then).
  */
  AuthResult authenticate(const std::optional<std::string> &username,
                          const std::optional<std::string> &password,
                          const std::string &remoteAddress,
                          const std::string &certUser = "",
                          const std::string &clientId = "");

  /*!
    The checks of authenticate() except the password, for a user that has
    proved its identity another way (SCRAM).
  */
  AuthResult authorizeUser(const BrokerUserPtr &user, const std::string &remoteAddress) const;

  /*!
    SCRAM-SHA-512 credentials: users with a PBKDF2-SHA512 ($7$) password
    hash, and users of the extensions (dynamic security).
  */
  bool scramCredentials(const std::string &username,
                        std::string &salt,
                        int &iterations,
                        std::string &saltedPassword,
                        BrokerUserPtr &user) const;

  /// Extensions (plugins, dynamic security, rewrite rules), asked before the built-in users and ACLs
  void setExtensions(const std::vector<AuthExtensionPtr> &ext);
  /// The extensions now (never null; no lock is taken)
  ExtensionList extensions(void) const;
  /// The ExtHook bits of all extensions
  unsigned hooks(void) const { return m_hooks.load(std::memory_order_relaxed); }
  bool hasHook(unsigned hook) const { return (hooks() & hook) != 0; }

  /// Hooks. Each extension is asked in its order.
  ExtDecision connecting(ExtClient &client) const;
  void connected(const ExtClient &client) const;
  void disconnected(const ExtClient &client, int reason) const;
  bool subscribeAllowed(const ExtClient &client, const std::string &filter, uint8_t qos) const;
  bool unsubscribeAllowed(const ExtClient &client, const std::string &filter) const;
  /// false: drop the message. msg holds the changes.
  bool messageIn(const ExtClient &client, ExtMessage &msg) const;
  bool messageOut(const ExtClient &receiver, ExtMessage &msg) const;
  /// The first extension that knows the method answers
  ExtAuthResult extendedAuth(bool start,
                             const ExtClient &client,
                             const std::string &method,
                             const std::string &dataIn,
                             std::string &dataOut,
                             BrokerUserPtr &user) const;

  /// TLS-PSK keys: a Mosquitto psk_file ("identity:hexkey" lines)
  bool loadPskFile(const std::string &path, std::string &error);
  /// A PSK key: the extensions first, then the PSK file
  bool pskKey(const std::string &identity, std::string &key, const std::string &hint = "") const;
  size_t pskCount(void) const;

  /*!
    Take the users, rules, PSK keys and anonymous settings of other (a
    freshly loaded configuration). The extensions are kept. Thread safe.
  */
  void replaceWith(AuthManager &other);

  /*!
    ACL check: may this client read (receive), write (publish) or
    subscribe to topic (a topic filter for a subscribe)?
  */
  bool aclCheck(const BrokerUserPtr &user,
                const std::string &username,
                const std::string &clientId,
                const std::string &topic,
                uint8_t access) const;

  bool hasAcl(void) const { return !m_acl.empty(); }

  /// A configured user by name (null if there is none)
  BrokerUserPtr findUser(const std::string &name) const;
  size_t userCount(void) const;

  /*!
    VSCP rights for a published message. When the payload is a VSCP event
    (JSON, XML or string form) the user needs the send right, the event in
    allowed_events and the Level I/Level II protocol or HLO right for those
    classes. Other payloads are allowed.
  */
  static bool vscpPublishAllowed(const BrokerUser *user, uint32_t anonymousRights, const std::string &payload);

  /// VSCP rights for delivery: the receive right and the user's filter
  static bool vscpDeliveryAllowed(const BrokerUser *user, uint32_t anonymousRights, const std::string &payload);

  /// Parse a payload as a VSCP event (JSON, XML or string form)
  static bool parseVscpEvent(const std::string &payload, vscpEventEx &ex);

private:
  mutable std::mutex m_mutex;
  std::map<std::string, BrokerUserPtr> m_users;
  std::vector<AclRule> m_acl;
  bool m_allowAnonymous      = false;
  uint32_t m_anonymousRights = RIGHTS_USER;

  // Successful verifications (argon2 is slow): user -> SHA-256 of password
  std::map<std::string, std::string> m_verified;

  ExtensionList m_ext;                 // Read and replaced with std::atomic_load/store
  std::atomic<unsigned> m_hooks{ 0 };
  std::map<std::string, std::string> m_psk; // identity -> key
};

} // namespace vscpbroker

#endif

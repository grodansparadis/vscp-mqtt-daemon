// mqtt_ext.h
//
// Extensions of the broker: plugins (ours and Mosquitto's), dynamic
// security and rewrite rules. They see the clients and messages at the hooks
// below and may decide, and change messages: plugins
// (shared libraries) and dynamic security implement this interface. The
// extensions are asked in order before the built-in users and ACLs; the
// first one that does not defer decides.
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

#ifndef VSCP_BROKER_MQTT_EXT_H
#define VSCP_BROKER_MQTT_EXT_H

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace vscpbroker {

struct BrokerUser;
using BrokerUserPtr = std::shared_ptr<const BrokerUser>;

/// A message as routed by the broker
struct Message {
  std::string topic;
  std::string payload;
  uint8_t qos   = 0;
  bool retain   = false;
  // MQTT 5 properties forwarded with the message
  std::optional<uint8_t> payloadFormat;
  std::optional<std::string> contentType;
  std::optional<std::string> responseTopic;
  std::optional<std::string> correlationData;
  std::vector<std::pair<std::string, std::string>> userProperties;
  int64_t expiresAt = 0;      // Unix time, 0: never
  std::string originClientId; // For No Local
  std::string originBridge;   // Set for messages coming from a bridge
};

using MessagePtr = std::shared_ptr<const Message>;

enum ExtDecision { EXT_DEFER = 0, EXT_ALLOW = 1, EXT_DENY = 2 };

/// Results of extended (MQTT 5 enhanced) authentication
enum ExtAuthResult { EXT_AUTH_NOT_SUPPORTED = 0, EXT_AUTH_CONTINUE, EXT_AUTH_SUCCESS, EXT_AUTH_FAIL };

/// The hooks an extension has, so the broker skips the others quickly
enum ExtHook : unsigned {
  HOOK_CONNECTING  = 1u << 0,
  HOOK_CONNECTED   = 1u << 1,
  HOOK_DISCONNECT  = 1u << 2,
  HOOK_SUBSCRIBE   = 1u << 3,
  HOOK_UNSUBSCRIBE = 1u << 4,
  HOOK_MESSAGE_IN  = 1u << 5,
  HOOK_MESSAGE_OUT = 1u << 6,
  HOOK_TICK        = 1u << 7,
  HOOK_RELOAD      = 1u << 8,
  HOOK_EXT_AUTH    = 1u << 9,
  HOOK_PSK         = 1u << 10,
  HOOK_ALL         = 0xffffffffu
};

/// Reasons for ExtClient disconnects
enum ExtDisconnect { EXT_DISCONNECT_NORMAL = 0, EXT_DISCONNECT_LOST = 1, EXT_DISCONNECT_KICKED = 2 };

template<typename T>
constexpr bool
isNamedString(void)
{
  return std::is_lvalue_reference<T>::value && std::is_same<std::decay_t<T>, std::string>::value;
}

/*!
  A client as the hooks see it. The strings belong to the broker and live
  for the call.
*/
struct ExtClient {
  ExtClient(const std::string &id, const std::string &user, const std::string &addr, const std::string &lst)
    : clientId(id), username(user), address(addr), listener(lst)
  {
  }
  // The members are references: a temporary (a literal, a std::string()
  // made for the call) would dangle. Only named std::strings compile.
  template<typename A,
           typename B,
           typename C,
           typename D,
           typename = std::enable_if_t<!(isNamedString<A>() && isNamedString<B>() && isNamedString<C>() &&
                                         isNamedString<D>())>>
  ExtClient(A &&, B &&, C &&, D &&) = delete;
  const std::string &clientId;
  const std::string &username;
  const std::string &address;  // IP address, "" for a Unix socket or the broker itself
  const std::string &listener; // The listener's name
  uint8_t protocolVersion = 0; // 3, 4 or 5
  uint16_t keepAlive      = 0;
  bool cleanStart         = false;
  bool websocket          = false;
  bool bridge             = false;   // A Mosquitto bridge (try_private)
  const BrokerUser *user  = nullptr; // After authentication
  uint32_t rights         = 0;       // VSCP rights: the user's, or the anonymous rights (0 before authentication)
  size_t subscriptions    = 0;
  std::string *newUsername = nullptr; // Connecting: an extension may set the user name here
};

/*!
  A message the hooks may change. Changes go to a copy, so the original
  (shared with other receivers) stays as it is.
*/
class ExtMessage {
public:
  explicit ExtMessage(const Message &m) : m_orig(&m) {}
  const Message &msg(void) const { return m_copy ? *m_copy : *m_orig; }
  const std::string &topic(void) const { return msg().topic; }
  const std::string &payload(void) const { return msg().payload; }
  uint8_t qos(void) const { return msg().qos; }
  bool retain(void) const { return msg().retain; }
  Message &edit(void)
  {
    if (!m_copy) {
      m_copy = std::make_shared<Message>(*m_orig);
    }
    return *m_copy;
  }
  void setTopic(const std::string &t) { edit().topic = t; }
  void setPayload(const std::string &p) { edit().payload = p; }
  void setQos(uint8_t q) { edit().qos = q > 2 ? 2 : q; }
  void setRetain(bool r) { edit().retain = r; }
  bool modified(void) const { return (bool) m_copy; }
  /// The changed message (null when nothing changed)
  std::shared_ptr<Message> changed(void) const { return m_copy; }

private:
  const Message *m_orig;
  std::shared_ptr<Message> m_copy;
};

/*!
  Base of everything that can take part in the broker's decisions: dynamic
  security, the rewrite rules, VSCP plugins and Mosquitto plugins. Each
  method has a default that defers (or does nothing), so an extension
  overrides only what it handles. Extensions are asked in order; the first
  that allows or denies decides. All methods are called in the broker's
  network thread.
*/
class AuthExtension {
public:
  virtual ~AuthExtension() {}

  virtual std::string name(void) const = 0;
  /// For $CONTROL/broker/v1 listPlugins
  virtual std::string version(void) const { return ""; }
  /// The ExtHook bits of the hooks below the extension has (HOOK_ALL: ask all)
  virtual unsigned hooks(void) const { return HOOK_ALL; }

  /*!
    User name and password check. On EXT_ALLOW, user may be set to the
    client's user (its VSCP rights); left empty, the client gets user rights.
  */
  virtual ExtDecision authenticate(const std::string & /*clientId*/,
                                   const std::string & /*username*/,
                                   const std::optional<std::string> & /*password*/,
                                   const std::string & /*address*/,
                                   BrokerUserPtr & /*user*/)
  {
    return EXT_DEFER;
  }

  /*!
    SCRAM-SHA-512 credentials of a user (the PBKDF2-SHA512 salted
    password). Return true when this extension knows the user.
  */
  virtual bool scramCredentials(const std::string & /*username*/,
                                std::string & /*salt*/,
                                int & /*iterations*/,
                                std::string & /*saltedPassword*/,
                                BrokerUserPtr & /*user*/)
  {
    return false;
  }

  /*!
    Enhanced authentication with another method than SCRAM-SHA-512. start
    is true for the CONNECT (or a re-authentication), false for the AUTH
    packets after it. On EXT_AUTH_SUCCESS user may be set as for authenticate.
  */
  virtual ExtAuthResult extendedAuth(bool /*start*/,
                                     const ExtClient & /*client*/,
                                     const std::string & /*method*/,
                                     const std::string & /*dataIn*/,
                                     std::string & /*dataOut*/,
                                     BrokerUserPtr & /*user*/)
  {
    return EXT_AUTH_NOT_SUPPORTED;
  }

  /// The TLS-PSK key (binary) for an identity
  virtual bool pskKey(const std::string & /*hint*/, const std::string & /*identity*/, std::string & /*key*/)
  {
    return false;
  }

  /// Topic access (access is AclAccess: ACL_READ, ACL_WRITE, ACL_SUBSCRIBE or ACL_UNSUBSCRIBE)
  virtual ExtDecision aclCheck(const BrokerUser * /*user*/,
                               const std::string & /*username*/,
                               const std::string & /*clientId*/,
                               const std::string & /*topic*/,
                               uint8_t /*access*/)
  {
    return EXT_DEFER;
  }

  /// A CONNECT, before authentication: EXT_DENY refuses it
  virtual ExtDecision connecting(ExtClient & /*client*/) { return EXT_DEFER; }
  /// The client is connected
  virtual void connected(const ExtClient & /*client*/) {}
  /// The client is gone (reason: ExtDisconnect)
  virtual void disconnected(const ExtClient & /*client*/, int /*reason*/) {}
  /// A subscription (after the ACL check): EXT_DENY refuses it
  virtual ExtDecision subscribe(const ExtClient & /*client*/, const std::string & /*filter*/, uint8_t /*qos*/)
  {
    return EXT_DEFER;
  }
  virtual ExtDecision unsubscribe(const ExtClient & /*client*/, const std::string & /*filter*/) { return EXT_DEFER; }

  /*!
    A message from a client (after the ACL check), before it is routed. It
    may be changed. EXT_DENY drops it. Every extension sees it in turn.
  */
  virtual ExtDecision messageIn(const ExtClient & /*client*/, ExtMessage & /*msg*/) { return EXT_DEFER; }
  /*!
    A message going to one client (after the ACL check). Changes are for
    this client only. EXT_DENY drops it for this client.
  */
  virtual ExtDecision messageOut(const ExtClient & /*receiver*/, ExtMessage & /*msg*/) { return EXT_DEFER; }

  /// About ten times a second, on the broker thread
  virtual void tick(int64_t /*nowMs*/) {}
  /// The configuration was reloaded
  virtual void reload(void) {}

  /// The $CONTROL topics the extension serves
  virtual std::vector<std::string> controlTopics(void) const { return {}; }
  /// A message to one of its control topics
  virtual void control(const ExtClient & /*client*/, const std::string & /*topic*/, const std::string & /*payload*/) {}
};

using AuthExtensionPtr = std::shared_ptr<AuthExtension>;
using ExtensionList    = std::shared_ptr<const std::vector<AuthExtensionPtr>>;

} // namespace vscpbroker

#endif

// mqtt_ext.h
//
// Extensions of the broker's authentication and access control: plugins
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

namespace vscpbroker {

struct BrokerUser;
using BrokerUserPtr = std::shared_ptr<const BrokerUser>;

enum ExtDecision { EXT_DEFER = 0, EXT_ALLOW = 1, EXT_DENY = 2 };

/// Client events for AuthExtension::clientEvent
enum ExtEvent { EXT_EVENT_CONNECTED = 1, EXT_EVENT_DISCONNECTED = 2 };

class AuthExtension {
public:
  virtual ~AuthExtension() {}

  virtual std::string name(void) const = 0;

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

  /// Topic access (access is AclAccess: ACL_READ, ACL_WRITE or ACL_SUBSCRIBE)
  virtual ExtDecision aclCheck(const BrokerUser * /*user*/,
                               const std::string & /*username*/,
                               const std::string & /*clientId*/,
                               const std::string & /*topic*/,
                               uint8_t /*access*/)
  {
    return EXT_DEFER;
  }

  /// A message published by a client: EXT_DENY drops it
  virtual ExtDecision message(const std::string & /*clientId*/,
                              const std::string & /*username*/,
                              const std::string & /*topic*/,
                              const std::string & /*payload*/,
                              uint8_t /*qos*/,
                              bool /*retain*/)
  {
    return EXT_DEFER;
  }

  virtual void clientEvent(int /*event*/, const std::string & /*clientId*/, const std::string & /*username*/) {}
};

using AuthExtensionPtr = std::shared_ptr<AuthExtension>;

} // namespace vscpbroker

#endif

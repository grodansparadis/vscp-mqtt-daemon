// mqtt_dynsec.h
//
// Dynamic security: clients, groups and roles managed at run time over
// $CONTROL/dynamic-security/v1, compatible with Mosquitto's dynamic
// security plugin (mosquitto_ctrl dynsec) and its JSON file.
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

#ifndef VSCP_BROKER_MQTT_DYNSEC_H
#define VSCP_BROKER_MQTT_DYNSEC_H

#include "mqtt_auth.h"
#include "mqtt_ext.h"

#include <nlohmann/json.hpp>

#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace vscpbroker {

extern const char *const DYNSEC_TOPIC;
extern const char *const DYNSEC_RESPONSE_TOPIC;

class DynamicSecurity : public AuthExtension {
public:
  /*!
    file: the JSON file (read at start, written after each change).
    When it does not exist and adminUser is set, it is made with that
    client in an "admin" role, as "mosquitto_ctrl dynsec init" does.
  */
  bool load(const std::string &file, const std::string &adminUser, const std::string &adminPassword, std::string &error);
  bool save(std::string &error) const;

  /// Run the commands of a $CONTROL/dynamic-security/v1 message; the reply JSON
  std::string handleCommands(const std::string &payload);

  /// May this publisher send commands? (dynamic security ACL, or a VSCP admin)
  bool mayControl(const BrokerUser *user, const std::string &username, const std::string &clientId);

  /// Called with the user names whose clients must reconnect (deleted, disabled, changed)
  void setKickHandler(std::function<void(const std::string &username)> fn) { m_kick = fn; }

  // AuthExtension
  std::string name(void) const override { return "dynamic-security"; }
  unsigned hooks(void) const override { return 0; } // Only authentication and ACLs
  std::vector<std::string> controlTopics(void) const override { return { DYNSEC_TOPIC }; }
  ExtDecision authenticate(const std::string &clientId,
                           const std::string &username,
                           const std::optional<std::string> &password,
                           const std::string &address,
                           BrokerUserPtr &user) override;
  bool scramCredentials(const std::string &username,
                        std::string &salt,
                        int &iterations,
                        std::string &saltedPassword,
                        BrokerUserPtr &user) override;
  ExtDecision aclCheck(const BrokerUser *user,
                       const std::string &username,
                       const std::string &clientId,
                       const std::string &topic,
                       uint8_t access) override;

  /// For tests: the state as JSON (the file's form)
  nlohmann::json toJson(void) const;
  bool fromJson(const nlohmann::json &j, std::string &error);

private:
  struct RoleRef {
    std::string name;
    int priority = -1;
  };
  struct Acl {
    std::string type;   // publishClientSend, publishClientReceive, subscribeLiteral, ...
    std::string topic;
    int priority = 0;
    bool allow   = false;
  };
  struct Role {
    std::string name, textName, textDescription;
    std::vector<Acl> acls;
  };
  struct Group {
    std::string name, textName, textDescription;
    std::vector<RoleRef> roles;
  };
  struct Client {
    std::string username, clientId, textName, textDescription;
    std::string salt, hash;   // PBKDF2-SHA512
    int iterations = 0;
    bool disabled  = false;
    std::vector<RoleRef> roles;
    std::vector<RoleRef> groups;
    uint32_t vscpRights = RIGHTS_USER;
  };

  nlohmann::json command(const nlohmann::json &cmd, bool &changed);
  ExtDecision decide(const std::vector<RoleRef> &roles,
                     const std::vector<RoleRef> &groups,
                     const std::string &type,
                     const std::string &topic,
                     const std::string &username,
                     const std::string &clientId) const;
  bool defaultAccess(const std::string &type) const;
  BrokerUserPtr makeUser(const Client &c) const;
  void kick(const std::string &username);
  void setPassword(Client &c, const std::string &password);
  bool parseRoleRefs(const nlohmann::json &arr, std::vector<RoleRef> &out, const char *key, std::string &error) const;
  bool parseAcl(const nlohmann::json &j, Acl &acl, std::string &error) const;
  nlohmann::json clientJson(const Client &c, bool withPassword) const;
  nlohmann::json groupJson(const Group &g) const;
  nlohmann::json roleJson(const Role &r) const;

  mutable std::recursive_mutex m_mutex;
  std::string m_file;
  std::map<std::string, Client> m_clients;
  std::map<std::string, Group> m_groups;
  std::map<std::string, Role> m_roles;
  std::string m_anonymousGroup;
  std::map<std::string, bool> m_default;   // acltype -> allow
  std::function<void(const std::string &)> m_kick;
};

} // namespace vscpbroker

#endif

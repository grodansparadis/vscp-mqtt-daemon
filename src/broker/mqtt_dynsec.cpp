// mqtt_dynsec.cpp
//
// Dynamic security, compatible with Mosquitto's dynamic security plugin.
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

// Built-in dynamic security, compatible with Mosquitto's dynamic security
// plugin: the same JSON file format and the same commands on
// $CONTROL/dynamic-security/v1, so mosquitto_ctrl can manage it.
//
// Clients (users with a password) get roles directly and through groups.
// A role is a list of ACLs (publishClientSend, publishClientReceive,
// subscribe/unsubscribe Literal/Pattern) with priorities. A topic check
// walks the roles from the highest priority down and the first matching
// ACL decides; with no match the default access applies. Clients also
// have VSCP rights (an extension of the file format) for the VSCP checks.
//
// Every public function takes the (recursive) mutex, as the broker thread
// and control commands use the data together.
//
#include "mqtt_dynsec.h"
#include "mqtt_file.h"
#include "mqtt_crypto.h"
#include "mqtt_topic.h"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstdio>
#include <fstream>

namespace vscpbroker {

using json = nlohmann::json;

const char *const DYNSEC_TOPIC          = "$CONTROL/dynamic-security/v1";
const char *const DYNSEC_RESPONSE_TOPIC = "$CONTROL/dynamic-security/v1/response";

namespace {

const char *const ACL_TYPES[] = { "publishClientSend", "publishClientReceive", "subscribeLiteral",
                                  "subscribePattern",  "unsubscribeLiteral",   "unsubscribePattern" };

/// True for one of the six ACL types
bool
validAclType(const std::string &t)
{
  for (auto a : ACL_TYPES) {
    if (t == a) {
      return true;
    }
  }
  return false;
}

/// A string member of an object, or "" if it is missing or not a string
std::string
str(const json &j, const char *key)
{
  if (j.contains(key) && j[key].is_string()) {
    return j[key].get<std::string>();
  }
  return "";
}

/*!
  Replace the levels "%c" (client identifier) and "%u" (user name) of an
  ACL topic.

  The client chooses both values. One with a '+' or '#' would turn into a
  wildcard ("devices/%c/#" with the client identifier "+" covers every
  device), and one with a '/' would reach into another client's levels
  ("victim/x"), so such a value, or an empty one, makes the pattern
  unusable (as Mosquitto does since CVE-2017-7650).
  @param pattern The ACL topic
  @param username User name of the client
  @param clientId Client identifier
  @param usable Set false if a value could not be used safely
  @return The topic with the values filled in
*/
std::string
substitute(const std::string &pattern, const std::string &username, const std::string &clientId, bool &usable)
{
  usable = true;
  if (pattern.find('%') == std::string::npos) {
    return pattern;
  }
  std::string out;
  std::vector<std::string> levels = splitTopic(pattern);
  for (size_t i = 0; i < levels.size(); i++) {
    if (i) {
      out += '/';
    }
    if (levels[i] == "%c" || levels[i] == "%u") {
      const std::string &v = levels[i] == "%c" ? clientId : username;
      if (v.empty() || v.find_first_of("+#/") != std::string::npos) {
        usable = false;
      }
      out += v;
    }
    else {
      out += levels[i];
    }
  }
  return out;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// File
//

/*!
  Load the dynamic security file. If it does not exist and an administrator
  is configured, a file is created as "mosquitto_ctrl dynsec init" would,
  with an "admin" role and the administrator as a client.
  @param file Path of the JSON file
  @param adminUser Administrator to create a new file with (may be empty)
  @param adminPassword The administrator's password
  @param error Receives a description on failure
  @return true if loaded (or created)
*/
bool
DynamicSecurity::load(const std::string &file,
                      const std::string &adminUser,
                      const std::string &adminPassword,
                      std::string &error)
{
  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  m_file = file;
  std::ifstream in(file);
  if (!in) {
    if (adminUser.empty()) {
      error = "Dynamic security: can not read " + file + " (set admin-username and admin-password to create it)";
      return false;
    }
    // As "mosquitto_ctrl dynsec init"
    json j = json::parse(R"({
      "defaultACLAccess": {"publishClientSend": false, "publishClientReceive": true, "subscribe": false, "unsubscribe": true},
      "clients": [],
      "groups": [],
      "roles": [{
        "rolename": "admin",
        "textname": "Dynamic security administrator",
        "acls": [
          {"acltype": "publishClientSend", "topic": "$CONTROL/dynamic-security/#", "allow": true},
          {"acltype": "publishClientReceive", "topic": "$CONTROL/dynamic-security/#", "allow": true},
          {"acltype": "subscribePattern", "topic": "$CONTROL/dynamic-security/#", "allow": true},
          {"acltype": "publishClientReceive", "topic": "$SYS/#", "allow": true},
          {"acltype": "subscribePattern", "topic": "$SYS/#", "allow": true},
          {"acltype": "publishClientReceive", "topic": "#", "allow": true},
          {"acltype": "subscribePattern", "topic": "#", "allow": true},
          {"acltype": "unsubscribePattern", "topic": "#", "allow": true}
        ]
      }]
    })");
    if (!fromJson(j, error)) {
      return false;
    }
    Client admin;
    admin.username   = adminUser;
    admin.textName   = "Dynamic security administrator";
    admin.roles      = { RoleRef{ "admin", -1 } };
    admin.vscpRights = RIGHTS_ADMIN;
    setPassword(admin, adminPassword);
    m_clients[adminUser] = admin;
    if (!save(error)) {
      return false;
    }
    spdlog::info("MQTT broker: dynamic security file {} created with admin client {}", file, adminUser);
    return true;
  }
  try {
    json j;
    in >> j;
    return fromJson(j, error);
  }
  catch (const std::exception &e) {
    // Not JSON, or a value of the wrong type ("disabled": "yes")
    error = "Dynamic security: " + file + ": " + e.what();
    return false;
  }
}

/*!
  Write the configuration to the file. It is written to "file.new" first
  (mode 0600: it holds the password hashes) and renamed over the file, so a
  crash or a full disk never leaves a half-written file.
*/
bool
DynamicSecurity::save(std::string &error) const
{
  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  if (m_file.empty()) {
    return true;
  }
  std::string tmp = m_file + ".new";
  {
    // The file holds the password hashes: readable by the owner only
    if (!createPrivateFile(tmp)) {
      error = "Dynamic security: can not create " + tmp;
      return false;
    }
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) {
      error = "Dynamic security: can not write " + tmp;
      return false;
    }
    out << toJson().dump(2) << "\n";
    if (!out) {
      error = "Dynamic security: write to " + tmp + " failed";
      return false;
    }
  }
  if (!replaceFile(tmp, m_file)) {
    error = "Dynamic security: can not replace " + m_file;
    return false;
  }
  return true;
}

/*!
  Parse a "roles" or "groups" array of {name, priority} objects. A missing
  priority is -1.
  @param key "rolename" or "groupname"
*/
bool
DynamicSecurity::parseRoleRefs(const json &arr, std::vector<RoleRef> &out, const char *key, std::string &error) const
{
  out.clear();
  if (arr.is_null()) {
    return true;
  }
  if (!arr.is_array()) {
    error = std::string("'") + key + "s' must be an array";
    return false;
  }
  for (auto const &r : arr) {
    RoleRef ref;
    ref.name     = str(r, key);
    ref.priority = r.contains("priority") && r["priority"].is_number_integer() ? r["priority"].get<int>() : -1;
    if (ref.name.empty()) {
      error = std::string("Missing ") + key;
      return false;
    }
    out.push_back(ref);
  }
  return true;
}

/// Parse and check one ACL object (type, topic filter, priority, allow)
bool
DynamicSecurity::parseAcl(const json &j, Acl &acl, std::string &error) const
{
  acl.type     = str(j, "acltype");
  acl.topic    = str(j, "topic");
  acl.priority = j.contains("priority") && j["priority"].is_number_integer() ? j["priority"].get<int>() : 0;
  acl.allow    = j.contains("allow") && j["allow"].is_boolean() ? j["allow"].get<bool>() : false;
  if (!validAclType(acl.type)) {
    error = "Invalid acltype";
    return false;
  }
  if (acl.topic.empty() || !isValidTopicFilter(acl.topic)) {
    error = "Invalid ACL topic";
    return false;
  }
  return true;
}

/*!
  Replace the whole configuration with the content of a dynamic security
  document. Group membership is read from the groups' "clients" lists, as
  Mosquitto stores it, and kept with each client. All or nothing: the new
  configuration is built aside and replaces the current one only when the
  whole document is valid, so a bad file (at start or on a reload) never
  leaves a half loaded configuration.
  @return false (error filled in, configuration unchanged) for an invalid
          document
*/
bool
DynamicSecurity::fromJson(const json &j, std::string &error)
{
  if (!j.is_object()) {
    error = "Dynamic security: the file is not a JSON object";
    return false;
  }
  std::map<std::string, Client> clients;
  std::map<std::string, Group> groups;
  std::map<std::string, Role> roles;
  std::map<std::string, bool> def = { { "publishClientSend", false },
                                      { "publishClientReceive", true },
                                      { "subscribe", false },
                                      { "unsubscribe", true } };
  std::string anonymousGroup;
  // A value of the wrong type (a string for "disabled", say) throws
  try {
  if (j.contains("defaultACLAccess") && j["defaultACLAccess"].is_object()) {
    for (auto &it : j["defaultACLAccess"].items()) {
      if (it.value().is_boolean()) {
        def[it.key()] = it.value().get<bool>();
      }
    }
  }
  for (auto const &jr : j.value("roles", json::array())) {
    Role r;
    r.name            = str(jr, "rolename");
    r.textName        = str(jr, "textname");
    r.textDescription = str(jr, "textdescription");
    for (auto const &ja : jr.value("acls", json::array())) {
      Acl a;
      if (!parseAcl(ja, a, error)) {
        error = "Dynamic security: role " + r.name + ": " + error;
        return false;
      }
      r.acls.push_back(a);
    }
    if (!r.name.empty()) {
      roles[r.name] = r;
    }
  }
  for (auto const &jc : j.value("clients", json::array())) {
    Client c;
    c.username        = str(jc, "username");
    c.clientId        = str(jc, "clientid");
    c.textName        = str(jc, "textname");
    c.textDescription = str(jc, "textdescription");
    c.disabled        = jc.value("disabled", false);
    if (c.username.empty()) {
      continue;
    }
    std::string salt = str(jc, "salt"), hash = str(jc, "password");
    if (!salt.empty() && !hash.empty() && (!crypto::base64Decode(salt, c.salt) || !crypto::base64Decode(hash, c.hash))) {
      error = "Dynamic security: client " + c.username + ": bad password or salt";
      return false;
    }
    c.iterations = jc.value("iterations", 101);
    if (!parseRoleRefs(jc.value("roles", json()), c.roles, "rolename", error) ||
        !parseRoleRefs(jc.value("groups", json()), c.groups, "groupname", error)) {
      return false;
    }
    if (jc.contains("vscp-rights") && jc["vscp-rights"].is_string()) {
      c.vscpRights = parseRights(jc["vscp-rights"].get<std::string>());
    }
    clients[c.username] = c;
  }
  for (auto const &jg : j.value("groups", json::array())) {
    Group g;
    g.name            = str(jg, "groupname");
    g.textName        = str(jg, "textname");
    g.textDescription = str(jg, "textdescription");
    if (g.name.empty() || !parseRoleRefs(jg.value("roles", json()), g.roles, "rolename", error)) {
      if (g.name.empty()) {
        continue;
      }
      return false;
    }
    // Mosquitto keeps the members in the group
    for (auto const &m : jg.value("clients", json::array())) {
      std::string u = str(m, "username");
      auto it       = clients.find(u);
      if (it == clients.end()) {
        continue;
      }
      int prio = m.contains("priority") && m["priority"].is_number_integer() ? m["priority"].get<int>() : -1;
      auto &gl = it->second.groups;
      if (std::none_of(gl.begin(), gl.end(), [&](const RoleRef &r) { return r.name == g.name; })) {
        gl.push_back(RoleRef{ g.name, prio });
      }
    }
    groups[g.name] = g;
  }
  if (j.contains("anonymousGroup") && j["anonymousGroup"].is_string()) {
    anonymousGroup = j["anonymousGroup"].get<std::string>();
  }
  }
  catch (const std::exception &e) {
    error = std::string("Dynamic security: invalid value in the file: ") + e.what();
    return false;
  }

  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  m_clients        = std::move(clients);
  m_groups         = std::move(groups);
  m_roles          = std::move(roles);
  m_default        = std::move(def);
  m_anonymousGroup = std::move(anonymousGroup);
  return true;
}

/*!
  A client as JSON. With withPassword (for the file) the password hash,
  salt, iterations and VSCP rights are included; without (for getClient)
  the groups are.
*/
json
DynamicSecurity::clientJson(const Client &c, bool withPassword) const
{
  json j        = json::object();
  j["username"] = c.username;
  if (!c.clientId.empty()) {
    j["clientid"] = c.clientId;
  }
  if (!c.textName.empty()) {
    j["textname"] = c.textName;
  }
  if (!c.textDescription.empty()) {
    j["textdescription"] = c.textDescription;
  }
  if (c.disabled) {
    j["disabled"] = true;
  }
  j["roles"] = json::array();
  for (auto const &r : c.roles) {
    json jr = { { "rolename", r.name } };
    if (r.priority != -1) {
      jr["priority"] = r.priority;
    }
    j["roles"].push_back(jr);
  }
  if (withPassword) {
    if (!c.hash.empty()) {
      j["password"]   = crypto::base64Encode(c.hash);
      j["salt"]       = crypto::base64Encode(c.salt);
      j["iterations"] = c.iterations;
    }
    if (c.vscpRights != RIGHTS_USER) {
      char buf[16];
      snprintf(buf, sizeof(buf), "0x%08X", c.vscpRights);
      j["vscp-rights"] = buf;
    }
  }
  else {
    j["groups"] = json::array();
    for (auto const &g : c.groups) {
      json jg = { { "groupname", g.name } };
      if (g.priority != -1) {
        jg["priority"] = g.priority;
      }
      j["groups"].push_back(jg);
    }
  }
  return j;
}

/// A group as JSON, with its roles and its member clients
json
DynamicSecurity::groupJson(const Group &g) const
{
  json j         = json::object();
  j["groupname"] = g.name;
  if (!g.textName.empty()) {
    j["textname"] = g.textName;
  }
  if (!g.textDescription.empty()) {
    j["textdescription"] = g.textDescription;
  }
  j["roles"] = json::array();
  for (auto const &r : g.roles) {
    json jr = { { "rolename", r.name } };
    if (r.priority != -1) {
      jr["priority"] = r.priority;
    }
    j["roles"].push_back(jr);
  }
  j["clients"] = json::array();
  for (auto const &c : m_clients) {
    for (auto const &gr : c.second.groups) {
      if (gr.name == g.name) {
        json jc = { { "username", c.first } };
        if (gr.priority != -1) {
          jc["priority"] = gr.priority;
        }
        j["clients"].push_back(jc);
      }
    }
  }
  return j;
}

/// A role as JSON, with its ACLs
json
DynamicSecurity::roleJson(const Role &r) const
{
  json j        = json::object();
  j["rolename"] = r.name;
  if (!r.textName.empty()) {
    j["textname"] = r.textName;
  }
  if (!r.textDescription.empty()) {
    j["textdescription"] = r.textDescription;
  }
  j["acls"] = json::array();
  for (auto const &a : r.acls) {
    j["acls"].push_back({ { "acltype", a.type }, { "topic", a.topic }, { "priority", a.priority }, { "allow", a.allow } });
  }
  return j;
}

/// The whole configuration in the file format
json
DynamicSecurity::toJson(void) const
{
  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  json j                = json::object();
  j["defaultACLAccess"] = json::object();
  for (auto const &d : m_default) {
    j["defaultACLAccess"][d.first] = d.second;
  }
  j["clients"] = json::array();
  for (auto const &c : m_clients) {
    j["clients"].push_back(clientJson(c.second, true));
  }
  j["groups"] = json::array();
  for (auto const &g : m_groups) {
    j["groups"].push_back(groupJson(g.second));
  }
  j["roles"] = json::array();
  for (auto const &r : m_roles) {
    j["roles"].push_back(roleJson(r.second));
  }
  if (!m_anonymousGroup.empty()) {
    j["anonymousGroup"] = m_anonymousGroup;
  }
  return j;
}

///////////////////////////////////////////////////////////////////////////////
// Authentication and access
//

/*!
  Set a client's password as a PBKDF2-SHA-512 hash with a new random salt
  and 101 iterations (as Mosquitto). An empty password removes it, so the
  client can not log in with a password.
*/
void
DynamicSecurity::setPassword(Client &c, const std::string &password)
{
  if (password.empty()) {
    c.salt.clear();
    c.hash.clear();
    c.iterations = 0;
    return;
  }
  c.salt       = crypto::randomBytes(12);
  c.iterations = 101;
  c.hash       = crypto::pbkdf2Sha512(password, c.salt, c.iterations, 64);
}

/// The broker user for a client that logged in
BrokerUserPtr
DynamicSecurity::makeUser(const Client &c) const
{
  return makeExtensionUser(c.username, c.vscpRights, "dynamic-security");
}

/// Disconnect the clients of a user (after a change that affects them)
void
DynamicSecurity::kick(const std::string &username)
{
  if (m_kick) {
    m_kick(username);
  }
}

/*!
  Check a login. Users that are not dynamic security clients are left to
  the broker (defer). A client that is disabled, has no password, is bound
  to another client identifier or gives a wrong password is refused.
*/
ExtDecision
DynamicSecurity::authenticate(const std::string &clientId,
                              const std::string &username,
                              const std::optional<std::string> &password,
                              const std::string & /*address*/,
                              BrokerUserPtr &user)
{
  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  if (username.empty()) {
    return EXT_DEFER;
  }
  auto it = m_clients.find(username);
  if (it == m_clients.end()) {
    return EXT_DEFER; // Perhaps a user of the configuration
  }
  const Client &c = it->second;
  if (c.disabled || c.hash.empty() || !password) {
    return EXT_DENY;
  }
  if (!c.clientId.empty() && c.clientId != clientId) {
    return EXT_DENY;
  }
  std::string calc = crypto::pbkdf2Sha512(*password, c.salt, c.iterations, c.hash.size());
  if (!crypto::constantTimeEqual(calc, c.hash)) {
    return EXT_DENY;
  }
  user = makeUser(c);
  return EXT_ALLOW;
}

/// The SCRAM credentials of a client: its salt, iterations and PBKDF2 hash
bool
DynamicSecurity::scramCredentials(const std::string &username,
                                  std::string &salt,
                                  int &iterations,
                                  std::string &saltedPassword,
                                  BrokerUserPtr &user)
{
  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  auto it = m_clients.find(username);
  if (it == m_clients.end() || it->second.disabled || it->second.hash.empty()) {
    return false;
  }
  salt           = it->second.salt;
  iterations     = it->second.iterations;
  saltedPassword = it->second.hash;
  user           = makeUser(it->second);
  return true;
}

/// The default access for an ACL type, used when no ACL matches
bool
DynamicSecurity::defaultAccess(const std::string &type) const
{
  std::string key = type;
  if (type.compare(0, 9, "subscribe") == 0) {
    key = "subscribe";
  }
  else if (type.compare(0, 11, "unsubscribe") == 0) {
    key = "unsubscribe";
  }
  auto it = m_default.find(key);
  return it != m_default.end() && it->second;
}

/*!
  Decide a topic check from roles. The client's own roles come first, then
  the roles of its groups, each list ordered by priority (highest first;
  equal priorities keep their order). Within a role the ACLs of the asked
  type are tried by priority and the first match decides. A literal
  (un)subscribe ACL must equal the filter, a pattern ACL must cover it, and
  a publish ACL must match the topic.
*/
ExtDecision
DynamicSecurity::decide(const std::vector<RoleRef> &roles,
                        const std::vector<RoleRef> &groups,
                        const std::string &type,
                        const std::string &topic,
                        const std::string &username,
                        const std::string &clientId) const
{
  // Roles of the client, then of its groups, higher priority first
  auto byPriority = [](std::vector<RoleRef> v) {
    std::stable_sort(v.begin(), v.end(), [](const RoleRef &a, const RoleRef &b) { return a.priority > b.priority; });
    return v;
  };
  std::vector<const Role *> order;
  for (auto const &r : byPriority(roles)) {
    auto it = m_roles.find(r.name);
    if (it != m_roles.end()) {
      order.push_back(&it->second);
    }
  }
  for (auto const &g : byPriority(groups)) {
    auto git = m_groups.find(g.name);
    if (git == m_groups.end()) {
      continue;
    }
    for (auto const &r : byPriority(git->second.roles)) {
      auto it = m_roles.find(r.name);
      if (it != m_roles.end()) {
        order.push_back(&it->second);
      }
    }
  }

  bool isSub = type == "subscribe" || type == "unsubscribe";
  for (const Role *role : order) {
    std::vector<const Acl *> acls;
    for (auto const &a : role->acls) {
      if (isSub ? (a.type == type + "Literal" || a.type == type + "Pattern") : a.type == type) {
        acls.push_back(&a);
      }
    }
    std::stable_sort(acls.begin(), acls.end(), [](const Acl *a, const Acl *b) { return a->priority > b->priority; });
    for (const Acl *a : acls) {
      bool usable;
      std::string pattern = substitute(a->topic, username, clientId, usable);
      if (!usable) {
        // Fail closed: an allow rule does not match, a deny rule denies,
        // so an odd client identifier can neither gain access nor slip
        // past a deny
        if (!a->allow) {
          return EXT_DENY;
        }
        continue;
      }
      bool match;
      if (a->type == "subscribeLiteral" || a->type == "unsubscribeLiteral") {
        match = (pattern == topic);
      }
      else if (isSub) {
        match = patternCoversFilter(pattern, topic);
      }
      else {
        match = topicMatches(pattern, topic);
      }
      if (match) {
        return a->allow ? EXT_ALLOW : EXT_DENY;
      }
    }
  }
  return defaultAccess(type) ? EXT_ALLOW : EXT_DENY;
}

/*!
  Topic check for a client. Dynamic security clients use their roles,
  anonymous clients the anonymous group (when set); other users are left
  to the broker's own ACLs.
*/
ExtDecision
DynamicSecurity::aclCheck(const BrokerUser *user,
                          const std::string &username,
                          const std::string &clientId,
                          const std::string &topic,
                          uint8_t access)
{
  std::lock_guard<std::recursive_mutex> lock(m_mutex);
  std::vector<RoleRef> roles, groups;
  if (user && user->source == "dynamic-security") {
    auto it = m_clients.find(username);
    if (it == m_clients.end()) {
      return EXT_DENY; // Deleted while connected
    }
    roles  = it->second.roles;
    groups = it->second.groups;
  }
  else if (!user && username.empty() && !m_anonymousGroup.empty()) {
    groups.push_back(RoleRef{ m_anonymousGroup, -1 });
  }
  else {
    return EXT_DEFER; // A user of the configuration
  }
  const char *type = "publishClientReceive";
  if (access & ACL_WRITE) {
    type = "publishClientSend";
  }
  else if (access & ACL_SUBSCRIBE) {
    type = "subscribe";
  }
  else if (access & ACL_UNSUBSCRIBE) {
    type = "unsubscribe";
  }
  return decide(roles, groups, type, topic, username, clientId);
}

/*!
  May the client send dynamic security commands? A VSCP administrator (or
  the daemon itself) always may; a dynamic security client needs an ACL
  that lets it publish to the control topic.
*/
bool
DynamicSecurity::mayControl(const BrokerUser *user, const std::string &username, const std::string &clientId)
{
  if (user && user->source != "dynamic-security") {
    return user->loopbackOnly || (user->rights & RIGHT_SHUTDOWN) != 0; // A VSCP administrator
  }
  return aclCheck(user, username, clientId, DYNSEC_TOPIC, ACL_WRITE) == EXT_ALLOW;
}

///////////////////////////////////////////////////////////////////////////////
// Commands
//

/*!
  Run the commands of a $CONTROL/dynamic-security/v1 message and build the
  response document, one response per command in order (with its
  correlationData). The file is saved once if any command changed
  something.
  @param payload The message payload: {"commands": [...]}
  @return The response payload
*/
std::string
DynamicSecurity::handleCommands(const std::string &payload)
{
  json req;
  json resp = { { "responses", json::array() } };
  try {
    req = json::parse(payload);
  }
  catch (...) {
    resp["responses"].push_back({ { "command", "Unknown command" }, { "error", "Payload not valid JSON" } });
    return resp.dump();
  }
  if (!req.is_object() || !req.contains("commands") || !req["commands"].is_array()) {
    resp["responses"].push_back({ { "command", "Unknown command" }, { "error", "Invalid/missing commands" } });
    return resp.dump();
  }
  bool changed = false;
  {
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    for (auto const &cmd : req["commands"]) {
      // A value of the wrong type (json::value() and get() throw
      // json::type_error) is an error for that command only; uncaught it
      // would end the daemon
      json r;
      try {
        r = command(cmd, changed);
      }
      catch (const std::exception &e) {
        r = { { "command", str(cmd, "command") }, { "error", std::string("Invalid command: ") + e.what() } };
      }
      if (cmd.is_object() && cmd.contains("correlationData")) {
        r["correlationData"] = cmd["correlationData"];
      }
      resp["responses"].push_back(r);
    }
    if (changed) {
      std::string error;
      if (!save(error)) {
        spdlog::error("MQTT broker: {}", error);
      }
    }
  }
  return resp.dump();
}

/*!
  Run one command, Mosquitto's command set: default ACL access; create,
  delete, modify, enable, disable, get and list clients, set their
  password or client identifier and add or remove their roles; the same
  for groups (and their member clients and the anonymous group) and for
  roles (and their ACLs). A deleted client, and one whose password,
  client identifier or other login data changed, is disconnected; role
  and ACL changes need no reconnect, as every topic check reads them.
  @param cmd The command object
  @param changed Set true if the configuration changed
  @return The response for the command ("error" on failure)
*/
json
DynamicSecurity::command(const json &cmd, bool &changed)
{
  std::string name = str(cmd, "command");
  json r           = { { "command", name } };
  auto fail        = [&](const std::string &e) {
    r["error"] = e;
    return r;
  };
  if (!cmd.is_object() || name.empty()) {
    return fail("Missing command");
  }

  std::string username = str(cmd, "username");
  std::string group    = str(cmd, "groupname");
  std::string role     = str(cmd, "rolename");
  int priority         = cmd.contains("priority") && cmd["priority"].is_number_integer() ? cmd["priority"].get<int>() : -1;
  auto findClient      = [&](Client *&c) {
    auto it = m_clients.find(username);
    c       = it == m_clients.end() ? nullptr : &it->second;
    return c != nullptr;
  };
  std::string error;

  // Default ACL access
  if (name == "setDefaultACLAccess") {
    if (!cmd.contains("acls") || !cmd["acls"].is_array()) {
      return fail("Missing/invalid acls array");
    }
    for (auto const &a : cmd["acls"]) {
      std::string t = str(a, "acltype");
      if ((t != "publishClientSend" && t != "publishClientReceive" && t != "subscribe" && t != "unsubscribe") ||
          !a.contains("allow") || !a["allow"].is_boolean()) {
        return fail("Invalid acltype or allow");
      }
      m_default[t] = a["allow"].get<bool>();
    }
    changed = true;
    return r;
  }
  if (name == "getDefaultACLAccess") {
    json acls = json::array();
    for (auto const &d : m_default) {
      acls.push_back({ { "acltype", d.first }, { "allow", d.second } });
    }
    r["data"] = { { "acls", acls } };
    return r;
  }

  // Clients
  if (name == "createClient") {
    if (username.empty()) {
      return fail("Invalid/missing username");
    }
    if (m_clients.count(username)) {
      return fail("Client already exists");
    }
    Client c;
    c.username        = username;
    c.clientId        = str(cmd, "clientid");
    c.textName        = str(cmd, "textname");
    c.textDescription = str(cmd, "textdescription");
    if (cmd.contains("vscp-rights") && cmd["vscp-rights"].is_string()) {
      c.vscpRights = parseRights(cmd["vscp-rights"].get<std::string>());
    }
    if (!parseRoleRefs(cmd.value("roles", json()), c.roles, "rolename", error) ||
        !parseRoleRefs(cmd.value("groups", json()), c.groups, "groupname", error)) {
      return fail(error);
    }
    for (auto const &rr : c.roles) {
      if (!m_roles.count(rr.name)) {
        return fail("Role not found");
      }
    }
    for (auto const &g : c.groups) {
      if (!m_groups.count(g.name)) {
        return fail("Group not found");
      }
    }
    setPassword(c, str(cmd, "password"));
    m_clients[username] = c;
    changed             = true;
    return r;
  }
  if (name == "deleteClient") {
    if (!m_clients.erase(username)) {
      return fail("Client not found");
    }
    changed = true;
    kick(username);
    return r;
  }
  if (name == "setClientPassword" || name == "setClientId" || name == "enableClient" || name == "disableClient" ||
      name == "modifyClient" || name == "addClientRole" || name == "removeClientRole" || name == "getClient") {
    Client *c;
    if (!findClient(c)) {
      return fail("Client not found");
    }
    if (name == "getClient") {
      r["data"] = { { "client", clientJson(*c, false) } };
      return r;
    }
    if (name == "setClientPassword") {
      std::string pw = str(cmd, "password");
      if (pw.empty()) {
        return fail("Invalid/missing password");
      }
      setPassword(*c, pw);
    }
    else if (name == "setClientId") {
      c->clientId = str(cmd, "clientid");
    }
    else if (name == "enableClient") {
      c->disabled = false;
    }
    else if (name == "disableClient") {
      c->disabled = true;
    }
    else if (name == "addClientRole" || name == "removeClientRole") {
      if (!m_roles.count(role)) {
        return fail("Role not found");
      }
      auto &rl = c->roles;
      rl.erase(std::remove_if(rl.begin(), rl.end(), [&](const RoleRef &x) { return x.name == role; }), rl.end());
      if (name == "addClientRole") {
        rl.push_back(RoleRef{ role, priority });
      }
    }
    else { // modifyClient
      if (cmd.contains("clientid")) {
        c->clientId = str(cmd, "clientid");
      }
      if (cmd.contains("password")) {
        setPassword(*c, str(cmd, "password"));
      }
      if (cmd.contains("textname")) {
        c->textName = str(cmd, "textname");
      }
      if (cmd.contains("textdescription")) {
        c->textDescription = str(cmd, "textdescription");
      }
      if (cmd.contains("vscp-rights") && cmd["vscp-rights"].is_string()) {
        c->vscpRights = parseRights(cmd["vscp-rights"].get<std::string>());
      }
      if (cmd.contains("roles")) {
        std::vector<RoleRef> roles;
        if (!parseRoleRefs(cmd["roles"], roles, "rolename", error)) {
          return fail(error);
        }
        for (auto const &rr : roles) {
          if (!m_roles.count(rr.name)) {
            return fail("Role not found");
          }
        }
        c->roles = roles;
      }
      if (cmd.contains("groups")) {
        std::vector<RoleRef> groups;
        if (!parseRoleRefs(cmd["groups"], groups, "groupname", error)) {
          return fail(error);
        }
        for (auto const &g : groups) {
          if (!m_groups.count(g.name)) {
            return fail("Group not found");
          }
        }
        c->groups = groups;
      }
    }
    changed = true;
    if (name != "addClientRole" && name != "removeClientRole" && name != "enableClient") {
      kick(username);
    }
    return r;
  }
  if (name == "listClients") {
    bool verbose = cmd.value("verbose", false);
    int count    = cmd.value("count", -1);
    int offset   = std::max(0, cmd.value("offset", 0));
    json list    = json::array();
    int i        = 0;
    for (auto const &c : m_clients) {
      if (i++ < offset) {
        continue;
      }
      if (count >= 0 && (int) list.size() >= count) {
        break;
      }
      if (verbose) {
        list.push_back(clientJson(c.second, false));
      }
      else {
        list.push_back(c.first);
      }
    }
    r["data"] = { { "totalCount", m_clients.size() }, { "clients", list } };
    return r;
  }

  // Groups
  if (name == "createGroup") {
    if (group.empty()) {
      return fail("Invalid/missing groupname");
    }
    if (m_groups.count(group)) {
      return fail("Group already exists");
    }
    Group g;
    g.name            = group;
    g.textName        = str(cmd, "textname");
    g.textDescription = str(cmd, "textdescription");
    if (!parseRoleRefs(cmd.value("roles", json()), g.roles, "rolename", error)) {
      return fail(error);
    }
    for (auto const &rr : g.roles) {
      if (!m_roles.count(rr.name)) {
        return fail("Role not found");
      }
    }
    m_groups[group] = g;
    changed         = true;
    return r;
  }
  if (name == "deleteGroup" || name == "modifyGroup" || name == "getGroup" || name == "addGroupRole" ||
      name == "removeGroupRole" || name == "addGroupClient" || name == "removeGroupClient" ||
      name == "setAnonymousGroup") {
    auto git = m_groups.find(group);
    if (git == m_groups.end()) {
      return fail("Group not found");
    }
    Group &g = git->second;
    if (name == "getGroup") {
      r["data"] = { { "group", groupJson(g) } };
      return r;
    }
    if (name == "setAnonymousGroup") {
      m_anonymousGroup = group;
    }
    else if (name == "deleteGroup") {
      if (group == m_anonymousGroup) {
        return fail("Deleting the anonymous group is forbidden");
      }
      for (auto &c : m_clients) {
        auto &gl = c.second.groups;
        gl.erase(std::remove_if(gl.begin(), gl.end(), [&](const RoleRef &x) { return x.name == group; }), gl.end());
      }
      m_groups.erase(git);
    }
    else if (name == "modifyGroup") {
      if (cmd.contains("textname")) {
        g.textName = str(cmd, "textname");
      }
      if (cmd.contains("textdescription")) {
        g.textDescription = str(cmd, "textdescription");
      }
      if (cmd.contains("roles")) {
        std::vector<RoleRef> roles;
        if (!parseRoleRefs(cmd["roles"], roles, "rolename", error)) {
          return fail(error);
        }
        g.roles = roles;
      }
      if (cmd.contains("clients") && cmd["clients"].is_array()) {
        for (auto &c : m_clients) {
          auto &gl = c.second.groups;
          gl.erase(std::remove_if(gl.begin(), gl.end(), [&](const RoleRef &x) { return x.name == group; }), gl.end());
        }
        for (auto const &m : cmd["clients"]) {
          auto it = m_clients.find(str(m, "username"));
          if (it != m_clients.end()) {
            int p = m.contains("priority") && m["priority"].is_number_integer() ? m["priority"].get<int>() : -1;
            it->second.groups.push_back(RoleRef{ group, p });
          }
        }
      }
    }
    else if (name == "addGroupRole" || name == "removeGroupRole") {
      if (!m_roles.count(role)) {
        return fail("Role not found");
      }
      auto &rl = g.roles;
      rl.erase(std::remove_if(rl.begin(), rl.end(), [&](const RoleRef &x) { return x.name == role; }), rl.end());
      if (name == "addGroupRole") {
        rl.push_back(RoleRef{ role, priority });
      }
    }
    else { // addGroupClient, removeGroupClient
      Client *c;
      if (!findClient(c)) {
        return fail("Client not found");
      }
      auto &gl = c->groups;
      gl.erase(std::remove_if(gl.begin(), gl.end(), [&](const RoleRef &x) { return x.name == group; }), gl.end());
      if (name == "addGroupClient") {
        gl.push_back(RoleRef{ group, priority });
      }
    }
    changed = true;
    return r;
  }
  if (name == "getAnonymousGroup") {
    r["data"] = { { "group", { { "groupname", m_anonymousGroup } } } };
    return r;
  }
  if (name == "listGroups") {
    bool verbose = cmd.value("verbose", false);
    int count    = cmd.value("count", -1);
    int offset   = std::max(0, cmd.value("offset", 0));
    json list    = json::array();
    int i        = 0;
    for (auto const &g : m_groups) {
      if (i++ < offset) {
        continue;
      }
      if (count >= 0 && (int) list.size() >= count) {
        break;
      }
      if (verbose) {
        list.push_back(groupJson(g.second));
      }
      else {
        list.push_back(g.first);
      }
    }
    r["data"] = { { "totalCount", m_groups.size() }, { "groups", list } };
    return r;
  }

  // Roles
  if (name == "createRole") {
    if (role.empty()) {
      return fail("Invalid/missing rolename");
    }
    if (m_roles.count(role)) {
      return fail("Role already exists");
    }
    Role nr;
    nr.name            = role;
    nr.textName        = str(cmd, "textname");
    nr.textDescription = str(cmd, "textdescription");
    for (auto const &ja : cmd.value("acls", json::array())) {
      Acl a;
      if (!parseAcl(ja, a, error)) {
        return fail(error);
      }
      nr.acls.push_back(a);
    }
    m_roles[role] = nr;
    changed       = true;
    return r;
  }
  if (name == "deleteRole" || name == "modifyRole" || name == "getRole" || name == "addRoleACL" ||
      name == "removeRoleACL") {
    auto rit = m_roles.find(role);
    if (rit == m_roles.end()) {
      return fail("Role not found");
    }
    Role &ro = rit->second;
    if (name == "getRole") {
      r["data"] = { { "role", roleJson(ro) } };
      return r;
    }
    if (name == "deleteRole") {
      auto drop = [&](std::vector<RoleRef> &rl) {
        rl.erase(std::remove_if(rl.begin(), rl.end(), [&](const RoleRef &x) { return x.name == role; }), rl.end());
      };
      for (auto &c : m_clients) {
        drop(c.second.roles);
      }
      for (auto &g : m_groups) {
        drop(g.second.roles);
      }
      m_roles.erase(rit);
    }
    else if (name == "modifyRole") {
      if (cmd.contains("textname")) {
        ro.textName = str(cmd, "textname");
      }
      if (cmd.contains("textdescription")) {
        ro.textDescription = str(cmd, "textdescription");
      }
      if (cmd.contains("acls")) {
        std::vector<Acl> acls;
        for (auto const &ja : cmd["acls"]) {
          Acl a;
          if (!parseAcl(ja, a, error)) {
            return fail(error);
          }
          acls.push_back(a);
        }
        ro.acls = acls;
      }
    }
    else if (name == "addRoleACL") {
      Acl a;
      if (!parseAcl(cmd, a, error)) {
        return fail(error);
      }
      for (auto const &x : ro.acls) {
        if (x.type == a.type && x.topic == a.topic) {
          return fail("ACL with this topic already exists");
        }
      }
      ro.acls.push_back(a);
    }
    else { // removeRoleACL
      std::string t = str(cmd, "acltype"), topic = str(cmd, "topic");
      auto before   = ro.acls.size();
      ro.acls.erase(std::remove_if(ro.acls.begin(),
                                   ro.acls.end(),
                                   [&](const Acl &x) { return x.type == t && x.topic == topic; }),
                    ro.acls.end());
      if (ro.acls.size() == before) {
        return fail("ACL not found");
      }
    }
    changed = true;
    return r;
  }
  if (name == "listRoles") {
    bool verbose = cmd.value("verbose", false);
    int count    = cmd.value("count", -1);
    int offset   = std::max(0, cmd.value("offset", 0));
    json list    = json::array();
    int i        = 0;
    for (auto const &ro : m_roles) {
      if (i++ < offset) {
        continue;
      }
      if (count >= 0 && (int) list.size() >= count) {
        break;
      }
      if (verbose) {
        list.push_back(roleJson(ro.second));
      }
      else {
        list.push_back(ro.first);
      }
    }
    r["data"] = { { "totalCount", m_roles.size() }, { "roles", list } };
    return r;
  }

  return fail("Unknown command");
}

} // namespace vscpbroker

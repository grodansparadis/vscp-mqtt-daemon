// mqtt_auth.cpp
//
// Users, passwords, remote addresses, ACLs and VSCP event rights for the
// internal broker.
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

// AuthManager: who may connect to the built-in broker and what they may do.
// Users come from the daemon's "remoteuser" configuration (the same users as
// vscp-tcpip-daemon, with argon2 password hashes), Mosquitto password files
// ($6$ and $7$ hashes) and the internal user of the daemon's own clients.
// Topic access comes from JSON ACL rules or Mosquitto ACL files, VSCP
// rights limit which events a user may publish and receive, and extensions
// (dynamic security, rewrite rules, plugins) are asked first at every step.
//
#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include "mqtt_auth.h"
#include "mqtt_packet.h"
#include "mqtt_topic.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "mqtt_crypto.h"
#include <sodium.h>

#include <vscp-class.h>
#include <vscphelper.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>

namespace vscpbroker {

namespace {

/// Copy without leading and trailing white space
std::string
trim(const std::string &s)
{
  size_t b = s.find_first_not_of(" \t\r\n");
  if (b == std::string::npos) {
    return "";
  }
  size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}

/// Split on sep; the parts are trimmed and empty parts dropped
std::vector<std::string>
splitOn(const std::string &s, char sep)
{
  std::vector<std::string> out;
  std::string cur;
  std::istringstream is(s);
  while (std::getline(is, cur, sep)) {
    cur = trim(cur);
    if (!cur.empty()) {
      out.push_back(cur);
    }
  }
  return out;
}

/// Case insensitive comparison (ASCII)
bool
iequals(const std::string &a, const char *b)
{
  size_t n = strlen(b);
  if (a.size() != n) {
    return false;
  }
  for (size_t i = 0; i < n; i++) {
    if (tolower((unsigned char) a[i]) != tolower((unsigned char) b[i])) {
      return false;
    }
  }
  return true;
}

/// SHA-256 digest (binary)
std::string
sha256(const std::string &data)
{
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), md, &len, EVP_sha256(), nullptr);
  return std::string((const char *) md, len);
}

/// Decode standard base64; padding and line breaks are ignored
bool
base64Decode(const std::string &in, std::string &out)
{
  static const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  out.clear();
  uint32_t val = 0;
  int bits     = 0;
  for (char c : in) {
    if (c == '=' || c == '\n' || c == '\r') {
      continue;
    }
    size_t pos = chars.find(c);
    if (pos == std::string::npos) {
      return false;
    }
    val = (val << 6) | (uint32_t) pos;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back((char) ((val >> bits) & 0xFF));
    }
  }
  return true;
}

/// Compare secrets in a time that does not depend on where they differ
bool
constantTimeEqual(const std::string &a, const std::string &b)
{
  if (a.size() != b.size()) {
    return false;
  }
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

/*!
  Parse "a.b.c.d[/n]" or an IPv6 address with an optional prefix. Without
  a prefix the whole address must match. An IPv4-mapped IPv6 address is
  turned into IPv4, so both forms match the same rules.
  @param str The address
  @param family Receives AF_INET or AF_INET6
  @param addr Receives the address (4 or 16 bytes, rest zero)
  @param prefix Receives the prefix length in bits
  @return false if the address or prefix is invalid
*/
bool
parseNet(const std::string &str, int &family, unsigned char addr[16], int &prefix)
{
  std::string a = str;
  prefix        = -1;
  size_t slash  = str.find('/');
  if (slash != std::string::npos) {
    a = str.substr(0, slash);
    std::string p = str.substr(slash + 1);
    if (p.empty() || p.find_first_not_of("0123456789") != std::string::npos) {
      return false;
    }
    prefix = atoi(p.c_str());
  }
  memset(addr, 0, 16);
  if (inet_pton(AF_INET, a.c_str(), addr) == 1) {
    family = AF_INET;
    if (prefix < 0) {
      prefix = 32;
    }
    return prefix <= 32;
  }
  if (inet_pton(AF_INET6, a.c_str(), addr) == 1) {
    family = AF_INET6;
    // An IPv4 mapped address is compared as IPv4
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (memcmp(addr, mapped, 12) == 0) {
      memmove(addr, addr + 12, 4);
      memset(addr + 4, 0, 12);
      family = AF_INET;
      if (prefix < 0) {
        prefix = 32;
      }
      else {
        prefix = prefix >= 96 ? prefix - 96 : 0;
      }
      return prefix <= 32;
    }
    if (prefix < 0) {
      prefix = 128;
    }
    return prefix <= 128;
  }
  return false;
}

/// True if the first prefix bits of addr and net are equal
bool
inNet(const unsigned char *addr, const unsigned char *net, int prefix)
{
  int full = prefix / 8;
  if (memcmp(addr, net, (size_t) full) != 0) {
    return false;
  }
  int rest = prefix % 8;
  if (rest) {
    unsigned char mask = (unsigned char) (0xFF << (8 - rest));
    return (addr[full] & mask) == (net[full] & mask);
  }
  return true;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// parseRights
//

/*!
  Rights as in the VSCP daemons: names separated by '/' (admin, user,
  driver, send-events, ...), or numbers (decimal or 0x hex) that are or'ed
  in. Unknown names count as 0.
*/
uint32_t
parseRights(const std::string &rights)
{
  uint32_t r = 0;
  for (auto const &tok : splitOn(rights, '/')) {
    if (iequals(tok, "admin")) {
      r |= RIGHTS_ADMIN;
    }
    else if (iequals(tok, "user")) {
      r |= RIGHTS_USER;
    }
    else if (iequals(tok, "driver")) {
      r |= RIGHTS_DRIVER;
    }
    else if (iequals(tok, "send-events")) {
      r |= RIGHT_SEND_EVENT;
    }
    else if (iequals(tok, "receive-events")) {
      r |= RIGHT_RCV_EVENT;
    }
    else if (iequals(tok, "l1ctrl-events")) {
      r |= RIGHT_SEND_L1CTRL;
    }
    else if (iequals(tok, "l2ctrl-events")) {
      r |= RIGHT_SEND_L2CTRL;
    }
    else if (iequals(tok, "hlo-events")) {
      r |= RIGHT_SEND_HLO;
    }
    else if (iequals(tok, "shutdown")) {
      r |= RIGHT_SHUTDOWN;
    }
    else if (iequals(tok, "restart")) {
      r |= RIGHT_RESTART;
    }
    else if (iequals(tok, "interface")) {
      r |= RIGHT_INTERFACE;
    }
    else if (iequals(tok, "test")) {
      r |= RIGHT_TEST;
    }
    else {
      r |= vscp_readStringValue(tok);
    }
  }
  return r;
}

///////////////////////////////////////////////////////////////////////////////
// isRemoteAllowed
//

/*!
  Is a user allowed to connect from an address? As vscp-tcpip-daemon: the
  list holds "+net" (allow) and "-net" (deny) entries and the last entry
  that matches decides; with no match, or an empty list, the connection is
  allowed. A malformed entry denies everything, so a typing error never
  opens access. A Unix socket connection (no address) is always allowed.
*/
bool
isRemoteAllowed(const std::vector<std::string> &remotes, const std::string &address)
{
  if (remotes.empty()) {
    return true;
  }
  int family;
  unsigned char addr[16];
  int prefix;
  if (address.empty()) {
    return true; // A local (Unix socket) connection
  }
  if (!parseNet(address, family, addr, prefix)) {
    return false;
  }
  char allowed = '+';
  for (auto const &entry : remotes) {
    if (entry.size() < 2 || (entry[0] != '+' && entry[0] != '-')) {
      return false;
    }
    int nfamily;
    unsigned char net[16];
    int nprefix;
    if (!parseNet(entry.substr(1), nfamily, net, nprefix)) {
      return false;
    }
    if (nfamily == family && inNet(addr, net, nprefix)) {
      allowed = entry[0];
    }
  }
  return allowed == '+';
}

///////////////////////////////////////////////////////////////////////////////
// verifyPasswordHash
//

/*!
  Check a password against a stored hash: argon2 (libsodium, as the VSCP
  daemons store it), Mosquitto's $6$ (salted SHA-512) or $7$
  (PBKDF2-SHA512). Any other format never matches.
*/
bool
verifyPasswordHash(const std::string &hash, const std::string &password)
{
  if (hash.compare(0, 8, "$argon2i") == 0) {
    static bool sodiumReady = (sodium_init() >= 0);
    if (!sodiumReady) {
      return false;
    }
    return crypto_pwhash_str_verify(hash.c_str(), password.c_str(), password.size()) == 0;
  }

  // Mosquitto: $6$salt$hash (SHA-512) or $7$iterations$salt$hash (PBKDF2-SHA512)
  std::vector<std::string> parts;
  {
    std::string cur;
    for (size_t i = 1; i < hash.size(); i++) {
      if (hash[i] == '$') {
        parts.push_back(cur);
        cur.clear();
      }
      else {
        cur.push_back(hash[i]);
      }
    }
    parts.push_back(cur);
  }
  if (hash.empty() || hash[0] != '$') {
    return false;
  }
  std::string salt, expected;
  if (parts.size() == 3 && parts[0] == "6") {
    if (!base64Decode(parts[1], salt) || !base64Decode(parts[2], expected)) {
      return false;
    }
    std::string calc = password + salt;
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (!EVP_Digest(calc.data(), calc.size(), md, &len, EVP_sha512(), nullptr)) {
      return false;
    }
    return constantTimeEqual(std::string((const char *) md, len), expected);
  }
  if (parts.size() == 4 && parts[0] == "7") {
    int iterations = atoi(parts[1].c_str());
    if (iterations <= 0 || !base64Decode(parts[2], salt) || !base64Decode(parts[3], expected) ||
        expected.empty()) {
      return false;
    }
    std::string out(expected.size(), '\0');
    if (!PKCS5_PBKDF2_HMAC(password.data(),
                           (int) password.size(),
                           (const unsigned char *) salt.data(),
                           (int) salt.size(),
                           iterations,
                           EVP_sha512(),
                           (int) out.size(),
                           (unsigned char *) &out[0])) {
      return false;
    }
    return constantTimeEqual(out, expected);
  }
  return false;
}

///////////////////////////////////////////////////////////////////////////////
// BrokerUser
//

/// A user that a plugin or dynamic security authenticated
BrokerUserPtr
makeExtensionUser(const std::string &name, uint32_t rights, const std::string &source)
{
  auto u    = std::make_shared<BrokerUser>();
  u->name   = name;
  u->rights = rights;
  u->source = source;
  vscp_clearVSCPFilter(&u->filter);
  return u;
}

/*!
  Is the user allowed to send an event of this class and type? Checks the
  user's allowed_events list; an empty list allows all events.
*/
bool
BrokerUser::isAllowedToSendEvent(uint16_t vscpClass, uint16_t vscpType) const
{
  // As vscp-tcpip-daemon: "CCCC:TTTT", "CCCC:*" or "*:*", class and type in hex
  if (allowedEvents.empty()) {
    return true;
  }
  auto part = [](const std::string &str, long &value) -> bool {
    std::string t = str;
    t.erase(0, t.find_first_not_of(" \t"));
    t.erase(t.find_last_not_of(" \t") + 1);
    if (t == "*") {
      value = -1;
      return true;
    }
    if (t.empty()) {
      return false;
    }
    char *end = nullptr;
    value     = strtol(t.c_str(), &end, 16);
    return end && *end == '\0' && value >= 0 && value <= 0xFFFF;
  };
  for (auto const &e : allowedEvents) {
    size_t colon = e.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    long c, t;
    if (!part(e.substr(0, colon), c) || !part(e.substr(colon + 1), t)) {
      continue;
    }
    if ((c == -1 || c == vscpClass) && (t == -1 || t == vscpType)) {
      return true;
    }
  }
  return false;
}

/// Parse an ACL access word: read, write, readwrite, subscribe or deny
bool
parseAclAccess(const std::string &str, uint8_t &access)
{
  if (iequals(str, "read")) {
    access = ACL_READ;
  }
  else if (iequals(str, "write")) {
    access = ACL_WRITE;
  }
  else if (iequals(str, "readwrite")) {
    access = ACL_READ | ACL_WRITE;
  }
  else if (iequals(str, "subscribe")) {
    access = ACL_SUBSCRIBE;
  }
  else if (iequals(str, "deny")) {
    access = ACL_DENY;
  }
  else {
    return false;
  }
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// AuthManager
//

AuthManager::AuthManager() : m_ext(std::make_shared<const std::vector<AuthExtensionPtr>>()) {}

/// Remove all users and ACL rules
void
AuthManager::clear(void)
{
  std::lock_guard<std::mutex> lock(m_mutex);
  m_users.clear();
  m_acl.clear();
  m_verified.clear();
}

/// The user with this name, or null
BrokerUserPtr
AuthManager::findUser(const std::string &name) const
{
  std::lock_guard<std::mutex> lock(m_mutex);
  auto it = m_users.find(name);
  return (it == m_users.end()) ? nullptr : it->second;
}

/// The number of users (the internal user included)
size_t
AuthManager::userCount(void) const
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_users.size();
}

/*!
  Load the daemon's "remoteuser" array: name, argon2 password hash,
  rights, allowed remote addresses, allowed events and an event filter.
  Users without a name or password are skipped, as in vscp-tcpip-daemon.
*/
bool
AuthManager::loadRemoteUsers(const nlohmann::json &arr, std::string &error)
{
  if (!arr.is_array()) {
    error = "'remoteuser' must be an array";
    return false;
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  for (auto const &u : arr) {
    if (!u.is_object()) {
      continue;
    }
    auto str = [&u](const char *key) -> std::string {
      return (u.contains(key) && u[key].is_string()) ? u[key].get<std::string>() : std::string();
    };
    auto user          = std::make_shared<BrokerUser>();
    user->name         = str("username");
    user->source       = "config";
    user->passwordHash = str("password");
    if (user->name.empty() || user->passwordHash.empty()) {
      continue; // As the TCP/IP daemon: users without a name or password are skipped
    }
    user->fullname = str("fullname");
    user->note     = str("note");
    user->rights   = parseRights(str("privilege"));
    user->remotes  = splitOn(str("allowed_remotes"), ',');
    for (auto const &ev : splitOn(str("allowed_events"), ',')) {
      user->allowedEvents.push_back(ev);
    }
    vscp_clearVSCPFilter(&user->filter);
    std::string filter = str("filter");
    std::string mask   = str("mask");
    if (!filter.empty() && !mask.empty()) {
      user->hasFilter =
        vscp_readFilterFromString(&user->filter, filter) && vscp_readMaskFromString(&user->filter, mask);
    }
    if (u.contains("flags") && u["flags"].is_number_unsigned()) {
      user->flags = u["flags"].get<uint32_t>();
    }
    m_users[user->name] = user;
  }
  m_verified.clear();
  return true;
}

/*!
  Load a Mosquitto password file ("user:hash" lines). Such users get the
  "user" rights. A user already loaded from the configuration is kept.
*/
bool
AuthManager::loadPasswordFile(const std::string &path, std::string &error)
{
  std::ifstream in(path);
  if (!in) {
    error = "Can not open password file " + path;
    return false;
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  std::string line;
  while (std::getline(in, line)) {
    line = trim(line);
    if (line.empty() || line[0] == '#') {
      continue;
    }
    size_t colon = line.find(':');
    if (colon == std::string::npos || colon == 0) {
      continue;
    }
    auto user          = std::make_shared<BrokerUser>();
    user->name         = line.substr(0, colon);
    user->source       = "password-file";
    user->passwordHash = line.substr(colon + 1);
    user->rights       = RIGHTS_USER;
    vscp_clearVSCPFilter(&user->filter);
    if (!m_users.count(user->name)) {
      m_users[user->name] = user;
    }
  }
  m_verified.clear();
  return true;
}

/*!
  Load ACL rules from the configuration: objects with "topic" (and "user":
  a name, "*" or "$anonymous") or "pattern" (%c and %u replaced), and
  "access". The rules are added to the rules already loaded.
*/
bool
AuthManager::loadAclJson(const nlohmann::json &arr, std::string &error)
{
  if (!arr.is_array()) {
    error = "'acl' must be an array";
    return false;
  }
  std::vector<AclRule> rules;
  for (auto const &r : arr) {
    if (!r.is_object()) {
      continue;
    }
    AclRule rule;
    std::string access = r.value("access", "readwrite");
    if (!parseAclAccess(access, rule.access)) {
      error = "Unknown ACL access '" + access + "'";
      return false;
    }
    if (r.contains("pattern") && r["pattern"].is_string()) {
      rule.who   = AclRule::PATTERN;
      rule.topic = r["pattern"].get<std::string>();
    }
    else if (r.contains("topic") && r["topic"].is_string()) {
      rule.topic       = r["topic"].get<std::string>();
      std::string user = r.value("user", "*");
      if (user == "*") {
        rule.who = AclRule::ALL;
      }
      else if (user == "$anonymous") {
        rule.who = AclRule::ANONYMOUS;
      }
      else {
        rule.who  = AclRule::USER;
        rule.user = user;
      }
    }
    else {
      error = "ACL entry without 'topic' or 'pattern'";
      return false;
    }
    if (rule.topic.empty()) {
      error = "ACL entry with an empty topic";
      return false;
    }
    rules.push_back(rule);
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  m_acl.insert(m_acl.end(), rules.begin(), rules.end());
  return true;
}

/*!
  Load a Mosquitto ACL file: "user <name>" starts the rules of a user
  (rules before any "user" line are for anonymous clients), "topic
  [read|write|readwrite|deny] <topic>" and "pattern [...] <topic>". The
  whole file is refused on an unknown keyword or a missing topic.
*/
bool
AuthManager::loadAclFile(const std::string &path, std::string &error)
{
  std::ifstream in(path);
  if (!in) {
    error = "Can not open ACL file " + path;
    return false;
  }
  std::vector<AclRule> rules;
  std::string currentUser; // Empty: rules for anonymous clients
  std::string line;
  int lineNo = 0;
  while (std::getline(in, line)) {
    lineNo++;
    line = trim(line);
    if (line.empty() || line[0] == '#') {
      continue;
    }
    std::istringstream is(line);
    std::string word;
    is >> word;
    std::string rest;
    std::getline(is, rest);
    rest = trim(rest);
    if (word == "user") {
      currentUser = rest;
      continue;
    }
    if (word != "topic" && word != "pattern") {
      error = "ACL file line " + std::to_string(lineNo) + ": unknown keyword '" + word + "'";
      return false;
    }
    AclRule rule;
    rule.access = ACL_READ | ACL_WRITE;
    // "topic [read|write|readwrite|deny] <topic>"
    std::istringstream rs(rest);
    std::string first;
    rs >> first;
    uint8_t access;
    if (parseAclAccess(first, access) && (access != ACL_SUBSCRIBE)) {
      rule.access = access;
      std::getline(rs, rule.topic);
      rule.topic = trim(rule.topic);
    }
    else {
      rule.topic = rest;
    }
    if (rule.topic.empty()) {
      error = "ACL file line " + std::to_string(lineNo) + ": no topic";
      return false;
    }
    if (word == "pattern") {
      rule.who = AclRule::PATTERN;
    }
    else if (currentUser.empty()) {
      rule.who = AclRule::ANONYMOUS;
    }
    else {
      rule.who  = AclRule::USER;
      rule.user = currentUser;
    }
    rules.push_back(rule);
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  m_acl.insert(m_acl.end(), rules.begin(), rules.end());
  return true;
}

/*!
  Add the daemon's own user: a random secret, the given rights, loopback
  connections only, and no ACL or event limits.
*/
void
AuthManager::addInternalUser(const std::string &name, const std::string &secret, uint32_t rights)
{
  auto user          = std::make_shared<BrokerUser>();
  user->name         = name;
  user->plainSecret  = secret;
  user->rights       = rights;
  user->loopbackOnly = true;
  user->source       = "internal";
  vscp_clearVSCPFilter(&user->filter);
  std::lock_guard<std::mutex> lock(m_mutex);
  m_users[name] = user;
}

/*!
  Authenticate a connecting client. Extensions are asked first (not for
  the internal user); the first that allows or denies decides. Then
  anonymous clients are checked against allow-anonymous, and a known user's
  allowed addresses and password (or the user name from the client's
  certificate). Every refusal of a named user has the same reason code, so
  a client can not learn which users exist.
  @param username The CONNECT user name
  @param password The CONNECT password
  @param remoteAddress The client's address (empty for a Unix socket)
  @param certUser The user name from the client certificate or PSK identity
                  (no password is checked then)
  @param clientId The client identifier
  @return The result: ok and user, or the reason code and a text for the log
*/
AuthResult
AuthManager::authenticate(const std::optional<std::string> &username,
                          const std::optional<std::string> &password,
                          const std::string &remoteAddress,
                          const std::string &certUser,
                          const std::string &clientId)
{
  AuthResult res;
  std::string name = certUser.empty() ? username.value_or("") : certUser;

  BrokerUserPtr user;
  ExtensionList ext = extensions();
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_users.find(name);
    if (it != m_users.end()) {
      user = it->second;
    }
  }

  // Extensions first (not for the daemon's own user)
  if (!(user && user->loopbackOnly)) {
    for (auto const &e : *ext) {
      BrokerUserPtr extUser;
      ExtDecision d = e->authenticate(clientId, name, certUser.empty() ? password : std::nullopt, remoteAddress, extUser);
      if (d == EXT_DENY) {
        res.reason = name.empty() ? RC_NOT_AUTHORIZED : RC_BAD_USERNAME_OR_PASSWORD;
        res.text   = e->name() + " refused " + (name.empty() ? std::string("an anonymous client") : name);
        return res;
      }
      if (d == EXT_ALLOW) {
        if (!extUser && !name.empty()) {
          extUser = makeExtensionUser(name, RIGHTS_USER, "plugin");
        }
        res.ok   = true;
        res.user = extUser;
        return res;
      }
    }
  }

  if (name.empty()) {
    if (!m_allowAnonymous) {
      res.reason = RC_NOT_AUTHORIZED;
      res.text   = "Anonymous clients are not allowed";
      return res;
    }
    res.ok = true;
    return res;
  }

  if (!user) {
    res.reason = RC_BAD_USERNAME_OR_PASSWORD;
    res.text   = "Unknown user " + name;
    return res;
  }

  // Where the user may connect from is checked before the password, so a
  // password can not be guessed from an address the user is not allowed to
  // use. The refusal has the same reason code as a wrong password (the text
  // with the details is only logged), so a client can not tell that the
  // user exists and is limited to some addresses.
  AuthResult where = authorizeUser(user, remoteAddress);
  if (!where.ok) {
    where.reason = RC_BAD_USERNAME_OR_PASSWORD;
    return where;
  }

  if (certUser.empty()) {
    std::string pw = password.value_or("");
    bool ok        = false;
    if (!user->plainSecret.empty()) {
      ok = constantTimeEqual(user->plainSecret, pw);
    }
    else {
      // argon2 costs about 0.1 s: remember a successful check
      std::string digest = sha256(user->passwordHash + '\n' + pw);
      {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_verified.find(name);
        ok      = (it != m_verified.end()) && constantTimeEqual(it->second, digest);
      }
      if (!ok && verifyPasswordHash(user->passwordHash, pw)) {
        ok = true;
        std::lock_guard<std::mutex> lock(m_mutex);
        m_verified[name] = digest;
      }
    }
    if (!ok) {
      res.reason = RC_BAD_USERNAME_OR_PASSWORD;
      res.text   = "Wrong password for user " + name;
      return res;
    }
  }

  res.ok   = true;
  res.user = user;
  return res;
}

/*!
  May this user connect from this address? The internal user only from
  loopback, others as their allowed_remotes list says.
*/
AuthResult
AuthManager::authorizeUser(const BrokerUserPtr &user, const std::string &remoteAddress) const
{
  AuthResult res;
  if (!user) {
    res.reason = RC_NOT_AUTHORIZED;
    res.text   = "No user";
    return res;
  }
  if (user->loopbackOnly) {
    bool loopback = remoteAddress.empty() || remoteAddress == "::1" ||
                    remoteAddress.compare(0, 4, "127.") == 0 || remoteAddress.compare(0, 11, "::ffff:127.") == 0;
    if (!loopback) {
      res.reason = RC_NOT_AUTHORIZED;
      res.text   = "Internal user from a remote address";
      return res;
    }
  }
  else if (!isRemoteAllowed(user->remotes, remoteAddress)) {
    res.reason = RC_NOT_AUTHORIZED;
    res.text   = "User " + user->name + " is not allowed to connect from " + remoteAddress;
    return res;
  }
  res.ok   = true;
  res.user = user;
  return res;
}

/*!
  The SCRAM-SHA-512 credentials of a user: from an extension (dynamic
  security), else from a built-in user with a $7$ (PBKDF2-SHA512) hash.
  @return false if the user is unknown or has no such hash
*/
bool
AuthManager::scramCredentials(const std::string &username,
                              std::string &salt,
                              int &iterations,
                              std::string &saltedPassword,
                              BrokerUserPtr &user) const
{
  ExtensionList ext = extensions();
  BrokerUserPtr builtIn;
  {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_users.find(username);
    if (it != m_users.end()) {
      builtIn = it->second;
    }
  }
  for (auto const &e : *ext) {
    if (e->scramCredentials(username, salt, iterations, saltedPassword, user)) {
      return true;
    }
  }
  if (!builtIn || builtIn->loopbackOnly) {
    return false;
  }
  crypto::Pbkdf2Hash h;
  if (!crypto::parsePbkdf2Hash(builtIn->passwordHash, h)) {
    return false; // argon2 or $6$: no SCRAM
  }
  salt           = h.salt;
  iterations     = h.iterations;
  saltedPassword = h.hash;
  user           = builtIn;
  return true;
}

/*!
  Set the extensions. The list is swapped atomically, so the broker thread
  can use the old one while a reload installs a new one.
*/
void
AuthManager::setExtensions(const std::vector<AuthExtensionPtr> &ext)
{
  unsigned hooks = 0;
  for (auto const &e : ext) {
    hooks |= e->hooks();
  }
  std::atomic_store(&m_ext, std::make_shared<const std::vector<AuthExtensionPtr>>(ext));
  m_hooks.store(hooks);
}

/// The current extensions (a snapshot that stays valid while held)
ExtensionList
AuthManager::extensions(void) const
{
  return std::atomic_load(&m_ext);
}

// Hook calls: each extension with the hook is called in order; the first
// that denies decides. hasHook() skips the work when no extension has it.

/// A client is connecting (after authentication, before CONNACK)
ExtDecision
AuthManager::connecting(ExtClient &client) const
{
  if (!hasHook(HOOK_CONNECTING)) {
    return EXT_DEFER;
  }
  for (auto const &e : *extensions()) {
    if ((e->hooks() & HOOK_CONNECTING) && e->connecting(client) == EXT_DENY) {
      return EXT_DENY;
    }
  }
  return EXT_DEFER;
}

/// A client has connected
void
AuthManager::connected(const ExtClient &client) const
{
  if (!hasHook(HOOK_CONNECTED)) {
    return;
  }
  for (auto const &e : *extensions()) {
    if (e->hooks() & HOOK_CONNECTED) {
      e->connected(client);
    }
  }
}

/// A client has disconnected
void
AuthManager::disconnected(const ExtClient &client, int reason) const
{
  if (!hasHook(HOOK_DISCONNECT)) {
    return;
  }
  for (auto const &e : *extensions()) {
    if (e->hooks() & HOOK_DISCONNECT) {
      e->disconnected(client, reason);
    }
  }
}

/// May the client subscribe to this filter?
bool
AuthManager::subscribeAllowed(const ExtClient &client, const std::string &filter, uint8_t qos) const
{
  if (!hasHook(HOOK_SUBSCRIBE)) {
    return true;
  }
  for (auto const &e : *extensions()) {
    if ((e->hooks() & HOOK_SUBSCRIBE) && e->subscribe(client, filter, qos) == EXT_DENY) {
      return false;
    }
  }
  return true;
}

/// May the client unsubscribe from this filter?
bool
AuthManager::unsubscribeAllowed(const ExtClient &client, const std::string &filter) const
{
  if (!hasHook(HOOK_UNSUBSCRIBE)) {
    return true;
  }
  for (auto const &e : *extensions()) {
    if ((e->hooks() & HOOK_UNSUBSCRIBE) && e->unsubscribe(client, filter) == EXT_DENY) {
      return false;
    }
  }
  return true;
}

/// A message from a client; false if an extension refuses it (it may also change it)
bool
AuthManager::messageIn(const ExtClient &client, ExtMessage &msg) const
{
  if (!hasHook(HOOK_MESSAGE_IN)) {
    return true;
  }
  for (auto const &e : *extensions()) {
    if ((e->hooks() & HOOK_MESSAGE_IN) && e->messageIn(client, msg) == EXT_DENY) {
      return false;
    }
  }
  return true;
}

/// A message to a client; false if an extension refuses it (it may also change it)
bool
AuthManager::messageOut(const ExtClient &receiver, ExtMessage &msg) const
{
  if (!hasHook(HOOK_MESSAGE_OUT)) {
    return true;
  }
  for (auto const &e : *extensions()) {
    if ((e->hooks() & HOOK_MESSAGE_OUT) && e->messageOut(receiver, msg) == EXT_DENY) {
      return false;
    }
  }
  return true;
}

/// MQTT 5 enhanced authentication handled by an extension
ExtAuthResult
AuthManager::extendedAuth(bool start,
                          const ExtClient &client,
                          const std::string &method,
                          const std::string &dataIn,
                          std::string &dataOut,
                          BrokerUserPtr &user) const
{
  if (!hasHook(HOOK_EXT_AUTH)) {
    return EXT_AUTH_NOT_SUPPORTED;
  }
  for (auto const &e : *extensions()) {
    if (!(e->hooks() & HOOK_EXT_AUTH)) {
      continue;
    }
    ExtAuthResult r = e->extendedAuth(start, client, method, dataIn, dataOut, user);
    if (r != EXT_AUTH_NOT_SUPPORTED) {
      if (r == EXT_AUTH_SUCCESS && !user && !client.username.empty()) {
        user = makeExtensionUser(client.username, RIGHTS_USER, "plugin");
      }
      return r;
    }
  }
  return EXT_AUTH_NOT_SUPPORTED;
}

/*!
  Load a TLS-PSK file ("identity:hexkey" lines, as Mosquitto). The whole
  file is refused if a line is malformed.
*/
bool
AuthManager::loadPskFile(const std::string &path, std::string &error)
{
  std::ifstream in(path);
  if (!in) {
    error = "Can not open PSK file " + path;
    return false;
  }
  std::map<std::string, std::string> keys;
  std::string line;
  int lineNo = 0;
  while (std::getline(in, line)) {
    lineNo++;
    line = trim(line);
    if (line.empty() || line[0] == '#') {
      continue;
    }
    size_t colon = line.find(':');
    std::string hex = colon == std::string::npos ? "" : trim(line.substr(colon + 1));
    if (colon == 0 || hex.empty() || hex.size() % 2 || hex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
      error = "PSK file " + path + " line " + std::to_string(lineNo) + ": expected identity:hexkey";
      return false;
    }
    std::string key;
    for (size_t i = 0; i < hex.size(); i += 2) {
      key.push_back((char) strtol(hex.substr(i, 2).c_str(), nullptr, 16));
    }
    keys[trim(line.substr(0, colon))] = key;
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  for (auto &k : keys) {
    m_psk[k.first] = k.second;
  }
  return true;
}

/// The key of a PSK identity: from an extension, else from the PSK file
bool
AuthManager::pskKey(const std::string &identity, std::string &key, const std::string &hint) const
{
  if (hasHook(HOOK_PSK)) {
    for (auto const &e : *extensions()) {
      if ((e->hooks() & HOOK_PSK) && e->pskKey(hint, identity, key)) {
        return true;
      }
    }
  }
  std::lock_guard<std::mutex> lock(m_mutex);
  auto it = m_psk.find(identity);
  if (it == m_psk.end()) {
    return false;
  }
  key = it->second;
  return true;
}

/// The number of PSK identities loaded
size_t
AuthManager::pskCount(void) const
{
  std::lock_guard<std::mutex> lock(m_mutex);
  return m_psk.size();
}

/*!
  Take the users, ACL rules, PSK keys and anonymous settings of another
  manager (a reload). Both are locked in a fixed order. Cached password
  checks are dropped, as passwords may have changed.
*/
void
AuthManager::replaceWith(AuthManager &other)
{
  if (&other == this) {
    return;
  }
  std::lock(m_mutex, other.m_mutex);
  std::lock_guard<std::mutex> a(m_mutex, std::adopt_lock);
  std::lock_guard<std::mutex> b(other.m_mutex, std::adopt_lock);
  m_users           = std::move(other.m_users);
  m_acl             = std::move(other.m_acl);
  m_psk             = std::move(other.m_psk);
  m_allowAnonymous  = other.m_allowAnonymous;
  m_anonymousRights = other.m_anonymousRights;
  m_verified.clear();
}

/*!
  May a client read, write, subscribe or unsubscribe a topic?
  1. Nobody publishes to $ topics, except a bridge to its own state topic.
  2. The internal user may do anything.
  3. Extensions are asked; the first that allows or denies decides.
  4. With no ACL rules everything is allowed. Otherwise a deny rule that
     matches refuses, and some matching rule must give the access. A
     subscription needs a read rule that covers the whole filter (or a
     subscribe rule that matches).
  @param user The authenticated user (null for anonymous)
  @param username The user name
  @param clientId The client identifier (for %c)
  @param topic The topic, or the filter for (un)subscribe
  @param access ACL_READ, ACL_WRITE, ACL_SUBSCRIBE or ACL_UNSUBSCRIBE
  @return true if allowed
*/
bool
AuthManager::aclCheck(const BrokerUserPtr &user,
                      const std::string &username,
                      const std::string &clientId,
                      const std::string &topic,
                      uint8_t access) const
{
  // Clients never publish to $ topics ($SYS is the broker's), except for the
  // connection state a bridge (Mosquitto's or ours) keeps for itself
  if ((access & ACL_WRITE) && !topic.empty() && topic[0] == '$') {
    return !clientId.empty() && topic == "$SYS/broker/connection/" + clientId + "/state";
  }

  // The daemon's own user is not limited by ACLs
  if (user && user->loopbackOnly) {
    return true;
  }

  // Extensions (plugins, dynamic security) first
  for (auto const &e : *extensions()) {
    ExtDecision d = e->aclCheck(user.get(), username, clientId, topic, access);
    if (d == EXT_ALLOW) {
      return true;
    }
    if (d == EXT_DENY) {
      return false;
    }
  }

  // Only extensions limit unsubscribing
  if (access & ACL_UNSUBSCRIBE) {
    return true;
  }

  std::lock_guard<std::mutex> lock(m_mutex);
  if (m_acl.empty()) {
    return true;
  }

  bool isSubscribe = (access & ACL_SUBSCRIBE) != 0;
  bool allowed     = false;
  for (auto const &rule : m_acl) {
    switch (rule.who) {
      case AclRule::ANONYMOUS:
        if (user || !username.empty()) {
          continue;
        }
        break;
      case AclRule::USER:
        if ((user ? user->name : username) != rule.user) {
          continue;
        }
        break;
      case AclRule::ALL:
      case AclRule::PATTERN:
        break;
    }

    std::string pattern = rule.topic;
    if (rule.who == AclRule::PATTERN || pattern.find('%') != std::string::npos) {
      // %c is the client identifier, %u the user name; a value with a
      // wildcard or a '/' can not be used
      std::string uname = user ? user->name : username;
      bool usable       = true;
      std::string out;
      for (size_t i = 0; i < pattern.size(); i++) {
        if (pattern[i] == '%' && i + 1 < pattern.size() && (pattern[i + 1] == 'c' || pattern[i + 1] == 'u')) {
          const std::string &v = (pattern[i + 1] == 'c') ? clientId : uname;
          if (v.empty() || v.find_first_of("+#/") != std::string::npos) {
            usable = false;
          }
          out += v;
          i++;
        }
        else {
          out.push_back(pattern[i]);
        }
      }
      if (!usable) {
        continue;
      }
      pattern = out;
    }

    bool matches = isSubscribe ? (patternCoversFilter(pattern, topic) || topicMatches(pattern, topic))
                               : topicMatches(pattern, topic);
    if (!matches) {
      continue;
    }
    if (rule.access & ACL_DENY) {
      return false; // A deny rule wins
    }
    uint8_t need = isSubscribe ? (uint8_t) ACL_READ : access;
    if (isSubscribe && (rule.access & ACL_SUBSCRIBE)) {
      allowed = true;
    }
    else if ((rule.access & need) == need) {
      if (isSubscribe && !patternCoversFilter(pattern, topic)) {
        continue; // A read rule must cover the whole filter
      }
      allowed = true;
    }
  }
  return allowed;
}

///////////////////////////////////////////////////////////////////////////////
// VSCP events
//

/*!
  Is a payload a VSCP event, and which? JSON, XML and the comma separated
  string form are recognized, each only when it has the fields of an
  event, so ordinary payloads are not taken for events.
  @param payload The message payload
  @param ex Receives the event
  @return true if the payload is a valid VSCP event
*/
bool
AuthManager::parseVscpEvent(const std::string &payload, vscpEventEx &ex)
{
  size_t start = payload.find_first_not_of(" \t\r\n");
  if (start == std::string::npos) {
    return false;
  }
  char c = payload[start];
  memset(&ex, 0, sizeof(ex));
  if (c == '{') {
    nlohmann::json j = nlohmann::json::parse(payload, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
      return false;
    }
    bool hasClass = j.contains("class") || j.contains("vscpClass");
    bool hasType  = j.contains("type") || j.contains("vscpType");
    bool hasGuid  = j.contains("guid") || j.contains("vscpGuid");
    if (!hasClass || !hasType || !hasGuid) {
      return false;
    }
    std::string s = payload;
    return vscp_convertJSONToEventEx(&ex, s);
  }
  if (c == '<') {
    if (payload.find("<event", start) != start ||
        (payload.find("class=") == std::string::npos && payload.find("vscpClass=") == std::string::npos)) {
      return false;
    }
    std::string s = payload;
    return vscp_convertXMLToEventEx(&ex, s);
  }
  if (isdigit((unsigned char) c)) {
    // head,class,type,obid,datetime,timestamp,GUID[,data...]
    size_t commas = (size_t) std::count(payload.begin(), payload.end(), ',');
    if (commas < 6) {
      return false;
    }
    std::vector<std::string> f;
    std::string cur;
    std::istringstream is(payload);
    while (std::getline(is, cur, ',') && f.size() < 7) {
      f.push_back(trim(cur));
    }
    if (f.size() < 7 || (f[6] != "-" && std::count(f[6].begin(), f[6].end(), ':') != 15)) {
      return false;
    }
    return vscp_convertStringToEventEx(&ex, payload);
  }
  return false;
}

/*!
  May the user publish this payload? Payloads that are not VSCP events are
  allowed. For events the user needs the send-events right, the class and
  type must be in allowed_events, and protocol (level I and II) and HLO
  events need their own rights.
*/
bool
AuthManager::vscpPublishAllowed(const BrokerUser *user, uint32_t anonymousRights, const std::string &payload)
{
  if (user && user->loopbackOnly) {
    return true;
  }
  vscpEventEx ex;
  if (!parseVscpEvent(payload, ex)) {
    return true; // Not a VSCP event
  }
  uint32_t rights = user ? user->rights : anonymousRights;
  if (!(rights & RIGHT_SEND_EVENT)) {
    return false;
  }
  if (user && !user->isAllowedToSendEvent(ex.vscp_class, ex.vscp_type)) {
    return false;
  }
  if (ex.vscp_class == VSCP_CLASS1_PROTOCOL && !(rights & RIGHT_SEND_L1CTRL)) {
    return false;
  }
  if (ex.vscp_class == VSCP_CLASS2_PROTOCOL && !(rights & RIGHT_SEND_L2CTRL)) {
    return false;
  }
  if (ex.vscp_class == VSCP_CLASS2_HLO && !(rights & RIGHT_SEND_HLO)) {
    return false;
  }
  return true;
}

/*!
  May the user receive this payload? Payloads that are not VSCP events are
  delivered. Events need the receive-events right and must pass the user's
  event filter.
*/
bool
AuthManager::vscpDeliveryAllowed(const BrokerUser *user, uint32_t anonymousRights, const std::string &payload)
{
  if (user && user->loopbackOnly) {
    return true;
  }
  uint32_t rights = user ? user->rights : anonymousRights;
  bool needParse  = !(rights & RIGHT_RCV_EVENT) || (user && user->hasFilter);
  if (!needParse) {
    return true;
  }
  vscpEventEx ex;
  if (!parseVscpEvent(payload, ex)) {
    return true;
  }
  if (!(rights & RIGHT_RCV_EVENT)) {
    return false;
  }
  if (user && user->hasFilter && !vscp_doLevel2FilterEx(&ex, &user->filter)) {
    return false;
  }
  return true;
}

} // namespace vscpbroker

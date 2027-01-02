// Tests of SCRAM-SHA-512, re-authentication, per-listener users, reloads,
// Mosquitto bridges (try_private), dynamic security, plugins, TLS-PSK keys
// and the bridge's addresses and start types.
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

#include "broker_harness.h"

#include "mqtt_bridge.h"
#include "mqtt_crypto.h"
#include "mqtt_dynsec.h"
#include "mqtt_plugin.h"
#include "mqtt_scram.h"
#include "mqtt_server.h"
#include "mqtt_service.h"

#ifndef WIN32
#include <sys/stat.h>
#endif

#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET sock_t;
#define CLOSESOCK closesocket
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int sock_t;
#define CLOSESOCK ::close
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <thread>

namespace {

std::string
tempPath(const std::string &name)
{
  return ::testing::TempDir() + "mqttvscpd-ext-" + name;
}

void
writeFile(const std::string &path, const std::string &text)
{
  std::ofstream out(path, std::ios::trunc);
  out << text;
}

// SCRAM over the broker: CONNECT with the method, the AUTH exchange, CONNACK
struct ScramOutcome {
  int connack = -1;
  bool serverVerified = false;
  int firstReply      = -1; // Packet type of the broker's first answer
};

ScramOutcome
scramConnect(Client &c, const std::string &id, const std::string &user, const std::string &password)
{
  ScramOutcome out;
  ScramClient sc(user, password);
  ConnectPacket cp;
  cp.protocolName     = "MQTT";
  cp.version          = MQTT_V5;
  cp.clientId         = id;
  cp.username         = user;
  cp.props.authMethod = SCRAM_SHA_512;
  cp.props.authData   = sc.clientFirst();
  c.raw(encodeConnect(cp));
  RawPacket p;
  if (!c.next(p)) {
    return out;
  }
  out.firstReply = p.type;
  if (p.type == CONNACK) {
    out.connack = (uint8_t) p.body[1];
    return out;
  }
  AuthPacket ap;
  DecodeError err;
  EXPECT_TRUE(decodeAuth(p, ap, err));
  EXPECT_EQ(ap.reason, RC_CONTINUE_AUTHENTICATION);
  std::string final;
  EXPECT_TRUE(sc.clientFinal(ap.props.authData.value_or(""), final));
  Properties props;
  props.authMethod = SCRAM_SHA_512;
  props.authData   = final;
  c.raw(encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
  if (!c.next(p) || p.type != CONNACK) {
    return out;
  }
  out.connack = (uint8_t) p.body[1];
  // The CONNACK's properties: the server's proof
  ConnackPacket ca;
  if (decodeConnack(p, MQTT_V5, ca, err) && ca.props.authData) {
    out.serverVerified = sc.verifyServer(*ca.props.authData);
  }
  return out;
}

sock_t
connectTo(uint16_t port)
{
  sock_t s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family      = AF_INET;
  a.sin_port        = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  EXPECT_EQ(connect(s, (struct sockaddr *) &a, sizeof(a)), 0);
#ifdef WIN32
  DWORD tv = 3000;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *) &tv, sizeof(tv));
#else
  struct timeval tv = { 3, 0 };
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
  return s;
}

// Read MQTT packets from a socket until one of type is seen
bool
readPacket(sock_t s, FrameDecoder &dec, RawPacket &p)
{
  char buf[4096];
  for (;;) {
    if (dec.next(p) == FrameDecoder::PACKET) {
      return true;
    }
    int n = (int) recv(s, buf, sizeof(buf), 0);
    if (n <= 0) {
      return false;
    }
    dec.append(buf, (size_t) n);
  }
}

uint16_t
freePort(void)
{
  sock_t s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family      = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  bind(s, (struct sockaddr *) &a, sizeof(a));
  socklen_t len = sizeof(a);
  getsockname(s, (struct sockaddr *) &a, &len);
  CLOSESOCK(s);
  return ntohs(a.sin_port);
}

template<typename F>
bool
waitFor(F cond, int ms = 5000)
{
  for (int i = 0; i < ms / 20; i++) {
    if (cond()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return cond();
}

class NetTest : public ::testing::Test {
protected:
  void SetUp() override
  {
#ifdef WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  }
};

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Crypto and SCRAM
//

TEST(Crypto, Base64AndPbkdf2)
{
  std::string out;
  for (const std::string &s : std::vector<std::string>{ "", "a", "ab", "abc", "abcd", std::string("\0\xff\x10", 3) }) {
    ASSERT_TRUE(crypto::base64Decode(crypto::base64Encode(s), out));
    EXPECT_EQ(out, s);
  }
  EXPECT_FALSE(crypto::base64Decode("abc", out));
  // RFC 6070 style vector for PBKDF2-HMAC-SHA512
  std::string dk = crypto::pbkdf2Sha512("password", "salt", 1, 64);
  static const unsigned char expect[] = { 0x86, 0x7f, 0x70, 0xcf, 0x1a, 0xde, 0x02, 0xcf };
  EXPECT_EQ(dk.substr(0, 8), std::string((const char *) expect, 8));

  crypto::Pbkdf2Hash h;
  std::string made = crypto::makePbkdf2Hash("secret", 101);
  ASSERT_TRUE(crypto::parsePbkdf2Hash(made, h));
  EXPECT_EQ(h.iterations, 101);
  EXPECT_EQ(h.hash, crypto::pbkdf2Sha512("secret", h.salt, 101, 64));
  // The broker's verifier accepts what we make (mosquitto_passwd form)
  EXPECT_TRUE(verifyPasswordHash(made, "secret"));
  EXPECT_FALSE(verifyPasswordHash(made, "other"));
}

TEST(Scram, ClientServerExchange)
{
  std::string salt = "0123456789ab";
  std::string sp   = crypto::pbkdf2Sha512("pencil", salt, 4096, 64);
  auto lookup      = [&](const std::string &u, std::string &s, int &i, std::string &p) {
    if (u != "user,name=x") {
      return false;
    }
    s = salt;
    i = 4096;
    p = sp;
    return true;
  };

  ScramClient c("user,name=x", "pencil");
  ScramServer s;
  std::string first, final, serverFinal, error;
  ASSERT_TRUE(s.start(c.clientFirst(), lookup, first, error)) << error;
  EXPECT_EQ(s.username(), "user,name=x");
  ASSERT_TRUE(c.clientFinal(first, final));
  ASSERT_TRUE(s.finish(final, serverFinal, error)) << error;
  EXPECT_TRUE(c.verifyServer(serverFinal));

  // Wrong password
  ScramClient bad("user,name=x", "eraser");
  ScramServer s2;
  ASSERT_TRUE(s2.start(bad.clientFirst(), lookup, first, error));
  ASSERT_TRUE(bad.clientFinal(first, final));
  EXPECT_FALSE(s2.finish(final, serverFinal, error));

  // An unknown user gets a challenge like a real user's (so user names can
  // not be probed), with the same salt every time, and is refused at the end
  ScramClient nobody("nobody", "pencil");
  ScramServer s4;
  std::string first2;
  ASSERT_TRUE(s4.start(nobody.clientFirst(), lookup, first, error)) << error;
  ASSERT_TRUE(nobody.clientFinal(first, final));
  EXPECT_FALSE(s4.finish(final, serverFinal, error));
  ScramServer s5;
  ASSERT_TRUE(s5.start("n,,n=nobody,r=abc", lookup, first2, error));
  EXPECT_EQ(first.substr(first.find(",s=")), first2.substr(first2.find(",s=")));
  ScramServer s6;
  ASSERT_TRUE(s6.start("n,,n=somebody,r=abc", lookup, first2, error));
  EXPECT_NE(first.substr(first.find(",s=")), first2.substr(first2.find(",s=")));

  // Channel binding, a replayed final message
  ScramServer s3;
  EXPECT_FALSE(s3.start("p=tls-unique,,n=user=2Cname=3Dx,r=abc", lookup, first, error));
  EXPECT_FALSE(s3.finish(final, serverFinal, error));
}

///////////////////////////////////////////////////////////////////////////////
// Broker: SCRAM, re-authentication, per-listener users, reload, bridges
//

class ExtBrokerTest : public BrokerTest {
protected:
  void addScramUser(AuthManager &am, const std::string &user, const std::string &password)
  {
    std::string pf = tempPath("passwd-" + user);
    writeFile(pf, user + ":" + crypto::makePbkdf2Hash(password, 101) + "\n");
    std::string error;
    ASSERT_TRUE(am.loadPasswordFile(pf, error)) << error;
    std::remove(pf.c_str());
  }
};

TEST_F(ExtBrokerTest, ScramConnect)
{
  addScramUser(auth, "sam", "pw");
  auth.setAllowAnonymous(false);
  make();

  Client ok(*broker, &listener, MQTT_V5);
  ScramOutcome r = scramConnect(ok, "c1", "sam", "pw");
  EXPECT_EQ(r.firstReply, AUTH);
  EXPECT_EQ(r.connack, 0);
  EXPECT_TRUE(r.serverVerified);
  EXPECT_EQ(ok.subscribe("a/#"), std::vector<uint8_t>{ 0 });

  Client bad(*broker, &listener, MQTT_V5);
  r = scramConnect(bad, "c2", "sam", "wrong");
  EXPECT_EQ(r.connack, RC_NOT_AUTHORIZED);
  EXPECT_TRUE(bad.closed());

  // An unknown user is challenged like a known one (user names can not be
  // probed) and refused at the end, as for a wrong password
  Client unknown(*broker, &listener, MQTT_V5);
  r = scramConnect(unknown, "c3", "nobody", "pw");
  EXPECT_EQ(r.firstReply, AUTH);
  EXPECT_EQ(r.connack, RC_NOT_AUTHORIZED);
  EXPECT_FALSE(r.serverVerified);

  // Another method
  Client other(*broker, &listener, MQTT_V5);
  Properties p;
  p.authMethod = "KERBEROS";
  EXPECT_EQ(other.connect("c4", true, std::nullopt, std::nullopt, std::nullopt, p), RC_BAD_AUTHENTICATION_METHOD);

  // A password and plain login still work for the same user
  Client plain(*broker, &listener, MQTT_V5);
  EXPECT_EQ(plain.connect("c5", true, std::string("sam"), std::string("pw")), 0);
}

TEST_F(ExtBrokerTest, ScramReauthentication)
{
  addScramUser(auth, "sam", "pw");
  make();
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(scramConnect(c, "c1", "sam", "pw").connack, 0);

  ScramClient sc("sam", "pw");
  Properties props;
  props.authMethod = SCRAM_SHA_512;
  props.authData   = sc.clientFirst();
  c.raw(encodeAuth(RC_REAUTHENTICATE, props));
  RawPacket p;
  ASSERT_TRUE(c.next(p));
  ASSERT_EQ(p.type, AUTH);
  AuthPacket ap;
  DecodeError err;
  ap = AuthPacket();
  ASSERT_TRUE(decodeAuth(p, ap, err));
  EXPECT_EQ(ap.reason, RC_CONTINUE_AUTHENTICATION);
  std::string final;
  ASSERT_TRUE(sc.clientFinal(ap.props.authData.value_or(""), final));
  props.authData = final;
  c.raw(encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
  ASSERT_TRUE(c.next(p));
  ASSERT_EQ(p.type, AUTH);
  ap = AuthPacket();
  ASSERT_TRUE(decodeAuth(p, ap, err));
  EXPECT_EQ(ap.reason, RC_SUCCESS);
  EXPECT_TRUE(sc.verifyServer(ap.props.authData.value_or("")));
  EXPECT_FALSE(c.closed());

  // Re-authentication with a wrong password disconnects
  ScramClient bad("sam", "nope");
  props.authData = bad.clientFirst();
  c.raw(encodeAuth(RC_REAUTHENTICATE, props));
  ASSERT_TRUE(c.next(p));
  ap = AuthPacket();
  ASSERT_TRUE(decodeAuth(p, ap, err));
  ASSERT_TRUE(bad.clientFinal(ap.props.authData.value_or(""), final));
  props.authData = final;
  c.raw(encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
  EXPECT_TRUE(c.closed());

  // AUTH from a client that did not use a method is a protocol error
  Client plain(*broker, &listener, MQTT_V5);
  ASSERT_EQ(plain.connect("p"), 0);
  plain.raw(encodeAuth(RC_REAUTHENTICATE, props));
  EXPECT_TRUE(plain.closed());
}

TEST_F(ExtBrokerTest, PerListenerUsers)
{
  AuthManager closed;
  closed.setAllowAnonymous(false);
  addScramUser(closed, "only-here", "pw");
  ListenerSettings strict;
  strict.name = "strict";
  strict.auth = &closed;

  Client open(*broker, &listener);
  EXPECT_EQ(open.connect("a"), 0); // The broker's users: anonymous allowed
  Client refused(*broker, &strict);
  EXPECT_EQ(refused.connect("b"), 5);
  Client user(*broker, &strict);
  EXPECT_EQ(user.connect("c", true, std::string("only-here"), std::string("pw")), 0);
  Client elsewhere(*broker, &listener, MQTT_V5);
  EXPECT_EQ(elsewhere.connect("d", true, std::string("only-here"), std::string("pw")), RC_BAD_USERNAME_OR_PASSWORD);
}

TEST_F(ExtBrokerTest, RefreshUsersAfterReload)
{
  addScramUser(auth, "keep", "pw");
  addScramUser(auth, "gone", "pw");
  auth.setAllowAnonymous(false);
  make();
  Client keep(*broker, &listener, MQTT_V5);
  Client gone(*broker, &listener, MQTT_V5);
  ASSERT_EQ(keep.connect("k", true, std::string("keep"), std::string("pw")), 0);
  ASSERT_EQ(gone.connect("g", true, std::string("gone"), std::string("pw")), 0);

  AuthManager fresh;
  fresh.setAllowAnonymous(false);
  addScramUser(fresh, "keep", "pw");
  auth.replaceWith(fresh);
  EXPECT_EQ(auth.userCount(), 1u);
  broker->refreshUsers();

  EXPECT_FALSE(keep.closed());
  EXPECT_TRUE(gone.closed());
  RawPacket p;
  bool sawDisconnect = false;
  while (gone.next(p)) {
    if (p.type == DISCONNECT) {
      sawDisconnect = (uint8_t) p.body[0] == RC_ADMINISTRATIVE_ACTION;
    }
  }
  EXPECT_TRUE(sawDisconnect);
}

TEST_F(ExtBrokerTest, MosquittoBridgeTryPrivate)
{
  Client br(*broker, &listener);
  ConnectPacket cp;
  cp.protocolName = "MQTT";
  cp.version      = MQTT_V311 | 0x80; // try_private
  cp.clientId     = "remote.bridge";
  br.raw(encodeConnect(cp));
  RawPacket p;
  ASSERT_TRUE(br.next(p));
  ASSERT_EQ(p.type, CONNACK);
  ASSERT_EQ((uint8_t) p.body[1], 0);

  Client normal(*broker, &listener);
  ASSERT_EQ(normal.connect("n"), 0);
  br.subscribe("#");
  normal.subscribe("#");

  // No loops: what the bridge sends does not come back to it
  br.publish("from/bridge", "1");
  PublishPacket pub;
  EXPECT_FALSE(br.nextPublish(pub));
  ASSERT_TRUE(normal.nextPublish(pub));
  EXPECT_FALSE(pub.retain);

  // Retained messages keep the retain flag for the bridge (v3 clients get it cleared)
  normal.publish("state/x", "on", 0, true);
  ASSERT_TRUE(br.nextPublish(pub));
  EXPECT_EQ(pub.topic, "state/x");
  EXPECT_TRUE(pub.retain);
  ASSERT_TRUE(normal.nextPublish(pub));
  EXPECT_FALSE(pub.retain);
}

TEST_F(ExtBrokerTest, UnsubscribeAcl)
{
  DynamicSecurity *ds = new DynamicSecurity();
  std::string error;
  ASSERT_TRUE(ds->fromJson(json::parse(R"({
    "defaultACLAccess": {"publishClientSend": true, "publishClientReceive": true, "subscribe": true, "unsubscribe": false},
    "groups": [{"groupname": "anon", "roles": []}],
    "anonymousGroup": "anon"
  })"),
                           error))
    << error;
  auth.setExtensions({ AuthExtensionPtr(ds) });
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(c.connect("u"), 0);
  ASSERT_EQ(c.subscribe("a/b"), std::vector<uint8_t>{ 0 });
  UnsubscribePacket u;
  u.packetId = 77;
  u.topics   = { "a/b" };
  c.raw(encodeUnsubscribe(MQTT_V5, u));
  RawPacket p;
  ASSERT_TRUE(c.next(p));
  ASSERT_EQ(p.type, UNSUBACK);
  EXPECT_EQ((uint8_t) p.body.back(), RC_NOT_AUTHORIZED);
  auth.setExtensions({});
}

///////////////////////////////////////////////////////////////////////////////
// Dynamic security
//

namespace {

std::string
dsCmd(DynamicSecurity &ds, const json &commands)
{
  return ds.handleCommands(json({ { "commands", commands } }).dump());
}

json
dsOne(DynamicSecurity &ds, const json &command)
{
  json r = json::parse(dsCmd(ds, json::array({ command })));
  return r["responses"][0];
}

} // namespace

// Values of the wrong type in a command (here strings for numbers and
// booleans) threw json::type_error out of the broker thread and ended the
// daemon. They now give an error response for that command only.
TEST(DynSec, WrongValueTypes)
{
  DynamicSecurity ds;
  std::string error;
  ASSERT_TRUE(ds.fromJson(json::object(), error));
  EXPECT_TRUE(dsOne(ds, { { "command", "listClients" }, { "verbose", "yes" } }).contains("error"));
  EXPECT_TRUE(dsOne(ds, { { "command", "listGroups" }, { "count", "ten" } }).contains("error"));
  EXPECT_TRUE(dsOne(ds, { { "command", "listRoles" }, { "offset", json::array() } }).contains("error"));
  EXPECT_TRUE(dsOne(ds, { { "command", "createRole" }, { "rolename", "r" }, { "acls", "none" } }).contains("error"));
  // The other commands of the same request still run
  json r = json::parse(dsCmd(ds,
                             json::array({ { { "command", "listClients" }, { "verbose", 1 } },
                                           { { "command", "createClient" }, { "username", "bob" } } })));
  EXPECT_TRUE(r["responses"][0].contains("error"));
  EXPECT_FALSE(r["responses"][1].contains("error"));
}
// %c and %u in an ACL are filled in with values the client chooses. A '+',
// '#' or '/' in them must not widen the ACL (CVE-2017-7650 in Mosquitto):
// the allow rule does not match, and a deny rule denies.
TEST(DynSec, PatternValuesWithWildcards)
{
  DynamicSecurity ds;
  std::string error;
  ASSERT_TRUE(ds.fromJson(json::object(), error));
  ASSERT_FALSE(dsOne(ds,
                     { { "command", "createRole" },
                       { "rolename", "dev" },
                       { "acls",
                         json::array({ { { "acltype", "publishClientSend" }, { "topic", "devices/%c/#" }, { "allow", true } },
                                       { { "acltype", "publishClientSend" }, { "topic", "home/%u/#" }, { "allow", true } },
                                       { { "acltype", "publishClientSend" },
                                         { "topic", "open/%c/locked" },
                                         { "priority", 5 },
                                         { "allow", false } },
                                       { { "acltype", "publishClientSend" }, { "topic", "open/#" }, { "allow", true } } }) } })
                 .contains("error"));
  ASSERT_FALSE(dsOne(ds,
                     { { "command", "createClient" },
                       { "username", "eve" },
                       { "password", "e" },
                       { "roles", json::array({ { { "rolename", "dev" } } }) } })
                 .contains("error"));
  BrokerUserPtr eve = makeExtensionUser("eve", RIGHTS_USER, "dynamic-security");

  // Its own subtree works
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "eve-1", "devices/eve-1/t", ACL_WRITE), EXT_ALLOW);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "eve-1", "home/eve/t", ACL_WRITE), EXT_ALLOW);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "eve-1", "devices/other/t", ACL_WRITE), EXT_DENY);

  // Client identifiers that would become wildcards or reach another subtree
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "+", "devices/other/t", ACL_WRITE), EXT_DENY);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "#", "devices/other/t", ACL_WRITE), EXT_DENY);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "victim/x", "devices/victim/x/t", ACL_WRITE), EXT_DENY);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "", "devices//t", ACL_WRITE), EXT_DENY);

  // A deny rule with %c is not escaped by such an identifier
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "c1", "open/c1/locked", ACL_WRITE), EXT_DENY);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "c1", "open/c1/free", ACL_WRITE), EXT_ALLOW);
  EXPECT_EQ(ds.aclCheck(eve.get(), "eve", "+", "open/x/locked", ACL_WRITE), EXT_DENY);
}
// Durations in the configuration ("30", "2h", "1d", ...). A number too long
// for std::stoull threw out of the configuration load.
TEST(Service, Durations)
{
  uint32_t s = 0;
  EXPECT_TRUE(parseDuration(json(30), s));
  EXPECT_EQ(s, 30u);
  EXPECT_TRUE(parseDuration(json("2h"), s));
  EXPECT_EQ(s, 7200u);
  EXPECT_TRUE(parseDuration(json("1w"), s));
  EXPECT_EQ(s, 7u * 86400u);
  EXPECT_TRUE(parseDuration(json(""), s));
  EXPECT_EQ(s, 0u);
  EXPECT_FALSE(parseDuration(json("h"), s));
  EXPECT_FALSE(parseDuration(json("5x"), s));
  EXPECT_FALSE(parseDuration(json(-1), s));
  EXPECT_TRUE(parseDuration(json("99999999999999999999999999y"), s));
  EXPECT_EQ(s, 0xFFFFFFFEu);
  EXPECT_TRUE(parseDuration(json("4294967296"), s));
  EXPECT_EQ(s, 0xFFFFFFFEu);
}
TEST(DynSec, CommandsAndAccess)
{
  DynamicSecurity ds;
  std::string error;
  ASSERT_TRUE(ds.fromJson(json::object(), error));
  std::vector<std::string> kicked;
  ds.setKickHandler([&](const std::string &u) { kicked.push_back(u); });

  EXPECT_FALSE(dsOne(ds,
                     { { "command", "createRole" },
                       { "rolename", "r1" },
                       { "acls",
                         json::array({ { { "acltype", "publishClientSend" }, { "topic", "t/#" }, { "allow", true } },
                                       { { "acltype", "publishClientSend" },
                                         { "topic", "t/secret" },
                                         { "priority", 5 },
                                         { "allow", false } },
                                       { { "acltype", "subscribePattern" }, { "topic", "t/#" }, { "allow", true } },
                                       { { "acltype", "publishClientSend" }, { "topic", "own/%u/#" }, { "allow", true } } }) } })
                 .contains("error"));
  EXPECT_FALSE(dsOne(ds,
                     { { "command", "createClient" },
                       { "username", "alice" },
                       { "password", "a" },
                       { "roles", json::array({ { { "rolename", "r1" } } }) },
                       { "correlationData", "42" } })
                 .contains("error"));
  EXPECT_EQ(dsOne(ds, { { "command", "createClient" }, { "username", "alice" } })["error"], "Client already exists");
  EXPECT_EQ(dsOne(ds, { { "command", "addClientRole" }, { "username", "alice" }, { "rolename", "nope" } })["error"],
            "Role not found");
  EXPECT_EQ(dsOne(ds, { { "command", "frobnicate" } })["error"], "Unknown command");
  json corr = json::parse(dsCmd(ds, json::array({ { { "command", "getClient" }, { "username", "alice" }, { "correlationData", "x1" } } })));
  EXPECT_EQ(corr["responses"][0]["correlationData"], "x1");
  EXPECT_EQ(corr["responses"][0]["data"]["client"]["roles"][0]["rolename"], "r1");

  BrokerUserPtr user;
  EXPECT_EQ(ds.authenticate("c", "alice", std::string("a"), "127.0.0.1", user), EXT_ALLOW);
  ASSERT_TRUE(user);
  EXPECT_EQ(user->source, "dynamic-security");
  EXPECT_EQ(ds.authenticate("c", "alice", std::string("b"), "127.0.0.1", user), EXT_DENY);
  EXPECT_EQ(ds.authenticate("c", "bob", std::string("b"), "127.0.0.1", user), EXT_DEFER);

  BrokerUserPtr alice = makeExtensionUser("alice", RIGHTS_USER, "dynamic-security");
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "t/x", ACL_WRITE), EXT_ALLOW);
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "t/secret", ACL_WRITE), EXT_DENY); // Higher priority
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "u/x", ACL_WRITE), EXT_DENY);      // Default: no sending
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "u/x", ACL_READ), EXT_ALLOW);      // Default: receive
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "t/+", ACL_SUBSCRIBE), EXT_ALLOW);
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "#", ACL_SUBSCRIBE), EXT_DENY);
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "own/alice/x", ACL_WRITE), EXT_ALLOW);
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "c", "own/bob/x", ACL_WRITE), EXT_DENY);
  // Users of the configuration are not dynamic security's business
  BrokerUserPtr other = makeExtensionUser("cfg", RIGHTS_USER, "config");
  EXPECT_EQ(ds.aclCheck(other.get(), "cfg", "c", "u/x", ACL_WRITE), EXT_DEFER);

  // Groups and the anonymous group
  EXPECT_FALSE(dsOne(ds, { { "command", "createGroup" }, { "groupname", "anon" } }).contains("error"));
  EXPECT_FALSE(dsOne(ds, { { "command", "addGroupRole" }, { "groupname", "anon" }, { "rolename", "r1" } }).contains("error"));
  EXPECT_EQ(ds.aclCheck(nullptr, "", "x", "t/x", ACL_WRITE), EXT_DEFER);
  EXPECT_FALSE(dsOne(ds, { { "command", "setAnonymousGroup" }, { "groupname", "anon" } }).contains("error"));
  EXPECT_EQ(ds.aclCheck(nullptr, "", "x", "t/x", ACL_WRITE), EXT_ALLOW);
  EXPECT_EQ(dsOne(ds, { { "command", "deleteGroup" }, { "groupname", "anon" } })["error"],
            "Deleting the anonymous group is forbidden");

  // Disable kicks and refuses
  EXPECT_FALSE(dsOne(ds, { { "command", "disableClient" }, { "username", "alice" } }).contains("error"));
  EXPECT_EQ(kicked, std::vector<std::string>{ "alice" });
  EXPECT_EQ(ds.authenticate("c", "alice", std::string("a"), "127.0.0.1", user), EXT_DENY);
  EXPECT_FALSE(dsOne(ds, { { "command", "enableClient" }, { "username", "alice" } }).contains("error"));
  EXPECT_FALSE(dsOne(ds, { { "command", "setClientId" }, { "username", "alice" }, { "clientid", "fixed" } }).contains("error"));
  EXPECT_EQ(ds.authenticate("other", "alice", std::string("a"), "127.0.0.1", user), EXT_DENY);
  EXPECT_EQ(ds.authenticate("fixed", "alice", std::string("a"), "127.0.0.1", user), EXT_ALLOW);

  json list = dsOne(ds, { { "command", "listClients" } });
  EXPECT_EQ(list["data"]["totalCount"], 1);
  EXPECT_EQ(list["data"]["clients"][0], "alice");
  EXPECT_FALSE(dsOne(ds, { { "command", "removeRoleACL" }, { "rolename", "r1" }, { "acltype", "publishClientSend" }, { "topic", "t/secret" } })
                 .contains("error"));
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "fixed", "t/secret", ACL_WRITE), EXT_ALLOW);
  EXPECT_FALSE(dsOne(ds, { { "command", "deleteClient" }, { "username", "alice" } }).contains("error"));
  EXPECT_EQ(ds.aclCheck(alice.get(), "alice", "fixed", "t/x", ACL_WRITE), EXT_DENY);

  // SCRAM credentials are the stored PBKDF2 hash
  dsOne(ds, { { "command", "createClient" }, { "username", "s" }, { "password", "pw" } });
  std::string salt, salted;
  int iter = 0;
  ASSERT_TRUE(ds.scramCredentials("s", salt, iter, salted, user));
  EXPECT_EQ(salted, crypto::pbkdf2Sha512("pw", salt, iter, 64));
}

TEST(DynSec, FileCreatedAndReloaded)
{
  std::string file = tempPath("dynsec.json");
  std::remove(file.c_str());
  std::string error;
  {
    DynamicSecurity ds;
    EXPECT_FALSE(ds.load(file, "", "", error)); // No file and no admin to make one
    ASSERT_TRUE(ds.load(file, "admin", "adminpw", error)) << error;
    dsOne(ds, { { "command", "createClient" }, { "username", "kim" }, { "password", "k" } });
  }
  std::ifstream in(file);
  ASSERT_TRUE(in.good());
  json j;
  in >> j;
  EXPECT_EQ(j["clients"].size(), 2u);
  EXPECT_EQ(j["roles"][0]["rolename"], "admin");
  EXPECT_EQ(j["defaultACLAccess"]["publishClientSend"], false);

  DynamicSecurity again;
  ASSERT_TRUE(again.load(file, "", "", error)) << error;
  BrokerUserPtr user;
  EXPECT_EQ(again.authenticate("c", "kim", std::string("k"), "", user), EXT_ALLOW);
  EXPECT_EQ(again.authenticate("c", "admin", std::string("adminpw"), "", user), EXT_ALLOW);
  BrokerUserPtr admin = makeExtensionUser("admin", RIGHTS_ADMIN, "dynamic-security");
  EXPECT_TRUE(again.mayControl(admin.get(), "admin", "c"));
  BrokerUserPtr kim = makeExtensionUser("kim", RIGHTS_USER, "dynamic-security");
  EXPECT_FALSE(again.mayControl(kim.get(), "kim", "c"));
  std::remove(file.c_str());
}

// A document with an error part way through (a bad ACL in the second role,
// a value of the wrong type) used to leave the clients and roles read before
// it in place and the rest gone. Loading is all or nothing now.
TEST(DynSec, InvalidDocumentKeepsConfiguration)
{
  DynamicSecurity ds;
  std::string error;
  ASSERT_TRUE(ds.fromJson(json::object(), error));
  dsOne(ds, { { "command", "createClient" }, { "username", "kim" }, { "password", "k" } });
  BrokerUserPtr user;
  ASSERT_EQ(ds.authenticate("c", "kim", std::string("k"), "", user), EXT_ALLOW);

  json bad = json::parse(R"({
    "roles": [ { "rolename": "ok", "acls": [] },
               { "rolename": "broken", "acls": [ { "acltype": "noSuchType", "topic": "#", "allow": true } ] } ],
    "clients": [ { "username": "eve" } ]
  })");
  EXPECT_FALSE(ds.fromJson(bad, error));
  json wrongType = json::parse(R"({ "clients": [ { "username": "eve", "disabled": "yes" } ] })");
  EXPECT_FALSE(ds.fromJson(wrongType, error));
  EXPECT_NE(error.find("invalid value"), std::string::npos) << error;

  // kim is still there, eve never arrived
  EXPECT_EQ(ds.authenticate("c", "kim", std::string("k"), "", user), EXT_ALLOW);
  EXPECT_NE(ds.authenticate("c", "eve", std::string(""), "", user), EXT_ALLOW);
}

#ifndef WIN32
// The file holds password hashes: only the owner may read it, whatever the
// umask (it was created 0644 with the usual 022)
TEST(DynSec, FileIsPrivate)
{
  std::string file = tempPath("dynsec-private.json");
  std::remove(file.c_str());
  mode_t old = umask(022);
  std::string error;
  {
    DynamicSecurity ds;
    ASSERT_TRUE(ds.load(file, "admin", "adminpw", error)) << error;
  }
  umask(old);
  struct stat st;
  ASSERT_EQ(stat(file.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);
  std::remove(file.c_str());
}
#endif

TEST_F(ExtBrokerTest, DynSecOverControlTopic)
{
  auto ds = std::make_shared<DynamicSecurity>();
  std::string error;
  std::string file = tempPath("dynsec-broker.json");
  std::remove(file.c_str());
  ASSERT_TRUE(ds->load(file, "admin", "adminpw", error)) << error;
  auth.setAllowAnonymous(false);
  auth.setExtensions({ ds });
  make();
  Broker *b = broker.get();
  b->setControlHandler([b, ds](const BrokerUserPtr &user,
                               const std::string &username,
                               const std::string &clientId,
                               const std::string &topic,
                               const std::string &payload) {
    if (topic != DYNSEC_TOPIC) {
      return false;
    }
    if (!ds->mayControl(user.get(), username, clientId)) {
      return true;
    }
    Message reply;
    reply.topic   = DYNSEC_RESPONSE_TOPIC;
    reply.payload = ds->handleCommands(payload);
    b->publish(reply);
    return true;
  });

  Client admin(*broker, &listener, MQTT_V5);
  ASSERT_EQ(admin.connect("admin-c", true, std::string("admin"), std::string("adminpw")), 0);
  EXPECT_EQ(admin.subscribe(DYNSEC_RESPONSE_TOPIC), std::vector<uint8_t>{ 0 });
  EXPECT_EQ(admin.subscribe("nothing/allowed/here"), std::vector<uint8_t>{ 0 }); // admin role: "#"
  admin.publish(DYNSEC_TOPIC,
                R"({"commands":[{"command":"createClient","username":"dev","password":"d"},
                                {"command":"listClients"}]})");
  PublishPacket p;
  ASSERT_TRUE(admin.nextPublish(p));
  EXPECT_EQ(p.topic, DYNSEC_RESPONSE_TOPIC);
  json r = json::parse(p.payload);
  EXPECT_EQ(r["responses"][1]["data"]["totalCount"], 2);

  // The new client logs in at once; it may not control dynamic security, and not subscribe by default
  Client dev(*broker, &listener, MQTT_V5);
  ASSERT_EQ(dev.connect("dev-c", true, std::string("dev"), std::string("d")), 0);
  EXPECT_EQ(dev.subscribe("x/#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });
  dev.publish(DYNSEC_TOPIC, R"({"commands":[{"command":"deleteClient","username":"admin"}]})");
  EXPECT_FALSE(admin.nextPublish(p));

  // SCRAM with a dynamic security client
  Client sc(*broker, &listener, MQTT_V5);
  EXPECT_EQ(scramConnect(sc, "dev-s", "dev", "d").connack, 0);

  // Deleting the client disconnects it (through the kick handler)
  ds->setKickHandler([b](const std::string &u) { b->disconnectUser(u); });
  admin.publish(DYNSEC_TOPIC, R"({"commands":[{"command":"deleteClient","username":"dev"}]})");
  EXPECT_TRUE(dev.closed());
  EXPECT_TRUE(sc.closed());
  auth.setExtensions({});
  std::remove(file.c_str());
}

///////////////////////////////////////////////////////////////////////////////
// Plugins
//

#ifdef TEST_PLUGIN_PATH

namespace {

int
pluginEvents(int which)
{
  typedef int (*fn_t)(int);
#ifdef WIN32
  std::string path = TEST_PLUGIN_PATH;
  std::replace(path.begin(), path.end(), '/', '\\');
  HMODULE h = GetModuleHandleA(path.c_str());
  fn_t fn   = h ? (fn_t) GetProcAddress(h, "test_plugin_events") : nullptr;
#else
  void *h = dlopen(TEST_PLUGIN_PATH, RTLD_NOW | RTLD_NOLOAD);
  fn_t fn = h ? (fn_t) dlsym(h, "test_plugin_events") : nullptr;
  if (h) {
    dlclose(h);
  }
#endif
  return fn ? fn(which) : -1;
}

} // namespace

TEST(Plugin, LoadFailures)
{
  std::string error;
  Plugin missing;
  EXPECT_FALSE(missing.load("/nonexistent/plugin.so", {}, RIGHTS_USER, HOOK_ALL, error));
  Plugin failing;
  EXPECT_FALSE(failing.load(TEST_PLUGIN_PATH, { { "fail", "1" } }, RIGHTS_USER, HOOK_ALL, error));
  EXPECT_NE(error.find("init failed"), std::string::npos);
}

TEST_F(ExtBrokerTest, PluginHooks)
{
  auto plugin = std::make_shared<Plugin>();
  std::string error;
  ASSERT_TRUE(plugin->load(TEST_PLUGIN_PATH, { { "closed-prefix", "secret/" } }, RIGHTS_USER, HOOK_ALL, error)) << error;
  auth.setAllowAnonymous(true);
  auth.setExtensions({ plugin });
  make();

  int connected0 = pluginEvents(1);
  Client plug(*broker, &listener, MQTT_V5);
  EXPECT_EQ(plug.connect("p", true, std::string("plug"), std::string("in")), 0);
  Client wrong(*broker, &listener, MQTT_V5);
  EXPECT_EQ(wrong.connect("w", true, std::string("plug"), std::string("out")), RC_BAD_USERNAME_OR_PASSWORD);
  Client nope(*broker, &listener, MQTT_V5);
  EXPECT_EQ(nope.connect("n", true, std::string("nope"), std::string("x")), RC_BAD_USERNAME_OR_PASSWORD);
  Client anon(*broker, &listener, MQTT_V5);
  EXPECT_EQ(anon.connect("a"), 0); // Deferred to the broker: anonymous allowed
  EXPECT_EQ(pluginEvents(1), connected0 + 2);

  EXPECT_EQ(anon.subscribe("secret/#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });
  EXPECT_EQ(anon.subscribe("open/#"), std::vector<uint8_t>{ 0 });
  plug.publish("open/1", "drop", 1);
  AckPacket a;
  ASSERT_TRUE(plug.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  plug.publish("open/2", "keep", 1);
  PublishPacket p;
  ASSERT_TRUE(anon.nextPublish(p));
  EXPECT_EQ(p.payload, "keep");

  int disconnected0 = pluginEvents(2);
  anon.disconnect();
  EXPECT_EQ(pluginEvents(2), disconnected0 + 1);
  auth.setExtensions({});
}

#endif

///////////////////////////////////////////////////////////////////////////////
// Service: configuration, PSK keys, reload; bridges over the network
//

TEST(Service, PskFileAndPerListenerConfig)
{
  std::string psk = tempPath("psk");
  writeFile(psk, "# comment\nsensor1:00112233445566778899aabbccddeeff\nsensor2:abcd\n");
  AuthManager am;
  std::string error;
  ASSERT_TRUE(am.loadPskFile(psk, error)) << error;
  std::string key;
  ASSERT_TRUE(am.pskKey("sensor2", key));
  EXPECT_EQ(key, std::string("\xab\xcd", 2));
  EXPECT_FALSE(am.pskKey("sensor3", key));
  writeFile(psk, "bad line\n");
  EXPECT_FALSE(am.loadPskFile(psk, error));
  std::remove(psk.c_str());

  BrokerService svc;
  json cfg = json::parse(R"({
    "enable": true,
    "per-listener-settings": true,
    "allow-anonymous": false,
    "listeners": [
      { "type": "mqtt", "address": "127.0.0.1", "port": 0, "name": "open", "allow-anonymous": true },
      { "type": "mqtt", "address": "127.0.0.1", "port": 0, "name": "closed" }
    ],
    "bridges": [
      { "name": "b", "addresses": ["host1:1884", {"address": "host2"}, "[::1]:1885"], "round-robin": true,
        "start-type": "lazy", "threshold": 5, "idle-timeout": 30,
        "topics": [ { "pattern": "#", "direction": "out" } ] }
    ]
  })");
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;

  json bad = cfg;
  bad["bridges"][0]["start-type"] = "sometimes";
  BrokerService svc2;
  EXPECT_FALSE(svc2.configure(bad, json(), error));
  bad = cfg;
  bad["listeners"][0]["psk-hint"] = "hint"; // Not a TLS listener
  EXPECT_FALSE(svc2.configure(bad, json(), error));
}

class ServiceNetTest : public NetTest {};

TEST_F(ServiceNetTest, ReloadUsersWhileRunning)
{
  std::string pf = tempPath("reload-passwd");
  writeFile(pf, "keep:" + crypto::makePbkdf2Hash("pw", 101) + "\ngone:" + crypto::makePbkdf2Hash("pw", 101) + "\n");
  uint16_t port = freePort();
  json cfg      = { { "enable", true },
                    { "password-file", pf },
                    { "users-from-config", false },
                    { "listeners", json::array({ { { "type", "mqtt" }, { "address", "127.0.0.1" }, { "port", port } } }) } };
  BrokerService svc;
  std::string error;
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;
  ASSERT_TRUE(svc.start(error)) << error;

  // A v5 client of "gone"
  sock_t s = connectTo(port);
  ConnectPacket cp;
  cp.protocolName = "MQTT";
  cp.version      = MQTT_V5;
  cp.clientId     = "g";
  cp.username     = std::string("gone");
  cp.password     = std::string("pw");
  std::string bytes = encodeConnect(cp);
  ::send(s, bytes.data(), (int) bytes.size(), 0);
  FrameDecoder dec;
  RawPacket p;
  ASSERT_TRUE(readPacket(s, dec, p));
  ASSERT_EQ(p.type, CONNACK);
  ASSERT_EQ((uint8_t) p.body[1], 0);

  // Reload: a bad file keeps the old users
  writeFile(pf, "this is not a password file line without colon\n");
  json badCfg = cfg;
  badCfg["password-file"] = pf + ".missing";
  EXPECT_FALSE(svc.reload(badCfg, json(), error));
  EXPECT_EQ(svc.auth().userCount(), 3u); // keep, gone and the internal user

  writeFile(pf, "keep:" + crypto::makePbkdf2Hash("pw", 101) + "\n");
  std::vector<std::string> changes;
  ASSERT_TRUE(svc.reload(cfg, json(), error, &changes)) << error;
  EXPECT_TRUE(changes.empty());
  EXPECT_EQ(svc.auth().userCount(), 2u);
  EXPECT_TRUE(svc.auth().findUser("keep") != nullptr);

  // The client of the removed user is told and disconnected
  ASSERT_TRUE(readPacket(s, dec, p));
  EXPECT_EQ(p.type, DISCONNECT);
  EXPECT_EQ((uint8_t) p.body[0], RC_ADMINISTRATIVE_ACTION);
  CLOSESOCK(s);

  // A change that needs a restart is reported
  json moved = cfg;
  moved["max-qos"] = 1;
  ASSERT_TRUE(svc.reload(moved, json(), error, &changes));
  EXPECT_EQ(changes.size(), 1u);

  // The internal user still works after reloads
  EXPECT_TRUE(svc.auth().findUser(svc.internalUser()) != nullptr);
  svc.stop();
  std::remove(pf.c_str());
}

namespace {

// A broker on loopback that records the topics routed in it
struct RemoteBroker {
  BrokerSettings settings;
  AuthManager auth;
  std::unique_ptr<Broker> broker;
  std::unique_ptr<MqttServer> server;
  std::mutex mutex;
  std::vector<std::string> topics;

  bool start(uint16_t port, std::string &error)
  {
    auth.setAllowAnonymous(true);
    auth.setAnonymousRights(RIGHTS_ADMIN);
    broker.reset(new Broker(settings, auth));
    broker->setRouteHook([this](const MessagePtr &m) {
      if (m->topic.compare(0, 1, "$") != 0) {
        std::lock_guard<std::mutex> lock(mutex);
        topics.push_back(m->topic);
      }
    });
    server.reset(new MqttServer(*broker));
    ListenerConfig l;
    l.address = "127.0.0.1";
    l.port    = port;
    server->addListener(l);
    return server->start(error);
  }
  size_t count(void)
  {
    std::lock_guard<std::mutex> lock(mutex);
    return topics.size();
  }
  ~RemoteBroker()
  {
    if (server) {
      server->stop();
    }
  }
};

void
inject(BrokerService &svc, const std::string &topic)
{
  Broker *b = svc.broker();
  b->post([b, topic]() {
    Message m;
    m.topic   = topic;
    m.payload = "x";
    b->publish(m);
  });
}

} // namespace

TEST_F(ServiceNetTest, BridgeSecondAddress)
{
  uint16_t dead = freePort();
  uint16_t live = freePort();
  RemoteBroker remote;
  std::string error;
  ASSERT_TRUE(remote.start(live, error)) << error;

  json cfg = { { "enable", true },
               { "listeners", json::array({ { { "type", "mqtt" }, { "address", "127.0.0.1" }, { "port", 0 } } }) },
               { "bridges",
                 json::array({ { { "name", "rr" },
                                 { "addresses", json::array({ "127.0.0.1:" + std::to_string(dead),
                                                              "127.0.0.1:" + std::to_string(live) }) },
                                 { "restart-timeout", 1 },
                                 { "restart-timeout-max", 1 },
                                 { "notifications", false },
                                 { "topics", json::array({ { { "pattern", "out/#" }, { "direction", "out" } } }) } } }) } };
  BrokerService svc;
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;
  ASSERT_TRUE(svc.start(error)) << error;
  ASSERT_EQ(svc.bridges().size(), 1u);
  Bridge *br = svc.bridges()[0].get();
  ASSERT_TRUE(waitFor([&]() { return br->isConnected(); }, 10000)) << "bridge did not reach the second address";
  EXPECT_EQ(br->currentAddress().port, live);
  inject(svc, "out/a");
  EXPECT_TRUE(waitFor([&]() { return remote.count() >= 1; }));
  svc.stop();
}

// With prefixes "l/" and "r/" and the pattern "#", the bare topics "l" and
// "r" match too ('#' includes the parent level). Mapping them cut the
// prefix off a shorter topic, which threw std::out_of_range and ended the
// daemon. They now map to the other prefix's parent level.
TEST_F(ServiceNetTest, BridgePrefixParentLevel)
{
  uint16_t live = freePort();
  RemoteBroker remote;
  std::string error;
  ASSERT_TRUE(remote.start(live, error)) << error;

  json cfg = { { "enable", true },
               { "listeners", json::array({ { { "type", "mqtt" }, { "address", "127.0.0.1" }, { "port", 0 } } }) },
               { "bridges",
                 json::array({ { { "name", "pfx" },
                                 { "address", "127.0.0.1" },
                                 { "port", live },
                                 { "notifications", false },
                                 { "topics",
                                   json::array({ { { "pattern", "#" },
                                                   { "direction", "both" },
                                                   { "local-prefix", "l/" },
                                                   { "remote-prefix", "r/" } } }) } } }) } };
  BrokerService svc;
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;
  ASSERT_TRUE(svc.start(error)) << error;
  Bridge *br = svc.bridges()[0].get();
  ASSERT_TRUE(waitFor([&]() { return br->isConnected(); }, 10000));

  // Out: "l" goes to the remote as "r", "l/a" as "r/a"
  inject(svc, "l");
  inject(svc, "l/a");
  ASSERT_TRUE(waitFor([&]() { return remote.count() >= 2; }, 8000));
  {
    std::lock_guard<std::mutex> lock(remote.mutex);
    EXPECT_EQ(remote.topics, (std::vector<std::string>{ "r", "r/a" }));
  }

  // In: "r" published on the remote comes in as "l"
  std::vector<std::string> local;
  std::mutex localMutex;
  Broker *lb = svc.broker();
  // Set the hook in the broker's thread, where it is called
  lb->post([&, lb]() {
    lb->setRouteHook([&](const MessagePtr &m) {
      if (m->originBridge == "pfx") {
        std::lock_guard<std::mutex> lock(localMutex);
        local.push_back(m->topic);
      }
    });
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  Broker *rb = remote.broker.get();
  // Published again until it comes in: the bridge is "connected" when the
  // remote accepted it, which can be before its subscription is in place
  // there (and a reconnect starts that over), and a QoS 0 message published
  // before that is not for it. A lost subscription still fails here.
  bool in       = false;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
  while (!in && std::chrono::steady_clock::now() < deadline) {
    rb->post([rb]() {
      Message m;
      m.topic   = "r";
      m.payload = "x";
      rb->publish(m);
    });
    in = waitFor(
      [&]() {
        std::lock_guard<std::mutex> lock(localMutex);
        return !local.empty();
      },
      300);
  }
  EXPECT_TRUE(in);
  {
    // Copies may still be on their way: each one must be "l"
    std::lock_guard<std::mutex> lock(localMutex);
    ASSERT_FALSE(local.empty());
    for (auto const &topic : local) {
      EXPECT_EQ(topic, "l");
    }
  }
  svc.stop();
}
TEST_F(ServiceNetTest, BridgeLazyStart)
{
  uint16_t live = freePort();
  RemoteBroker remote;
  std::string error;
  ASSERT_TRUE(remote.start(live, error)) << error;

  json cfg = { { "enable", true },
               { "listeners", json::array({ { { "type", "mqtt" }, { "address", "127.0.0.1" }, { "port", 0 } } }) },
               { "bridges",
                 json::array({ { { "name", "lazy" },
                                 { "address", "127.0.0.1" },
                                 { "port", live },
                                 { "start-type", "lazy" },
                                 { "threshold", 3 },
                                 { "idle-timeout", 1 },
                                 { "notifications", false },
                                 { "topics", json::array({ { { "pattern", "out/#" }, { "direction", "out" } } }) } } }) } };
  BrokerService svc;
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;
  ASSERT_TRUE(svc.start(error)) << error;
  Bridge *br = svc.bridges()[0].get();

  inject(svc, "out/1");
  inject(svc, "out/2");
  std::this_thread::sleep_for(std::chrono::milliseconds(700));
  EXPECT_FALSE(br->isConnected());
  EXPECT_EQ(remote.count(), 0u);
  EXPECT_EQ(br->queued(), 2u);

  inject(svc, "out/3"); // The threshold: connects and sends all three
  ASSERT_TRUE(waitFor([&]() { return remote.count() >= 3; }, 8000));
  {
    std::lock_guard<std::mutex> lock(remote.mutex);
    EXPECT_EQ(remote.topics, (std::vector<std::string>{ "out/1", "out/2", "out/3" }));
  }
  // Idle: disconnects again
  EXPECT_TRUE(waitFor([&]() { return !br->isConnected(); }, 6000));
  svc.stop();
}

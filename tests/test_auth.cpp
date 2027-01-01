// Tests of users, rights, remotes and ACLs
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

#include <gtest/gtest.h>

#include "mqtt_auth.h"

#include <sodium.h>

#include <cstdio>
#include <fstream>

using namespace vscpbroker;
using json = nlohmann::json;

namespace {

std::string
argon2(const std::string &pw)
{
  EXPECT_GE(sodium_init(), 0);
  char out[crypto_pwhash_STRBYTES];
  EXPECT_EQ(crypto_pwhash_str(out,
                              pw.c_str(),
                              pw.size(),
                              crypto_pwhash_OPSLIMIT_MIN,
                              crypto_pwhash_MEMLIMIT_MIN),
            0);
  return out;
}

std::string
tempFile(const std::string &name, const std::string &content)
{
  std::string path = ::testing::TempDir() + name;
  std::ofstream f(path);
  f << content;
  return path;
}

} // namespace

TEST(Auth, Rights)
{
  EXPECT_EQ(parseRights("admin"), RIGHTS_ADMIN);
  EXPECT_EQ(parseRights("user"), RIGHTS_USER);
  EXPECT_EQ(parseRights("driver"), RIGHTS_DRIVER);
  EXPECT_EQ(parseRights("send-events/receive-events"), RIGHT_SEND_EVENT | RIGHT_RCV_EVENT);
  EXPECT_EQ(parseRights("0x10"), 0x10u);
  EXPECT_EQ(parseRights(""), 0u);
}

TEST(Auth, Remotes)
{
  EXPECT_TRUE(isRemoteAllowed({}, "1.2.3.4"));
  EXPECT_TRUE(isRemoteAllowed({ "-0.0.0.0/0", "+127.0.0.1" }, "127.0.0.1"));
  EXPECT_FALSE(isRemoteAllowed({ "-0.0.0.0/0", "+127.0.0.1" }, "10.0.0.1"));
  EXPECT_TRUE(isRemoteAllowed({ "-0.0.0.0/0", "+192.168.1.0/24" }, "192.168.1.77"));
  EXPECT_FALSE(isRemoteAllowed({ "-0.0.0.0/0", "+192.168.1.0/24" }, "192.168.2.77"));
  EXPECT_TRUE(isRemoteAllowed({ "-::/0", "+fe80::/64" }, "fe80::1"));
  EXPECT_FALSE(isRemoteAllowed({ "-::/0", "+fe80::/64" }, "2001:db8::1"));
  EXPECT_FALSE(isRemoteAllowed({ "-10.0.0.0/8" }, "10.1.2.3"));
  EXPECT_FALSE(isRemoteAllowed({ "garbage" }, "10.1.2.3"));
  EXPECT_TRUE(isRemoteAllowed({ "-0.0.0.0/0" }, "")); // Unix socket
}

TEST(Auth, RemoteUsersArgon2)
{
  AuthManager am;
  json users = json::parse(R"([
    { "username": "admin", "password": ")" + argon2("secret") + R"(", "privilege": "admin",
      "allowed_remotes": "-0.0.0.0/0,+127.0.0.1" },
    { "username": "user", "password": ")" + argon2("pw") + R"(", "privilege": "user",
      "allowed_events": "000A:0006,14:*" },
    { "username": "", "password": "x" }
  ])");
  std::string error;
  ASSERT_TRUE(am.loadRemoteUsers(users, error)) << error;
  EXPECT_EQ(am.userCount(), 2u);

  auto r = am.authenticate(std::string("admin"), std::string("secret"), "127.0.0.1");
  EXPECT_TRUE(r.ok);
  ASSERT_TRUE(r.user);
  EXPECT_EQ(r.user->rights, RIGHTS_ADMIN);

  // Cached the second time, still right
  r = am.authenticate(std::string("admin"), std::string("secret"), "127.0.0.1");
  EXPECT_TRUE(r.ok);

  r = am.authenticate(std::string("admin"), std::string("wrong"), "127.0.0.1");
  EXPECT_FALSE(r.ok);
  EXPECT_EQ(r.reason, 0x86);

  // A refused address gives the same reason code as a wrong password, so a
  // client can not tell that the user exists
  r = am.authenticate(std::string("admin"), std::string("secret"), "10.0.0.5");
  EXPECT_FALSE(r.ok);
  EXPECT_EQ(r.reason, 0x86);

  r = am.authenticate(std::string("nobody"), std::string("x"), "127.0.0.1");
  EXPECT_FALSE(r.ok);

  r = am.authenticate(std::nullopt, std::nullopt, "127.0.0.1");
  EXPECT_FALSE(r.ok); // Anonymous not allowed

  am.setAllowAnonymous(true);
  r = am.authenticate(std::nullopt, std::nullopt, "127.0.0.1");
  EXPECT_TRUE(r.ok);
  EXPECT_FALSE(r.user);

  auto u = am.findUser("user");
  ASSERT_TRUE(u);
  EXPECT_TRUE(u->isAllowedToSendEvent(10, 6));
  EXPECT_FALSE(u->isAllowedToSendEvent(10, 7));
  EXPECT_TRUE(u->isAllowedToSendEvent(20, 99)); // 0x14
  EXPECT_FALSE(u->isAllowedToSendEvent(14, 1));
}

TEST(Auth, MosquittoPasswordFile)
{
  // alice: made with mosquitto_passwd 2.0 ($7$, PBKDF2-SHA512).
  // bob: the Mosquitto 1.x form ($6$, SHA512 of password + salt).
  std::string path = tempFile("pwfile",
                              "alice:$7$101$fgVAkGEK2gTH7FI1$XhkByHG0YCO9m15MRkIg+1FVa01mW/a+iFeZ4LENuHBZbgSSakc"
                              "UIf2zUcuZDewNiJmGwLApijz+h1f/T0KvkA==\n"
                              "bob:$6$TMRCks5YJgJ2owTr$l44o90aSxp/2RXI/wOswCA6Bm19CXmTduVz+fQ4Jf3TIgEpTj7coL1qg3xd"
                              "Nq/KH0Mjooygow7x0IFDWnPCRnA==\n");
  AuthManager am;
  std::string error;
  ASSERT_TRUE(am.loadPasswordFile(path, error)) << error;
  EXPECT_EQ(am.userCount(), 2u);
  EXPECT_TRUE(am.authenticate(std::string("alice"), std::string("alicepw"), "10.0.0.1").ok);
  EXPECT_FALSE(am.authenticate(std::string("alice"), std::string("alicepx"), "10.0.0.1").ok);
  EXPECT_TRUE(am.authenticate(std::string("bob"), std::string("bobpw"), "10.0.0.1").ok);
  EXPECT_FALSE(am.authenticate(std::string("bob"), std::string("alicepw"), "10.0.0.1").ok);
  std::remove(path.c_str());
}

TEST(Auth, InternalUser)
{
  AuthManager am;
  am.addInternalUser("internal", "s3cret", RIGHTS_ADMIN);
  EXPECT_TRUE(am.authenticate(std::string("internal"), std::string("s3cret"), "127.0.0.1").ok);
  EXPECT_TRUE(am.authenticate(std::string("internal"), std::string("s3cret"), "::1").ok);
  EXPECT_FALSE(am.authenticate(std::string("internal"), std::string("s3cret"), "10.0.0.1").ok);
  EXPECT_FALSE(am.authenticate(std::string("internal"), std::string("nope"), "127.0.0.1").ok);
}

TEST(Auth, AclJson)
{
  AuthManager am;
  std::string error;
  json users = json::parse(R"([{ "username": "u1", "password": ")" + argon2("x") + R"(", "privilege": "user" }])");
  ASSERT_TRUE(am.loadRemoteUsers(users, error));
  json acl = json::parse(R"([
    { "user": "u1", "topic": "vscp/#", "access": "readwrite" },
    { "user": "u1", "topic": "vscp/secret", "access": "deny" },
    { "user": "*", "pattern": "clients/%c/#", "access": "readwrite" },
    { "user": "$anonymous", "topic": "public/#", "access": "read" }
  ])");
  ASSERT_TRUE(am.loadAclJson(acl, error)) << error;
  auto u = am.findUser("u1");

  EXPECT_TRUE(am.aclCheck(u, "u1", "c1", "vscp/a", ACL_WRITE));
  EXPECT_TRUE(am.aclCheck(u, "u1", "c1", "vscp/a", ACL_READ));
  EXPECT_FALSE(am.aclCheck(u, "u1", "c1", "vscp/secret", ACL_READ));
  EXPECT_FALSE(am.aclCheck(u, "u1", "c1", "other", ACL_WRITE));
  EXPECT_TRUE(am.aclCheck(u, "u1", "c1", "clients/c1/x", ACL_WRITE));
  EXPECT_FALSE(am.aclCheck(u, "u1", "c1", "clients/c2/x", ACL_WRITE));
  EXPECT_TRUE(am.aclCheck(u, "u1", "c1", "vscp/+", ACL_SUBSCRIBE));
  EXPECT_FALSE(am.aclCheck(u, "u1", "c1", "#", ACL_SUBSCRIBE));

  EXPECT_TRUE(am.aclCheck(nullptr, "", "anon", "public/x", ACL_READ));
  EXPECT_FALSE(am.aclCheck(nullptr, "", "anon", "public/x", ACL_WRITE));
  EXPECT_FALSE(am.aclCheck(nullptr, "", "anon", "vscp/a", ACL_READ));

  // Nobody writes $ topics
  EXPECT_FALSE(am.aclCheck(u, "u1", "c1", "$SYS/x", ACL_WRITE));
}

TEST(Auth, AclFile)
{
  std::string path = tempFile("aclfile",
                              "# comment\n"
                              "topic read public/#\n"
                              "user u1\n"
                              "topic readwrite u1/#\n"
                              "pattern write devices/%u/#\n");
  AuthManager am;
  std::string error;
  ASSERT_TRUE(am.loadAclFile(path, error)) << error;
  EXPECT_TRUE(am.hasAcl());
  EXPECT_TRUE(am.aclCheck(nullptr, "u1", "c", "u1/x", ACL_WRITE));
  EXPECT_TRUE(am.aclCheck(nullptr, "u1", "c", "devices/u1/t", ACL_WRITE));
  EXPECT_FALSE(am.aclCheck(nullptr, "u2", "c", "devices/u1/t", ACL_WRITE));
  // Topics before the first "user" line are for anonymous clients (as Mosquitto)
  EXPECT_TRUE(am.aclCheck(nullptr, "", "c", "public/news", ACL_READ));
  EXPECT_FALSE(am.aclCheck(nullptr, "u2", "c", "public/news", ACL_READ));
  std::remove(path.c_str());
}

TEST(Auth, VscpRights)
{
  BrokerUser u;
  u.rights = RIGHT_SEND_EVENT | RIGHT_RCV_EVENT;
  std::string ev   = R"({"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpGuid":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01","vscpData":[1,2,3]})";
  std::string prot = R"({"vscpHead":0,"vscpClass":0,"vscpType":1,"vscpGuid":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01","vscpData":[]})";
  EXPECT_TRUE(AuthManager::vscpPublishAllowed(&u, 0, ev));
  EXPECT_FALSE(AuthManager::vscpPublishAllowed(&u, 0, prot)); // Needs l1ctrl
  u.rights |= RIGHT_SEND_L1CTRL;
  EXPECT_TRUE(AuthManager::vscpPublishAllowed(&u, 0, prot));
  EXPECT_TRUE(AuthManager::vscpPublishAllowed(&u, 0, "not an event"));

  u.rights = RIGHT_RCV_EVENT;
  EXPECT_FALSE(AuthManager::vscpPublishAllowed(&u, 0, ev));
  EXPECT_TRUE(AuthManager::vscpDeliveryAllowed(&u, 0, ev));
  u.rights = 0;
  EXPECT_FALSE(AuthManager::vscpDeliveryAllowed(&u, 0, ev));

  // Receive filter: only class 20
  u.rights    = RIGHT_RCV_EVENT;
  u.hasFilter = true;
  memset(&u.filter, 0, sizeof(u.filter));
  u.filter.filter_class = 20;
  u.filter.mask_class   = 0xFFFF;
  EXPECT_FALSE(AuthManager::vscpDeliveryAllowed(&u, 0, ev));

  // CLASS2.PROTOCOL needs l2ctrl, CLASS2.HLO needs hlo: separate bits
  std::string l2  = R"({"vscpHead":0,"vscpClass":1024,"vscpType":1,"vscpGuid":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01","vscpData":[]})";
  std::string hlo = R"({"vscpHead":0,"vscpClass":1028,"vscpType":1,"vscpGuid":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01","vscpData":[]})";
  EXPECT_NE(RIGHT_SEND_L2CTRL, RIGHT_SEND_HLO);
  u.hasFilter = false;
  u.rights    = RIGHT_SEND_EVENT | RIGHT_SEND_L2CTRL;
  EXPECT_TRUE(AuthManager::vscpPublishAllowed(&u, 0, l2));
  EXPECT_FALSE(AuthManager::vscpPublishAllowed(&u, 0, hlo));
  u.rights = RIGHT_SEND_EVENT | RIGHT_SEND_HLO;
  EXPECT_FALSE(AuthManager::vscpPublishAllowed(&u, 0, l2));
  EXPECT_TRUE(AuthManager::vscpPublishAllowed(&u, 0, hlo));
  EXPECT_EQ(parseRights("hlo-events"), RIGHT_SEND_HLO);
  EXPECT_EQ(parseRights("l2ctrl-events"), RIGHT_SEND_L2CTRL);
  EXPECT_EQ(RIGHTS_DRIVER & RIGHT_SEND_HLO, RIGHT_SEND_HLO);
  EXPECT_EQ(RIGHTS_USER & RIGHT_SEND_HLO, 0u);

  // Anonymous rights
  EXPECT_TRUE(AuthManager::vscpPublishAllowed(nullptr, RIGHTS_USER, ev));
  EXPECT_FALSE(AuthManager::vscpPublishAllowed(nullptr, 0, ev));
}

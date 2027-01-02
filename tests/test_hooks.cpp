// Tests of the message hooks: templates, rewrite rules, version 2 plugins,
// Mosquitto plugins, the $CONTROL/broker/v1 API and the bridge's return to
// its first address.
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

#include "broker_harness.h"

#include "mqtt_bridge.h"
#include "mqtt_crypto.h"
#include "mqtt_mosquitto_plugin.h"
#include "mqtt_plugin.h"
#include "mqtt_rewrite.h"
#include "mqtt_server.h"
#include "mqtt_service.h"
#include "mqtt_template.h"

#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <thread>

namespace {

// Renders a template against a client and a message
std::string
render(const std::string &text, const Message &m, const std::string &clientId = "c1", const std::string &user = "u1")
{
  Template t;
  std::string error;
  EXPECT_TRUE(t.compile(text, error)) << text << ": " << error;
  static const std::string addr = "10.0.0.1", lst = "1883";
  ExtClient ec(clientId, user, addr, lst);
  MessageContext ctx(&ec, &m);
  std::string out;
  t.render(ctx, out);
  return out;
}

Message
msg(const std::string &topic, const std::string &payload)
{
  Message m;
  m.topic   = topic;
  m.payload = payload;
  return m;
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

uint16_t
freePort(void)
{
#ifdef WIN32
  SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
#else
  int s = socket(AF_INET, SOCK_STREAM, 0);
#endif
  sockaddr_in a{};
  a.sin_family      = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  bind(s, (sockaddr *) &a, sizeof(a));
  socklen_t len = sizeof(a);
  getsockname(s, (sockaddr *) &a, &len);
#ifdef WIN32
  closesocket(s);
#else
  ::close(s);
#endif
  return ntohs(a.sin_port);
}

#ifndef WIN32
template<typename T>
T
symbol(const char *path, const char *name)
{
  void *h = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
  T fn    = h ? (T) dlsym(h, name) : nullptr;
  if (h) {
    dlclose(h);
  }
  return fn;
}
#else
template<typename T>
T
symbol(const char *path, const char *name)
{
  std::string p = path;
  std::replace(p.begin(), p.end(), '/', '\\');
  HMODULE h = GetModuleHandleA(p.c_str());
  return h ? (T) GetProcAddress(h, name) : nullptr;
}
#endif

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Templates
//

TEST(Template, Variables)
{
  Message m = msg("a/b/c", "hi");
  m.qos     = 1;
  EXPECT_EQ(render("{{clientid}}/{{username}}/{{address}}/{{listener}}", m), "c1/u1/10.0.0.1/1883");
  EXPECT_EQ(render("{{topic}} {{topic.0}} {{topic.2}} [{{topic.9}}]", m), "a/b/c a c []");
  EXPECT_EQ(render("{{payload}} {{payloadlen}} {{qos}} {{retain}}", m), "hi 2 1 0");
  EXPECT_EQ(render("plain text", m), "plain text");
  EXPECT_EQ(render("{{! a comment }}x", m), "x");

  // No escaping (this is not HTML); |json escapes for a JSON string
  Message q = msg("t", "say \"hi\"");
  EXPECT_EQ(render("{{payload}}|{{{payload}}}|{{&payload}}", q), "say \"hi\"|say \"hi\"|say \"hi\"");
  EXPECT_EQ(render("{\"v\":\"{{payload|json}}\"}", q), "{\"v\":\"say \\\"hi\\\"\"}");

  // Filters
  EXPECT_EQ(render("{{payload|upper}}", m), "HI");
  EXPECT_EQ(render("{{{payload|base64}}}", m), "aGk=");
  EXPECT_EQ(render("[{{{payload|trim}}}]", msg("t", "  x  ")), "[x]");

  // Time
  EXPECT_EQ(render("{{isotime}}", m).size(), 20u); // 2026-01-01T00:00:00Z
}

TEST(Template, JsonVscpAndUserVariables)
{
  Message j = msg("t", R"({"a":{"b":[10,20]},"s":"x"})");
  EXPECT_EQ(render("{{json.a.b.1}} {{json.s}} [{{json.none}}]", j), "20 x []");
  EXPECT_EQ(render("{{{json.a}}}", j), R"({"b":[10,20]})");

  // A VSCP event in JSON: CLASS1.MEASUREMENT (10), TEMPERATURE (6), 22.5 °C as a float
  Message v = msg("vscp/x",
                  R"({"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpObId":0,"vscpTimeStamp":0,)"
                  R"("vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02","vscpData":[168,65,180,0,0]})");
  EXPECT_EQ(render("{{vscp.class}}/{{vscp.type}}/{{vscp.nickname}}/{{vscp.sizedata}}", v), "10/6/2/5");
  EXPECT_EQ(render("{{vscp.value}} {{vscp.unit}} {{vscp.sensorindex}}", v), "22.5 1 0");
  EXPECT_EQ(render("[{{vscp.class}}]", msg("t", "not vscp")), "[]");

  // Sections: shown when the value is set and not 0 or false
  EXPECT_EQ(render("{{#vscp.class}}event{{/vscp.class}}{{^vscp.class}}none{{/vscp.class}}", v), "event");
  EXPECT_EQ(render("{{#vscp.class}}event{{/vscp.class}}{{^vscp.class}}none{{/vscp.class}}", j), "none");

  TemplateVariables::instance().set("site", "lab");
  EXPECT_EQ(render("{{site}}/{{var.site}}", j), "lab/lab");
  TemplateVariables::instance().erase("site");
  EXPECT_EQ(render("[{{site}}]", j), "[]");

#ifndef WIN32
  setenv("MQTTVSCPD_TEST_ENV", "envval", 1);
  EXPECT_EQ(render("{{env.MQTTVSCPD_TEST_ENV}}", j), "envval");
#endif
}

TEST(Template, Errors)
{
  Template t;
  std::string error;
  EXPECT_FALSE(t.compile("{{topic", error));
  EXPECT_FALSE(t.compile("{{#a}}x", error));
  EXPECT_FALSE(t.compile("{{#a}}x{{/b}}", error));
  EXPECT_FALSE(t.compile("{{vscp.nosuch}}", error));
  EXPECT_FALSE(t.compile("{{payload|nosuch}}", error));
  EXPECT_TRUE(t.compile("abc", error));
  EXPECT_TRUE(t.isConstant());
  EXPECT_TRUE(t.compile("{{vscp.class}}", error));
  EXPECT_FALSE(t.isConstant());
  EXPECT_TRUE(t.uses(TemplateVar::VSCP_CLASS));
}

TEST(Template, Speed)
{
  // Rendering is the hot path of the rewrite rules: it must stay cheap
  Template t;
  std::string error;
  ASSERT_TRUE(t.compile("site/{{clientid}}/{{topic.1}}/{{payload|upper}}", error));
  Message m = msg("a/b/c", "payload");
  static const std::string id = "client", user = "user", addr = "10.0.0.1", lst = "1883";
  ExtClient ec(id, user, addr, lst);
  std::string out;
  const int n = 100000;
  auto t0     = std::chrono::steady_clock::now();
  for (int i = 0; i < n; i++) {
    MessageContext ctx(&ec, &m);
    out.clear();
    t.render(ctx, out);
  }
  double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / n;
  EXPECT_EQ(out, "site/client/b/PAYLOAD");
  std::printf("[ template render %.3f us ]\n", us);
#if !defined(__SANITIZE_ADDRESS__) && !defined(MQTTVSCPD_SLOW_TESTS)
  // A generous bound (about 2 us on a desktop): also under emulation in CI
  EXPECT_LT(us, 200.0);
#endif
}

///////////////////////////////////////////////////////////////////////////////
// Rewrite rules
//

class HookBrokerTest : public BrokerTest {
protected:
  // Users "lab" and "mapped" with password "pw"
  void addUsers(void)
  {
    std::string pf = ::testing::TempDir() + "mqttvscpd-hooks-passwd";
    {
      std::ofstream out(pf, std::ios::trunc);
      out << "lab:" << crypto::makePbkdf2Hash("pw", 101) << "\n";
      out << "mapped:" << crypto::makePbkdf2Hash("pw", 101) << "\n";
    }
    std::string error;
    ASSERT_TRUE(auth.loadPasswordFile(pf, error)) << error;
    std::remove(pf.c_str());
  }
};

TEST(Rewrite, ConfigErrors)
{
  Rewriter r;
  std::string error;
  EXPECT_FALSE(r.configure(json::array({ { { "new-topic", "x" } } }), error)); // No topic filter
  EXPECT_FALSE(r.configure(json::array({ { { "topic", "a/#" } } }), error));    // Changes nothing
  EXPECT_FALSE(r.configure(json::array({ { { "topic", "a/#" }, { "direction", "sideways" }, { "drop", true } } }), error));
  EXPECT_FALSE(r.configure(json::array({ { { "topic", "a/#" }, { "new-topic", "{{nope" } } }), error));
  EXPECT_FALSE(r.configure(json::array({ { { "topic", "a/#" }, { "clientid", "([" }, { "drop", true } } }), error));
  EXPECT_TRUE(r.configure(json::array({ { { "topic", "a/#" }, { "drop", true } } }), error)) << error;
  EXPECT_EQ(r.size(), 1u);
  EXPECT_EQ(r.hooks(), (unsigned) HOOK_MESSAGE_IN);
}

TEST_F(HookBrokerTest, RewriteInAndOut)
{
  auto rw = std::make_shared<Rewriter>();
  std::string error;
  ASSERT_TRUE(rw->configure(json::parse(R"([
      { "topic": "sensor/+/raw", "new-topic": "sensor/{{topic.1}}/value",
        "payload": "{\"from\":\"{{clientid}}\",\"v\":{{{payload}}}}" },
      { "topic": "drop/#", "drop": true },
      { "topic": "only/#", "clientid": "^good", "new-topic": "only-good/{{topic.1}}", "last": true },
      { "topic": "only/#", "new-topic": "never" },
      { "direction": "out", "topic": "out/#", "username": "^lab$", "payload": "lab:{{{payload}}}", "retain": false }
    ])"),
                            error))
    << error;
  EXPECT_EQ(rw->hooks(), (unsigned) (HOOK_MESSAGE_IN | HOOK_MESSAGE_OUT));
  addUsers();
  auth.setExtensions({ rw });
  make();

  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("s", true, std::string("lab"), std::string("pw")), 0);
  EXPECT_EQ(sub.subscribe("#"), std::vector<uint8_t>{ 0 });
  Client other(*broker, &listener, MQTT_V5);
  ASSERT_EQ(other.connect("o"), 0);
  EXPECT_EQ(other.subscribe("out/#"), std::vector<uint8_t>{ 0 });
  Client good(*broker, &listener, MQTT_V5);
  ASSERT_EQ(good.connect("good-1"), 0);

  PublishPacket p;
  good.publish("sensor/t1/raw", "21.5");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "sensor/t1/value");
  EXPECT_EQ(p.payload, R"({"from":"good-1","v":21.5})");

  good.publish("drop/x", "y", 1);
  AckPacket a;
  ASSERT_TRUE(good.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  EXPECT_FALSE(sub.nextPublish(p));

  good.publish("only/1", "z");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "only-good/1");
  Client bad(*broker, &listener, MQTT_V5);
  ASSERT_EQ(bad.connect("bad-1"), 0);
  bad.publish("only/2", "z");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "never");

  // Out: only the receiver with user "lab" gets the changed payload, without retain
  good.publish("out/1", "m", 0, true);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "lab:m");
  EXPECT_FALSE(p.retain);
  ASSERT_TRUE(other.nextPublish(p));
  EXPECT_EQ(p.payload, "m");
  auth.setExtensions({});
}

// A client identifier is up to 65535 bytes and std::regex recurses per
// character, so a long one crashed the broker in a rule's ".*" pattern.
// It is not matched; the message is dropped instead (fail closed).
TEST_F(HookBrokerTest, RewriteLongClientId)
{
  auto rw = std::make_shared<Rewriter>();
  std::string error;
  ASSERT_TRUE(rw->configure(json::parse(R"([
      { "topic": "a/#", "clientid": ".*x", "drop": true }
    ])"),
                            error))
    << error;
  auth.setExtensions({ rw });
  make();

  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("s"), 0);
  EXPECT_EQ(sub.subscribe("#"), std::vector<uint8_t>{ 0 });

  PublishPacket p;
  AckPacket a;
  Client shortId(*broker, &listener, MQTT_V5);
  ASSERT_EQ(shortId.connect("short"), 0);
  shortId.publish("a/1", "v", 1);
  ASSERT_TRUE(shortId.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_SUCCESS);
  ASSERT_TRUE(sub.nextPublish(p));

  Client longId(*broker, &listener, MQTT_V5);
  ASSERT_EQ(longId.connect(std::string(65000, 'a')), 0);
  longId.publish("a/1", "v", 1);
  ASSERT_TRUE(longId.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  EXPECT_FALSE(sub.nextPublish(p));
  // Other topics are not affected
  longId.publish("b/1", "v", 1);
  ASSERT_TRUE(longId.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_SUCCESS);
  auth.setExtensions({});
}
///////////////////////////////////////////////////////////////////////////////
// Version 2 plugins
//

#ifdef TEST_PLUGIN_V2_PATH

TEST(PluginV2, LoadFailures)
{
  std::string error;
  Plugin p;
  EXPECT_FALSE(p.load(TEST_PLUGIN_V2_PATH, { { "template", "{{bad" } }, RIGHTS_USER, HOOK_ALL, error));
  EXPECT_FALSE(error.empty());
}

TEST_F(HookBrokerTest, PluginV2Hooks)
{
  auto plugin = std::make_shared<Plugin>();
  std::string error;
  ASSERT_TRUE(plugin->load(TEST_PLUGIN_V2_PATH,
                           { { "template", "{\"c\":\"{{clientid}}\",\"t\":\"{{topic.2}}\",\"v\":\"{{plugin-var}}\"}" } },
                           RIGHTS_USER,
                           HOOK_ALL,
                           error))
    << error;
  EXPECT_EQ(plugin->hooks() & (HOOK_CONNECTING | HOOK_MESSAGE_IN | HOOK_MESSAGE_OUT | HOOK_TICK),
            (unsigned) (HOOK_CONNECTING | HOOK_MESSAGE_IN | HOOK_MESSAGE_OUT | HOOK_TICK));
  addUsers();
  auth.setExtensions({ plugin });
  make();
  PluginHost::set(broker.get());
  auto count = symbol<int (*)(int)>(TEST_PLUGIN_V2_PATH, "test_plugin_v2_count");
  ASSERT_NE(count, nullptr);

  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("tag-sub"), 0);
  broker->processPosted(); // Its own "connected" event, before it subscribes
  EXPECT_EQ(sub.subscribe("#"), std::vector<uint8_t>{ 0 });
  EXPECT_EQ(sub.subscribe("forbidden/#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });

  // Connecting: refused, and a new user name
  Client blocked(*broker, &listener, MQTT_V5);
  EXPECT_EQ(blocked.connect("blocked"), RC_NOT_AUTHORIZED);
  int connected0 = count(0);
  Client mapme(*broker, &listener, MQTT_V5);
  // The plugin changes the user name; the password is then checked for "mapped"
  ASSERT_EQ(mapme.connect("mapme", true, std::string("someone"), std::string("pw")), 0);
  EXPECT_EQ(count(0), connected0 + 1);
  // The connected hook published through the API (posted to the broker)
  broker->processPosted();
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "events/connected");
  EXPECT_EQ(p.payload, "mapme");

  // Message in
  mapme.publish("in/upper/x", "abc");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "ABC");
  mapme.publish("in/move/y", "m");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "moved/y");
  mapme.publish("in/tpl/z", "t", 1);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, R"({"c":"mapme","t":"z","v":"42"})");
  EXPECT_EQ(p.qos, 0);
  AckPacket a;
  ASSERT_TRUE(mapme.nextAck(PUBACK, a)); // in/tpl/z
  EXPECT_EQ(a.reason, 0);
  mapme.publish("any", "drop", 1);
  ASSERT_TRUE(mapme.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);

  // Message out: per receiver
  Client plain(*broker, &listener, MQTT_V5);
  ASSERT_EQ(plain.connect("plain"), 0);
  EXPECT_EQ(plain.subscribe("tagged/#"), std::vector<uint8_t>{ 0 });
  mapme.publish("tagged/1", "hello");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "[tag-sub] hello");
  ASSERT_TRUE(plain.nextPublish(p));
  EXPECT_EQ(p.payload, "hello");

  int normal0 = count(1), lost0 = count(2);
  plain.disconnect();
  mapme.drop();
  EXPECT_EQ(count(1), normal0 + 1);
  EXPECT_EQ(count(2), lost0 + 1);

  PluginHost::set(nullptr);
  auth.setExtensions({});
}

TEST_F(HookBrokerTest, PluginV1StillLoads)
{
#ifdef TEST_PLUGIN_PATH
  auto plugin = std::make_shared<Plugin>();
  std::string error;
  ASSERT_TRUE(plugin->load(TEST_PLUGIN_PATH, {}, RIGHTS_USER, HOOK_ALL, error)) << error;
  EXPECT_EQ(plugin->hooks() & HOOK_MESSAGE_OUT, 0u);
#endif
}

TEST_F(HookBrokerTest, PluginHookMask)
{
  // Only the hooks named in the configuration are called
  auto plugin = std::make_shared<Plugin>();
  std::string error;
  ASSERT_TRUE(plugin->load(TEST_PLUGIN_V2_PATH, {}, RIGHTS_USER, HOOK_MESSAGE_OUT, error)) << error;
  EXPECT_EQ(plugin->hooks(), (unsigned) HOOK_MESSAGE_OUT);
  auth.setExtensions({ plugin });
  make();
  Client blocked(*broker, &listener, MQTT_V5);
  EXPECT_EQ(blocked.connect("blocked"), 0);
  auth.setExtensions({});
}

#endif

///////////////////////////////////////////////////////////////////////////////
// Mosquitto plugins
//

#ifdef TEST_MOSQ_PLUGIN_PATH

TEST(MosquittoPlugin, LoadFailures)
{
  std::string error;
  MosquittoPlugin a;
  EXPECT_FALSE(a.load("/nonexistent/plugin.so", {}, RIGHTS_USER, error));
  MosquittoPlugin b;
  EXPECT_FALSE(b.load(TEST_MOSQ_PLUGIN_PATH, { { "fail", "1" } }, RIGHTS_USER, error));
  EXPECT_FALSE(error.empty());
#ifdef TEST_PLUGIN_PATH
  MosquittoPlugin c; // Not a Mosquitto plugin
  EXPECT_FALSE(c.load(TEST_PLUGIN_PATH, {}, RIGHTS_USER, error));
#endif
}

TEST_F(HookBrokerTest, MosquittoPluginEvents)
{
  auto mp = std::make_shared<MosquittoPlugin>();
  std::string error;
  ASSERT_TRUE(mp->load(TEST_MOSQ_PLUGIN_PATH, { { "opt", "1" } }, RIGHTS_ADMIN, error)) << error;
  EXPECT_EQ(mp->controlTopics(), std::vector<std::string>{ "$CONTROL/test/v1" });
  auth.setAllowAnonymous(true);
  auth.setExtensions({ mp });
  make();
  PluginHost::set(broker.get());
  auto count = symbol<int (*)(int)>(TEST_MOSQ_PLUGIN_PATH, "test_mosq_count");
  ASSERT_NE(count, nullptr);

  // BASIC_AUTH
  Client ok(*broker, &listener, MQTT_V5);
  EXPECT_EQ(ok.connect("m1", true, std::string("mosq"), std::string("pw")), 0);
  Client bad(*broker, &listener, MQTT_V5);
  EXPECT_EQ(bad.connect("m2", true, std::string("mosq"), std::string("no")), RC_BAD_USERNAME_OR_PASSWORD);

  // ACL_CHECK and MESSAGE. A check the plugin defers is refused for its own
  // clients (as in Mosquitto), and left to the broker for the others
  EXPECT_EQ(ok.subscribe("mosq/#"), std::vector<uint8_t>{ 0 });
  EXPECT_EQ(ok.subscribe("other/#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });
  Client anon(*broker, &listener, MQTT_V5);
  ASSERT_EQ(anon.connect("anon"), 0);
  EXPECT_EQ(anon.subscribe("other/#"), std::vector<uint8_t>{ 0 });
  ok.publish("mosq/denied", "x", 1);
  AckPacket a;
  ASSERT_TRUE(ok.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  ok.publish("mosq/rewrite", "data");
  PublishPacket p;
  ASSERT_TRUE(ok.nextPublish(p));
  EXPECT_EQ(p.topic, "mosq/rewritten");
  EXPECT_EQ(p.payload, "m1:data");

  // What the plugin gives back is checked: a wildcard topic or a QoS above 2
  // would be sent on as a broken PUBLISH, so the message is refused
  ok.publish("mosq/badtopic", "x", 1);
  ASSERT_TRUE(ok.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  ok.publish("mosq/badqos", "x", 1);
  ASSERT_TRUE(ok.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  ok.publish("mosq/rewrite", "again");
  ASSERT_TRUE(ok.nextPublish(p)); // Nothing of the refused two came through
  EXPECT_EQ(p.payload, "m1:again");

  // CONTROL, answered with mosquitto_broker_publish_copy
  const std::string m1 = "m1", mosq = "mosq", none;
  ExtClient ec(m1, mosq, none, none); // It keeps references
  EXPECT_EQ(ok.subscribe("$CONTROL/test/v1/response"), std::vector<uint8_t>{ 0 });
  mp->control(ec, "$CONTROL/test/v1", "ping");
  broker->processPosted();
  ASSERT_TRUE(ok.nextPublish(p));
  EXPECT_EQ(p.topic, "$CONTROL/test/v1/response");
  EXPECT_EQ(p.payload, "pong:ping");

  // Extended authentication: CONNECT, AUTH challenge, AUTH answer, CONNACK
  Client ext(*broker, &listener, MQTT_V5);
  ConnectPacket cp;
  cp.protocolName     = "MQTT";
  cp.version          = MQTT_V5;
  cp.clientId         = "m3";
  cp.props.authMethod = "TEST-METHOD";
  cp.props.authData   = "hello";
  ext.raw(encodeConnect(cp));
  RawPacket rp;
  ASSERT_TRUE(ext.next(rp));
  ASSERT_EQ(rp.type, AUTH);
  AuthPacket ap;
  DecodeError err;
  ASSERT_TRUE(decodeAuth(rp, ap, err));
  EXPECT_EQ(ap.props.authData.value_or(""), "challenge");
  Properties props;
  props.authMethod = "TEST-METHOD";
  props.authData   = "answer";
  ext.raw(encodeAuth(RC_CONTINUE_AUTHENTICATION, props));
  ASSERT_TRUE(ext.next(rp));
  ASSERT_EQ(rp.type, CONNACK);
  EXPECT_EQ((uint8_t) rp.body[1], 0);

  // PSK_KEY (the key comes back as bytes)
  std::string key;
  EXPECT_TRUE(auth.pskKey("mosq-psk", key, ""));
  EXPECT_EQ(key, std::string("\x01\x02\x03\x04\x05\x06\x07\x08", 8));
  EXPECT_FALSE(auth.pskKey("other", key, ""));

  // TICK, DISCONNECT, RELOAD
  int tick0 = count(0), disc0 = count(1), reload0 = count(2);
  mp->tick(1000);
  mp->reload();
  ok.disconnect();
  EXPECT_EQ(count(0), tick0 + 1);
  EXPECT_EQ(count(1), disc0 + 1);
  EXPECT_EQ(count(2), reload0 + 1);

  PluginHost::set(nullptr);
  auth.setExtensions({});
}

#ifdef MOSQUITTO_DYNSEC_PLUGIN
TEST_F(HookBrokerTest, MosquittoDynamicSecurityPlugin)
{
  // Mosquitto's own dynamic security plugin, loaded into this broker
  std::string file = ::testing::TempDir() + "mqttvscpd-mosq-dynsec.json";
  std::remove(file.c_str());
#ifndef WIN32
  setenv("MOSQUITTO_DYNSEC_PASSWORD", "adminpw", 1);
#endif
  auto mp = std::make_shared<MosquittoPlugin>();
  std::string error;
  if (!mp->load(MOSQUITTO_DYNSEC_PLUGIN, { { "config_file", file } }, RIGHTS_USER, error)) {
    if (error.find("ymbol") != std::string::npos) {
      // Built for Mosquitto 2.1, with broker functions this broker does not have
      GTEST_SKIP() << error;
    }
    FAIL() << error;
  }
  EXPECT_EQ(mp->controlTopics(), std::vector<std::string>{ "$CONTROL/dynamic-security/v1" });
  mp.reset();
  std::remove(file.c_str());
}
#endif

#endif

///////////////////////////////////////////////////////////////////////////////
// The service: $CONTROL/broker/v1, plugins from the configuration, bridges
//

TEST(ServiceControl, BrokerApi)
{
  json cfg = { { "enable", true },
               { "enable-control-api", true },
               { "variables", { { "site", "lab" } } },
               { "rewrite", json::array({ { { "topic", "a/#" }, { "new-topic", "{{site}}/{{topic}}" } } }) },
               { "listeners",
                 json::array({ { { "type", "mqtt" }, { "address", "127.0.0.1" }, { "port", 0 } },
                               { { "type", "ws" }, { "address", "127.0.0.1" }, { "port", 0 } } }) } };
  BrokerService svc;
  std::string error;
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;
  ASSERT_TRUE(svc.start(error)) << error;

  json r = json::parse(svc.brokerControl(
    R"({"commands":[{"command":"listPlugins","correlationData":"7"},{"command":"LISTLISTENERS"},{"command":"x"}]})"));
  ASSERT_EQ(r["responses"].size(), 3u);
  EXPECT_EQ(r["responses"][0]["correlationData"], "7");
  EXPECT_EQ(r["responses"][0]["data"]["plugins"][0]["name"], "rewrite");
  json l = r["responses"][1]["data"]["listeners"];
  ASSERT_EQ(l.size(), 2u);
  EXPECT_EQ(l[0]["protocol"], "mqtt");
  EXPECT_EQ(l[1]["protocol"], "mqtt+websockets");
  EXPECT_NE(l[0]["port"], 0);
  EXPECT_EQ(l[0]["tls"], false);
  EXPECT_EQ(r["responses"][2]["error"], "Unknown command");

  r = json::parse(svc.brokerControl("nope"));
  EXPECT_EQ(r["responses"][0]["error"], "Payload not valid JSON");
  r = json::parse(svc.brokerControl(R"({"commands":[{"command":"listPlugins","correlationData":5}]})"));
  EXPECT_EQ(r["responses"][0]["error"], "Invalid correlationData data type.");

  std::string v;
  EXPECT_TRUE(TemplateVariables::instance().get("site", v));
  EXPECT_EQ(v, "lab");
  svc.stop();
}

namespace {

// A broker on loopback that records the topics routed in it
struct Remote {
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
  void stop(void)
  {
    if (server) {
      server->stop();
      server.reset();
    }
  }
  ~Remote() { stop(); }
};

} // namespace

TEST(ServiceBridge, BackToPrimaryAddress)
{
#ifdef WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  uint16_t first  = freePort();
  uint16_t second = freePort();
  Remote backup;
  std::string error;
  ASSERT_TRUE(backup.start(second, error)) << error;

  json cfg = { { "enable", true },
               { "listeners", json::array({ { { "type", "mqtt" }, { "address", "127.0.0.1" }, { "port", 0 } } }) },
               { "bridges",
                 json::array({ { { "name", "pr" },
                                 { "addresses", json::array({ "127.0.0.1:" + std::to_string(first),
                                                              "127.0.0.1:" + std::to_string(second) }) },
                                 { "restart-timeout", 1 },
                                 { "restart-timeout-max", 1 },
                                 { "primary-retry", 1 },
                                 { "notifications", false },
                                 { "topics", json::array({ { { "pattern", "out/#" }, { "direction", "out" } } }) } } }) } };
  BrokerService svc;
  ASSERT_TRUE(svc.configure(cfg, json(), error)) << error;
  ASSERT_TRUE(svc.start(error)) << error;
  Bridge *br = svc.bridges()[0].get();
  ASSERT_TRUE(waitFor([&]() { return br->isConnected(); }, 10000));
  EXPECT_EQ(br->currentAddress().port, second);

  // The first address comes up: the bridge moves to it while still connected
  Remote primary;
  ASSERT_TRUE(primary.start(first, error)) << error;
  ASSERT_TRUE(waitFor([&]() { return br->isConnected() && br->currentAddress().port == first; }, 10000))
    << "the bridge stayed on the second address";
  svc.stop();
}

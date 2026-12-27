// Tests of the example plugins in examples/broker: each is loaded into the
// broker and does what its description says.
//
// The MIT License (MIT) - Copyright © 2000-2026 Ake Hedman, the VSCP project

#include "broker_harness.h"

#include "mqtt_crypto.h"
#include "mqtt_mosquitto_plugin.h"
#include "mqtt_plugin.h"
#include "mqtt_rewrite.h"
#include "mqtt_service.h"
#include "mqtt_template.h"

#include <cstdio>
#include <fstream>

namespace {

class ExampleTest : public BrokerTest {
protected:
  void TearDown() override
  {
    PluginHost::set(nullptr);
    auth.setExtensions({});
  }

  // Users of the broker, all with password "pw"
  void addUsers(const std::vector<std::string> &names)
  {
    std::string pf = ::testing::TempDir() + "mqttvscpd-examples-passwd";
    {
      std::ofstream out(pf, std::ios::trunc);
      for (auto const &n : names) {
        out << n << ":" << crypto::makePbkdf2Hash("pw", 101) << "\n";
      }
    }
    std::string error;
    ASSERT_TRUE(auth.loadPasswordFile(pf, error)) << error;
    std::remove(pf.c_str());
  }

  std::shared_ptr<Plugin> load(const char *path, const std::map<std::string, std::string> &options)
  {
    auto p = std::make_shared<Plugin>();
    std::string error;
    EXPECT_TRUE(p->load(path, options, RIGHTS_USER, HOOK_ALL, error)) << error;
    return p;
  }

  void use(const AuthExtensionPtr &ext)
  {
    auth.setExtensions({ ext });
    make();
    PluginHost::set(broker.get());
  }

  int pubAck(Client &c, const std::string &topic, const std::string &payload, uint8_t qos = 1, bool retain = false)
  {
    c.publish(topic, payload, qos, retain);
    AckPacket a;
    if (!c.nextAck(qos == 2 ? PUBREC : PUBACK, a)) {
      return -1;
    }
    return a.reason == RC_NO_MATCHING_SUBSCRIBERS ? 0 : a.reason; // Both are success
  }
};

// The next PUBLISH on topic (others are skipped)
bool
nextOn(Client &c, const std::string &topic, PublishPacket &p)
{
  while (c.nextPublish(p)) {
    if (p.topic == topic) {
      return true;
    }
  }
  return false;
}

} // namespace

#ifdef EXAMPLE_AUTH_PATH
TEST_F(ExampleTest, Auth)
{
  auth.setAllowAnonymous(false);
  use(load(EXAMPLE_AUTH_PATH, { { "users", "alice:secret1,bob:secret2" }, { "sensor-network", "127.0.0." } }));
  { // The clients go before the next broker is made
    // Validating
    Client alice(*broker, &listener, MQTT_V5);
    ASSERT_EQ(alice.connect("a1", true, std::string("alice"), std::string("secret1")), 0);
    Client wrong(*broker, &listener, MQTT_V5);
    EXPECT_EQ(wrong.connect("a2", true, std::string("alice"), std::string("nope")), RC_BAD_USERNAME_OR_PASSWORD);

    // Connecting: no user name from the sensor network becomes "sensors"
    Client sensor(*broker, &listener, MQTT_V5);
    ASSERT_EQ(sensor.connect("s1"), 0);
    Client stranger(*broker, &listener, MQTT_V5, "10.0.0.5");
    EXPECT_NE(stranger.connect("s2"), 0);

    // Topic access
    EXPECT_EQ(pubAck(sensor, "sensors/t1", "20"), 0);
    EXPECT_EQ(pubAck(sensor, "other/t1", "20"), RC_NOT_AUTHORIZED);
    EXPECT_EQ(pubAck(alice, "users/alice/x", "1"), 0);
    EXPECT_EQ(pubAck(alice, "users/bob/x", "1"), RC_NOT_AUTHORIZED);
    EXPECT_EQ(alice.subscribe("private/bob/#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });
    EXPECT_EQ(alice.subscribe("private/alice/#"), std::vector<uint8_t>{ 0 });
  }

  // A client id prefix
  use(load(EXAMPLE_AUTH_PATH, { { "users", "alice:secret1" }, { "prefix", "dev-" } }));
  Client bad(*broker, &listener, MQTT_V5);
  EXPECT_EQ(bad.connect("x", true, std::string("alice"), std::string("secret1")), RC_NOT_AUTHORIZED);
  Client good(*broker, &listener, MQTT_V5);
  EXPECT_EQ(good.connect("dev-1", true, std::string("alice"), std::string("secret1")), 0);
}
#endif

#ifdef EXAMPLE_PRESENCE_PATH
TEST_F(ExampleTest, Presence)
{
  addUsers({ "carol" });
  use(load(EXAMPLE_PRESENCE_PATH, { { "topic", "site/presence" } }));
  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("watcher"), 0);
  Client dev(*broker, &listener, MQTT_V5);
  ASSERT_EQ(dev.connect("dev", true, std::string("carol"), std::string("pw")), 0);
  broker->processPosted();

  EXPECT_EQ(sub.subscribe("site/presence/#"), std::vector<uint8_t>{ 0 });
  PublishPacket p;
  ASSERT_TRUE(nextOn(sub, "site/presence/dev", p)); // Retained
  json j = json::parse(p.payload);
  EXPECT_EQ(j["state"], "online");
  EXPECT_EQ(j["user"], "carol");
  EXPECT_EQ(j["address"], "127.0.0.1");

  dev.disconnect();
  broker->processPosted();
  ASSERT_TRUE(nextOn(sub, "site/presence/dev", p));
  EXPECT_EQ(json::parse(p.payload)["state"], "offline");

  Client dev2(*broker, &listener, MQTT_V5);
  ASSERT_EQ(dev2.connect("dev2"), 0);
  dev2.drop();
  broker->processPosted();
  ASSERT_TRUE(nextOn(sub, "site/presence/dev2", p));
  EXPECT_EQ(json::parse(p.payload)["state"], "online");
  ASSERT_TRUE(nextOn(sub, "site/presence/dev2", p));
  EXPECT_EQ(json::parse(p.payload)["state"], "lost");
}
#endif

#ifdef EXAMPLE_SUBSCRIBE_PATH
TEST_F(ExampleTest, Subscribe)
{
  auth.setAnonymousRights(RIGHTS_USER);
  use(load(EXAMPLE_SUBSCRIBE_PATH, { { "max-subscriptions", "2" } }));
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(c.connect("c"), 0);
  EXPECT_EQ(c.subscribe("#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });
  EXPECT_EQ(c.subscribe("alerts/#"), std::vector<uint8_t>{ 0 });
  EXPECT_EQ(c.subscribe("a/1"), std::vector<uint8_t>{ 0 });
  EXPECT_EQ(c.subscribe("a/2"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED }); // The third

  UnsubscribePacket u;
  u.packetId = 9;
  u.topics   = { "alerts/#" };
  c.raw(encodeUnsubscribe(MQTT_V5, u));
  RawPacket rp;
  ASSERT_TRUE(c.next(rp));
  ASSERT_EQ(rp.type, UNSUBACK);
  EXPECT_EQ((uint8_t) rp.body.back(), RC_NOT_AUTHORIZED);

  // Admins may subscribe to anything
  auth.setAnonymousRights(RIGHTS_ADMIN);
  Client admin(*broker, &listener, MQTT_V5);
  ASSERT_EQ(admin.connect("admin"), 0);
  EXPECT_EQ(admin.subscribe("#"), std::vector<uint8_t>{ 0 });
}
#endif

#ifdef EXAMPLE_MESSAGE_IN_PATH
TEST_F(ExampleTest, MessageIn)
{
  TemplateVariables::instance().set("site", "home");
  auto plugin = load(EXAMPLE_MESSAGE_IN_PATH, {});
  use(plugin);
  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("sub"), 0);
  EXPECT_EQ(sub.subscribe("#", 2), std::vector<uint8_t>{ 2 });
  Client pub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(pub.connect("pub"), 0);
  PublishPacket p;

  pub.publish("raw/dev1/temp", "5");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "home/dev1/temp");

  pub.publish("measure/t", "21.5");
  ASSERT_TRUE(sub.nextPublish(p));
  json j = json::parse(p.payload);
  EXPECT_EQ(j["site"], "home");
  EXPECT_EQ(j["from"], "pub");
  EXPECT_EQ(j["value"], 21.5);

  EXPECT_EQ(pubAck(pub, "bulk/x", "b", 2), 0);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.qos, 1);

  pub.publish("events/e", "happened", 0, true);
  ASSERT_TRUE(sub.nextPublish(p));
  Client late(*broker, &listener, MQTT_V5);
  ASSERT_EQ(late.connect("late"), 0);
  late.subscribe("events/#");
  EXPECT_FALSE(late.nextPublish(p)); // Not retained

  EXPECT_EQ(pubAck(pub, "t", R"({"debug":true,"x":1})"), RC_NOT_AUTHORIZED);
  EXPECT_EQ(pubAck(pub, "t", R"({"debug":false,"x":1})"), 0);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(pubAck(pub, "t", ""), RC_NOT_AUTHORIZED);

  plugin->tick(10000);
  std::string count;
  EXPECT_TRUE(TemplateVariables::instance().get("messages-in", count));
  EXPECT_EQ(count, "7");
  TemplateVariables::instance().erase("site");
  TemplateVariables::instance().erase("messages-in");
}
#endif

#ifdef EXAMPLE_MESSAGE_OUT_PATH
TEST_F(ExampleTest, MessageOut)
{
  addUsers({ "legacy" });
  use(load(EXAMPLE_MESSAGE_OUT_PATH, {}));
  ListenerSettings ws;
  ws.websocket = true;
  Client legacy(*broker, &listener, MQTT_V5);
  ASSERT_EQ(legacy.connect("old", true, std::string("legacy"), std::string("pw")), 0);
  Client normal(*broker, &listener, MQTT_V5);
  ASSERT_EQ(normal.connect("c1"), 0);
  Client web(*broker, &ws, MQTT_V5);
  ASSERT_EQ(web.connect("browser"), 0);
  for (Client *c : { &legacy, &normal, &web }) {
    EXPECT_EQ(c->subscribe("#", 1), std::vector<uint8_t>{ 1 });
  }
  Client pub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(pub.connect("pub"), 0);

  pub.publish("data/t", R"({"value":21.5,"unit":"C"})", 1);
  PublishPacket p;
  ASSERT_TRUE(legacy.nextPublish(p));
  EXPECT_EQ(p.payload, "21.5");
  EXPECT_EQ(p.qos, 0);
  ASSERT_TRUE(normal.nextPublish(p));
  EXPECT_EQ(p.payload, R"({"value":21.5,"unit":"C"})");
  EXPECT_EQ(p.qos, 1);
  ASSERT_TRUE(web.nextPublish(p));
  json j = json::parse(p.payload);
  EXPECT_EQ(j["topic"], "data/t");
  EXPECT_EQ(j["payload"], R"({"value":21.5,"unit":"C"})");

  pub.publish("direct/c1/cmd", "on");
  ASSERT_TRUE(normal.nextPublish(p));
  EXPECT_EQ(p.payload, "on");
  EXPECT_FALSE(legacy.nextPublish(p));
  EXPECT_FALSE(web.nextPublish(p));
}
#endif

#ifdef EXAMPLE_TICK_RELOAD_PATH
TEST_F(ExampleTest, TickAndReload)
{
  addUsers({ "mallory" });
  TemplateVariables::instance().set("site", "lab");
  auto plugin = load(EXAMPLE_TICK_RELOAD_PATH, { { "interval", "1" }, { "banned", "mallory" } });
  use(plugin);
  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("sub"), 0);
  EXPECT_EQ(sub.subscribe("broker/heartbeat"), std::vector<uint8_t>{ 0 });
  Client victim(*broker, &listener, MQTT_V5);
  ASSERT_EQ(victim.connect("victim"), 0);
  Client mallory(*broker, &listener, MQTT_V5);
  ASSERT_EQ(mallory.connect("m", true, std::string("mallory"), std::string("pw")), 0);

  TemplateVariables::instance().set("kick", "victim");
  plugin->tick(100000); // Starts the clock
  plugin->tick(100500); // Not due
  broker->processPosted();
  PublishPacket p;
  EXPECT_FALSE(sub.nextPublish(p));
  plugin->tick(101000);
  broker->processPosted();
  ASSERT_TRUE(sub.nextPublish(p));
  json j = json::parse(p.payload);
  EXPECT_EQ(j["uptime"], 1);
  EXPECT_EQ(j["connected"], 3);
  EXPECT_EQ(j["site"], "lab");
  EXPECT_TRUE(victim.closed());
  EXPECT_FALSE(mallory.closed());

  plugin->reload();
  broker->processPosted();
  EXPECT_TRUE(mallory.closed());
  EXPECT_FALSE(sub.closed());
  TemplateVariables::instance().erase("site");
}
#endif

#ifdef EXAMPLE_VSCP_PATH
TEST_F(ExampleTest, VscpMeasurements)
{
  use(load(EXAMPLE_VSCP_PATH, {}));
  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("dash"), 0);
  EXPECT_EQ(sub.subscribe("measurements/#"), std::vector<uint8_t>{ 0 });
  Client node(*broker, &listener, MQTT_V5);
  ASSERT_EQ(node.connect("node"), 0);

  // CLASS1.MEASUREMENT (10), TEMPERATURE (6): 22.5 °C as a float, sensor index 0
  node.publish("vscp/node/10/6",
               R"({"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpObId":0,"vscpTimeStamp":0,)"
               R"("vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02","vscpData":[168,65,180,0,0]})");
  node.publish("vscp/node/other", "not an event");
  broker->processPosted();
  const std::string base = "measurements/FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02/0/";
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, base + "10/6");
  EXPECT_EQ(p.payload, "22.5");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, base + "unit");
  EXPECT_EQ(p.payload, "1");
  EXPECT_FALSE(sub.nextPublish(p));
}
#endif

#ifdef EXAMPLE_MOSQUITTO_PATH
TEST_F(ExampleTest, MosquittoPlugin)
{
  auto mp = std::make_shared<MosquittoPlugin>();
  std::string error;
  ASSERT_TRUE(mp->load(EXAMPLE_MOSQUITTO_PATH, { { "users", "alice:secret1" } }, RIGHTS_USER, error)) << error;
  use(mp);

  Client alice(*broker, &listener, MQTT_V5);
  ASSERT_EQ(alice.connect("a1", true, std::string("alice"), std::string("secret1")), 0);
  Client wrong(*broker, &listener, MQTT_V5);
  EXPECT_EQ(wrong.connect("a2", true, std::string("alice"), std::string("x")), RC_BAD_USERNAME_OR_PASSWORD);
  EXPECT_EQ(pubAck(alice, "alice/x", "1"), 0);
  EXPECT_EQ(pubAck(alice, "bob/x", "1"), RC_NOT_AUTHORIZED);

  // MESSAGE: the publisher's client id in front of the payload
  EXPECT_EQ(alice.subscribe("stamp/#"), std::vector<uint8_t>{ 0 });
  Client other(*broker, &listener, MQTT_V5);
  ASSERT_EQ(other.connect("other"), 0);
  other.publish("stamp/x", "hi");
  PublishPacket p;
  ASSERT_TRUE(alice.nextPublish(p));
  EXPECT_EQ(p.payload, "other: hi");

  // CONTROL: kick a user
  EXPECT_EQ(other.subscribe("$CONTROL/example/v1/response"), std::vector<uint8_t>{ 0 });
  const std::string id = "other", user = "", none;
  ExtClient ec(id, user, none, none);
  mp->control(ec, "$CONTROL/example/v1", R"({"command":"kick","username":"alice"})");
  broker->processPosted();
  EXPECT_TRUE(alice.closed());
  ASSERT_TRUE(other.nextPublish(p));
  EXPECT_EQ(p.payload, R"({"result":"kicked"})");
}
#endif

///////////////////////////////////////////////////////////////////////////////
// The configuration examples (examples/broker/config)
//

#ifdef EXAMPLES_CONFIG_DIR

namespace {

json
exampleConfig(const std::string &name)
{
  std::ifstream in(std::string(EXAMPLES_CONFIG_DIR) + "/" + name);
  EXPECT_TRUE(in.good()) << name;
  json j = json::parse(in, nullptr, false);
  EXPECT_FALSE(j.is_discarded()) << name;
  return j;
}

} // namespace

TEST(ExampleConfig, AllParse)
{
  std::vector<std::string> files = { "rewrite.json", "plugins.json", "control-api.json", "bridge-primary.json" };
#ifndef WIN32
  files.push_back("mosquitto-plugins.json");
#endif
  for (auto const &f : files) {
    BrokerService svc;
    std::string error;
    EXPECT_TRUE(svc.configure(exampleConfig(f)["broker"], json(), error)) << f << ": " << error;
  }
}

TEST_F(ExampleTest, RewriteRules)
{
  json cfg = exampleConfig("rewrite.json")["broker"];
  for (auto &v : cfg["variables"].items()) {
    TemplateVariables::instance().set(v.key(), v.value().get<std::string>());
  }
  auto rw = std::make_shared<Rewriter>();
  std::string error;
  ASSERT_TRUE(rw->configure(cfg["rewrite"], error)) << error;
  addUsers({ "pager" });
  use(rw);

  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("sub"), 0);
  EXPECT_EQ(sub.subscribe("#", 2), std::vector<uint8_t>{ 2 });
  Client pub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(pub.connect("pub"), 0);
  PublishPacket p;

  // 1
  pub.publish("old/kitchen/temperature", "21");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "home/b1/kitchen/temperature");
  // 2
  pub.publish("sensor/s1/raw", "21.5");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "sensor/s1/value");
  json j = json::parse(p.payload);
  EXPECT_EQ(j["value"], 21.5);
  EXPECT_EQ(j["from"], "pub");
  // 3
  pub.publish("json/k/full", R"({"sensors":[{"value":22.1},{"value":40}]})");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "json/k/temperature");
  EXPECT_EQ(p.payload, "22.1");
  // 4
  pub.publish("vscp/node1",
              R"({"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpObId":0,"vscpTimeStamp":0,)"
              R"("vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02","vscpData":[168,65,180,0,0]})");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "home/vscp/FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02/10/6");
  // 5 and 7: protected/status is kept as it is, room/status is changed
  EXPECT_EQ(pubAck(pub, "protected/status", "p", 2), 0);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.qos, 2);
  pub.publish("protected/status", "kept", 1, true);
  ASSERT_TRUE(sub.nextPublish(p));
  pub.publish("room/status", "not kept", 2, true);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.qos, 1);
  Client late(*broker, &listener, MQTT_V5);
  ASSERT_EQ(late.connect("late"), 0);
  late.subscribe("+/status");
  ASSERT_TRUE(late.nextPublish(p));
  EXPECT_EQ(p.payload, "kept");
  EXPECT_FALSE(late.nextPublish(p));
  // 6
  Client tester(*broker, &listener, MQTT_V5);
  ASSERT_EQ(tester.connect("test-1"), 0);
  EXPECT_EQ(pubAck(tester, "debug/x", "d"), RC_NOT_AUTHORIZED);
  pub.publish("debug/x", "d");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "debug/x");
  // 8
  Client pager(*broker, &listener, MQTT_V5);
  ASSERT_EQ(pager.connect("pager-1", true, std::string("pager"), std::string("pw")), 0);
  EXPECT_EQ(pager.subscribe("alarm/#", 1), std::vector<uint8_t>{ 1 });
  pub.publish("alarm/fire", "smoke in the kitchen", 1);
  ASSERT_TRUE(pager.nextPublish(p));
  EXPECT_EQ(p.payload, "ALARM FIRE: smoke in the kitchen");
  EXPECT_EQ(p.qos, 0);
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "smoke in the kitchen");

  for (auto &v : cfg["variables"].items()) {
    TemplateVariables::instance().erase(v.key());
  }
}

#endif

///////////////////////////////////////////////////////////////////////////////
// The template examples of docs/internal_mqtt_broker_examples.md
//

TEST(ExampleTemplates, Cookbook)
{
  static const std::string id = "dev-7", user = "alice", addr = "10.0.0.1", lst = "main";
  ExtClient ec(id, user, addr, lst);
  Message m;
  m.topic   = "home/kitchen/temp";
  m.payload = R"({"value":21.5,"unit":"C","tags":["a","b"],"text":"say \"hi\""})";
  m.qos     = 1;
  Message v;
  v.topic   = "vscp/node";
  v.payload = R"({"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpObId":0,"vscpTimeStamp":0,)"
              R"("vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02","vscpData":[168,65,180,0,0]})";
  TemplateVariables::instance().set("site", "home");

  struct Case {
    const Message *msg;
    const char *text;
    const char *expected;
  };
  const Case cases[] = {
    { &m, "{{topic}}", "home/kitchen/temp" },
    { &m, "{{topic.0}}", "home" },
    { &m, "{{topic.2}}", "temp" },
    { &m, "[{{topic.5}}]", "[]" },
    { &m, "{{clientid}}@{{address}} on {{listener}}", "dev-7@10.0.0.1 on main" },
    { &m, "{{username|upper}}", "ALICE" },
    { &m, "qos {{qos}} retain {{retain}}", "qos 1 retain 0" },
    { &m, "{{json.value}}", "21.5" },
    { &m, "{{json.unit|lower}}", "c" },
    { &m, "{{json.tags.1}}", "b" },
    { &m, "{{json.tags}}", R"(["a","b"])" },
    { &m, "{{json.text}}", R"(say "hi")" },
    { &m, R"({"t":"{{json.text|json}}"})", R"({"t":"say \"hi\""})" },
    { &m, "[{{json.missing}}]", "[]" },
    { &m, "{{ json.value }}", "21.5" },
    { &m, "{{#json.value}}value {{json.value}}{{/json.value}}", "value 21.5" },
    { &m, "{{^json.missing}}no such field{{/json.missing}}", "no such field" },
    { &m, "{{site}}/{{var.site}}", "home/home" },
    { &m, "{{json.unit|base64}}", "Qw==" },
    { &m, "a{{! a comment }}b", "ab" },
    { &v, "{{vscp.class}}:{{vscp.type}}", "10:6" },
    { &v, "{{vscp.guid}}", "FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02" },
    { &v, "{{vscp.nickname}}", "2" },
    { &v, "{{vscp.value}} {{vscp.unit}} {{vscp.sensorindex}}", "22.5 1 0" },
    { &v, "{{vscp.sizedata}}", "5" },
    { &m, "[{{vscp.class}}]", "[]" },
  };
  for (auto const &c : cases) {
    Template t;
    std::string error, out;
    ASSERT_TRUE(t.compile(c.text, error)) << c.text << ": " << error;
    MessageContext ctx(&ec, c.msg);
    t.render(ctx, out);
    EXPECT_EQ(out, c.expected) << c.text;
  }
  // An event with a date: frame version 1, a time stamp in nanoseconds
  Message d;
  d.topic   = "vscp/node";
  d.payload = R"({"vscpHead":0,"vscpClass":20,"vscpType":3,"obid":7,"timestamp_ns":1767323045000000000,)"
              R"("vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:05","vscpData":[1,2,3]})";
  Message e;
  e.topic   = "vscp/node";
  e.payload = R"({"vscpHead":0,"vscpClass":20,"vscpType":3,"vscpObId":9,"vscpDateTime":"2026-01-02T03:04:05Z",)"
              R"("vscpTimeStamp":250,"vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:05","vscpData":[1]})";
  const Case more[] = {
    { &d, "{{vscp.datetime}}", "2026-01-02T03:04:05Z" },
    { &d, "{{vscp.timestamp_ns}}", "1767323045000000000" },
    { &d, "[{{vscp.timestamp}}]", "[]" },
    { &d, "{{vscp.head}}", "256" },
    { &d, "{{vscp.obid}}", "7" },
    { &d, "{{vscp.data}}", "1,2,3" },
    { &d, "[{{vscp.value}}]", "[]" },
    // The legacy keys, with a date (one month late before vscp b77097bc)
    { &e, "{{vscp.datetime}} {{vscp.obid}}", "2026-01-02T03:04:05Z 9" },
    { &e, "{{vscp.timestamp_ns}}", "1767323045000250000" },
  };
  for (auto const &c : more) {
    Template t;
    std::string error, out;
    ASSERT_TRUE(t.compile(c.text, error)) << c.text << ": " << error;
    MessageContext ctx(&ec, c.msg);
    t.render(ctx, out);
    EXPECT_EQ(out, c.expected) << c.text;
  }
  // Now, in UTC
  Template t;
  std::string error, out;
  ASSERT_TRUE(t.compile("{{isotime}} {{date}} {{time}} {{timestamp}} {{timestamp_ms}}", error));
  MessageContext ctx(&ec, &m);
  t.render(ctx, out);
  EXPECT_EQ(out.size(), std::string("2026-12-27T14:06:12Z 2026-12-27 14:06:12 1798380372 1798380372338").size()) << out;
  TemplateVariables::instance().erase("site");
}

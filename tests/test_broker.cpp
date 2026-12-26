// Tests of the broker core through a fake network link
//
// The MIT License (MIT) - Copyright © 2000-2026 Ake Hedman, the VSCP project

#include <gtest/gtest.h>

#include "mqtt_auth.h"
#include "mqtt_broker.h"
#include "mqtt_packet.h"

#include <sodium.h>

#include <cstdio>
#include <deque>
#include <memory>

using namespace vscpbroker;
using json = nlohmann::json;

namespace {

class FakeLink : public ClientLink {
public:
  std::string in;
  bool closed = false;
  std::string addr = "127.0.0.1";
  std::string identity;
  void send(const std::string &bytes) override { in += bytes; }
  void close(void) override { closed = true; }
  std::string remoteAddress(void) const override { return addr; }
  std::string certificateIdentity(void) const override { return identity; }
};

struct Clock {
  int64_t ms   = 1000000;
  int64_t wall = 1700000000;
  void advance(int64_t seconds)
  {
    ms += seconds * 1000;
    wall += seconds;
  }
};

class Client {
public:
  Client(Broker &b, ListenerSettings *l, uint8_t version = MQTT_V311, const std::string &addr = "127.0.0.1")
    : m_b(b), m_version(version)
  {
    m_link.addr = addr;
    m_conn      = m_b.connectionOpened(&m_link, l);
  }
  ~Client() { drop(); }

  void drop(void)
  {
    if (m_conn) {
      m_b.connectionClosed(m_conn);
      m_conn = nullptr;
    }
  }

  void raw(const std::string &bytes)
  {
    ASSERT_NE(m_conn, nullptr);
    m_b.dataReceived(m_conn, bytes.data(), bytes.size());
  }

  /// Returns the CONNACK reason (or return code), and session present
  int connect(const std::string &id,
              bool clean                             = true,
              std::optional<std::string> user        = std::nullopt,
              std::optional<std::string> pass        = std::nullopt,
              std::optional<Will> will               = std::nullopt,
              const Properties &props                = Properties(),
              bool *sessionPresent                   = nullptr,
              uint16_t keepAlive                     = 60)
  {
    ConnectPacket c;
    c.protocolName = m_version == MQTT_V31 ? "MQIsdp" : "MQTT";
    c.version      = m_version;
    c.cleanStart   = clean;
    c.keepAlive    = keepAlive;
    c.clientId     = id;
    c.username     = user;
    c.password     = pass;
    c.will         = will;
    c.props        = props;
    raw(encodeConnect(c));
    RawPacket p;
    if (!next(p) || p.type != CONNACK || p.body.size() < 2) {
      return -1;
    }
    if (sessionPresent) {
      *sessionPresent = (p.body[0] & 1) != 0;
    }
    m_connackBody = p.body;
    return (uint8_t) p.body[1];
  }

  std::vector<uint8_t> subscribe(const std::vector<SubscriptionRequest> &topics, uint32_t subId = 0)
  {
    SubscribePacket s;
    s.packetId = ++m_pid;
    s.topics   = topics;
    if (subId) {
      s.props.subscriptionIds.push_back(subId);
    }
    raw(encodeSubscribe(m_version, s));
    RawPacket p;
    std::vector<uint8_t> codes;
    while (next(p)) {
      if (p.type == SUBACK) {
        size_t pos = 2;
        if (m_version == MQTT_V5) {
          pos += 1 + (uint8_t) p.body[2]; // Short property lengths only in these tests
        }
        for (; pos < p.body.size(); pos++) {
          codes.push_back((uint8_t) p.body[pos]);
        }
        break;
      }
      m_pending.push_back(p);
    }
    return codes;
  }

  std::vector<uint8_t> subscribe(const std::string &filter, uint8_t qos = 0)
  {
    SubscriptionRequest r;
    r.filter = filter;
    r.qos    = qos;
    return subscribe(std::vector<SubscriptionRequest>{ r });
  }

  uint16_t publish(const std::string &topic,
                   const std::string &payload,
                   uint8_t qos              = 0,
                   bool retain              = false,
                   const Properties &props  = Properties())
  {
    PublishPacket p;
    p.topic   = topic;
    p.payload = payload;
    p.qos     = qos;
    p.retain  = retain;
    p.props   = props;
    if (qos) {
      p.packetId = ++m_pid;
    }
    raw(encodePublish(m_version, p));
    return p.packetId;
  }

  void ack(uint8_t type, uint16_t id)
  {
    AckPacket a;
    a.type     = type;
    a.packetId = id;
    raw(encodeAck(m_version, a));
  }

  void disconnect(uint8_t reason = RC_SUCCESS, const Properties &props = Properties())
  {
    raw(encodeClientDisconnect(m_version, reason, props));
  }

  bool next(RawPacket &p)
  {
    if (!m_pending.empty()) {
      p = m_pending.front();
      m_pending.pop_front();
      return true;
    }
    if (!m_link.in.empty()) {
      m_dec.append(m_link.in.data(), m_link.in.size());
      m_link.in.clear();
    }
    return m_dec.next(p) == FrameDecoder::PACKET;
  }

  /// Next PUBLISH (other packets are skipped)
  bool nextPublish(PublishPacket &pub)
  {
    RawPacket p;
    while (next(p)) {
      if (p.type == PUBLISH) {
        DecodeError err;
        return decodePublish(p, m_version, pub, err, false);
      }
    }
    return false;
  }

  bool nextAck(uint8_t type, AckPacket &a)
  {
    RawPacket p;
    while (next(p)) {
      if (p.type == type) {
        DecodeError err;
        return decodeAck(p, m_version, a, err);
      }
    }
    return false;
  }

  bool closed(void) const { return m_link.closed; }
  FakeLink &link(void) { return m_link; }
  const std::string &connackBody(void) const { return m_connackBody; }

private:
  Broker &m_b;
  uint8_t m_version;
  FakeLink m_link;
  Broker::Connection *m_conn = nullptr;
  FrameDecoder m_dec;
  std::deque<RawPacket> m_pending;
  uint16_t m_pid = 0;
  std::string m_connackBody;
};

class BrokerTest : public ::testing::Test {
protected:
  void SetUp() override
  {
    auth.setAllowAnonymous(true);
    auth.setAnonymousRights(RIGHTS_ADMIN);
    make();
  }

  void make(void)
  {
    broker.reset(new Broker(settings, auth));
    broker->nowMs   = [this]() { return clock.ms; };
    broker->nowWall = [this]() { return clock.wall; };
  }

  void advance(int64_t seconds)
  {
    clock.advance(seconds);
    broker->tick();
  }

  Clock clock;
  BrokerSettings settings;
  AuthManager auth;
  ListenerSettings listener;
  std::unique_ptr<Broker> broker;
};

Properties
sessionExpiry(uint32_t s)
{
  Properties p;
  p.sessionExpiry = s;
  return p;
}

} // namespace

TEST_F(BrokerTest, ConnectAndPing)
{
  Client c(*broker, &listener);
  EXPECT_EQ(c.connect("c1"), 0);
  c.raw(encodePingreq());
  RawPacket p;
  ASSERT_TRUE(c.next(p));
  EXPECT_EQ(p.type, PINGRESP);
}

TEST_F(BrokerTest, FirstPacketMustBeConnect)
{
  Client c(*broker, &listener);
  c.raw(encodePingreq());
  EXPECT_TRUE(c.closed());
}

TEST_F(BrokerTest, SecondConnectIsProtocolError)
{
  Client c(*broker, &listener);
  EXPECT_EQ(c.connect("c1"), 0);
  ConnectPacket cp;
  cp.protocolName = "MQTT";
  cp.clientId     = "c1";
  c.raw(encodeConnect(cp));
  EXPECT_TRUE(c.closed());
}

TEST_F(BrokerTest, ZeroLengthClientId)
{
  Client a(*broker, &listener);
  EXPECT_EQ(a.connect("", true), 0);

  Client b(*broker, &listener);
  EXPECT_EQ(b.connect("", false), 2); // 3.1.1: identifier rejected without clean session

  Client c(*broker, &listener, MQTT_V5);
  EXPECT_EQ(c.connect(""), 0);
  // Assigned Client Identifier property is in the CONNACK
  EXPECT_NE(c.connackBody().find(settings.autoIdPrefix), std::string::npos);
}

TEST_F(BrokerTest, PublishSubscribeQos0)
{
  Client sub(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  EXPECT_EQ(sub.subscribe("a/+"), std::vector<uint8_t>{ 0 });
  pub.publish("a/b", "hello");
  pub.publish("x/y", "nope");
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "a/b");
  EXPECT_EQ(p.payload, "hello");
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, Qos1Flow)
{
  Client sub(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  sub.subscribe("t", 1);
  uint16_t id = pub.publish("t", "m", 1);
  AckPacket a;
  ASSERT_TRUE(pub.nextAck(PUBACK, a));
  EXPECT_EQ(a.packetId, id);
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.qos, 1);
  EXPECT_NE(p.packetId, 0);
  sub.ack(PUBACK, p.packetId);
}

TEST_F(BrokerTest, QosDowngradedToSubscription)
{
  Client sub(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  sub.subscribe("t", 0);
  pub.publish("t", "m", 2);
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.qos, 0);
}

TEST_F(BrokerTest, Qos2ExactlyOnce)
{
  Client sub(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  sub.subscribe("t", 2);

  PublishPacket pp;
  pp.topic    = "t";
  pp.payload  = "once";
  pp.qos      = 2;
  pp.packetId = 10;
  pub.raw(encodePublish(MQTT_V311, pp));
  pp.dup = true;
  pub.raw(encodePublish(MQTT_V311, pp)); // Resent before PUBREL: not delivered twice
  AckPacket a;
  ASSERT_TRUE(pub.nextAck(PUBREC, a));
  ASSERT_TRUE(pub.nextAck(PUBREC, a));
  pub.ack(PUBREL, 10);
  ASSERT_TRUE(pub.nextAck(PUBCOMP, a));
  EXPECT_EQ(a.packetId, 10);

  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.qos, 2);
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, Qos2OutgoingFlow)
{
  Client sub(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  sub.subscribe("t", 2);
  pub.publish("t", "x", 2);
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  sub.ack(PUBREC, p.packetId);
  AckPacket rel;
  ASSERT_TRUE(sub.nextAck(PUBREL, rel));
  EXPECT_EQ(rel.packetId, p.packetId);
  sub.ack(PUBCOMP, p.packetId);
}

TEST_F(BrokerTest, RetainedMessages)
{
  Client pub(*broker, &listener);
  ASSERT_EQ(pub.connect("pub"), 0);
  pub.publish("r/1", "one", 0, true);
  pub.publish("r/2", "two", 1, true);
  pub.publish("r/3", "three", 0, true);
  pub.publish("r/3", "", 0, true); // Clears it
  EXPECT_EQ(broker->retainedCount(), 2u);

  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("r/#", 1);
  int n = 0;
  PublishPacket p;
  while (sub.nextPublish(p)) {
    EXPECT_TRUE(p.retain);
    n++;
  }
  EXPECT_EQ(n, 2);
}

TEST_F(BrokerTest, RetainHandlingV5)
{
  Client pub(*broker, &listener);
  ASSERT_EQ(pub.connect("pub"), 0);
  pub.publish("r", "x", 0, true);

  Client sub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("sub"), 0);
  SubscriptionRequest r;
  r.filter         = "r";
  r.retainHandling = 2; // Never
  sub.subscribe(std::vector<SubscriptionRequest>{ r });
  PublishPacket p;
  EXPECT_FALSE(sub.nextPublish(p));

  r.retainHandling = 1; // Only when new: it exists, so nothing
  sub.subscribe(std::vector<SubscriptionRequest>{ r });
  EXPECT_FALSE(sub.nextPublish(p));

  r.retainHandling = 0;
  sub.subscribe(std::vector<SubscriptionRequest>{ r });
  EXPECT_TRUE(sub.nextPublish(p));
}

TEST_F(BrokerTest, RetainAsPublishedAndNoLocal)
{
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(c.connect("c"), 0);
  SubscriptionRequest a;
  a.filter            = "t";
  a.noLocal           = true;
  SubscriptionRequest b;
  b.filter            = "u";
  b.retainAsPublished = true;
  c.subscribe(std::vector<SubscriptionRequest>{ a, b });
  c.publish("t", "mine");
  PublishPacket p;
  EXPECT_FALSE(c.nextPublish(p));
  c.publish("u", "x", 0, true);
  ASSERT_TRUE(c.nextPublish(p));
  EXPECT_TRUE(p.retain);
}

TEST_F(BrokerTest, LastWill)
{
  Client w(*broker, &listener);
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("will/#");
  Will will;
  will.topic   = "will/w";
  will.payload = "gone";
  ASSERT_EQ(w.connect("w", true, std::nullopt, std::nullopt, will), 0);
  w.drop(); // Network gone without DISCONNECT
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "gone");
}

TEST_F(BrokerTest, NoWillOnCleanDisconnect)
{
  Client w(*broker, &listener);
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("will/#");
  Will will;
  will.topic   = "will/w";
  will.payload = "gone";
  ASSERT_EQ(w.connect("w", true, std::nullopt, std::nullopt, will), 0);
  w.disconnect();
  w.drop();
  PublishPacket p;
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, DisconnectWithWillV5)
{
  Client w(*broker, &listener, MQTT_V5);
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("will/#");
  Will will;
  will.topic   = "will/w";
  will.payload = "gone";
  ASSERT_EQ(w.connect("w", true, std::nullopt, std::nullopt, will), 0);
  w.disconnect(RC_DISCONNECT_WITH_WILL);
  w.drop();
  PublishPacket p;
  EXPECT_TRUE(sub.nextPublish(p));
}

TEST_F(BrokerTest, WillDelay)
{
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("will/#");
  Will will;
  will.topic           = "will/w";
  will.payload         = "late";
  will.props.willDelay = 10;
  {
    Client w(*broker, &listener, MQTT_V5);
    ASSERT_EQ(w.connect("w", true, std::nullopt, std::nullopt, will, sessionExpiry(60)), 0);
  }
  PublishPacket p;
  EXPECT_FALSE(sub.nextPublish(p));
  advance(5);
  EXPECT_FALSE(sub.nextPublish(p));
  advance(6);
  EXPECT_TRUE(sub.nextPublish(p));
}

TEST_F(BrokerTest, WillDelayCancelledByReconnect)
{
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("will/#");
  Will will;
  will.topic           = "will/w";
  will.payload         = "late";
  will.props.willDelay = 10;
  {
    Client w(*broker, &listener, MQTT_V5);
    ASSERT_EQ(w.connect("w", false, std::nullopt, std::nullopt, will, sessionExpiry(60)), 0);
  }
  advance(2);
  Client w2(*broker, &listener, MQTT_V5);
  ASSERT_EQ(w2.connect("w", false, std::nullopt, std::nullopt, std::nullopt, sessionExpiry(60)), 0);
  advance(20);
  PublishPacket p;
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, PersistentSessionQueues)
{
  {
    Client s(*broker, &listener);
    ASSERT_EQ(s.connect("p", false), 0);
    s.subscribe("q", 1);
    s.disconnect();
  }
  Client pub(*broker, &listener);
  ASSERT_EQ(pub.connect("pub"), 0);
  pub.publish("q", "m1", 1);
  pub.publish("q", "m2", 0); // QoS 0 is not queued by default
  pub.publish("q", "m3", 1);

  Client s(*broker, &listener);
  bool present = false;
  ASSERT_EQ(s.connect("p", false, std::nullopt, std::nullopt, std::nullopt, Properties(), &present), 0);
  EXPECT_TRUE(present);
  PublishPacket p;
  ASSERT_TRUE(s.nextPublish(p));
  EXPECT_EQ(p.payload, "m1");
  ASSERT_TRUE(s.nextPublish(p));
  EXPECT_EQ(p.payload, "m3");
  EXPECT_FALSE(s.nextPublish(p));
}

TEST_F(BrokerTest, UnackedResentOnReconnect)
{
  Client pub(*broker, &listener);
  ASSERT_EQ(pub.connect("pub"), 0);
  {
    Client s(*broker, &listener);
    ASSERT_EQ(s.connect("p", false), 0);
    s.subscribe("q", 1);
    pub.publish("q", "m1", 1);
    PublishPacket p;
    ASSERT_TRUE(s.nextPublish(p));
    // No PUBACK, connection lost
  }
  Client s(*broker, &listener);
  ASSERT_EQ(s.connect("p", false), 0);
  PublishPacket p;
  ASSERT_TRUE(s.nextPublish(p));
  EXPECT_EQ(p.payload, "m1");
  EXPECT_TRUE(p.dup);
}

TEST_F(BrokerTest, CleanSessionDropsState)
{
  {
    Client s(*broker, &listener);
    ASSERT_EQ(s.connect("p", false), 0);
    s.subscribe("q", 1);
  }
  Client s(*broker, &listener);
  bool present = true;
  ASSERT_EQ(s.connect("p", true, std::nullopt, std::nullopt, std::nullopt, Properties(), &present), 0);
  EXPECT_FALSE(present);
  Client pub(*broker, &listener);
  ASSERT_EQ(pub.connect("pub"), 0);
  pub.publish("q", "m", 1);
  PublishPacket p;
  EXPECT_FALSE(s.nextPublish(p));
}

TEST_F(BrokerTest, SessionExpiryV5)
{
  {
    Client s(*broker, &listener, MQTT_V5);
    ASSERT_EQ(s.connect("e", false, std::nullopt, std::nullopt, std::nullopt, sessionExpiry(30)), 0);
    s.subscribe("q", 1);
  }
  EXPECT_EQ(broker->sessionCount(), 1u);
  advance(31);
  EXPECT_EQ(broker->sessionCount(), 0u);
}

TEST_F(BrokerTest, Takeover)
{
  Client a(*broker, &listener, MQTT_V5);
  ASSERT_EQ(a.connect("same"), 0);
  Client b(*broker, &listener, MQTT_V5);
  ASSERT_EQ(b.connect("same"), 0);
  EXPECT_TRUE(a.closed());
  RawPacket p;
  ASSERT_TRUE(a.next(p));
  EXPECT_EQ(p.type, DISCONNECT);
  EXPECT_EQ((uint8_t) p.body[0], RC_SESSION_TAKEN_OVER);
}

TEST_F(BrokerTest, KeepAliveTimeout)
{
  Client c(*broker, &listener);
  ASSERT_EQ(c.connect("k", true, std::nullopt, std::nullopt, std::nullopt, Properties(), nullptr, 10), 0);
  advance(14);
  EXPECT_FALSE(c.closed());
  advance(2); // 1.5 x keep alive
  EXPECT_TRUE(c.closed());
}

TEST_F(BrokerTest, ConnectTimeout)
{
  Client c(*broker, &listener);
  advance(settings.connectTimeout + 1);
  EXPECT_TRUE(c.closed());
}

TEST_F(BrokerTest, SharedSubscriptionRoundRobin)
{
  Client s1(*broker, &listener, MQTT_V5);
  Client s2(*broker, &listener, MQTT_V5);
  Client pub(*broker, &listener);
  ASSERT_EQ(s1.connect("s1"), 0);
  ASSERT_EQ(s2.connect("s2"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  s1.subscribe("$share/g/jobs/#");
  s2.subscribe("$share/g/jobs/#");
  for (int i = 0; i < 10; i++) {
    pub.publish("jobs/x", std::to_string(i));
  }
  int n1 = 0, n2 = 0;
  PublishPacket p;
  while (s1.nextPublish(p)) {
    n1++;
  }
  while (s2.nextPublish(p)) {
    n2++;
  }
  EXPECT_EQ(n1 + n2, 10);
  EXPECT_EQ(n1, 5);
}

TEST_F(BrokerTest, OverlappingSubscriptionsOneCopyV5)
{
  Client c(*broker, &listener, MQTT_V5);
  Client pub(*broker, &listener);
  ASSERT_EQ(c.connect("c"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  SubscriptionRequest a, b;
  a.filter = "a/#";
  a.qos    = 0;
  b.filter = "a/+";
  b.qos    = 1;
  c.subscribe(std::vector<SubscriptionRequest>{ a, b }, 7);
  pub.publish("a/b", "x", 1);
  PublishPacket p;
  ASSERT_TRUE(c.nextPublish(p));
  EXPECT_EQ(p.qos, 1);
  EXPECT_FALSE(c.nextPublish(p));
}

TEST_F(BrokerTest, SubscriptionIdentifier)
{
  Client c(*broker, &listener, MQTT_V5);
  Client pub(*broker, &listener);
  ASSERT_EQ(c.connect("c"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  SubscriptionRequest a;
  a.filter = "s/#";
  c.subscribe(std::vector<SubscriptionRequest>{ a }, 99);
  pub.publish("s/1", "x");
  PublishPacket p;
  ASSERT_TRUE(c.nextPublish(p));
  ASSERT_EQ(p.props.subscriptionIds.size(), 1u);
  EXPECT_EQ(p.props.subscriptionIds[0], 99u);
}

TEST_F(BrokerTest, TopicAliasFromClient)
{
  Client sub(*broker, &listener);
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(c.connect("c"), 0);
  sub.subscribe("alias/t");
  Properties a;
  a.topicAlias = 1;
  c.publish("alias/t", "first", 0, false, a);
  c.publish("", "second", 0, false, a);
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "first");
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "alias/t");
  EXPECT_EQ(p.payload, "second");
}

TEST_F(BrokerTest, BadTopicAliasDisconnects)
{
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(c.connect("c"), 0);
  Properties a;
  a.topicAlias = 1;
  c.publish("", "unknown alias", 0, false, a);
  EXPECT_TRUE(c.closed());
}

TEST_F(BrokerTest, MessageExpiry)
{
  {
    Client s(*broker, &listener, MQTT_V5);
    ASSERT_EQ(s.connect("p", false, std::nullopt, std::nullopt, std::nullopt, sessionExpiry(1000)), 0);
    s.subscribe("q", 1);
  }
  Client pub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(pub.connect("pub"), 0);
  Properties e;
  e.messageExpiry = 5;
  pub.publish("q", "short", 1, false, e);
  pub.publish("q", "long", 1);
  advance(10);
  Client s(*broker, &listener, MQTT_V5);
  ASSERT_EQ(s.connect("p", false, std::nullopt, std::nullopt, std::nullopt, sessionExpiry(1000)), 0);
  PublishPacket p;
  ASSERT_TRUE(s.nextPublish(p));
  EXPECT_EQ(p.payload, "long");
  EXPECT_FALSE(s.nextPublish(p));
}

TEST_F(BrokerTest, NoMatchingSubscribersV5)
{
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(c.connect("c"), 0);
  c.publish("nobody/here", "x", 1);
  AckPacket a;
  ASSERT_TRUE(c.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NO_MATCHING_SUBSCRIBERS);
}

TEST_F(BrokerTest, ClientCanNotPublishSys)
{
  Client sub(*broker, &listener);
  Client c(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(c.connect("c"), 0);
  sub.subscribe("$SYS/fake");
  c.publish("$SYS/fake", "x");
  PublishPacket p;
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, SysTopics)
{
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("$SYS/broker/#");
  advance(settings.sysInterval + 1);
  bool version = false, clients = false;
  PublishPacket p;
  while (sub.nextPublish(p)) {
    if (p.topic == "$SYS/broker/version") {
      version = true;
    }
    if (p.topic == "$SYS/broker/clients/connected") {
      clients = true;
      EXPECT_EQ(p.payload, "1");
    }
  }
  EXPECT_TRUE(version);
  EXPECT_TRUE(clients);
}

TEST_F(BrokerTest, MountPoint)
{
  ListenerSettings mounted;
  mounted.mountPoint = "site1/";
  Client m(*broker, &mounted);
  Client sub(*broker, &listener);
  ASSERT_EQ(m.connect("m"), 0);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("#");
  m.subscribe("t");
  m.publish("t", "x");
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "site1/t");
  ASSERT_TRUE(m.nextPublish(p));
  EXPECT_EQ(p.topic, "t"); // Mount point removed again
}

TEST_F(BrokerTest, MaxQos)
{
  settings.maxQos = 1;
  make();
  Client c(*broker, &listener);
  ASSERT_EQ(c.connect("c"), 0);
  EXPECT_EQ(c.subscribe("t", 2), std::vector<uint8_t>{ 1 });
}

TEST_F(BrokerTest, InvalidFilterRefused)
{
  Client c(*broker, &listener, MQTT_V5);
  ASSERT_EQ(c.connect("c"), 0);
  EXPECT_EQ(c.subscribe("a/#/b"), std::vector<uint8_t>{ RC_TOPIC_FILTER_INVALID });
}

TEST_F(BrokerTest, Unsubscribe)
{
  Client c(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(c.connect("c"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  c.subscribe("t");
  UnsubscribePacket u;
  u.packetId = 50;
  u.topics   = { "t" };
  c.raw(encodeUnsubscribe(MQTT_V311, u));
  RawPacket p;
  ASSERT_TRUE(c.next(p));
  EXPECT_EQ(p.type, UNSUBACK);
  pub.publish("t", "x");
  PublishPacket pp;
  EXPECT_FALSE(c.nextPublish(pp));
  EXPECT_EQ(broker->subscriptionCount(), 0u);
}

TEST_F(BrokerTest, InflightLimitQueues)
{
  settings.maxInflightMessages = 2;
  make();
  Client s(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(s.connect("s"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  s.subscribe("t", 1);
  for (int i = 0; i < 5; i++) {
    pub.publish("t", std::to_string(i), 1);
  }
  std::vector<PublishPacket> got;
  PublishPacket p;
  while (s.nextPublish(p)) {
    got.push_back(p);
  }
  ASSERT_EQ(got.size(), 2u);
  s.ack(PUBACK, got[0].packetId);
  ASSERT_TRUE(s.nextPublish(p));
  EXPECT_EQ(p.payload, "2");
}

TEST_F(BrokerTest, Authentication)
{
  ASSERT_GE(sodium_init(), 0);
  char hash[crypto_pwhash_STRBYTES];
  ASSERT_EQ(crypto_pwhash_str(hash, "pw", 2, crypto_pwhash_OPSLIMIT_MIN, crypto_pwhash_MEMLIMIT_MIN), 0);
  json users = json::array();
  users.push_back({ { "username", "u" }, { "password", hash }, { "privilege", "user" } });
  std::string error;
  auth.setAllowAnonymous(false);
  ASSERT_TRUE(auth.loadRemoteUsers(users, error));
  make();

  Client a(*broker, &listener);
  EXPECT_EQ(a.connect("a"), 5); // Not authorized (3.1.1)
  Client b(*broker, &listener);
  EXPECT_EQ(b.connect("b", true, std::string("u"), std::string("bad")), 4);
  Client c(*broker, &listener);
  EXPECT_EQ(c.connect("c", true, std::string("u"), std::string("pw")), 0);
  Client d(*broker, &listener, MQTT_V5);
  EXPECT_EQ(d.connect("d", true, std::string("u"), std::string("bad")), RC_BAD_USERNAME_OR_PASSWORD);
}

TEST_F(BrokerTest, AclOnPublishAndDelivery)
{
  json acl = json::parse(R"([
    { "user": "$anonymous", "topic": "open/#", "access": "readwrite" },
    { "user": "$anonymous", "topic": "ro/#", "access": "read" }
  ])");
  std::string error;
  ASSERT_TRUE(auth.loadAclJson(acl, error));
  make();
  Client sub(*broker, &listener, MQTT_V5);
  Client pub(*broker, &listener, MQTT_V5);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  EXPECT_EQ(sub.subscribe("open/#"), std::vector<uint8_t>{ 0 });
  EXPECT_EQ(sub.subscribe("closed/#"), std::vector<uint8_t>{ RC_NOT_AUTHORIZED });
  sub.subscribe("ro/#");
  pub.publish("open/a", "x");
  pub.publish("ro/a", "y", 1);
  AckPacket a;
  ASSERT_TRUE(pub.nextAck(PUBACK, a));
  EXPECT_EQ(a.reason, RC_NOT_AUTHORIZED);
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "open/a");
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, VscpSendRight)
{
  settings.checkVscpRights = true;
  auth.setAnonymousRights(RIGHT_RCV_EVENT); // May receive, may not send
  make();
  Client sub(*broker, &listener);
  Client pub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  ASSERT_EQ(pub.connect("pub"), 0);
  sub.subscribe("vscp/#");
  pub.publish("vscp/ev",
              R"({"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpGuid":"00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01","vscpData":[]})");
  pub.publish("vscp/text", "plain text is not an event");
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.topic, "vscp/text");
  EXPECT_FALSE(sub.nextPublish(p));
}

TEST_F(BrokerTest, PublishHookAndInjectedMessages)
{
  std::vector<std::string> routed;
  broker->setRouteHook([&](const MessagePtr &m) { routed.push_back(m->topic); });
  Client sub(*broker, &listener);
  ASSERT_EQ(sub.connect("sub"), 0);
  sub.subscribe("in/#");
  Message m;
  m.topic   = "in/x";
  m.payload = "from bridge";
  broker->post([&]() { broker->publish(m); });
  broker->processPosted();
  PublishPacket p;
  ASSERT_TRUE(sub.nextPublish(p));
  EXPECT_EQ(p.payload, "from bridge");
  ASSERT_EQ(routed.size(), 1u);
}

TEST_F(BrokerTest, SaveAndLoadState)
{
  std::string path = ::testing::TempDir() + "broker-state.json";
  {
    Client s(*broker, &listener);
    ASSERT_EQ(s.connect("persist", false), 0);
    s.subscribe("q/#", 1);
    s.disconnect();
  }
  Client pub(*broker, &listener);
  ASSERT_EQ(pub.connect("pub"), 0);
  pub.publish("keep", std::string("bin\0ary", 7), 1, true);
  pub.publish("q/1", "queued", 1);
  pub.drop();
  std::string error;
  ASSERT_TRUE(broker->saveState(path, error)) << error;

  make(); // A new broker, as after a restart
  ASSERT_TRUE(broker->loadState(path, error)) << error;
  EXPECT_EQ(broker->retainedCount(), 1u);

  Client s(*broker, &listener);
  bool present = false;
  ASSERT_EQ(s.connect("persist", false, std::nullopt, std::nullopt, std::nullopt, Properties(), &present), 0);
  EXPECT_TRUE(present);
  PublishPacket p;
  ASSERT_TRUE(s.nextPublish(p));
  EXPECT_EQ(p.payload, "queued");

  Client r(*broker, &listener);
  ASSERT_EQ(r.connect("r"), 0);
  r.subscribe("keep");
  ASSERT_TRUE(r.nextPublish(p));
  EXPECT_EQ(p.payload, std::string("bin\0ary", 7));
  std::remove(path.c_str());
}

TEST_F(BrokerTest, MalformedInputDisconnects)
{
  Client c(*broker, &listener);
  ASSERT_EQ(c.connect("c"), 0);
  c.raw(std::string("\xf0\x00", 2)); // AUTH is not 3.1.1
  EXPECT_TRUE(c.closed());
}

TEST_F(BrokerTest, MaxConnections)
{
  ListenerSettings small;
  small.maxConnections = 1;
  Client a(*broker, &small);
  ASSERT_EQ(a.connect("a"), 0);
  Client b(*broker, &small);
  EXPECT_TRUE(b.closed());
}

// broker_harness.h
//
// A fake network link and an MQTT client for tests of the broker core.
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

#ifndef MQTTVSCPD_TESTS_BROKER_HARNESS_H
#define MQTTVSCPD_TESTS_BROKER_HARNESS_H

#include <gtest/gtest.h>

#include "mqtt_auth.h"
#include "mqtt_broker.h"
#include "mqtt_packet.h"

#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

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
  size_t backlog = 0; // Packets a test pretends are still waiting to be sent
  bool backlogFull(size_t maxPackets, size_t maxBytes) override
  {
    (void) maxBytes;
    return maxPackets && backlog >= maxPackets;
  }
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
    // Other packets are kept for later; they are put back only after the
    // loop, as next() takes pending packets first and would get them again
    std::deque<RawPacket> other;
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
      other.push_back(p);
    }
    m_pending.insert(m_pending.begin(), other.begin(), other.end());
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

inline Properties
sessionExpiry(uint32_t s)
{
  Properties p;
  p.sessionExpiry = s;
  return p;
}

} // namespace

#endif

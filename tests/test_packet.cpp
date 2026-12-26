// Tests of the MQTT packet encoders and decoders
//
// The MIT License (MIT) - Copyright © 2000-2026 Ake Hedman, the VSCP project

#include <gtest/gtest.h>

#include "mqtt_packet.h"

using namespace vscpbroker;

namespace {

RawPacket
frame(const std::string &bytes)
{
  FrameDecoder d;
  d.append(bytes.data(), bytes.size());
  RawPacket raw;
  EXPECT_EQ(d.next(raw), FrameDecoder::PACKET);
  EXPECT_EQ(d.buffered(), 0u);
  return raw;
}

} // namespace

TEST(Packet, VarInt)
{
  std::string s;
  writeVarInt(s, 0);
  EXPECT_EQ(s, std::string("\x00", 1));
  s.clear();
  writeVarInt(s, 127);
  EXPECT_EQ(s, "\x7f");
  s.clear();
  writeVarInt(s, 128);
  EXPECT_EQ(s, "\x80\x01");
  s.clear();
  writeVarInt(s, 268435455);
  EXPECT_EQ(s, "\xff\xff\xff\x7f");
}

TEST(Packet, FrameSplitting)
{
  PublishPacket p;
  p.topic   = "a/b";
  p.payload = std::string(300, 'x');
  std::string bytes = encodePublish(MQTT_V311, p) + encodePingreq();

  FrameDecoder d;
  RawPacket raw;
  for (size_t i = 0; i < bytes.size() - 2; i++) {
    d.append(&bytes[i], 1);
    if (d.next(raw) == FrameDecoder::PACKET) {
      EXPECT_EQ(raw.type, PUBLISH);
    }
  }
  d.append(&bytes[bytes.size() - 2], 2);
  ASSERT_EQ(d.next(raw), FrameDecoder::PACKET);
  EXPECT_EQ(raw.type, PINGREQ);
  EXPECT_EQ(d.next(raw), FrameDecoder::NEED_MORE);
}

TEST(Packet, TooLarge)
{
  PublishPacket p;
  p.topic   = "a";
  p.payload = std::string(1000, 'x');
  std::string bytes = encodePublish(MQTT_V311, p);
  FrameDecoder d(100);
  d.append(bytes.data(), 10);
  RawPacket raw;
  EXPECT_EQ(d.next(raw), FrameDecoder::TOO_LARGE);
}

TEST(Packet, MalformedLength)
{
  FrameDecoder d;
  std::string bytes("\x30\xff\xff\xff\xff\x01", 6);
  d.append(bytes.data(), bytes.size());
  RawPacket raw;
  EXPECT_EQ(d.next(raw), FrameDecoder::MALFORMED);
}

TEST(Packet, ConnectRoundTripV5)
{
  ConnectPacket c;
  c.protocolName           = "MQTT";
  c.version                = MQTT_V5;
  c.cleanStart             = false;
  c.keepAlive              = 30;
  c.clientId               = "client-1";
  c.username               = "user";
  c.password               = std::string("p\0w", 3);
  c.props.sessionExpiry    = 3600;
  c.props.receiveMaximum   = 10;
  c.props.userProperties   = { { "k", "v" } };
  Will w;
  w.topic                  = "will/t";
  w.payload                = "bye";
  w.qos                    = 1;
  w.retain                 = true;
  w.props.willDelay        = 5;
  c.will                   = w;

  RawPacket raw = frame(encodeConnect(c));
  ConnectPacket d;
  DecodeError err;
  ASSERT_TRUE(decodeConnect(raw, d, err)) << err.text;
  EXPECT_EQ(d.version, MQTT_V5);
  EXPECT_FALSE(d.cleanStart);
  EXPECT_EQ(d.keepAlive, 30);
  EXPECT_EQ(d.clientId, "client-1");
  EXPECT_EQ(*d.username, "user");
  EXPECT_EQ(*d.password, std::string("p\0w", 3));
  EXPECT_EQ(*d.props.sessionExpiry, 3600u);
  EXPECT_EQ(*d.props.receiveMaximum, 10);
  ASSERT_EQ(d.props.userProperties.size(), 1u);
  ASSERT_TRUE(d.will.has_value());
  EXPECT_EQ(d.will->topic, "will/t");
  EXPECT_EQ(d.will->payload, "bye");
  EXPECT_EQ(d.will->qos, 1);
  EXPECT_TRUE(d.will->retain);
  EXPECT_EQ(*d.will->props.willDelay, 5u);
}

TEST(Packet, ConnectV31)
{
  ConnectPacket c;
  c.protocolName = "MQIsdp";
  c.version      = MQTT_V31;
  c.clientId     = "old";
  RawPacket raw  = frame(encodeConnect(c));
  ConnectPacket d;
  DecodeError err;
  ASSERT_TRUE(decodeConnect(raw, d, err)) << err.text;
  EXPECT_EQ(d.version, MQTT_V31);
  EXPECT_EQ(d.clientId, "old");
}

TEST(Packet, ConnectBadProtocol)
{
  ConnectPacket c;
  c.protocolName = "MQTT";
  c.version      = 9;
  c.clientId     = "x";
  RawPacket raw  = frame(encodeConnect(c));
  ConnectPacket d;
  DecodeError err;
  EXPECT_FALSE(decodeConnect(raw, d, err));
  EXPECT_EQ(err.reason, RC_UNSUPPORTED_PROTOCOL_VERSION);
}

TEST(Packet, PublishRoundTrip)
{
  PublishPacket p;
  p.topic                   = "a/b";
  p.qos                     = 2;
  p.packetId                = 77;
  p.retain                  = true;
  p.payload                 = "hello";
  p.props.contentType       = "text/plain";
  p.props.messageExpiry     = 60;
  p.props.subscriptionIds   = { 3, 300 };
  RawPacket raw             = frame(encodePublish(MQTT_V5, p));
  PublishPacket d;
  DecodeError err;
  ASSERT_TRUE(decodePublish(raw, MQTT_V5, d, err, false)) << err.text;
  EXPECT_EQ(d.topic, "a/b");
  EXPECT_EQ(d.qos, 2);
  EXPECT_EQ(d.packetId, 77);
  EXPECT_TRUE(d.retain);
  EXPECT_EQ(d.payload, "hello");
  EXPECT_EQ(*d.props.contentType, "text/plain");
  EXPECT_EQ(*d.props.messageExpiry, 60u);
  EXPECT_EQ(d.props.subscriptionIds.size(), 2u);
}

TEST(Packet, SubscriptionIdFromClientRefused)
{
  PublishPacket p;
  p.topic                 = "a";
  p.props.subscriptionIds = { 1 };
  RawPacket raw           = frame(encodePublish(MQTT_V5, p));
  PublishPacket d;
  DecodeError err;
  EXPECT_FALSE(decodePublish(raw, MQTT_V5, d, err));
  EXPECT_EQ(err.reason, RC_PROTOCOL_ERROR);
}

TEST(Packet, PublishQos3IsMalformed)
{
  std::string bytes("\x36\x05\x00\x01" "a" "\x00\x01", 7);
  RawPacket raw = frame(bytes);
  PublishPacket d;
  DecodeError err;
  EXPECT_FALSE(decodePublish(raw, MQTT_V311, d, err));
}

TEST(Packet, PublishBadUtf8Topic)
{
  PublishPacket p;
  p.topic       = std::string("a\xff", 2);
  RawPacket raw = frame(encodePublish(MQTT_V311, p));
  PublishPacket d;
  DecodeError err;
  EXPECT_FALSE(decodePublish(raw, MQTT_V311, d, err));
}

TEST(Packet, SubscribeRoundTrip)
{
  SubscribePacket s;
  s.packetId = 9;
  SubscriptionRequest r;
  r.filter            = "a/#";
  r.qos               = 1;
  r.noLocal           = true;
  r.retainAsPublished = true;
  r.retainHandling    = 2;
  s.topics.push_back(r);
  s.props.subscriptionIds = { 42 };
  RawPacket raw = frame(encodeSubscribe(MQTT_V5, s));
  SubscribePacket d;
  DecodeError err;
  ASSERT_TRUE(decodeSubscribe(raw, MQTT_V5, d, err)) << err.text;
  EXPECT_EQ(d.packetId, 9);
  ASSERT_EQ(d.topics.size(), 1u);
  EXPECT_EQ(d.topics[0].filter, "a/#");
  EXPECT_EQ(d.topics[0].qos, 1);
  EXPECT_TRUE(d.topics[0].noLocal);
  EXPECT_TRUE(d.topics[0].retainAsPublished);
  EXPECT_EQ(d.topics[0].retainHandling, 2);
  ASSERT_EQ(d.props.subscriptionIds.size(), 1u);
  EXPECT_EQ(d.props.subscriptionIds[0], 42u);
}

TEST(Packet, SubscribeNeedsTopics)
{
  std::string bytes("\x82\x02\x00\x01", 4);
  RawPacket raw = frame(bytes);
  SubscribePacket d;
  DecodeError err;
  EXPECT_FALSE(decodeSubscribe(raw, MQTT_V311, d, err));
}

TEST(Packet, AckRoundTrip)
{
  AckPacket a;
  a.type     = PUBREC;
  a.packetId = 5;
  a.reason   = RC_NO_MATCHING_SUBSCRIBERS;
  RawPacket raw = frame(encodeAck(MQTT_V5, a));
  AckPacket d;
  DecodeError err;
  ASSERT_TRUE(decodeAck(raw, MQTT_V5, d, err));
  EXPECT_EQ(d.type, PUBREC);
  EXPECT_EQ(d.packetId, 5);
  EXPECT_EQ(d.reason, RC_NO_MATCHING_SUBSCRIBERS);
}

TEST(Packet, DuplicateProperty)
{
  // PUBLISH v5 with Payload Format Indicator twice
  std::string body;
  body += std::string("\x00\x01", 2) + "a";
  body += std::string("\x04\x01\x01\x01\x01", 5);
  std::string bytes = std::string("\x30", 1) + (char) body.size() + body;
  RawPacket raw     = frame(bytes);
  PublishPacket d;
  DecodeError err;
  EXPECT_FALSE(decodePublish(raw, MQTT_V5, d, err));
  EXPECT_EQ(err.reason, RC_PROTOCOL_ERROR);
}

TEST(Packet, Utf8)
{
  EXPECT_TRUE(isValidUtf8("åäö €"));
  EXPECT_FALSE(isValidUtf8("\xc3"));
  EXPECT_FALSE(isValidUtf8("\xed\xa0\x80")); // Surrogate
  EXPECT_FALSE(isValidUtf8("\xc0\xaf"));     // Overlong
  EXPECT_FALSE(isValidUtf8(std::string("\0", 1)));
}

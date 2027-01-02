// mqtt_packet.h
//
// MQTT 3.1, 3.1.1 and 5.0 packet coding for the internal broker of the
// VSCP MQTT daemon: the fixed header, variable byte integers, properties
// and every control packet. No I/O and no broker state.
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

// MQTT control packets (3.1, 3.1.1 and 5): the packet structures, a decoder
// that splits a byte stream into packets, and decoders and encoders for the
// bodies. Decoders check everything the specification requires of a client
// packet, so the broker only sees well formed packets.
//
#ifndef VSCP_BROKER_MQTT_PACKET_H
#define VSCP_BROKER_MQTT_PACKET_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vscpbroker {

// Protocol levels in CONNECT
const uint8_t MQTT_V31  = 3;
const uint8_t MQTT_V311 = 4;
const uint8_t MQTT_V5   = 5;

// Control packet types (the high four bits of the first byte)
enum PacketType : uint8_t {
  CONNECT     = 1,
  CONNACK     = 2,
  PUBLISH     = 3,
  PUBACK      = 4,
  PUBREC      = 5,
  PUBREL      = 6,
  PUBCOMP     = 7,
  SUBSCRIBE   = 8,
  SUBACK      = 9,
  UNSUBSCRIBE = 10,
  UNSUBACK    = 11,
  PINGREQ     = 12,
  PINGRESP    = 13,
  DISCONNECT  = 14,
  AUTH        = 15
};

// MQTT 5 reason codes (the ones the broker uses)
enum ReasonCode : uint8_t {
  RC_SUCCESS                        = 0x00,
  RC_GRANTED_QOS1                   = 0x01,
  RC_GRANTED_QOS2                   = 0x02,
  RC_DISCONNECT_WITH_WILL           = 0x04,
  RC_NO_MATCHING_SUBSCRIBERS        = 0x10,
  RC_NO_SUBSCRIPTION_EXISTED        = 0x11,
  RC_CONTINUE_AUTHENTICATION        = 0x18,
  RC_REAUTHENTICATE                 = 0x19,
  RC_UNSPECIFIED_ERROR              = 0x80,
  RC_MALFORMED_PACKET               = 0x81,
  RC_PROTOCOL_ERROR                 = 0x82,
  RC_IMPLEMENTATION_SPECIFIC        = 0x83,
  RC_UNSUPPORTED_PROTOCOL_VERSION   = 0x84,
  RC_CLIENT_ID_NOT_VALID            = 0x85,
  RC_BAD_USERNAME_OR_PASSWORD       = 0x86,
  RC_NOT_AUTHORIZED                 = 0x87,
  RC_SERVER_UNAVAILABLE             = 0x88,
  RC_SERVER_BUSY                    = 0x89,
  RC_BANNED                         = 0x8A,
  RC_SERVER_SHUTTING_DOWN           = 0x8B,
  RC_BAD_AUTHENTICATION_METHOD      = 0x8C,
  RC_KEEP_ALIVE_TIMEOUT             = 0x8D,
  RC_SESSION_TAKEN_OVER             = 0x8E,
  RC_TOPIC_FILTER_INVALID           = 0x8F,
  RC_TOPIC_NAME_INVALID             = 0x90,
  RC_PACKET_ID_IN_USE               = 0x91,
  RC_PACKET_ID_NOT_FOUND            = 0x92,
  RC_RECEIVE_MAXIMUM_EXCEEDED       = 0x93,
  RC_TOPIC_ALIAS_INVALID            = 0x94,
  RC_PACKET_TOO_LARGE               = 0x95,
  RC_MESSAGE_RATE_TOO_HIGH          = 0x96,
  RC_QUOTA_EXCEEDED                 = 0x97,
  RC_ADMINISTRATIVE_ACTION          = 0x98,
  RC_PAYLOAD_FORMAT_INVALID         = 0x99,
  RC_RETAIN_NOT_SUPPORTED           = 0x9A,
  RC_QOS_NOT_SUPPORTED              = 0x9B,
  RC_USE_ANOTHER_SERVER             = 0x9C,
  RC_SERVER_MOVED                   = 0x9D,
  RC_SHARED_SUBS_NOT_SUPPORTED      = 0x9E,
  RC_CONNECTION_RATE_EXCEEDED       = 0x9F,
  RC_MAXIMUM_CONNECT_TIME           = 0xA0,
  RC_SUB_IDS_NOT_SUPPORTED          = 0xA1,
  RC_WILDCARD_SUBS_NOT_SUPPORTED    = 0xA2
};

// MQTT 3.1/3.1.1 CONNACK return codes
enum ConnackV3 : uint8_t {
  V3_ACCEPTED                 = 0,
  V3_UNACCEPTABLE_PROTOCOL    = 1,
  V3_IDENTIFIER_REJECTED      = 2,
  V3_SERVER_UNAVAILABLE       = 3,
  V3_BAD_USERNAME_OR_PASSWORD = 4,
  V3_NOT_AUTHORIZED           = 5
};

// Map an MQTT 5 CONNACK reason code to the 3.1.1 return code
uint8_t
connackV3FromReason(uint8_t reason);

// MQTT 5 property identifiers
enum PropertyId : uint8_t {
  PROP_PAYLOAD_FORMAT          = 0x01,
  PROP_MESSAGE_EXPIRY          = 0x02,
  PROP_CONTENT_TYPE            = 0x03,
  PROP_RESPONSE_TOPIC          = 0x08,
  PROP_CORRELATION_DATA        = 0x09,
  PROP_SUBSCRIPTION_ID         = 0x0B,
  PROP_SESSION_EXPIRY          = 0x11,
  PROP_ASSIGNED_CLIENT_ID      = 0x12,
  PROP_SERVER_KEEP_ALIVE       = 0x13,
  PROP_AUTH_METHOD             = 0x15,
  PROP_AUTH_DATA               = 0x16,
  PROP_REQUEST_PROBLEM_INFO    = 0x17,
  PROP_WILL_DELAY              = 0x18,
  PROP_REQUEST_RESPONSE_INFO   = 0x19,
  PROP_RESPONSE_INFO           = 0x1A,
  PROP_SERVER_REFERENCE        = 0x1C,
  PROP_REASON_STRING           = 0x1F,
  PROP_RECEIVE_MAXIMUM         = 0x21,
  PROP_TOPIC_ALIAS_MAXIMUM     = 0x22,
  PROP_TOPIC_ALIAS             = 0x23,
  PROP_MAXIMUM_QOS             = 0x24,
  PROP_RETAIN_AVAILABLE        = 0x25,
  PROP_USER_PROPERTY           = 0x26,
  PROP_MAXIMUM_PACKET_SIZE     = 0x27,
  PROP_WILDCARD_SUB_AVAILABLE  = 0x28,
  PROP_SUB_ID_AVAILABLE        = 0x29,
  PROP_SHARED_SUB_AVAILABLE    = 0x2A
};

// MQTT 5 properties. Absent properties are empty optionals.
struct Properties {
  std::optional<uint8_t> payloadFormat;
  std::optional<uint32_t> messageExpiry;
  std::optional<std::string> contentType;
  std::optional<std::string> responseTopic;
  std::optional<std::string> correlationData;
  std::vector<uint32_t> subscriptionIds;
  std::optional<uint32_t> sessionExpiry;
  std::optional<std::string> assignedClientId;
  std::optional<uint16_t> serverKeepAlive;
  std::optional<std::string> authMethod;
  std::optional<std::string> authData;
  std::optional<uint8_t> requestProblemInfo;
  std::optional<uint32_t> willDelay;
  std::optional<uint8_t> requestResponseInfo;
  std::optional<std::string> responseInfo;
  std::optional<std::string> serverReference;
  std::optional<std::string> reasonString;
  std::optional<uint16_t> receiveMaximum;
  std::optional<uint16_t> topicAliasMaximum;
  std::optional<uint16_t> topicAlias;
  std::optional<uint8_t> maximumQos;
  std::optional<uint8_t> retainAvailable;
  std::vector<std::pair<std::string, std::string>> userProperties;
  std::optional<uint32_t> maximumPacketSize;
  std::optional<uint8_t> wildcardSubAvailable;
  std::optional<uint8_t> subIdAvailable;
  std::optional<uint8_t> sharedSubAvailable;
};

// The will message of a CONNECT
struct Will {
  std::string topic;
  std::string payload;
  uint8_t qos  = 0;
  bool retain  = false;
  Properties props;
};

// CONNECT. Absent user name, password and will are empty optionals.
struct ConnectPacket {
  std::string protocolName;
  uint8_t version    = MQTT_V311;
  bool cleanStart    = true;
  uint16_t keepAlive = 0;
  Properties props;
  std::string clientId;
  std::optional<Will> will;
  std::optional<std::string> username;
  std::optional<std::string> password;
  bool bridge = false; // Protocol level with bit 7 set (a Mosquitto bridge, try_private)
};

// PUBLISH. packetId is 0 for QoS 0. An MQTT 5 topic may be empty when a
// topic alias is used.
struct PublishPacket {
  std::string topic;
  uint16_t packetId = 0;
  uint8_t qos       = 0;
  bool retain       = false;
  bool dup          = false;
  Properties props;
  std::string payload;
};

// PUBACK, PUBREC, PUBREL, PUBCOMP
struct AckPacket {
  uint8_t type      = PUBACK;
  uint16_t packetId = 0;
  uint8_t reason    = RC_SUCCESS;
  Properties props;
};

// One filter of a SUBSCRIBE with its options. retainHandling (MQTT 5):
// 0 send retained messages, 1 only for a new subscription, 2 never.
struct SubscriptionRequest {
  std::string filter;
  uint8_t qos               = 0;
  bool noLocal              = false;
  bool retainAsPublished    = false;
  uint8_t retainHandling    = 0;
};

// SUBSCRIBE
struct SubscribePacket {
  uint16_t packetId = 0;
  Properties props;
  std::vector<SubscriptionRequest> topics;
};

// UNSUBSCRIBE
struct UnsubscribePacket {
  uint16_t packetId = 0;
  Properties props;
  std::vector<std::string> topics;
};

// DISCONNECT (reason and properties only in MQTT 5)
struct DisconnectPacket {
  uint8_t reason = RC_SUCCESS;
  Properties props;
};

// AUTH (MQTT 5)
struct AuthPacket {
  uint8_t reason = RC_SUCCESS;
  Properties props;
};

// CONNACK as a client sees it (tests and tools)
struct ConnackPacket {
  bool sessionPresent = false;
  uint8_t reason      = RC_SUCCESS; // v3: the return code
  Properties props;
};

// A received control packet: fixed header and the bytes after it
struct RawPacket {
  uint8_t type  = 0;
  uint8_t flags = 0;
  std::string body;
};

/*
  Splits a byte stream into control packets. maxPacketSize (0 = no limit)
  is the largest whole packet accepted.
*/
class FrameDecoder {
public:
  enum Result { NEED_MORE, PACKET, MALFORMED, TOO_LARGE };

  explicit FrameDecoder(uint32_t maxPacketSize = 0) : m_max(maxPacketSize) {}

  /// The largest packet accepted (0: no limit)
  void setMaxPacketSize(uint32_t max) { m_max = max; }
  /// Add received bytes
  void append(const char *data, size_t len) { m_buf.append(data, len); }

  /// Take the next packet from the buffer. NEED_MORE until a whole packet
  /// is there; after MALFORMED or TOO_LARGE the connection must close.
  Result next(RawPacket &packet);

  /// Bytes received but not yet taken as packets
  size_t buffered(void) const { return m_buf.size(); }

private:
  std::string m_buf;
  uint32_t m_max;
};

// Result of decoding a packet body
struct DecodeError {
  uint8_t reason = RC_MALFORMED_PACKET;
  std::string text;
};

// Decoders: return false and fill err on a malformed packet or a protocol
// error. version is the connection's protocol level. decodePublish checks
// a client's packet unless fromClient is false (a packet from a broker).
bool
decodeConnect(const RawPacket &raw, ConnectPacket &pkt, DecodeError &err);
bool
decodePublish(const RawPacket &raw, uint8_t version, PublishPacket &pkt, DecodeError &err, bool fromClient = true);
bool
decodeAck(const RawPacket &raw, uint8_t version, AckPacket &pkt, DecodeError &err);
bool
decodeSubscribe(const RawPacket &raw, uint8_t version, SubscribePacket &pkt, DecodeError &err);
bool
decodeUnsubscribe(const RawPacket &raw, uint8_t version, UnsubscribePacket &pkt, DecodeError &err);
bool
decodeDisconnect(const RawPacket &raw, uint8_t version, DisconnectPacket &pkt, DecodeError &err);
bool
decodeAuth(const RawPacket &raw, AuthPacket &pkt, DecodeError &err);
bool
decodeConnack(const RawPacket &raw, uint8_t version, ConnackPacket &pkt, DecodeError &err);

// Encoders: return the whole packet. Strings must be shorter than 65536
// bytes (the length field is 16 bits); the broker checks topics for this.
std::string
encodeConnack(uint8_t version, bool sessionPresent, uint8_t reason, const Properties &props);
std::string
encodePublish(uint8_t version, const PublishPacket &pkt);
std::string
encodeAck(uint8_t version, const AckPacket &pkt);
std::string
encodeSuback(uint8_t version, uint16_t packetId, const std::vector<uint8_t> &codes, const Properties &props);
std::string
encodeUnsuback(uint8_t version, uint16_t packetId, const std::vector<uint8_t> &codes, const Properties &props);
std::string
encodePingresp(void);
std::string
encodeDisconnect(uint8_t version, uint8_t reason, const Properties &props);
std::string
encodeAuth(uint8_t reason, const Properties &props);

// Client side encoders (used by the tests)
std::string
encodeConnect(const ConnectPacket &pkt);
std::string
encodeSubscribe(uint8_t version, const SubscribePacket &pkt);
std::string
encodeUnsubscribe(uint8_t version, const UnsubscribePacket &pkt);
std::string
encodePingreq(void);
std::string
encodeClientDisconnect(uint8_t version, uint8_t reason, const Properties &props);

// Helpers: append a variable byte integer (at most 268435455), and check
// that a string is well formed UTF-8 without U+0000 or surrogates
void
writeVarInt(std::string &out, uint32_t value);
bool
isValidUtf8(const std::string &str);

/// The largest remaining length of an MQTT packet (four length bytes); a
/// longer packet can not be encoded
const uint32_t MAX_REMAINING_LENGTH = 268435455;

/// The largest payload a message from a plugin may carry: a PUBLISH also
/// holds the topic, the packet identifier and properties, so room is kept
/// for those (64 KiB topic, 4 KiB identifier and properties)
const size_t MAX_PLUGIN_PAYLOAD = MAX_REMAINING_LENGTH - 65535 - 4096;

// Size of a PUBLISH packet as it would be encoded
size_t
publishPacketSize(uint8_t version, const PublishPacket &pkt);

} // namespace vscpbroker

#endif

// mqtt_packet.cpp
//
// MQTT 3.1, 3.1.1 and 5.0 packet coding for the internal broker.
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

// MQTT control packet codec for the built-in broker.
//
// Decoding is split in two steps. FrameDecoder cuts a byte stream into
// control packets using the fixed header (type, flags and the variable
// length "remaining length"). The decodeXxx() functions then parse the
// variable header and payload of one packet into a plain struct and check
// it against the MQTT 3.1, 3.1.1 and 5.0 specifications. Every read is
// bounds checked, so a malformed or truncated packet is reported through
// DecodeError and never reads past the received data.
//
// The encodeXxx() functions build complete packets (fixed header included)
// ready to be written to a connection.
//
#include "mqtt_packet.h"

namespace vscpbroker {

///////////////////////////////////////////////////////////////////////////////
// connackV3FromReason
//

/*!
  Map an MQTT 5 CONNACK reason code to the nearest MQTT 3.1/3.1.1 return
  code. 3.x has only six return codes, so every refusal that has no exact
  counterpart is reported as "server unavailable".
  @param reason MQTT 5 reason code (RC_xxx)
  @return MQTT 3.x CONNACK return code (V3_xxx)
*/
uint8_t
connackV3FromReason(uint8_t reason)
{
  switch (reason) {
    case RC_SUCCESS:
      return V3_ACCEPTED;
    case RC_UNSUPPORTED_PROTOCOL_VERSION:
      return V3_UNACCEPTABLE_PROTOCOL;
    case RC_CLIENT_ID_NOT_VALID:
      return V3_IDENTIFIER_REJECTED;
    case RC_BAD_USERNAME_OR_PASSWORD:
      return V3_BAD_USERNAME_OR_PASSWORD;
    case RC_NOT_AUTHORIZED:
    case RC_BANNED:
    case RC_BAD_AUTHENTICATION_METHOD:
      return V3_NOT_AUTHORIZED;
    default:
      return V3_SERVER_UNAVAILABLE;
  }
}

///////////////////////////////////////////////////////////////////////////////
// UTF-8
//

/*!
  Check that a string is well formed UTF-8 as MQTT requires for topic names,
  client identifiers, user names and string properties.

  Refused are: U+0000, invalid lead and continuation bytes, truncated
  sequences, overlong encodings, UTF-16 surrogates (U+D800-U+DFFF) and code
  points above U+10FFFF.
  @param str String to check
  @return true if the string is valid, false otherwise
*/
bool
isValidUtf8(const std::string &str)
{
  const unsigned char *s = reinterpret_cast<const unsigned char *>(str.data());
  size_t n               = str.size();
  size_t i               = 0;
  while (i < n) {
    unsigned char c = s[i];
    uint32_t cp;
    int extra;
    if (c == 0) {
      return false; // U+0000 is not allowed
    }
    if (c < 0x80) {
      cp    = c;
      extra = 0;
    }
    else if ((c & 0xE0) == 0xC0) {
      cp    = c & 0x1F;
      extra = 1;
    }
    else if ((c & 0xF0) == 0xE0) {
      cp    = c & 0x0F;
      extra = 2;
    }
    else if ((c & 0xF8) == 0xF0) {
      cp    = c & 0x07;
      extra = 3;
    }
    else {
      return false;
    }
    // Every continuation byte must be inside the string
    if (i + (size_t) extra >= n) {
      return false; // Truncated sequence
    }
    for (int k = 1; k <= extra; k++) {
      unsigned char cc = s[i + (size_t) k];
      if ((cc & 0xC0) != 0x80) {
        return false;
      }
      cp = (cp << 6) | (cc & 0x3F);
    }
    // Overlong forms, surrogates and values past U+10FFFF
    if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
        (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) {
      return false;
    }
    // Control characters U+0001-U+001F and U+007F-U+009F are allowed by the
    // specification (a receiver may close the connection), so are not refused
    i += (size_t) extra + 1;
  }
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// Writers
//

/*!
  Append an MQTT variable byte integer: seven bits per byte, least
  significant group first, bit 7 set when more bytes follow. Values up to
  268435455 use at most four bytes.
  @param out String the encoded integer is appended to
  @param value Value to encode
*/
void
writeVarInt(std::string &out, uint32_t value)
{
  do {
    uint8_t b = value % 128;
    value /= 128;
    if (value > 0) {
      b |= 0x80;
    }
    out.push_back((char) b);
  } while (value > 0);
}

namespace {

// Big-endian writers for the fixed size MQTT data types. Each appends the
// value to the string o.

/// Append one byte
void
w8(std::string &o, uint8_t v)
{
  o.push_back((char) v);
}

/// Append a two byte integer, most significant byte first
void
w16(std::string &o, uint16_t v)
{
  o.push_back((char) (v >> 8));
  o.push_back((char) (v & 0xff));
}

/// Append a four byte integer, most significant byte first
void
w32(std::string &o, uint32_t v)
{
  o.push_back((char) (v >> 24));
  o.push_back((char) ((v >> 16) & 0xff));
  o.push_back((char) ((v >> 8) & 0xff));
  o.push_back((char) (v & 0xff));
}

/*!
  Append a UTF-8 string or binary data field: a two byte length followed by
  the bytes. The length field is 16 bits, so s must be shorter than 65536
  bytes or the field will not match the data.
*/
void
wstr(std::string &o, const std::string &s)
{
  w16(o, (uint16_t) s.size());
  o += s;
}

/// Number of bytes writeVarInt() uses for a value
size_t
varIntSize(uint32_t v)
{
  if (v < 128) {
    return 1;
  }
  if (v < 16384) {
    return 2;
  }
  if (v < 2097152) {
    return 3;
  }
  return 4;
}

/*!
  Encode an MQTT 5 property block: the property length as a variable byte
  integer followed by each property that is present (identifier, value).
  Absent (empty optional) properties are left out; user properties and
  subscription identifiers may occur several times.
  @param p Properties to encode
  @return The encoded block, ready to be appended to a variable header
*/
std::string
encodeProperties(const Properties &p)
{
  std::string o;
  if (p.payloadFormat) {
    w8(o, PROP_PAYLOAD_FORMAT);
    w8(o, *p.payloadFormat);
  }
  if (p.messageExpiry) {
    w8(o, PROP_MESSAGE_EXPIRY);
    w32(o, *p.messageExpiry);
  }
  if (p.contentType) {
    w8(o, PROP_CONTENT_TYPE);
    wstr(o, *p.contentType);
  }
  if (p.responseTopic) {
    w8(o, PROP_RESPONSE_TOPIC);
    wstr(o, *p.responseTopic);
  }
  if (p.correlationData) {
    w8(o, PROP_CORRELATION_DATA);
    wstr(o, *p.correlationData);
  }
  for (uint32_t id : p.subscriptionIds) {
    w8(o, PROP_SUBSCRIPTION_ID);
    writeVarInt(o, id);
  }
  if (p.sessionExpiry) {
    w8(o, PROP_SESSION_EXPIRY);
    w32(o, *p.sessionExpiry);
  }
  if (p.assignedClientId) {
    w8(o, PROP_ASSIGNED_CLIENT_ID);
    wstr(o, *p.assignedClientId);
  }
  if (p.serverKeepAlive) {
    w8(o, PROP_SERVER_KEEP_ALIVE);
    w16(o, *p.serverKeepAlive);
  }
  if (p.authMethod) {
    w8(o, PROP_AUTH_METHOD);
    wstr(o, *p.authMethod);
  }
  if (p.authData) {
    w8(o, PROP_AUTH_DATA);
    wstr(o, *p.authData);
  }
  if (p.requestProblemInfo) {
    w8(o, PROP_REQUEST_PROBLEM_INFO);
    w8(o, *p.requestProblemInfo);
  }
  if (p.willDelay) {
    w8(o, PROP_WILL_DELAY);
    w32(o, *p.willDelay);
  }
  if (p.requestResponseInfo) {
    w8(o, PROP_REQUEST_RESPONSE_INFO);
    w8(o, *p.requestResponseInfo);
  }
  if (p.responseInfo) {
    w8(o, PROP_RESPONSE_INFO);
    wstr(o, *p.responseInfo);
  }
  if (p.serverReference) {
    w8(o, PROP_SERVER_REFERENCE);
    wstr(o, *p.serverReference);
  }
  if (p.reasonString) {
    w8(o, PROP_REASON_STRING);
    wstr(o, *p.reasonString);
  }
  if (p.receiveMaximum) {
    w8(o, PROP_RECEIVE_MAXIMUM);
    w16(o, *p.receiveMaximum);
  }
  if (p.topicAliasMaximum) {
    w8(o, PROP_TOPIC_ALIAS_MAXIMUM);
    w16(o, *p.topicAliasMaximum);
  }
  if (p.topicAlias) {
    w8(o, PROP_TOPIC_ALIAS);
    w16(o, *p.topicAlias);
  }
  if (p.maximumQos) {
    w8(o, PROP_MAXIMUM_QOS);
    w8(o, *p.maximumQos);
  }
  if (p.retainAvailable) {
    w8(o, PROP_RETAIN_AVAILABLE);
    w8(o, *p.retainAvailable);
  }
  for (auto const &up : p.userProperties) {
    w8(o, PROP_USER_PROPERTY);
    wstr(o, up.first);
    wstr(o, up.second);
  }
  if (p.maximumPacketSize) {
    w8(o, PROP_MAXIMUM_PACKET_SIZE);
    w32(o, *p.maximumPacketSize);
  }
  if (p.wildcardSubAvailable) {
    w8(o, PROP_WILDCARD_SUB_AVAILABLE);
    w8(o, *p.wildcardSubAvailable);
  }
  if (p.subIdAvailable) {
    w8(o, PROP_SUB_ID_AVAILABLE);
    w8(o, *p.subIdAvailable);
  }
  if (p.sharedSubAvailable) {
    w8(o, PROP_SHARED_SUB_AVAILABLE);
    w8(o, *p.sharedSubAvailable);
  }
  std::string out;
  writeVarInt(out, (uint32_t) o.size());
  out += o;
  return out;
}

/*!
  Build a complete control packet from the first header byte (packet type
  in the high nibble, flags in the low nibble) and the packet body.
  @param typeAndFlags First byte of the fixed header
  @param body Variable header and payload
  @return The packet with the remaining length filled in
*/
std::string
packet(uint8_t typeAndFlags, const std::string &body)
{
  std::string o;
  o.push_back((char) typeAndFlags);
  writeVarInt(o, (uint32_t) body.size());
  o += body;
  return o;
}

///////////////////////////////////////////////////////////////////////////////
// Reader
//

/*!
  Bounds checked reader over a packet body.

  Every read returns false when the data ends before the item does, so the
  decoders can simply chain reads with && and report a malformed packet when
  any of them fails. After a failed read the position is unspecified (a
  length may already have been consumed); the decoders stop at the first
  failure. The reader keeps a reference to the data, which must outlive it.
*/
class Reader {
public:
  explicit Reader(const std::string &d) : m_d(d) {}

  /// Number of unread bytes
  size_t left(void) const { return m_d.size() - m_pos; }
  /// True when all bytes have been read
  bool atEnd(void) const { return m_pos >= m_d.size(); }

  /// Read one byte
  bool r8(uint8_t &v)
  {
    if (left() < 1) {
      return false;
    }
    v = (uint8_t) m_d[m_pos++];
    return true;
  }

  /// Read a big-endian two byte integer
  bool r16(uint16_t &v)
  {
    if (left() < 2) {
      return false;
    }
    v = (uint16_t) (((uint8_t) m_d[m_pos] << 8) | (uint8_t) m_d[m_pos + 1]);
    m_pos += 2;
    return true;
  }

  /// Read a big-endian four byte integer
  bool r32(uint32_t &v)
  {
    if (left() < 4) {
      return false;
    }
    v = ((uint32_t) (uint8_t) m_d[m_pos] << 24) | ((uint32_t) (uint8_t) m_d[m_pos + 1] << 16) |
        ((uint32_t) (uint8_t) m_d[m_pos + 2] << 8) | (uint32_t) (uint8_t) m_d[m_pos + 3];
    m_pos += 4;
    return true;
  }

  /*!
    Read a variable byte integer. Fails on a truncated integer and on one
    that is longer than the four bytes the specification allows.
  */
  bool varInt(uint32_t &v)
  {
    v                 = 0;
    uint32_t multiplier = 1;
    for (int i = 0; i < 4; i++) {
      uint8_t b;
      if (!r8(b)) {
        return false;
      }
      v += (b & 0x7F) * multiplier;
      if (!(b & 0x80)) {
        return true;
      }
      multiplier *= 128;
    }
    return false;
  }

  /// Read a binary data field (two byte length and the bytes)
  bool binary(std::string &s)
  {
    uint16_t len;
    if (!r16(len) || left() < len) {
      return false;
    }
    s.assign(m_d, m_pos, len);
    m_pos += len;
    return true;
  }

  /// Read a UTF-8 string field and check that it is valid UTF-8
  bool utf8(std::string &s) { return binary(s) && isValidUtf8(s); }

  /// Take all remaining bytes (a PUBLISH payload)
  std::string rest(void)
  {
    std::string s = m_d.substr(m_pos);
    m_pos         = m_d.size();
    return s;
  }

  /// Take the next len bytes (a property block) as a string of its own
  bool sub(size_t len, std::string &out)
  {
    if (left() < len) {
      return false;
    }
    out.assign(m_d, m_pos, len);
    m_pos += len;
    return true;
  }

private:
  const std::string &m_d;
  size_t m_pos = 0;
};

// Contexts a property may appear in: bit (1 << packet type), bit 0 = will.
// Packet type 0 is reserved, so bit 0 is free to stand for the will
// properties in a CONNECT payload.
const uint32_t CTX_WILL = 1u << 0;
#define CTX(t) (1u << (t))

/*!
  The packets a property may appear in, according to table 2-4 in the
  MQTT 5 specification.
  @param id Property identifier
  @return Bit mask of contexts (CTX(type) and CTX_WILL); 0 for an unknown
          identifier
*/
uint32_t
allowedContexts(uint8_t id)
{
  const uint32_t pubWill = CTX(PUBLISH) | CTX_WILL;
  const uint32_t acks    = CTX(PUBACK) | CTX(PUBREC) | CTX(PUBREL) | CTX(PUBCOMP);
  switch (id) {
    case PROP_PAYLOAD_FORMAT:
    case PROP_MESSAGE_EXPIRY:
    case PROP_CONTENT_TYPE:
    case PROP_RESPONSE_TOPIC:
    case PROP_CORRELATION_DATA:
      return pubWill;
    case PROP_SUBSCRIPTION_ID:
      return CTX(PUBLISH) | CTX(SUBSCRIBE);
    case PROP_SESSION_EXPIRY:
      return CTX(CONNECT) | CTX(CONNACK) | CTX(DISCONNECT);
    case PROP_ASSIGNED_CLIENT_ID:
    case PROP_SERVER_KEEP_ALIVE:
    case PROP_RESPONSE_INFO:
    case PROP_MAXIMUM_QOS:
    case PROP_RETAIN_AVAILABLE:
    case PROP_WILDCARD_SUB_AVAILABLE:
    case PROP_SUB_ID_AVAILABLE:
    case PROP_SHARED_SUB_AVAILABLE:
      return CTX(CONNACK);
    case PROP_AUTH_METHOD:
    case PROP_AUTH_DATA:
      return CTX(CONNECT) | CTX(CONNACK) | CTX(AUTH);
    case PROP_REQUEST_PROBLEM_INFO:
    case PROP_REQUEST_RESPONSE_INFO:
      return CTX(CONNECT);
    case PROP_WILL_DELAY:
      return CTX_WILL;
    case PROP_SERVER_REFERENCE:
      return CTX(CONNACK) | CTX(DISCONNECT);
    case PROP_REASON_STRING:
      return CTX(CONNACK) | acks | CTX(SUBACK) | CTX(UNSUBACK) | CTX(DISCONNECT) | CTX(AUTH);
    case PROP_RECEIVE_MAXIMUM:
    case PROP_TOPIC_ALIAS_MAXIMUM:
    case PROP_MAXIMUM_PACKET_SIZE:
      return CTX(CONNECT) | CTX(CONNACK);
    case PROP_TOPIC_ALIAS:
      return CTX(PUBLISH);
    case PROP_USER_PROPERTY:
      return 0xFFFFFFFF;
    default:
      return 0;
  }
}

/*!
  Store a property value, refusing a second copy of the same property.
  Most properties may appear at most once in a packet; a duplicate is a
  protocol error.
  @return true if stored, false (err filled in) on a duplicate
*/
template<typename T>
bool
setOnce(std::optional<T> &slot, T value, DecodeError &err)
{
  if (slot) {
    err.reason = RC_PROTOCOL_ERROR;
    err.text   = "Duplicate property";
    return false;
  }
  slot = value;
  return true;
}

/// Check a byte property that may only be 0 or 1
bool
bool01(uint8_t v, DecodeError &err)
{
  if (v > 1) {
    err.reason = RC_PROTOCOL_ERROR;
    err.text   = "Property value out of range";
    return false;
  }
  return true;
}

/*!
  Decode an MQTT 5 property block.

  The block is first cut out with its length, so a property can never read
  into the fields that follow it. Each property is checked against the
  packet it appears in, decoded with the type the specification gives it
  and range checked.
  @param r Reader positioned at the property length
  @param context Packet the block belongs to (CTX(type) or CTX_WILL)
  @param p Receives the decoded properties
  @param err Receives the reason code and text on failure
  @return true on success
*/
bool
decodeProperties(Reader &r, uint32_t context, Properties &p, DecodeError &err)
{
  uint32_t len;
  if (!r.varInt(len)) {
    err.text = "Bad property length";
    return false;
  }
  std::string block;
  if (!r.sub(len, block)) {
    err.text = "Property length past the packet";
    return false;
  }
  Reader pr(block);
  while (!pr.atEnd()) {
    uint32_t id32;
    if (!pr.varInt(id32) || id32 > 0x7F) {
      err.text = "Bad property identifier";
      return false;
    }
    uint8_t id = (uint8_t) id32;
    if (!(allowedContexts(id) & context)) {
      // An unknown identifier makes the packet malformed; a known one in the
      // wrong packet is a protocol error
      err.reason = (allowedContexts(id) == 0) ? RC_MALFORMED_PACKET : RC_PROTOCOL_ERROR;
      err.text   = "Property not allowed in this packet";
      return false;
    }
    uint8_t b;
    uint16_t s;
    uint32_t l;
    std::string str, str2;
    bool ok = true;
    switch (id) {
      case PROP_PAYLOAD_FORMAT:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.payloadFormat, b, err);
        break;
      case PROP_MESSAGE_EXPIRY:
        ok = pr.r32(l) && setOnce(p.messageExpiry, l, err);
        break;
      case PROP_CONTENT_TYPE:
        ok = pr.utf8(str) && setOnce(p.contentType, str, err);
        break;
      case PROP_RESPONSE_TOPIC:
        ok = pr.utf8(str) && setOnce(p.responseTopic, str, err);
        break;
      case PROP_CORRELATION_DATA:
        ok = pr.binary(str) && setOnce(p.correlationData, str, err);
        break;
      case PROP_SUBSCRIPTION_ID:
        ok = pr.varInt(l);
        if (ok && l == 0) {
          err.reason = RC_PROTOCOL_ERROR;
          err.text   = "Subscription identifier 0";
          return false;
        }
        // A PUBLISH may carry several subscription identifiers (one for every
        // matching subscription), a SUBSCRIBE only one
        if (ok && (context & CTX(SUBSCRIBE)) && !p.subscriptionIds.empty()) {
          err.reason = RC_PROTOCOL_ERROR;
          err.text   = "Duplicate property";
          return false;
        }
        if (ok) {
          p.subscriptionIds.push_back(l);
        }
        break;
      case PROP_SESSION_EXPIRY:
        ok = pr.r32(l) && setOnce(p.sessionExpiry, l, err);
        break;
      case PROP_ASSIGNED_CLIENT_ID:
        ok = pr.utf8(str) && setOnce(p.assignedClientId, str, err);
        break;
      case PROP_SERVER_KEEP_ALIVE:
        ok = pr.r16(s) && setOnce(p.serverKeepAlive, s, err);
        break;
      case PROP_AUTH_METHOD:
        ok = pr.utf8(str) && setOnce(p.authMethod, str, err);
        break;
      case PROP_AUTH_DATA:
        ok = pr.binary(str) && setOnce(p.authData, str, err);
        break;
      case PROP_REQUEST_PROBLEM_INFO:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.requestProblemInfo, b, err);
        break;
      case PROP_WILL_DELAY:
        ok = pr.r32(l) && setOnce(p.willDelay, l, err);
        break;
      case PROP_REQUEST_RESPONSE_INFO:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.requestResponseInfo, b, err);
        break;
      case PROP_RESPONSE_INFO:
        ok = pr.utf8(str) && setOnce(p.responseInfo, str, err);
        break;
      case PROP_SERVER_REFERENCE:
        ok = pr.utf8(str) && setOnce(p.serverReference, str, err);
        break;
      case PROP_REASON_STRING:
        ok = pr.utf8(str) && setOnce(p.reasonString, str, err);
        break;
      case PROP_RECEIVE_MAXIMUM:
        ok = pr.r16(s);
        if (ok && s == 0) {
          err.reason = RC_PROTOCOL_ERROR;
          err.text   = "Receive maximum 0";
          return false;
        }
        ok = ok && setOnce(p.receiveMaximum, s, err);
        break;
      case PROP_TOPIC_ALIAS_MAXIMUM:
        ok = pr.r16(s) && setOnce(p.topicAliasMaximum, s, err);
        break;
      case PROP_TOPIC_ALIAS:
        ok = pr.r16(s) && setOnce(p.topicAlias, s, err);
        break;
      case PROP_MAXIMUM_QOS:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.maximumQos, b, err);
        break;
      case PROP_RETAIN_AVAILABLE:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.retainAvailable, b, err);
        break;
      case PROP_USER_PROPERTY:
        ok = pr.utf8(str) && pr.utf8(str2);
        if (ok) {
          p.userProperties.emplace_back(str, str2);
        }
        break;
      case PROP_MAXIMUM_PACKET_SIZE:
        ok = pr.r32(l);
        if (ok && l == 0) {
          err.reason = RC_PROTOCOL_ERROR;
          err.text   = "Maximum packet size 0";
          return false;
        }
        ok = ok && setOnce(p.maximumPacketSize, l, err);
        break;
      case PROP_WILDCARD_SUB_AVAILABLE:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.wildcardSubAvailable, b, err);
        break;
      case PROP_SUB_ID_AVAILABLE:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.subIdAvailable, b, err);
        break;
      case PROP_SHARED_SUB_AVAILABLE:
        ok = pr.r8(b) && bool01(b, err) && setOnce(p.sharedSubAvailable, b, err);
        break;
      default:
        ok = false;
        break;
    }
    if (!ok) {
      if (err.text.empty()) {
        err.text = "Bad property value";
      }
      return false;
    }
  }
  return true;
}

/*!
  Fill in a decode error and return false, so a decoder can write
  "return fail(err, ...)".
*/
bool
fail(DecodeError &err, const char *text, uint8_t reason = RC_MALFORMED_PACKET)
{
  err.reason = reason;
  err.text   = text;
  return false;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// FrameDecoder
//

/*!
  Take the next whole control packet from the buffered bytes.

  The remaining length is parsed directly from the buffer; nothing is
  removed until the whole packet has arrived. A remaining length longer
  than four bytes is malformed, and a packet larger than the configured
  maximum is refused before its body has been received, so a peer can not
  make the broker buffer an oversized packet.
  @param packet Receives the packet when PACKET is returned
  @return PACKET, NEED_MORE (wait for more data), MALFORMED or TOO_LARGE
*/
FrameDecoder::Result
FrameDecoder::next(RawPacket &packet)
{
  if (m_buf.size() < 2) {
    return NEED_MORE;
  }
  uint32_t len        = 0;
  uint32_t multiplier = 1;
  size_t pos          = 1;
  for (;;) {
    if (pos >= m_buf.size()) {
      return NEED_MORE;
    }
    uint8_t b = (uint8_t) m_buf[pos++];
    len += (b & 0x7F) * multiplier;
    if (!(b & 0x80)) {
      break;
    }
    if (pos > 4) {
      return MALFORMED;
    }
    multiplier *= 128;
  }
  if (m_max && (pos + len) > m_max) {
    return TOO_LARGE;
  }
  if (m_buf.size() < pos + len) {
    return NEED_MORE;
  }
  uint8_t first = (uint8_t) m_buf[0];
  packet.type   = first >> 4;
  packet.flags  = first & 0x0F;
  packet.body.assign(m_buf, pos, len);
  m_buf.erase(0, pos + len);
  // Packet type 0 is reserved
  if (packet.type == 0) {
    return MALFORMED;
  }
  return PACKET;
}

///////////////////////////////////////////////////////////////////////////////
// Decoders
//

/*!
  Decode a CONNECT packet.

  Accepts MQTT 3.1 ("MQIsdp", level 3), 3.1.1 ("MQTT", level 4) and
  5.0 ("MQTT", level 5). The connect flags are checked as the
  specifications require: the reserved bit must be clear, will QoS and will
  retain need the will flag, and before MQTT 5 a password needs a user
  name. The payload fields are read in the order the flags announce them
  and no bytes may follow.
*/
bool
decodeConnect(const RawPacket &raw, ConnectPacket &pkt, DecodeError &err)
{
  if (raw.flags != 0) {
    return fail(err, "CONNECT flags not 0");
  }
  Reader r(raw.body);
  uint8_t level, flags;
  if (!r.utf8(pkt.protocolName) || !r.r8(level)) {
    return fail(err, "Bad protocol name");
  }
  // A Mosquitto bridge with try_private sets bit 7 of the level
  if ((level & 0x80) && ((level & 0x7F) == MQTT_V31 || (level & 0x7F) == MQTT_V311 || (level & 0x7F) == MQTT_V5)) {
    pkt.bridge = true;
    level &= 0x7F;
  }
  pkt.version = level;
  if (!((pkt.protocolName == "MQIsdp" && level == MQTT_V31) ||
        (pkt.protocolName == "MQTT" && (level == MQTT_V311 || level == MQTT_V5)))) {
    if (pkt.protocolName == "MQTT" || pkt.protocolName == "MQIsdp") {
      return fail(err, "Unsupported protocol version", RC_UNSUPPORTED_PROTOCOL_VERSION);
    }
    return fail(err, "Unknown protocol name", RC_UNSUPPORTED_PROTOCOL_VERSION);
  }
  if (!r.r8(flags) || !r.r16(pkt.keepAlive)) {
    return fail(err, "Short CONNECT");
  }
  if (flags & 0x01) {
    return fail(err, "Reserved connect flag set");
  }
  // Connect flags: bit 1 clean start/session, bit 2 will, bits 3-4 will QoS,
  // bit 5 will retain, bit 6 password, bit 7 user name
  pkt.cleanStart    = (flags & 0x02) != 0;
  bool willFlag     = (flags & 0x04) != 0;
  uint8_t willQos   = (flags >> 3) & 0x03;
  bool willRetain   = (flags & 0x20) != 0;
  bool passwordFlag = (flags & 0x40) != 0;
  bool userFlag     = (flags & 0x80) != 0;
  if (willQos == 3) {
    return fail(err, "Will QoS 3");
  }
  if (!willFlag && (willQos || willRetain)) {
    return fail(err, "Will QoS or retain without will");
  }
  if (pkt.version != MQTT_V5 && passwordFlag && !userFlag) {
    return fail(err, "Password without user name");
  }
  if (pkt.version == MQTT_V5) {
    if (!decodeProperties(r, CTX(CONNECT), pkt.props, err)) {
      return false;
    }
  }
  if (!r.binary(pkt.clientId)) {
    return fail(err, "Bad client identifier");
  }
  if (!isValidUtf8(pkt.clientId)) {
    return fail(err, "Client identifier is not UTF-8", RC_CLIENT_ID_NOT_VALID);
  }
  if (willFlag) {
    Will will;
    will.qos    = willQos;
    will.retain = willRetain;
    if (pkt.version == MQTT_V5) {
      if (!decodeProperties(r, CTX_WILL, will.props, err)) {
        return false;
      }
    }
    if (!r.utf8(will.topic) || !r.binary(will.payload)) {
      return fail(err, "Bad will");
    }
    pkt.will = will;
  }
  if (userFlag) {
    std::string user;
    if (!r.utf8(user)) {
      return fail(err, "Bad user name");
    }
    pkt.username = user;
  }
  if (passwordFlag) {
    std::string pw;
    if (!r.binary(pw)) {
      return fail(err, "Bad password");
    }
    pkt.password = pw;
  }
  if (!r.atEnd()) {
    return fail(err, "Bytes after CONNECT payload");
  }
  return true;
}

/*!
  Decode a PUBLISH packet. The fixed header flags hold DUP (bit 3), QoS
  (bits 1-2) and RETAIN (bit 0). A packet identifier is present only for
  QoS 1 and 2 and may not be 0. The payload is everything after the
  variable header.
  @param fromClient True when the packet comes from a client; clients may
                    not send subscription identifiers
*/
bool
decodePublish(const RawPacket &raw, uint8_t version, PublishPacket &pkt, DecodeError &err, bool fromClient)
{
  pkt.dup    = (raw.flags & 0x08) != 0;
  pkt.qos    = (raw.flags >> 1) & 0x03;
  pkt.retain = (raw.flags & 0x01) != 0;
  if (pkt.qos == 3) {
    return fail(err, "PUBLISH QoS 3");
  }
  if (pkt.qos == 0 && pkt.dup) {
    return fail(err, "DUP set for QoS 0");
  }
  Reader r(raw.body);
  if (!r.utf8(pkt.topic)) {
    return fail(err, "Bad topic name");
  }
  if (pkt.qos > 0) {
    if (!r.r16(pkt.packetId) || pkt.packetId == 0) {
      return fail(err, "Bad packet identifier");
    }
  }
  if (version == MQTT_V5) {
    if (!decodeProperties(r, CTX(PUBLISH), pkt.props, err)) {
      return false;
    }
    if (fromClient && !pkt.props.subscriptionIds.empty()) {
      return fail(err, "Subscription identifier from a client", RC_PROTOCOL_ERROR);
    }
  }
  pkt.payload = r.rest();
  return true;
}

/*!
  Decode PUBACK, PUBREC, PUBREL or PUBCOMP. PUBREL must have the flags 0010,
  the others 0000. In MQTT 5 the reason code and the properties may be left
  out, which means success and no properties.
*/
bool
decodeAck(const RawPacket &raw, uint8_t version, AckPacket &pkt, DecodeError &err)
{
  pkt.type = raw.type;
  if ((raw.type == PUBREL && raw.flags != 2) || (raw.type != PUBREL && raw.flags != 0)) {
    return fail(err, "Bad acknowledgement flags");
  }
  Reader r(raw.body);
  if (!r.r16(pkt.packetId) || pkt.packetId == 0) {
    return fail(err, "Bad packet identifier");
  }
  pkt.reason = RC_SUCCESS;
  if (version == MQTT_V5) {
    if (!r.atEnd()) {
      if (!r.r8(pkt.reason)) {
        return fail(err, "Bad reason code");
      }
      if (!r.atEnd() && !decodeProperties(r, CTX(raw.type), pkt.props, err)) {
        return false;
      }
    }
  }
  if (!r.atEnd()) {
    return fail(err, "Bytes after acknowledgement");
  }
  return true;
}

/*!
  Decode a SUBSCRIBE packet: packet identifier, properties (MQTT 5) and one
  or more topic filters, each followed by its subscription options. In 3.x
  only the QoS bits may be set; MQTT 5 adds No Local, Retain As Published
  and Retain Handling. At least one filter is required.
*/
bool
decodeSubscribe(const RawPacket &raw, uint8_t version, SubscribePacket &pkt, DecodeError &err)
{
  if (raw.flags != 2) {
    return fail(err, "SUBSCRIBE flags not 2");
  }
  Reader r(raw.body);
  if (!r.r16(pkt.packetId) || pkt.packetId == 0) {
    return fail(err, "Bad packet identifier");
  }
  if (version == MQTT_V5 && !decodeProperties(r, CTX(SUBSCRIBE), pkt.props, err)) {
    return false;
  }
  while (!r.atEnd()) {
    SubscriptionRequest req;
    uint8_t opts;
    if (!r.utf8(req.filter) || !r.r8(opts)) {
      return fail(err, "Bad subscription");
    }
    req.qos = opts & 0x03;
    if (req.qos == 3) {
      return fail(err, "Subscription QoS 3");
    }
    if (version == MQTT_V5) {
      req.noLocal           = (opts & 0x04) != 0;
      req.retainAsPublished = (opts & 0x08) != 0;
      req.retainHandling    = (opts >> 4) & 0x03;
      if (req.retainHandling == 3 || (opts & 0xC0)) {
        return fail(err, "Bad subscription options");
      }
    }
    else if (opts & 0xFC) {
      return fail(err, "Reserved subscription bits set");
    }
    pkt.topics.push_back(req);
  }
  if (pkt.topics.empty()) {
    return fail(err, "SUBSCRIBE without topics", RC_PROTOCOL_ERROR);
  }
  return true;
}

/*!
  Decode an UNSUBSCRIBE packet: packet identifier, properties (MQTT 5) and
  one or more topic filters.
*/
bool
decodeUnsubscribe(const RawPacket &raw, uint8_t version, UnsubscribePacket &pkt, DecodeError &err)
{
  if (raw.flags != 2) {
    return fail(err, "UNSUBSCRIBE flags not 2");
  }
  Reader r(raw.body);
  if (!r.r16(pkt.packetId) || pkt.packetId == 0) {
    return fail(err, "Bad packet identifier");
  }
  if (version == MQTT_V5 && !decodeProperties(r, CTX(UNSUBSCRIBE), pkt.props, err)) {
    return false;
  }
  while (!r.atEnd()) {
    std::string filter;
    if (!r.utf8(filter)) {
      return fail(err, "Bad topic filter");
    }
    pkt.topics.push_back(filter);
  }
  if (pkt.topics.empty()) {
    return fail(err, "UNSUBSCRIBE without topics", RC_PROTOCOL_ERROR);
  }
  return true;
}

/*!
  Decode a DISCONNECT packet. Before MQTT 5 it has no body; in MQTT 5 the
  reason code and properties are optional.
*/
bool
decodeDisconnect(const RawPacket &raw, uint8_t version, DisconnectPacket &pkt, DecodeError &err)
{
  if (raw.flags != 0) {
    return fail(err, "DISCONNECT flags not 0");
  }
  Reader r(raw.body);
  pkt.reason = RC_SUCCESS;
  if (version == MQTT_V5) {
    if (!r.atEnd()) {
      if (!r.r8(pkt.reason)) {
        return fail(err, "Bad reason code");
      }
      if (!r.atEnd() && !decodeProperties(r, CTX(DISCONNECT), pkt.props, err)) {
        return false;
      }
    }
  }
  if (!r.atEnd()) {
    return fail(err, "Bytes after DISCONNECT");
  }
  return true;
}

/*!
  Decode an MQTT 5 AUTH packet (enhanced authentication). The reason code
  and the properties are optional.
*/
bool
decodeAuth(const RawPacket &raw, AuthPacket &pkt, DecodeError &err)
{
  if (raw.flags != 0) {
    return fail(err, "AUTH flags not 0");
  }
  Reader r(raw.body);
  pkt.reason = RC_SUCCESS;
  if (!r.atEnd()) {
    if (!r.r8(pkt.reason)) {
      return fail(err, "Bad reason code");
    }
    if (!r.atEnd() && !decodeProperties(r, CTX(AUTH), pkt.props, err)) {
      return false;
    }
  }
  if (!r.atEnd()) {
    return fail(err, "Bytes after AUTH");
  }
  return true;
}

/*!
  Decode a CONNACK packet, as seen by a client (the bridge and the tests).
  For 3.x the reason field holds the 3.x return code.
*/
bool
decodeConnack(const RawPacket &raw, uint8_t version, ConnackPacket &pkt, DecodeError &err)
{
  if (raw.type != CONNACK || raw.flags != 0) {
    return fail(err, "Not a CONNACK");
  }
  Reader r(raw.body);
  uint8_t flags;
  if (!r.r8(flags) || !r.r8(pkt.reason)) {
    return fail(err, "Short CONNACK");
  }
  pkt.sessionPresent = (flags & 1) != 0;
  if (version == MQTT_V5 && !r.atEnd() && !decodeProperties(r, CTX(CONNACK), pkt.props, err)) {
    return false;
  }
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// Encoders
//

/*!
  Build a CONNACK. reason is always an MQTT 5 reason code; for 3.x clients it
  is mapped to a return code and the properties are left out.
*/
std::string
encodeConnack(uint8_t version, bool sessionPresent, uint8_t reason, const Properties &props)
{
  std::string b;
  w8(b, sessionPresent ? 1 : 0);
  if (version == MQTT_V5) {
    w8(b, reason);
    b += encodeProperties(props);
  }
  else {
    w8(b, connackV3FromReason(reason));
  }
  return packet(CONNACK << 4, b);
}

/*!
  Build a PUBLISH packet for a client of the given protocol version. The
  properties are written only for MQTT 5 clients.
*/
std::string
encodePublish(uint8_t version, const PublishPacket &pkt)
{
  std::string b;
  wstr(b, pkt.topic);
  if (pkt.qos > 0) {
    w16(b, pkt.packetId);
  }
  if (version == MQTT_V5) {
    b += encodeProperties(pkt.props);
  }
  b += pkt.payload;
  uint8_t first = (uint8_t) ((PUBLISH << 4) | (pkt.dup ? 0x08 : 0) | (pkt.qos << 1) | (pkt.retain ? 1 : 0));
  return packet(first, b);
}

/*!
  The size encodePublish() would produce, without building the packet.
  Used to check a message against the client's maximum packet size before
  it is sent.
*/
size_t
publishPacketSize(uint8_t version, const PublishPacket &pkt)
{
  size_t len = 2 + pkt.topic.size() + (pkt.qos ? 2 : 0) + pkt.payload.size();
  if (version == MQTT_V5) {
    len += encodeProperties(pkt.props).size();
  }
  return 1 + varIntSize((uint32_t) len) + len;
}

/*!
  Build PUBACK, PUBREC, PUBREL or PUBCOMP. In MQTT 5 the reason code is left
  out when it is success and there are no properties, the shortest form the
  specification allows.
*/
std::string
encodeAck(uint8_t version, const AckPacket &pkt)
{
  std::string b;
  w16(b, pkt.packetId);
  if (version == MQTT_V5) {
    bool hasProps = pkt.props.reasonString || !pkt.props.userProperties.empty();
    if (pkt.reason != RC_SUCCESS || hasProps) {
      w8(b, pkt.reason);
      if (hasProps) {
        b += encodeProperties(pkt.props);
      }
    }
  }
  return packet((uint8_t) ((pkt.type << 4) | (pkt.type == PUBREL ? 2 : 0)), b);
}

/*!
  Build a SUBACK with one reason code per requested filter, in the order of
  the request.
*/
std::string
encodeSuback(uint8_t version, uint16_t packetId, const std::vector<uint8_t> &codes, const Properties &props)
{
  std::string b;
  w16(b, packetId);
  if (version == MQTT_V5) {
    b += encodeProperties(props);
  }
  for (uint8_t c : codes) {
    // 3.1.1 knows only 0, 1, 2 and 0x80
    w8(b, (version == MQTT_V5 || c <= 2) ? c : 0x80);
  }
  return packet(SUBACK << 4, b);
}

/*!
  Build an UNSUBACK. Only MQTT 5 carries reason codes; a 3.x UNSUBACK holds
  only the packet identifier.
*/
std::string
encodeUnsuback(uint8_t version, uint16_t packetId, const std::vector<uint8_t> &codes, const Properties &props)
{
  std::string b;
  w16(b, packetId);
  if (version == MQTT_V5) {
    b += encodeProperties(props);
    for (uint8_t c : codes) {
      w8(b, c);
    }
  }
  return packet(UNSUBACK << 4, b);
}

/// Build a PINGRESP (no body)
std::string
encodePingresp(void)
{
  return packet(PINGRESP << 4, "");
}

/*!
  Build a DISCONNECT sent by the server. Only MQTT 5 has a server sent
  DISCONNECT; for 3.x the packet has no body and callers normally just close
  the connection.
*/
std::string
encodeDisconnect(uint8_t version, uint8_t reason, const Properties &props)
{
  std::string b;
  if (version == MQTT_V5) {
    w8(b, reason);
    b += encodeProperties(props);
  }
  return packet(DISCONNECT << 4, b);
}

/// Build an MQTT 5 AUTH packet (enhanced authentication exchange)
std::string
encodeAuth(uint8_t reason, const Properties &props)
{
  std::string b;
  w8(b, reason);
  b += encodeProperties(props);
  return packet(AUTH << 4, b);
}

/*!
  Build a CONNECT packet (used by the bridge and the tests). The flags are
  derived from the fields that are present, and the payload fields are
  written in the order the specification gives: client identifier, will
  properties, will topic, will payload, user name and password.
*/
std::string
encodeConnect(const ConnectPacket &pkt)
{
  std::string b;
  wstr(b, pkt.version == MQTT_V31 ? "MQIsdp" : "MQTT");
  w8(b, pkt.version);
  uint8_t flags = 0;
  if (pkt.cleanStart) {
    flags |= 0x02;
  }
  if (pkt.will) {
    flags |= 0x04 | (uint8_t) (pkt.will->qos << 3) | (pkt.will->retain ? 0x20 : 0);
  }
  if (pkt.password) {
    flags |= 0x40;
  }
  if (pkt.username) {
    flags |= 0x80;
  }
  w8(b, flags);
  w16(b, pkt.keepAlive);
  if (pkt.version == MQTT_V5) {
    b += encodeProperties(pkt.props);
  }
  wstr(b, pkt.clientId);
  if (pkt.will) {
    if (pkt.version == MQTT_V5) {
      b += encodeProperties(pkt.will->props);
    }
    wstr(b, pkt.will->topic);
    wstr(b, pkt.will->payload);
  }
  if (pkt.username) {
    wstr(b, *pkt.username);
  }
  if (pkt.password) {
    wstr(b, *pkt.password);
  }
  return packet(CONNECT << 4, b);
}

/// Build a SUBSCRIBE packet (bridge and tests)
std::string
encodeSubscribe(uint8_t version, const SubscribePacket &pkt)
{
  std::string b;
  w16(b, pkt.packetId);
  if (version == MQTT_V5) {
    b += encodeProperties(pkt.props);
  }
  for (auto const &t : pkt.topics) {
    wstr(b, t.filter);
    uint8_t opts = t.qos;
    if (version == MQTT_V5) {
      opts |= (t.noLocal ? 0x04 : 0) | (t.retainAsPublished ? 0x08 : 0) | (uint8_t) (t.retainHandling << 4);
    }
    w8(b, opts);
  }
  return packet((SUBSCRIBE << 4) | 2, b);
}

/// Build an UNSUBSCRIBE packet (bridge and tests)
std::string
encodeUnsubscribe(uint8_t version, const UnsubscribePacket &pkt)
{
  std::string b;
  w16(b, pkt.packetId);
  if (version == MQTT_V5) {
    b += encodeProperties(pkt.props);
  }
  for (auto const &t : pkt.topics) {
    wstr(b, t);
  }
  return packet((UNSUBSCRIBE << 4) | 2, b);
}

/// Build a PINGREQ (no body)
std::string
encodePingreq(void)
{
  return packet(PINGREQ << 4, "");
}

/// Build a DISCONNECT sent by a client. The format is the same as the server's.
std::string
encodeClientDisconnect(uint8_t version, uint8_t reason, const Properties &props)
{
  return encodeDisconnect(version, reason, props);
}

} // namespace vscpbroker

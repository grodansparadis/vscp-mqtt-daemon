// Tests of the listeners: plain TCP and WebSockets on loopback
//
// The MIT License (MIT) - Copyright © 2000-2026 Ake Hedman, the VSCP project

#include <gtest/gtest.h>

#include "mqtt_packet.h"
#include "mqtt_server.h"

#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define CLOSESOCK closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int sock_t;
#define CLOSESOCK ::close
#endif

#include <chrono>
#include <cstring>
#include <thread>

using namespace vscpbroker;

namespace {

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

void
sendAll(sock_t s, const std::string &d)
{
  ::send(s, d.data(), (int) d.size(), 0);
}

std::string
recvSome(sock_t s, size_t atLeast)
{
  std::string out;
  char buf[4096];
  while (out.size() < atLeast) {
    int n = (int) recv(s, buf, sizeof(buf), 0);
    if (n <= 0) {
      break;
    }
    out.append(buf, (size_t) n);
  }
  return out;
}

std::string
connectPacket(const std::string &id)
{
  ConnectPacket c;
  c.protocolName = "MQTT";
  c.version      = MQTT_V311;
  c.clientId     = id;
  return encodeConnect(c);
}

// A masked client WebSocket binary frame
std::string
wsClientFrame(const std::string &payload)
{
  std::string f;
  f.push_back((char) 0x82);
  if (payload.size() < 126) {
    f.push_back((char) (0x80 | payload.size()));
  }
  else {
    f.push_back((char) (0x80 | 126));
    f.push_back((char) (payload.size() >> 8));
    f.push_back((char) (payload.size() & 0xff));
  }
  const unsigned char mask[4] = { 0x12, 0x34, 0x56, 0x78 };
  f.append((const char *) mask, 4);
  for (size_t i = 0; i < payload.size(); i++) {
    f.push_back((char) (payload[i] ^ mask[i % 4]));
  }
  return f;
}

class ServerTest : public ::testing::Test {
protected:
  void SetUp() override
  {
#ifdef WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    auth.setAllowAnonymous(true);
    auth.setAnonymousRights(0xFFFFFFFF);
    broker.reset(new Broker(settings, auth));
    server.reset(new MqttServer(*broker));
    ListenerConfig tcp;
    tcp.address = "127.0.0.1";
    tcp.port    = 0;
    server->addListener(tcp);
    ListenerConfig ws;
    ws.type    = ListenerConfig::WS;
    ws.address = "127.0.0.1";
    ws.port    = 0;
    ws.wsPath  = "/mqtt";
    server->addListener(ws);
    std::string error;
    ASSERT_TRUE(server->start(error)) << error;
  }

  void TearDown() override { server->stop(); }

  BrokerSettings settings;
  AuthManager auth;
  std::unique_ptr<Broker> broker;
  std::unique_ptr<MqttServer> server;
};

} // namespace

TEST_F(ServerTest, TcpConnectPublishSubscribe)
{
  uint16_t port = server->boundPort(0);
  ASSERT_NE(port, 0);
  sock_t sub = connectTo(port);
  sock_t pub = connectTo(port);
  sendAll(sub, connectPacket("sub"));
  std::string ack = recvSome(sub, 4);
  ASSERT_EQ(ack.substr(0, 4), std::string("\x20\x02\x00\x00", 4));

  SubscribePacket s;
  s.packetId = 1;
  SubscriptionRequest r;
  r.filter = "x/#";
  s.topics.push_back(r);
  sendAll(sub, encodeSubscribe(MQTT_V311, s));
  std::string suback = recvSome(sub, 5);
  ASSERT_EQ((uint8_t) suback[0], 0x90);

  sendAll(pub, connectPacket("pub"));
  recvSome(pub, 4);
  PublishPacket p;
  p.topic   = "x/y";
  p.payload = std::string(70000, 'z'); // Several reads
  sendAll(pub, encodePublish(MQTT_V311, p));

  std::string got = recvSome(sub, 70000);
  FrameDecoder d;
  d.append(got.data(), got.size());
  RawPacket raw;
  ASSERT_EQ(d.next(raw), FrameDecoder::PACKET);
  ASSERT_EQ(raw.type, PUBLISH);
  PublishPacket in;
  DecodeError err;
  ASSERT_TRUE(decodePublish(raw, MQTT_V311, in, err));
  EXPECT_EQ(in.payload.size(), 70000u);
  CLOSESOCK(sub);
  CLOSESOCK(pub);
}

TEST_F(ServerTest, WebSocketHandshakeAndConnect)
{
  uint16_t port = server->boundPort(1);
  sock_t s      = connectTo(port);
  sendAll(s,
          "GET /mqtt HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
          "Sec-WebSocket-Protocol: mqtt\r\n\r\n");
  std::string resp = recvSome(s, 1);
  while (resp.find("\r\n\r\n") == std::string::npos) {
    std::string more = recvSome(s, 1);
    if (more.empty()) {
      break;
    }
    resp += more;
  }
  EXPECT_NE(resp.find("101 Switching Protocols"), std::string::npos);
  // RFC 6455 sample key
  EXPECT_NE(resp.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), std::string::npos);
  EXPECT_NE(resp.find("Sec-WebSocket-Protocol: mqtt"), std::string::npos);

  std::string rest = resp.substr(resp.find("\r\n\r\n") + 4);
  sendAll(s, wsClientFrame(connectPacket("wsclient")));
  while (rest.size() < 6) {
    std::string more = recvSome(s, 1);
    if (more.empty()) {
      break;
    }
    rest += more;
  }
  ASSERT_GE(rest.size(), 6u);
  EXPECT_EQ((uint8_t) rest[0], 0x82); // Binary frame
  EXPECT_EQ((uint8_t) rest[1], 4);
  EXPECT_EQ(rest.substr(2, 4), std::string("\x20\x02\x00\x00", 4));
  CLOSESOCK(s);
}

TEST_F(ServerTest, WebSocketWrongPath)
{
  sock_t s = connectTo(server->boundPort(1));
  sendAll(s,
          "GET /other HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
  std::string resp = recvSome(s, 12);
  EXPECT_NE(resp.find("404"), std::string::npos);
  CLOSESOCK(s);
}

TEST_F(ServerTest, ShutdownTellsClients)
{
  sock_t s = connectTo(server->boundPort(0));
  sendAll(s, connectPacket("c"));
  recvSome(s, 4);
  server->stop();
  char b[16];
  int n = (int) recv(s, b, sizeof(b), 0);
  EXPECT_LE(n, 0); // 3.1.1: closed without a DISCONNECT
  CLOSESOCK(s);
}

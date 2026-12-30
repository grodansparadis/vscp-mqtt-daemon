// mqtt_server.cpp
//
// Listeners and the event loop of the internal broker.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright © 2000-2026 Ake Hedman, the VSCP project <info@vscp.org>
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

// MqttServer: the network side of the built-in broker. One thread polls the
// listening sockets (TCP, TLS, WebSockets, secure WebSockets and Unix
// domain sockets) and all client connections, accepts, reads and writes
// without blocking, does the TLS and WebSocket framing, and hands the plain
// MQTT bytes to the Broker. The broker runs in the same thread, so it needs
// no locks; other threads reach it with Broker::post() and wake the loop
// through a socket pair.
//

#ifdef WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include "mqtt_server.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <deque>
#include <map>
#include <sstream>

namespace vscpbroker {

namespace {

// Socket helpers for Windows (Winsock) and POSIX
#ifdef WIN32
typedef SOCKET sock_t;
typedef WSAPOLLFD pollfd_t;
const sock_t BAD_SOCKET = INVALID_SOCKET;
inline int
closeSocket(sock_t s)
{
  return closesocket(s);
}
inline int
lastSocketError(void)
{
  return WSAGetLastError();
}
inline bool
wouldBlock(int err)
{
  return err == WSAEWOULDBLOCK || err == WSAEINTR;
}
inline int
pollSockets(pollfd_t *fds, size_t n, int timeout)
{
  return WSAPoll(fds, (ULONG) n, timeout);
}
#else
typedef int sock_t;
typedef struct pollfd pollfd_t;
const sock_t BAD_SOCKET = -1;
inline int
closeSocket(sock_t s)
{
  return ::close(s);
}
inline int
lastSocketError(void)
{
  return errno;
}
inline bool
wouldBlock(int err)
{
  return err == EAGAIN || err == EWOULDBLOCK || err == EINTR;
}
inline int
pollSockets(pollfd_t *fds, size_t n, int timeout)
{
  return ::poll(fds, (nfds_t) n, timeout);
}
#endif

// Limits: bytes read per recv() call, the most unsent output a client may
// have before it is dropped (it does not read), and the most HTTP header
// bytes before a WebSocket upgrade.
const size_t READ_CHUNK       = 16384;
const size_t MAX_OUT_BUFFER   = 64 * 1024 * 1024; // A client that does not read is dropped
const size_t MAX_HTTP_HEADERS = 16384;

bool
/// Put a socket in non-blocking mode
setNonBlocking(sock_t s)
{
#ifdef WIN32
  u_long mode = 1;
  return ioctlsocket(s, FIONBIO, &mode) == 0;
#else
  int flags = fcntl(s, F_GETFL, 0);
  return flags >= 0 && fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

/// The numeric address of a peer (IPv4-mapped IPv6 addresses as IPv4)
std::string
addressString(const struct sockaddr *sa)
{
  char buf[INET6_ADDRSTRLEN] = { 0 };
  if (sa->sa_family == AF_INET) {
    inet_ntop(AF_INET, &((const struct sockaddr_in *) sa)->sin_addr, buf, sizeof(buf));
    return buf;
  }
  if (sa->sa_family == AF_INET6) {
    const struct in6_addr *a = &((const struct sockaddr_in6 *) sa)->sin6_addr;
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (memcmp(a, mapped, 12) == 0) {
      inet_ntop(AF_INET, ((const unsigned char *) a) + 12, buf, sizeof(buf));
      return buf;
    }
    inet_ntop(AF_INET6, a, buf, sizeof(buf));
    return buf;
  }
  return "";
}

/// The queued OpenSSL errors as text (clears the queue)
std::string
sslErrors(void)
{
  std::string s;
  unsigned long e;
  while ((e = ERR_get_error()) != 0) {
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    if (!s.empty()) {
      s += "; ";
    }
    s += buf;
  }
  return s;
}

std::string
/// Lower case copy (for HTTP header names and values)
lower(std::string s)
{
  std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char) tolower(c); });
  return s;
}

std::string
/// Copy without leading and trailing white space
trimmed(const std::string &s)
{
  size_t b = s.find_first_not_of(" \t");
  if (b == std::string::npos) {
    return "";
  }
  size_t e = s.find_last_not_of(" \t\r");
  return s.substr(b, e - b + 1);
}

// A WebSocket frame from the server (never masked)
std::string
/*!
  Build an unmasked WebSocket frame (server to client) with the 7, 16 or
  64 bit length form as needed.
*/
wsFrame(uint8_t opcode, const std::string &payload)
{
  std::string f;
  f.push_back((char) (0x80 | opcode));
  size_t n = payload.size();
  if (n < 126) {
    f.push_back((char) n);
  }
  else if (n < 65536) {
    f.push_back((char) 126);
    f.push_back((char) (n >> 8));
    f.push_back((char) (n & 0xff));
  }
  else {
    f.push_back((char) 127);
    for (int i = 7; i >= 0; i--) {
      f.push_back((char) ((uint64_t) n >> (i * 8)));
    }
  }
  f += payload;
  return f;
}

std::string
/// Sec-WebSocket-Accept: base64(SHA-1(key + the RFC 6455 GUID))
wsAcceptKey(const std::string &key)
{
  std::string src = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  unsigned char md[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(src.data(), src.size(), md, &len, EVP_sha1(), nullptr);
  unsigned char out[64];
  int n = EVP_EncodeBlock(out, md, (int) len);
  return std::string((const char *) out, (size_t) n);
}

int
/// OpenSSL callback giving the password of an encrypted private key file
passwordCallback(char *buf, int size, int /*rwflag*/, void *userdata)
{
  const std::string *pw = static_cast<const std::string *>(userdata);
  if (!pw || (int) pw->size() >= size) {
    return 0;
  }
  memcpy(buf, pw->data(), pw->size());
  return (int) pw->size();
}

// TLS-PSK: the key of an identity from the listener's (or the broker's) PSK file
unsigned int
pskServerCallback(SSL *ssl, const char *identity, unsigned char *psk, unsigned int maxLen)
{
  SSL_CTX *ctx  = SSL_get_SSL_CTX(ssl);
  auto *auth    = ctx ? static_cast<AuthManager *>(SSL_CTX_get_app_data(ctx)) : nullptr;
  std::string key;
  const char *hint = SSL_get_psk_identity_hint(ssl); // For plugins (MOSQ_EVT_PSK_KEY)
  if (!auth || !identity || !auth->pskKey(identity, key, hint ? hint : "") || key.size() > maxLen) {
    spdlog::info("MQTT broker: unknown TLS-PSK identity {}", identity ? identity : "");
    return 0;
  }
  // Remember the identity: SSL_get_psk_identity is empty with TLS 1.3 on some OpenSSL versions
  auto *slot = static_cast<std::string *>(SSL_get_app_data(ssl));
  if (slot) {
    *slot = identity;
  }
  memcpy(psk, key.data(), key.size());
  return (unsigned int) key.size();
}

bool
/*!
  A connected pair of non-blocking sockets. Writing a byte to wr wakes the
  poll() of the event loop, which watches rd. Windows has no socketpair(),
  so a loopback TCP connection is used there.
*/
makeWakePair(intptr_t &rd, intptr_t &wr)
{
#ifdef WIN32
  // A connected loopback TCP pair
  sock_t lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (lst == BAD_SOCKET) {
    return false;
  }
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family      = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int alen          = sizeof(a);
  if (bind(lst, (struct sockaddr *) &a, sizeof(a)) != 0 || listen(lst, 1) != 0 ||
      getsockname(lst, (struct sockaddr *) &a, &alen) != 0) {
    closesocket(lst);
    return false;
  }
  sock_t c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (c == BAD_SOCKET || connect(c, (struct sockaddr *) &a, sizeof(a)) != 0) {
    closesocket(lst);
    return false;
  }
  sock_t s = accept(lst, nullptr, nullptr);
  closesocket(lst);
  if (s == BAD_SOCKET) {
    closesocket(c);
    return false;
  }
  setNonBlocking(s);
  setNonBlocking(c);
  rd = (intptr_t) s;
  wr = (intptr_t) c;
  return true;
#else
  int fds[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
    return false;
  }
  setNonBlocking(fds[0]);
  setNonBlocking(fds[1]);
  rd = fds[0];
  wr = fds[1];
  return true;
#endif
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Listener and connection state
//

/// A listening endpoint: its configuration, sockets (IPv4 and IPv6) and TLS context
struct MqttServer::Listener {
  ListenerConfig cfg;
  std::vector<intptr_t> fds;
  SSL_CTX *ctx  = nullptr;
  uint16_t port = 0;

  ~Listener()
  {
    for (auto fd : fds) {
      closeSocket((sock_t) fd);
    }
    if (ctx) {
      SSL_CTX_free(ctx);
    }
#ifndef WIN32
    if (cfg.type == ListenerConfig::UNIX && !cfg.socketPath.empty()) {
      unlink(cfg.socketPath.c_str());
    }
#endif
  }
};

/*!
  One client connection: socket, TLS and WebSocket state, and the output
  buffer. It is the broker's ClientLink, through which the broker sends
  packets and closes the connection. packetEnds records where each packet
  ends in the output, so the broker can limit how many unsent packets a
  slow client may have (backlogFull).
*/
struct MqttServer::Conn : public ClientLink {
  MqttServer *server   = nullptr;
  Listener *listener   = nullptr;
  intptr_t fd          = -1;
  SSL *ssl             = nullptr;
  bool handshakeDone   = false;
  bool wsMode          = false;
  bool wsOpen          = false;
  bool wsCloseSent     = false;
  std::string httpBuf;
  std::string wsIn;
  std::string out;
  uint64_t flushed = 0;              // Bytes sent so far
  std::deque<uint64_t> packetEnds;   // Where each packet in out ends (as flushed + offset)
  bool closeAfterFlush = false;
  bool dead            = false;
  bool sslWantsWrite   = false;
  std::string pskIdentity;            // Set by the TLS-PSK callback
  Broker::Connection *bc = nullptr;
  std::string remote;
  std::string identity;

  ~Conn()
  {
    if (ssl) {
      SSL_free(ssl);
    }
    if (fd >= 0) {
      closeSocket((sock_t) fd);
    }
  }

  void send(const std::string &bytes) override
  {
    if (dead || closeAfterFlush) {
      return;
    }
    out += wsMode ? wsFrame(2, bytes) : bytes;
    packetEnds.push_back(flushed + out.size());
    if (out.size() > MAX_OUT_BUFFER) {
      spdlog::warn("MQTT broker: {} does not read, connection dropped", remote);
      dead = true;
    }
  }

  bool backlogFull(size_t maxPackets, size_t maxBytes) override
  {
    auto full = [&]() {
      return (maxPackets && packetEnds.size() >= maxPackets) || (maxBytes && out.size() >= maxBytes);
    };
    if (!full()) {
      return false;
    }
    if (!dead) {
      server->flush(this); // Messages are normally sent once per loop: try now
    }
    return full();
  }

  void close(void) override
  {
    if (wsMode && wsOpen && !wsCloseSent) {
      out += wsFrame(8, std::string("\x03\xe8", 2));
      wsCloseSent = true;
    }
    closeAfterFlush = true;
  }

  std::string remoteAddress(void) const override { return remote; }
  std::string certificateIdentity(void) const override { return identity; }
};

///////////////////////////////////////////////////////////////////////////////
// MqttServer
//

MqttServer::MqttServer(Broker &broker) : m_broker(broker) {}

/// Stops the event loop and closes all sockets
MqttServer::~MqttServer()
{
  stop();
}

void
/// Add a listener (before start())
MqttServer::addListener(const ListenerConfig &cfg)
{
  auto l = std::make_unique<Listener>();
  l->cfg = cfg;
  m_listeners.push_back(std::move(l));
}

uint16_t
/// The port listener i is bound to (useful with port 0)
MqttServer::boundPort(size_t i) const
{
  return i < m_listeners.size() ? m_listeners[i]->port : 0;
}

const ListenerConfig &
/// The configuration of listener i
MqttServer::listenerConfig(size_t i) const
{
  return m_listeners.at(i)->cfg;
}

void
/// Wake the event loop (after Broker::post() from another thread)
MqttServer::wakeup(void)
{
  if (m_wakeWrite >= 0) {
    char b = 1;
#ifdef WIN32
    ::send((sock_t) m_wakeWrite, &b, 1, 0);
#else
    ssize_t r = ::write((int) m_wakeWrite, &b, 1);
    (void) r;
#endif
  }
}

bool
/*!
  Open a listener: set up its TLS context (certificates, CA, CRL, ciphers,
  minimum version, client certificates, PSK) and bind its sockets.
  @return false (error filled in) on failure
*/
MqttServer::openListener(Listener &l, std::string &error)
{
  const ListenerConfig &cfg = l.cfg;
  l.cfg.settings.websocket  = (cfg.type == ListenerConfig::WS || cfg.type == ListenerConfig::WSS);
  l.cfg.settings.tls        = (cfg.type == ListenerConfig::MQTTS || cfg.type == ListenerConfig::WSS);
  if (l.cfg.settings.name.empty()) {
    l.cfg.settings.name = cfg.type == ListenerConfig::UNIX ? cfg.socketPath
                                                           : (cfg.address.empty() ? "*" : cfg.address) + ":" +
                                                               std::to_string(cfg.port);
  }

  // TLS context
  if (l.cfg.settings.tls) {
    l.ctx = SSL_CTX_new(TLS_server_method());
    if (!l.ctx) {
      error = "SSL_CTX_new failed: " + sslErrors();
      return false;
    }
    SSL_CTX_set_min_proto_version(l.ctx, cfg.tls.minVersion == "tlsv1.3" ? TLS1_3_VERSION : TLS1_2_VERSION);
    SSL_CTX_set_mode(l.ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (!cfg.tls.keyPassword.empty()) {
      SSL_CTX_set_default_passwd_cb(l.ctx, passwordCallback);
      SSL_CTX_set_default_passwd_cb_userdata(l.ctx, (void *) &l.cfg.tls.keyPassword);
    }
    bool psk = !cfg.tls.pskHint.empty();
    if (!psk && (cfg.tls.certFile.empty() || cfg.tls.keyFile.empty())) {
      error = "TLS listener " + l.cfg.settings.name + " needs certfile and keyfile";
      return false;
    }
    if (!cfg.tls.certFile.empty() &&
        SSL_CTX_use_certificate_chain_file(l.ctx, cfg.tls.certFile.c_str()) != 1) {
      error = "Can not load certificate " + cfg.tls.certFile + ": " + sslErrors();
      return false;
    }
    if (!cfg.tls.keyFile.empty() && (SSL_CTX_use_PrivateKey_file(l.ctx, cfg.tls.keyFile.c_str(), SSL_FILETYPE_PEM) != 1 ||
                                     SSL_CTX_check_private_key(l.ctx) != 1)) {
      error = "Can not load private key " + cfg.tls.keyFile + ": " + sslErrors();
      return false;
    }
    if (psk) {
      SSL_CTX_set_app_data(l.ctx, l.cfg.settings.auth ? l.cfg.settings.auth : &m_broker.auth());
      SSL_CTX_set_psk_server_callback(l.ctx, pskServerCallback);
      if (SSL_CTX_use_psk_identity_hint(l.ctx, cfg.tls.pskHint.c_str()) != 1) {
        error = "Bad psk-hint: " + sslErrors();
        return false;
      }
      if (cfg.tls.ciphers.empty()) {
        // PSK cipher suites for TLS 1.2 (TLS 1.3 uses PSK with its own suites)
        SSL_CTX_set_cipher_list(l.ctx, cfg.tls.certFile.empty() ? "PSK" : "PSK:DEFAULT");
      }
    }
    if (!cfg.tls.ciphers.empty() && SSL_CTX_set_cipher_list(l.ctx, cfg.tls.ciphers.c_str()) != 1) {
      error = "Bad cipher list: " + sslErrors();
      return false;
    }
    if (!cfg.tls.ciphersuites.empty() && SSL_CTX_set_ciphersuites(l.ctx, cfg.tls.ciphersuites.c_str()) != 1) {
      error = "Bad TLS 1.3 cipher suites: " + sslErrors();
      return false;
    }
    if (!cfg.tls.caFile.empty() || !cfg.tls.caPath.empty()) {
      if (SSL_CTX_load_verify_locations(l.ctx,
                                        cfg.tls.caFile.empty() ? nullptr : cfg.tls.caFile.c_str(),
                                        cfg.tls.caPath.empty() ? nullptr : cfg.tls.caPath.c_str()) != 1) {
        error = "Can not load CA certificates: " + sslErrors();
        return false;
      }
    }
    if (!cfg.tls.crlFile.empty()) {
      X509_STORE *store = SSL_CTX_get_cert_store(l.ctx);
      X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
      if (!lookup || X509_load_crl_file(lookup, cfg.tls.crlFile.c_str(), X509_FILETYPE_PEM) < 1) {
        error = "Can not load CRL " + cfg.tls.crlFile + ": " + sslErrors();
        return false;
      }
      X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
    }
    if (cfg.tls.requireCertificate || (cfg.settings.useIdentityAsUsername && cfg.tls.pskHint.empty())) {
      SSL_CTX_set_verify(l.ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }
    else if (!cfg.tls.caFile.empty() || !cfg.tls.caPath.empty()) {
      SSL_CTX_set_verify(l.ctx, SSL_VERIFY_PEER, nullptr); // Optional client certificates
    }
    else {
      SSL_CTX_set_verify(l.ctx, SSL_VERIFY_NONE, nullptr);
    }
  }

  if (cfg.type == ListenerConfig::UNIX) {
#ifdef WIN32
    error = "Unix socket listeners are not supported on Windows";
    return false;
#else
    if (cfg.socketPath.empty() || cfg.socketPath.size() >= sizeof(((struct sockaddr_un *) 0)->sun_path)) {
      error = "Bad Unix socket path '" + cfg.socketPath + "'";
      return false;
    }
    sock_t s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) {
      error = "socket(AF_UNIX) failed";
      return false;
    }
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, cfg.socketPath.c_str(), sizeof(a.sun_path) - 1);
    unlink(cfg.socketPath.c_str());
    if (bind(s, (struct sockaddr *) &a, sizeof(a)) != 0 || listen(s, 128) != 0) {
      error = "Can not listen on " + cfg.socketPath + ": " + strerror(errno);
      closeSocket(s);
      return false;
    }
    chmod(cfg.socketPath.c_str(), 0660);
    setNonBlocking(s);
    l.fds.push_back(s);
    return true;
#endif
  }

  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family   = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags    = AI_PASSIVE;
  struct addrinfo *res = nullptr;
  std::string port     = std::to_string(cfg.port);
  int rv               = getaddrinfo(cfg.address.empty() ? nullptr : cfg.address.c_str(), port.c_str(), &hints, &res);
  if (rv != 0) {
    error = "Can not resolve listener address '" + cfg.address + "': " + gai_strerror(rv);
    return false;
  }
  uint16_t boundPort = cfg.port;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) {
      continue;
    }
    sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == BAD_SOCKET) {
      continue;
    }
    int one = 1;
#ifdef WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *) &one, sizeof(one));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
    if (ai->ai_family == AF_INET6) {
      setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *) &one, sizeof(one));
    }
#ifdef SO_BINDTODEVICE
    if (!cfg.bindInterface.empty()) {
      setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, cfg.bindInterface.c_str(), (socklen_t) cfg.bindInterface.size());
    }
#endif
    // With port 0 every address family gets the port the first one got
    if (cfg.port == 0 && boundPort != 0) {
      if (ai->ai_family == AF_INET) {
        ((struct sockaddr_in *) ai->ai_addr)->sin_port = htons(boundPort);
      }
      else {
        ((struct sockaddr_in6 *) ai->ai_addr)->sin6_port = htons(boundPort);
      }
    }
    if (bind(s, ai->ai_addr, (int) ai->ai_addrlen) != 0 || listen(s, 128) != 0) {
      int err = lastSocketError();
      closeSocket(s);
      if (cfg.address.empty() && ai->ai_family == AF_INET6) {
        continue; // No IPv6 on this host
      }
      error = "Can not listen on " + l.cfg.settings.name + ": " + strerror(err);
      freeaddrinfo(res);
      return false;
    }
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getsockname(s, (struct sockaddr *) &ss, &sl) == 0) {
      boundPort = ntohs(ss.ss_family == AF_INET ? ((struct sockaddr_in *) &ss)->sin_port
                                                : ((struct sockaddr_in6 *) &ss)->sin6_port);
    }
    setNonBlocking(s);
    l.fds.push_back((intptr_t) s);
  }
  freeaddrinfo(res);
  if (l.fds.empty()) {
    error = "Can not listen on " + l.cfg.settings.name;
    return false;
  }
  l.port = boundPort;
  return true;
}

bool
/*!
  Open all listeners and start the event loop thread. If any listener can
  not be opened nothing is started.
*/
MqttServer::start(std::string &error)
{
  if (m_running) {
    return true;
  }
#ifdef WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#else
  signal(SIGPIPE, SIG_IGN);
#endif
  if (!makeWakePair(m_wakeRead, m_wakeWrite)) {
    error = "Can not create the wake up socket pair";
    return false;
  }
  for (auto &l : m_listeners) {
    if (!openListener(*l, error)) {
      for (auto &o : m_listeners) {
        for (auto fd : o->fds) {
          closeSocket((sock_t) fd);
        }
        o->fds.clear();
      }
      return false;
    }
    spdlog::info("MQTT broker: listening on {} ({})",
                 l->cfg.type == ListenerConfig::UNIX ? l->cfg.socketPath
                                                     : (l->cfg.address.empty() ? "*" : l->cfg.address) + ":" +
                                                         std::to_string(l->port),
                 l->cfg.type == ListenerConfig::MQTT    ? "mqtt"
                 : l->cfg.type == ListenerConfig::MQTTS ? "mqtt over TLS"
                 : l->cfg.type == ListenerConfig::WS    ? "websockets"
                 : l->cfg.type == ListenerConfig::WSS   ? "websockets over TLS"
                                                        : "unix socket");
  }
  m_broker.setWakeup([this]() { wakeup(); });
  m_quit    = false;
  m_running = true;
  m_thread  = std::thread(&MqttServer::run, this);
  return true;
}

void
/// Stop the event loop thread (clients are told) and close the listeners
MqttServer::stop(void)
{
  if (!m_running) {
    return;
  }
  m_quit = true;
  wakeup();
  if (m_thread.joinable()) {
    m_thread.join();
  }
  m_running = false;
  m_broker.setWakeup(nullptr);
  m_listeners.clear();
  if (m_wakeRead >= 0) {
    closeSocket((sock_t) m_wakeRead);
    closeSocket((sock_t) m_wakeWrite);
    m_wakeRead = m_wakeWrite = -1;
  }
}

///////////////////////////////////////////////////////////////////////////////
// Accept
//

void
/*!
  Accept up to 64 pending connections on a listening socket and register
  them with the broker. A TLS connection starts its handshake on the first
  read.
*/
MqttServer::acceptOn(Listener &l, intptr_t lfd)
{
  for (int i = 0; i < 64; i++) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    sock_t s     = accept((sock_t) lfd, (struct sockaddr *) &ss, &sl);
    if (s == BAD_SOCKET) {
      return;
    }
    setNonBlocking(s);
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (l.cfg.tcpNoDelay && l.cfg.type != ListenerConfig::UNIX) {
      int one2 = 1;
      setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *) &one2, sizeof(one2));
    }
    auto c      = std::make_unique<Conn>();
    c->server   = this;
    c->listener = &l;
    c->fd       = (intptr_t) s;
    c->wsMode   = l.cfg.settings.websocket;
    c->remote   = (l.cfg.type == ListenerConfig::UNIX) ? "" : addressString((struct sockaddr *) &ss);
    if (l.ctx) {
      c->ssl = SSL_new(l.ctx);
      SSL_set_app_data(c->ssl, &c->pskIdentity);
      SSL_set_fd(c->ssl, (int) s);
      SSL_set_accept_state(c->ssl);
    }
    Conn *raw = c.get();
    m_conns.push_back(std::move(c));
    raw->bc = m_broker.connectionOpened(raw, &l.cfg.settings);
  }
}

///////////////////////////////////////////////////////////////////////////////
// WebSockets
//

namespace {

/*!
  Handle the HTTP upgrade request of a WebSocket connection (RFC 6455).
  Headers are collected until the blank line (at most MAX_HTTP_HEADERS
  bytes). A request that is not a valid upgrade to version 13 on the
  configured path is answered with an HTTP error and closed. The "mqtt"
  (or older "mqttv3.1") subprotocol is chosen when offered.
  @param c The connection
  @param wsPath The path WebSocket clients must use (empty: any)
  @param rest Receives the bytes after the headers (the first frames)
  @return false when the connection must close at once
*/
bool
wsHandshake(MqttServer::Conn *c, const std::string &wsPath, std::string &rest)
{
  size_t end = c->httpBuf.find("\r\n\r\n");
  if (end == std::string::npos) {
    if (c->httpBuf.size() > MAX_HTTP_HEADERS) {
      return false;
    }
    return true; // Need more
  }
  std::string head = c->httpBuf.substr(0, end);
  rest             = c->httpBuf.substr(end + 4);
  c->httpBuf.clear();

  std::istringstream is(head);
  std::string requestLine;
  std::getline(is, requestLine);
  std::istringstream rl(requestLine);
  std::string method, target, version;
  rl >> method >> target >> version;

  std::map<std::string, std::string> headers;
  std::string line;
  while (std::getline(is, line)) {
    size_t colon = line.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    headers[lower(trimmed(line.substr(0, colon)))] = trimmed(line.substr(colon + 1));
  }

  auto reply = [c](const std::string &status) {
    c->out += "HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    c->closeAfterFlush = true;
  };

  std::string path = target.substr(0, target.find('?'));
  if (method != "GET") {
    reply("405 Method Not Allowed");
    return true;
  }
  if (!wsPath.empty() && path != wsPath) {
    reply("404 Not Found");
    return true;
  }
  if (lower(headers["upgrade"]).find("websocket") == std::string::npos ||
      lower(headers["connection"]).find("upgrade") == std::string::npos || headers["sec-websocket-key"].empty()) {
    reply("426 Upgrade Required");
    return true;
  }
  if (headers["sec-websocket-version"] != "13") {
    c->out += "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\n\r\n";
    c->closeAfterFlush = true;
    return true;
  }
  std::string chosen;
  {
    std::string offered = headers["sec-websocket-protocol"];
    std::istringstream ps(offered);
    std::string p;
    std::vector<std::string> protos;
    while (std::getline(ps, p, ',')) {
      protos.push_back(lower(trimmed(p)));
    }
    if (std::find(protos.begin(), protos.end(), "mqtt") != protos.end()) {
      chosen = "mqtt";
    }
    else if (std::find(protos.begin(), protos.end(), "mqttv3.1") != protos.end()) {
      chosen = "mqttv3.1";
    }
  }
  c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " +
            wsAcceptKey(headers["sec-websocket-key"]) + "\r\n";
  if (!chosen.empty()) {
    c->out += "Sec-WebSocket-Protocol: " + chosen + "\r\n";
  }
  c->out += "\r\n";
  c->wsOpen = true;
  return true;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Reading
//

/*!
  The socket is readable. Completes the TLS handshake first (and takes the
  client's identity from the PSK identity or the certificate's CN or
  subject), then reads up to 64 chunks. Plain MQTT bytes go straight to the
  broker. WebSocket data is unframed first: frames must be masked, control
  frames must be short and unfragmented, text frames are refused, pings
  are answered and a close is echoed.
*/
void
MqttServer::handleRead(Conn *c)
{
  if (c->dead) {
    return;
  }
  if (c->ssl && !c->handshakeDone) {
    int r = SSL_do_handshake(c->ssl);
    if (r != 1) {
      int e = SSL_get_error(c->ssl, r);
      if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
        c->sslWantsWrite = (e == SSL_ERROR_WANT_WRITE);
        return;
      }
      spdlog::info("MQTT broker: TLS handshake with {} failed: {}", c->remote, sslErrors());
      c->dead = true;
      return;
    }
    c->handshakeDone = true;
    c->sslWantsWrite = false;
    // TLS-PSK: the identity is the user name (use-identity-as-username)
    const char *pskIdentity = SSL_get_psk_identity(c->ssl);
    if (!c->pskIdentity.empty()) {
      c->identity = c->pskIdentity;
    }
    else if (pskIdentity && *pskIdentity) {
      c->identity = pskIdentity;
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    X509 *cert = SSL_get1_peer_certificate(c->ssl);
#else
    X509 *cert = SSL_get_peer_certificate(c->ssl);
#endif
    if (cert && c->identity.empty()) {
      const X509_NAME *subject = X509_get_subject_name(cert);
      if (c->listener->cfg.tls.identityField == "subject") {
        BIO *bio = BIO_new(BIO_s_mem());
        X509_NAME_print_ex(bio, subject, 0, XN_FLAG_RFC2253);
        char *data = nullptr;
        long len   = BIO_get_mem_data(bio, &data);
        c->identity.assign(data, (size_t) len);
        BIO_free(bio);
      }
      else {
        char cn[256] = { 0 };
        if (X509_NAME_get_text_by_NID(subject, NID_commonName, cn, sizeof(cn)) > 0) {
          c->identity = cn;
        }
      }
    }
    if (cert) {
      X509_free(cert);
    }
  }

  char buf[READ_CHUNK];
  for (int i = 0; i < 64 && !c->dead; i++) {
    int n;
    if (c->ssl) {
      n = SSL_read(c->ssl, buf, sizeof(buf));
      if (n <= 0) {
        int e = SSL_get_error(c->ssl, n);
        if (e == SSL_ERROR_WANT_READ) {
          break;
        }
        if (e == SSL_ERROR_WANT_WRITE) {
          c->sslWantsWrite = true;
          break;
        }
        c->dead = true; // Closed or an error
        break;
      }
    }
    else {
      n = (int) recv((sock_t) c->fd, buf, sizeof(buf), 0);
      if (n == 0) {
        c->dead = true;
        break;
      }
      if (n < 0) {
        if (!wouldBlock(lastSocketError())) {
          c->dead = true;
        }
        break;
      }
    }

    if (c->closeAfterFlush) {
      continue; // Closing: input is ignored
    }
    if (!c->wsMode) {
      m_broker.dataReceived(c->bc, buf, (size_t) n);
      continue;
    }

    // WebSockets
    std::string data(buf, (size_t) n);
    if (!c->wsOpen) {
      c->httpBuf += data;
      std::string rest;
      if (!wsHandshake(c, c->listener->cfg.wsPath, rest)) {
        c->dead = true;
        break;
      }
      if (!c->wsOpen) {
        continue;
      }
      data = rest;
    }
    // Take every complete frame from the buffer
    c->wsIn += data;
    for (;;) {
      if (c->wsIn.size() < 2) {
        break;
      }
      const unsigned char *p = (const unsigned char *) c->wsIn.data();
      bool fin               = (p[0] & 0x80) != 0;
      uint8_t opcode         = p[0] & 0x0F;
      bool masked            = (p[1] & 0x80) != 0;
      uint64_t len           = p[1] & 0x7F;
      size_t pos             = 2;
      if (len == 126) {
        if (c->wsIn.size() < 4) {
          break;
        }
        len = ((uint64_t) p[2] << 8) | p[3];
        pos = 4;
      }
      else if (len == 127) {
        if (c->wsIn.size() < 10) {
          break;
        }
        len = 0;
        for (int k = 0; k < 8; k++) {
          len = (len << 8) | p[2 + k];
        }
        pos = 10;
      }
      if (!masked || len > 268435460ULL + 16) {
        c->dead = true; // Clients must mask; frames larger than an MQTT packet are refused
        break;
      }
      if (c->wsIn.size() < pos + 4 + len) {
        break;
      }
      const unsigned char *mask = p + pos;
      std::string payload       = c->wsIn.substr(pos + 4, (size_t) len);
      for (size_t k = 0; k < payload.size(); k++) {
        payload[k] = (char) (payload[k] ^ mask[k % 4]);
      }
      c->wsIn.erase(0, pos + 4 + (size_t) len);
      if (opcode >= 8 && (!fin || len > 125)) {
        c->dead = true;
        break;
      }
      switch (opcode) {
        case 0: // Continuation
        case 2: // Binary
          m_broker.dataReceived(c->bc, payload.data(), payload.size());
          break;
        case 1: // Text: MQTT uses binary frames
          c->out += wsFrame(8, std::string("\x03\xeb", 2));
          c->wsCloseSent     = true;
          c->closeAfterFlush = true;
          break;
        case 8: // Close
          if (!c->wsCloseSent) {
            c->out += wsFrame(8, payload.substr(0, 2));
            c->wsCloseSent = true;
          }
          c->closeAfterFlush = true;
          break;
        case 9: // Ping
          c->out += wsFrame(10, payload);
          break;
        case 10: // Pong
          break;
        default:
          c->dead = true;
          break;
      }
      if (c->dead || c->closeAfterFlush) {
        break;
      }
    }
  }
}

///////////////////////////////////////////////////////////////////////////////
// Writing
//

/*!
  Write as much of the output as the socket takes (at most 1 MB per call)
  and drop the packet ends that have been sent.
*/
void
MqttServer::flush(Conn *c)
{
  if (c->dead) {
    return;
  }
  if (c->ssl && !c->handshakeDone) {
    if (c->sslWantsWrite) {
      handleRead(c); // Drive the handshake
    }
    return;
  }
  while (!c->out.empty()) {
    int n;
    if (c->ssl) {
      n = SSL_write(c->ssl, c->out.data(), (int) std::min<size_t>(c->out.size(), 1 << 20));
      if (n <= 0) {
        int e = SSL_get_error(c->ssl, n);
        if (e == SSL_ERROR_WANT_WRITE || e == SSL_ERROR_WANT_READ) {
          return;
        }
        c->dead = true;
        return;
      }
    }
    else {
#ifdef MSG_NOSIGNAL
      int flags = MSG_NOSIGNAL;
#else
      int flags = 0;
#endif
      n = (int) ::send((sock_t) c->fd, c->out.data(), (int) std::min<size_t>(c->out.size(), 1 << 20), flags);
      if (n < 0) {
        if (!wouldBlock(lastSocketError())) {
          c->dead = true;
        }
        return;
      }
    }
    c->out.erase(0, (size_t) n);
    c->flushed += (uint64_t) n;
    while (!c->packetEnds.empty() && c->packetEnds.front() <= c->flushed) {
      c->packetEnds.pop_front();
    }
  }
}

/// The socket is writable: continue a TLS operation that wanted to write, then flush
void
MqttServer::handleWrite(Conn *c)
{
  if (c->sslWantsWrite) {
    c->sslWantsWrite = false;
    handleRead(c);
  }
  flush(c);
}

/// Tell the broker a connection is gone and shut TLS down cleanly when possible
void
MqttServer::destroy(Conn *c)
{
  if (c->bc) {
    Broker::Connection *bc = c->bc;
    c->bc                  = nullptr;
    m_broker.connectionClosed(bc);
  }
  if (c->ssl && c->handshakeDone && !c->dead) {
    SSL_shutdown(c->ssl);
  }
}

///////////////////////////////////////////////////////////////////////////////
// Event loop
//

/*!
  The event loop. Each turn polls the wake socket, the listeners and the
  connections (at most 100 ms), runs the tasks posted to the broker,
  accepts, reads and writes, runs the broker's timers, sends what the
  broker produced and frees closed connections. On the way out the broker
  tells the clients it is going away and the output gets up to one second
  to drain.
*/
void
MqttServer::run(void)
{
  std::vector<pollfd_t> pfds;
  std::vector<Conn *> pconns;
  std::vector<std::pair<Listener *, intptr_t>> plisteners;

  auto cleanup = [this]() {
    for (auto it = m_conns.begin(); it != m_conns.end();) {
      Conn *c = it->get();
      if (c->dead || (c->closeAfterFlush && c->out.empty())) {
        destroy(c);
        it = m_conns.erase(it);
      }
      else {
        ++it;
      }
    }
  };

  while (!m_quit) {
    pfds.clear();
    pconns.clear();
    plisteners.clear();

    pollfd_t w;
    w.fd      = (sock_t) m_wakeRead;
    w.events  = POLLIN;
    w.revents = 0;
    pfds.push_back(w);
    for (auto &l : m_listeners) {
      for (auto fd : l->fds) {
        pollfd_t p;
        p.fd      = (sock_t) fd;
        p.events  = POLLIN;
        p.revents = 0;
        pfds.push_back(p);
        plisteners.emplace_back(l.get(), fd);
      }
    }
    for (auto &c : m_conns) {
      pollfd_t p;
      p.fd      = (sock_t) c->fd;
      p.events  = POLLIN;
      p.revents = 0;
      if (!c->out.empty() || c->sslWantsWrite) {
        p.events |= POLLOUT;
      }
      pfds.push_back(p);
      pconns.push_back(c.get());
    }

    int rv = pollSockets(pfds.data(), pfds.size(), 100);
    if (rv < 0 && !wouldBlock(lastSocketError())) {
      spdlog::error("MQTT broker: poll failed ({})", lastSocketError());
    }

    if (pfds[0].revents & POLLIN) {
      char b[256];
#ifdef WIN32
      while (recv((sock_t) m_wakeRead, b, sizeof(b), 0) > 0) {
      }
#else
      while (::read((int) m_wakeRead, b, sizeof(b)) > 0) {
      }
#endif
    }
    m_broker.processPosted();

    size_t idx = 1;
    for (auto &pl : plisteners) {
      if (pfds[idx].revents & POLLIN) {
        acceptOn(*pl.first, pl.second);
      }
      idx++;
    }
    for (auto c : pconns) {
      short re = pfds[idx].revents;
      idx++;
      if (re & (POLLIN | POLLHUP | POLLERR)) {
        handleRead(c);
      }
      if (re & POLLOUT) {
        handleWrite(c);
      }
      if ((re & (POLLERR | POLLNVAL)) && !(re & POLLIN)) {
        c->dead = true;
      }
    }

    m_broker.tick();
    if (m_tickHook) {
      m_tickHook();
    }

    // Send what the broker wrote while handling the events
    for (auto &c : m_conns) {
      if (!c->out.empty()) {
        flush(c.get());
      }
    }
    cleanup();
  }

  // Shut down: tell the clients, give them a moment to get it
  m_broker.shutdown();
  for (int round = 0; round < 20; round++) {
    bool pending = false;
    for (auto &c : m_conns) {
      flush(c.get());
      if (!c->dead && !c->out.empty()) {
        pending = true;
      }
    }
    if (!pending) {
      break;
    }
#ifdef WIN32
    Sleep(50);
#else
    usleep(50000);
#endif
  }
  for (auto &c : m_conns) {
    destroy(c.get());
  }
  m_conns.clear();
}

} // namespace vscpbroker

// mqtt_scram.h
//
// SCRAM-SHA-512 (RFC 5802, RFC 7677) for MQTT 5 enhanced authentication.
// The server side is used by the broker, the client side by the tests and
// by programs that want to log in with SCRAM.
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

#ifndef VSCP_BROKER_MQTT_SCRAM_H
#define VSCP_BROKER_MQTT_SCRAM_H

#include <functional>
#include <string>

namespace vscpbroker {

extern const char *const SCRAM_SHA_512;

/*!
  Server side of one SCRAM-SHA-512 exchange: start() with the
  client-first-message, then finish() with the client-final-message.
*/
class ScramServer {
public:
  /// Credentials of a user: false when there is no such user (or no SCRAM for it)
  using Lookup = std::function<bool(const std::string &user, std::string &salt, int &iterations, std::string &saltedPassword)>;

  /*!
    Handle the client-first-message. On success serverFirst is the reply.
    A user without SCRAM credentials is answered like any other and refused
    by finish(), so user names can not be probed.
    @return false for a malformed message (error is for the log)
  */
  bool start(const std::string &clientFirst, const Lookup &lookup, std::string &serverFirst, std::string &error);

  /*!
    Handle the client-final-message. On success serverFinal ("v=...") is the
    reply and the client is authenticated.
    @return false for a malformed message or a wrong proof
  */
  bool finish(const std::string &clientFinal, std::string &serverFinal, std::string &error);

  /// The user name from the client-first-message
  const std::string &username(void) const { return m_user; }

private:
  std::string m_user;
  std::string m_gs2Header;
  std::string m_clientFirstBare;
  std::string m_serverFirst;
  std::string m_nonce;
  std::string m_saltedPassword;
  bool m_started = false;
  // The user has no SCRAM credentials; the exchange is a decoy that fails
  bool m_unknownUser = false;
};

/*!
  Client side of one SCRAM-SHA-512 exchange (bridges and tests):
  clientFirst(), clientFinal() with the server-first-message, then
  verifyServer() with the server-final-message.
*/
class ScramClient {
public:
  ScramClient(const std::string &user, const std::string &password);

  /// The client-first-message
  std::string clientFirst(void);
  /// The client-final-message for the server-first-message (false on a bad message)
  bool clientFinal(const std::string &serverFirst, std::string &out);
  /// Check the server's final message (the server knew the password)
  bool verifyServer(const std::string &serverFinal) const;

  /// For tests: use this nonce
  void setNonce(const std::string &nonce) { m_nonce = nonce; }

private:
  std::string m_user, m_password, m_nonce, m_clientFirstBare, m_authMessage, m_saltedPassword;
};

} // namespace vscpbroker

#endif

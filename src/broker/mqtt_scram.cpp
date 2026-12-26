// mqtt_scram.cpp
//
// SCRAM-SHA-512 (RFC 5802, RFC 7677).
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

#include "mqtt_scram.h"
#include "mqtt_crypto.h"

#include <map>
#include <vector>

namespace vscpbroker {

const char *const SCRAM_SHA_512 = "SCRAM-SHA-512";

namespace {

// "a=1,b=2" -> attributes (the first letter of each part)
bool
parseAttributes(const std::string &msg, std::vector<std::pair<char, std::string>> &out)
{
  out.clear();
  size_t pos = 0;
  while (pos <= msg.size()) {
    size_t comma     = msg.find(',', pos);
    std::string part = msg.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
    if (part.size() < 2 || part[1] != '=') {
      return false;
    }
    out.emplace_back(part[0], part.substr(2));
    if (comma == std::string::npos) {
      break;
    }
    pos = comma + 1;
  }
  return !out.empty();
}

// saslname: "=2C" is ',' and "=3D" is '='
bool
decodeSaslName(const std::string &in, std::string &out)
{
  out.clear();
  for (size_t i = 0; i < in.size(); i++) {
    if (in[i] == '=') {
      if (in.compare(i, 3, "=2C") == 0) {
        out.push_back(',');
      }
      else if (in.compare(i, 3, "=3D") == 0) {
        out.push_back('=');
      }
      else {
        return false;
      }
      i += 2;
    }
    else {
      out.push_back(in[i]);
    }
  }
  return !out.empty();
}

std::string
encodeSaslName(const std::string &in)
{
  std::string out;
  for (char c : in) {
    if (c == ',') {
      out += "=2C";
    }
    else if (c == '=') {
      out += "=3D";
    }
    else {
      out.push_back(c);
    }
  }
  return out;
}

std::string
xorStrings(const std::string &a, const std::string &b)
{
  std::string out(a.size(), '\0');
  for (size_t i = 0; i < a.size() && i < b.size(); i++) {
    out[i] = (char) (a[i] ^ b[i]);
  }
  return out;
}

bool
printableNonce(const std::string &n)
{
  if (n.empty()) {
    return false;
  }
  for (unsigned char c : n) {
    if (c < 0x21 || c > 0x7E || c == ',') {
      return false;
    }
  }
  return true;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Server
//

bool
ScramServer::start(const std::string &clientFirst, const Lookup &lookup, std::string &serverFirst, std::string &error)
{
  m_started = false;
  // gs2-header: "n,," or "y,," (no channel binding), optional authzid
  if (clientFirst.size() < 3 || (clientFirst[0] != 'n' && clientFirst[0] != 'y') || clientFirst[1] != ',') {
    error = "SCRAM: channel binding is not supported";
    return false;
  }
  size_t second = clientFirst.find(',', 2);
  if (second == std::string::npos) {
    error = "SCRAM: bad client-first-message";
    return false;
  }
  std::string authzid = clientFirst.substr(2, second - 2);
  m_gs2Header         = clientFirst.substr(0, second + 1);
  m_clientFirstBare   = clientFirst.substr(second + 1);

  std::vector<std::pair<char, std::string>> attrs;
  if (!parseAttributes(m_clientFirstBare, attrs) || attrs.size() < 2 || attrs[0].first != 'n' ||
      attrs[1].first != 'r') {
    error = "SCRAM: bad client-first-message";
    return false;
  }
  if (!decodeSaslName(attrs[0].second, m_user)) {
    error = "SCRAM: bad user name";
    return false;
  }
  if (!authzid.empty()) {
    std::string az;
    if (authzid.compare(0, 2, "a=") != 0 || !decodeSaslName(authzid.substr(2), az) || az != m_user) {
      error = "SCRAM: another authorization identity is not supported";
      return false;
    }
  }
  std::string clientNonce = attrs[1].second;
  if (!printableNonce(clientNonce)) {
    error = "SCRAM: bad nonce";
    return false;
  }

  std::string salt;
  int iterations = 0;
  if (!lookup(m_user, salt, iterations, m_saltedPassword) || iterations <= 0 || m_saltedPassword.empty()) {
    error = "SCRAM: unknown user " + m_user + " (or no SCRAM credentials)";
    return false;
  }
  m_nonce = clientNonce + crypto::base64Encode(crypto::randomBytes(18));
  m_serverFirst =
    "r=" + m_nonce + ",s=" + crypto::base64Encode(salt) + ",i=" + std::to_string(iterations);
  serverFirst = m_serverFirst;
  m_started   = true;
  return true;
}

bool
ScramServer::finish(const std::string &clientFinal, std::string &serverFinal, std::string &error)
{
  if (!m_started) {
    error = "SCRAM: no exchange started";
    return false;
  }
  m_started    = false;
  size_t proof = clientFinal.rfind(",p=");
  if (proof == std::string::npos) {
    error = "SCRAM: no proof";
    return false;
  }
  std::string withoutProof = clientFinal.substr(0, proof);
  std::vector<std::pair<char, std::string>> attrs;
  if (!parseAttributes(withoutProof, attrs) || attrs.size() < 2 || attrs[0].first != 'c' || attrs[1].first != 'r') {
    error = "SCRAM: bad client-final-message";
    return false;
  }
  if (attrs[0].second != crypto::base64Encode(m_gs2Header)) {
    error = "SCRAM: channel binding does not match";
    return false;
  }
  if (attrs[1].second != m_nonce) {
    error = "SCRAM: nonce does not match";
    return false;
  }
  std::string clientProof;
  if (!crypto::base64Decode(clientFinal.substr(proof + 3), clientProof) || clientProof.size() != 64) {
    error = "SCRAM: bad proof";
    return false;
  }

  std::string authMessage     = m_clientFirstBare + "," + m_serverFirst + "," + withoutProof;
  std::string clientKeyStored = crypto::sha512(crypto::hmacSha512(m_saltedPassword, "Client Key"));
  std::string clientSignature = crypto::hmacSha512(clientKeyStored, authMessage);
  std::string clientKey       = xorStrings(clientProof, clientSignature);
  if (!crypto::constantTimeEqual(crypto::sha512(clientKey), clientKeyStored)) {
    error = "SCRAM: wrong password for user " + m_user;
    return false;
  }
  std::string serverKey = crypto::hmacSha512(m_saltedPassword, "Server Key");
  serverFinal           = "v=" + crypto::base64Encode(crypto::hmacSha512(serverKey, authMessage));
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// Client
//

ScramClient::ScramClient(const std::string &user, const std::string &password) : m_user(user), m_password(password)
{
  m_nonce = crypto::base64Encode(crypto::randomBytes(18));
}

std::string
ScramClient::clientFirst(void)
{
  m_clientFirstBare = "n=" + encodeSaslName(m_user) + ",r=" + m_nonce;
  return "n,," + m_clientFirstBare;
}

bool
ScramClient::clientFinal(const std::string &serverFirst, std::string &out)
{
  std::vector<std::pair<char, std::string>> attrs;
  if (!parseAttributes(serverFirst, attrs) || attrs.size() < 3 || attrs[0].first != 'r' || attrs[1].first != 's' ||
      attrs[2].first != 'i') {
    return false;
  }
  std::string nonce = attrs[0].second;
  if (nonce.compare(0, m_nonce.size(), m_nonce) != 0 || nonce.size() <= m_nonce.size()) {
    return false;
  }
  std::string salt;
  if (!crypto::base64Decode(attrs[1].second, salt)) {
    return false;
  }
  int iterations = atoi(attrs[2].second.c_str());
  if (iterations <= 0) {
    return false;
  }
  m_saltedPassword          = crypto::pbkdf2Sha512(m_password, salt, iterations, 64);
  std::string withoutProof  = "c=biws,r=" + nonce;
  m_authMessage             = m_clientFirstBare + "," + serverFirst + "," + withoutProof;
  std::string clientKey     = crypto::hmacSha512(m_saltedPassword, "Client Key");
  std::string storedKey     = crypto::sha512(clientKey);
  std::string signature     = crypto::hmacSha512(storedKey, m_authMessage);
  out = withoutProof + ",p=" + crypto::base64Encode(xorStrings(clientKey, signature));
  return true;
}

bool
ScramClient::verifyServer(const std::string &serverFinal) const
{
  if (serverFinal.compare(0, 2, "v=") != 0) {
    return false;
  }
  std::string serverKey = crypto::hmacSha512(m_saltedPassword, "Server Key");
  return serverFinal.substr(2) == crypto::base64Encode(crypto::hmacSha512(serverKey, m_authMessage));
}

} // namespace vscpbroker

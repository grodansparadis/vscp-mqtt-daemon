// mqtt_crypto.h
//
// Small crypto helpers of the internal broker (OpenSSL): base64, hashes,
// HMAC, PBKDF2, random bytes and the Mosquitto $7$ password hash form.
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

#ifndef VSCP_BROKER_MQTT_CRYPTO_H
#define VSCP_BROKER_MQTT_CRYPTO_H

#include <string>

namespace vscpbroker {
namespace crypto {

std::string
base64Encode(const std::string &data);

/// Standard base64 with padding; false on bad input
bool
base64Decode(const std::string &in, std::string &out);

std::string
sha256(const std::string &data);

std::string
sha512(const std::string &data);

std::string
hmacSha512(const std::string &key, const std::string &data);

/// PBKDF2-HMAC-SHA512
std::string
pbkdf2Sha512(const std::string &password, const std::string &salt, int iterations, size_t length);

std::string
randomBytes(size_t n);

bool
constantTimeEqual(const std::string &a, const std::string &b);

/*!
  A Mosquitto 2 password hash "$7$iterations$salt$hash" (PBKDF2-SHA512).
  The hash is the SCRAM-SHA-512 SaltedPassword.
*/
struct Pbkdf2Hash {
  int iterations = 0;
  std::string salt;
  std::string hash;
};

bool
parsePbkdf2Hash(const std::string &str, Pbkdf2Hash &out);

/// Make a "$7$" hash (as mosquitto_passwd does)
std::string
makePbkdf2Hash(const std::string &password, int iterations = 101);

} // namespace crypto
} // namespace vscpbroker

#endif

// mqtt_crypto.cpp
//
// Small crypto helpers of the internal broker.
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

// Thin wrappers around OpenSSL for the broker's authentication: base64,
// SHA-2 digests, HMAC, PBKDF2 password hashes in the Mosquitto "$7$" format
// and secure random bytes. All values are passed as std::string holding
// raw bytes.
//
#include "mqtt_crypto.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cstdlib>
#include <vector>

namespace vscpbroker {
namespace crypto {

/*!
  Base64 encode (standard alphabet, with padding, no line breaks).
  @param data Bytes to encode
  @return The encoded text
*/
std::string
base64Encode(const std::string &data)
{
  // Four output characters per three input bytes, plus the NUL EVP_EncodeBlock writes
  std::string out(4 * ((data.size() + 2) / 3) + 1, '\0');
  int n = EVP_EncodeBlock((unsigned char *) &out[0], (const unsigned char *) data.data(), (int) data.size());
  out.resize(n > 0 ? (size_t) n : 0);
  return out;
}

/*!
  Base64 decode. The input must be a whole number of four character groups;
  line breaks are not accepted.
  @param in Text to decode
  @param out Receives the decoded bytes
  @return true on success, false for malformed input
*/
bool
base64Decode(const std::string &in, std::string &out)
{
  out.clear();
  if (in.empty()) {
    return true;
  }
  if (in.size() % 4) {
    return false;
  }
  std::string buf(in.size() / 4 * 3 + 1, '\0');
  int n = EVP_DecodeBlock((unsigned char *) &buf[0], (const unsigned char *) in.data(), (int) in.size());
  if (n < 0) {
    return false;
  }
  // EVP_DecodeBlock keeps the bytes of the padding
  size_t pad = 0;
  if (in[in.size() - 1] == '=') {
    pad++;
    if (in[in.size() - 2] == '=') {
      pad++;
    }
  }
  out.assign(buf.data(), (size_t) n - pad);
  return true;
}

namespace {

/// One-shot message digest with the given algorithm
std::string
digest(const EVP_MD *md, const std::string &data)
{
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), out, &len, md, nullptr);
  return std::string((const char *) out, len);
}

} // namespace

/// SHA-256 digest (32 raw bytes)
std::string
sha256(const std::string &data)
{
  return digest(EVP_sha256(), data);
}

/// SHA-512 digest (64 raw bytes)
std::string
sha512(const std::string &data)
{
  return digest(EVP_sha512(), data);
}

/// HMAC-SHA-512 of data with key (64 raw bytes)
std::string
hmacSha512(const std::string &key, const std::string &data)
{
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha512(),
       key.data(),
       (int) key.size(),
       (const unsigned char *) data.data(),
       data.size(),
       out,
       &len);
  return std::string((const char *) out, len);
}

/*!
  Derive a key from a password with PBKDF2-HMAC-SHA-512.
  @param password The password
  @param salt Random salt
  @param iterations Iteration count
  @param length Number of bytes to derive
  @return The derived key
*/
std::string
pbkdf2Sha512(const std::string &password, const std::string &salt, int iterations, size_t length)
{
  std::string out(length, '\0');
  PKCS5_PBKDF2_HMAC(password.data(),
                    (int) password.size(),
                    (const unsigned char *) salt.data(),
                    (int) salt.size(),
                    iterations,
                    EVP_sha512(),
                    (int) length,
                    (unsigned char *) &out[0]);
  return out;
}

/*!
  Cryptographically secure random bytes from the OpenSSL generator. The
  process is aborted if the generator fails, as continuing would make salts,
  nonces and keys predictable.
*/
std::string
randomBytes(size_t n)
{
  std::string out(n, '\0');
  if (n && RAND_bytes((unsigned char *) &out[0], (int) n) != 1) {
    abort(); // No randomness: nothing about the keys or nonces would be safe
  }
  return out;
}

/*!
  Compare two secrets in time that does not depend on where they differ, so
  a password or hash can not be found byte by byte by timing the replies.
  Only the length comparison is not constant time; lengths are not secret.
*/
bool
constantTimeEqual(const std::string &a, const std::string &b)
{
  if (a.size() != b.size()) {
    return false;
  }
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

/*!
  Parse a Mosquitto PBKDF2-SHA-512 password hash "$7$iterations$salt$hash"
  (salt and hash in base64). The iteration count is limited to 10 million
  so a password file can not make every login take minutes.
  @return true if the string is a well formed hash
*/
bool
parsePbkdf2Hash(const std::string &str, Pbkdf2Hash &out)
{
  // $7$iterations$salt$hash
  if (str.compare(0, 3, "$7$") != 0) {
    return false;
  }
  std::vector<std::string> parts;
  std::string cur;
  for (size_t i = 3; i < str.size(); i++) {
    if (str[i] == '$') {
      parts.push_back(cur);
      cur.clear();
    }
    else {
      cur.push_back(str[i]);
    }
  }
  parts.push_back(cur);
  if (parts.size() != 3) {
    return false;
  }
  char *end      = nullptr;
  long iter      = strtol(parts[0].c_str(), &end, 10);
  if (!end || *end || iter <= 0 || iter > 10000000) {
    return false;
  }
  out.iterations = (int) iter;
  return base64Decode(parts[1], out.salt) && base64Decode(parts[2], out.hash) && !out.hash.empty();
}

/*!
  Make a Mosquitto compatible "$7$" password hash with a random 12 byte salt
  and a 64 byte PBKDF2-SHA-512 key.
*/
std::string
makePbkdf2Hash(const std::string &password, int iterations)
{
  std::string salt = randomBytes(12);
  std::string hash = pbkdf2Sha512(password, salt, iterations, 64);
  return "$7$" + std::to_string(iterations) + "$" + base64Encode(salt) + "$" + base64Encode(hash);
}

} // namespace crypto
} // namespace vscpbroker

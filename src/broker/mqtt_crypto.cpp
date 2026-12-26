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

#include "mqtt_crypto.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cstdlib>
#include <vector>

namespace vscpbroker {
namespace crypto {

std::string
base64Encode(const std::string &data)
{
  std::string out(4 * ((data.size() + 2) / 3) + 1, '\0');
  int n = EVP_EncodeBlock((unsigned char *) &out[0], (const unsigned char *) data.data(), (int) data.size());
  out.resize(n > 0 ? (size_t) n : 0);
  return out;
}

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

std::string
digest(const EVP_MD *md, const std::string &data)
{
  unsigned char out[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  EVP_Digest(data.data(), data.size(), out, &len, md, nullptr);
  return std::string((const char *) out, len);
}

} // namespace

std::string
sha256(const std::string &data)
{
  return digest(EVP_sha256(), data);
}

std::string
sha512(const std::string &data)
{
  return digest(EVP_sha512(), data);
}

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

std::string
randomBytes(size_t n)
{
  std::string out(n, '\0');
  if (n && RAND_bytes((unsigned char *) &out[0], (int) n) != 1) {
    abort(); // No randomness: nothing about the keys or nonces would be safe
  }
  return out;
}

bool
constantTimeEqual(const std::string &a, const std::string &b)
{
  if (a.size() != b.size()) {
    return false;
  }
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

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

std::string
makePbkdf2Hash(const std::string &password, int iterations)
{
  std::string salt = randomBytes(12);
  std::string hash = pbkdf2Sha512(password, salt, iterations, 64);
  return "$7$" + std::to_string(iterations) + "$" + base64Encode(salt) + "$" + base64Encode(hash);
}

} // namespace crypto
} // namespace vscpbroker

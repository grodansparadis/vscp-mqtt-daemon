// mqtt_rewrite.h
//
// Rewrite rules: change or drop messages with templates, from the
// configuration (no plugin needed).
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

#ifndef VSCP_MQTT_REWRITE_H
#define VSCP_MQTT_REWRITE_H

#include "mqtt_ext.h"
#include "mqtt_template.h"

#include <nlohmann/json.hpp>

#include <optional>
#include <regex>
#include <string>
#include <vector>

namespace vscpbroker {

/*!
  One rule of the broker's "rewrite" list:

    {
      "direction": "in",          "in": messages from clients, before they are
                                  routed; "out": messages to each client
      "topic": "vscp/#",          the topic filter the rule is for
      "clientid": "^sensor-",     optional regular expressions for the client
      "username": "...",          (the publisher for "in", the receiver for "out")
      "new-topic": "{{topic.0}}/{{vscp.class}}/{{vscp.type}}",   templates
      "payload": "{\"value\": {{vscp.value}}}",
      "qos": 1, "retain": false,  optional
      "drop": false,              true: drop the message
      "last": false               true: no later rule for this message
    }
*/
struct RewriteRule {
  bool out = false;
  std::string filter;
  std::optional<std::regex> clientId;
  std::optional<std::regex> username;
  TemplatePtr newTopic;
  TemplatePtr payload;
  std::optional<uint8_t> qos;
  std::optional<bool> retain;
  bool drop = false;
  bool last = false;
};

class Rewriter : public AuthExtension {
public:
  /// Parse the "rewrite" array
  bool configure(const nlohmann::json &rules, std::string &error);
  size_t size(void) const { return m_rules.size(); }

  std::string name(void) const override { return "rewrite"; }
  unsigned hooks(void) const override;
  ExtDecision messageIn(const ExtClient &client, ExtMessage &msg) override;
  ExtDecision messageOut(const ExtClient &receiver, ExtMessage &msg) override;

private:
  ExtDecision apply(bool out, const ExtClient &client, ExtMessage &msg);

  std::vector<RewriteRule> m_rules;
  bool m_hasIn  = false;
  bool m_hasOut = false;
};

} // namespace vscpbroker

#endif

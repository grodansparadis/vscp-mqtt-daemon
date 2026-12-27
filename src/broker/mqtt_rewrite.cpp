// mqtt_rewrite.cpp
//
// Rewrite rules: change or drop messages with templates, from the
// configuration (no plugin needed).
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
#include "mqtt_rewrite.h"
#include "mqtt_topic.h"

#include <spdlog/spdlog.h>

namespace vscpbroker {

namespace {

bool
compileTemplate(const nlohmann::json &j, const char *key, TemplatePtr &t, std::string &error)
{
  if (!j.contains(key)) {
    return true;
  }
  if (!j[key].is_string()) {
    error = std::string("broker: rewrite '") + key + "' must be a string";
    return false;
  }
  t = std::make_shared<Template>();
  std::string err;
  if (!t->compile(j[key].get<std::string>(), err)) {
    error = std::string("broker: rewrite '") + key + "': " + err;
    return false;
  }
  return true;
}

bool
compileRegex(const nlohmann::json &j, const char *key, std::optional<std::regex> &re, std::string &error)
{
  if (!j.contains(key)) {
    return true;
  }
  if (!j[key].is_string()) {
    error = std::string("broker: rewrite '") + key + "' must be a string";
    return false;
  }
  try {
    re = std::regex(j[key].get<std::string>(), std::regex::ECMAScript | std::regex::optimize);
  }
  catch (const std::regex_error &e) {
    error = std::string("broker: rewrite '") + key + "': " + e.what();
    return false;
  }
  return true;
}

} // namespace

bool
Rewriter::configure(const nlohmann::json &rules, std::string &error)
{
  m_rules.clear();
  m_hasIn = m_hasOut = false;
  if (rules.is_null()) {
    return true;
  }
  if (!rules.is_array()) {
    error = "broker: 'rewrite' must be an array";
    return false;
  }
  for (auto const &j : rules) {
    if (!j.is_object()) {
      error = "broker: a rewrite rule must be an object";
      return false;
    }
    RewriteRule r;
    std::string dir = j.value("direction", "in");
    if (dir != "in" && dir != "out") {
      error = "broker: rewrite 'direction' must be \"in\" or \"out\"";
      return false;
    }
    r.out = dir == "out";
    if (!j.contains("topic") || !j["topic"].is_string() || !isValidTopicFilter(j["topic"].get<std::string>())) {
      error = "broker: a rewrite rule needs a valid 'topic' filter";
      return false;
    }
    r.filter = j["topic"].get<std::string>();
    if (!compileRegex(j, "clientid", r.clientId, error) || !compileRegex(j, "username", r.username, error) ||
        !compileTemplate(j, "new-topic", r.newTopic, error) || !compileTemplate(j, "payload", r.payload, error)) {
      return false;
    }
    if (j.contains("qos")) {
      if (!j["qos"].is_number_integer() || j["qos"].get<int>() < 0 || j["qos"].get<int>() > 2) {
        error = "broker: rewrite 'qos' must be 0, 1 or 2";
        return false;
      }
      r.qos = (uint8_t) j["qos"].get<int>();
    }
    if (j.contains("retain")) {
      if (!j["retain"].is_boolean()) {
        error = "broker: rewrite 'retain' must be true or false";
        return false;
      }
      r.retain = j["retain"].get<bool>();
    }
    if ((j.contains("drop") && !j["drop"].is_boolean()) || (j.contains("last") && !j["last"].is_boolean())) {
      error = "broker: rewrite 'drop' and 'last' must be true or false";
      return false;
    }
    r.drop = j.value("drop", false);
    r.last = j.value("last", false);
    // A rule with only "last" keeps the matching messages from the rules after it
    if (!r.drop && !r.last && !r.newTopic && !r.payload && !r.qos && !r.retain) {
      error = "broker: the rewrite rule for " + r.filter + " changes nothing";
      return false;
    }
    (r.out ? m_hasOut : m_hasIn) = true;
    m_rules.push_back(std::move(r));
  }
  return true;
}

unsigned
Rewriter::hooks(void) const
{
  return (m_hasIn ? HOOK_MESSAGE_IN : 0) | (m_hasOut ? HOOK_MESSAGE_OUT : 0);
}

ExtDecision
Rewriter::messageIn(const ExtClient &client, ExtMessage &msg)
{
  return apply(false, client, msg);
}

ExtDecision
Rewriter::messageOut(const ExtClient &receiver, ExtMessage &msg)
{
  return apply(true, receiver, msg);
}

ExtDecision
Rewriter::apply(bool out, const ExtClient &client, ExtMessage &msg)
{
  std::string topic, payload;
  for (auto const &r : m_rules) {
    if (r.out != out || !topicMatches(r.filter, msg.topic())) {
      continue;
    }
    if (r.clientId && !std::regex_search(client.clientId, *r.clientId)) {
      continue;
    }
    if (r.username && !std::regex_search(client.username, *r.username)) {
      continue;
    }
    if (r.drop) {
      return EXT_DENY;
    }
    // Both templates see the message as it was before this rule
    MessageContext ctx(&client, &msg.msg());
    bool newTopic = false, newPayload = false;
    if (r.newTopic) {
      topic.clear();
      r.newTopic->render(ctx, topic);
      newTopic = true;
    }
    if (r.payload) {
      payload.clear();
      r.payload->render(ctx, payload);
      newPayload = true;
    }
    if (newTopic) {
      if (topic.empty() || !isValidTopicName(topic)) {
        spdlog::warn("MQTT broker: rewrite of {} gave the invalid topic '{}', message dropped", msg.topic(), topic);
        return EXT_DENY;
      }
      msg.setTopic(topic);
    }
    if (newPayload) {
      msg.setPayload(payload);
    }
    if (r.qos) {
      msg.setQos(*r.qos);
    }
    if (r.retain) {
      msg.setRetain(*r.retain);
    }
    if (r.last) {
      break;
    }
  }
  return EXT_DEFER;
}

} // namespace vscpbroker

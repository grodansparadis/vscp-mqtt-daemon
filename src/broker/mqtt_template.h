// mqtt_template.h
//
// Templates with mustache-like {{variables}} for topics and payloads: the
// rewrite rules of the broker and the plugins use them.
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

#ifndef VSCP_MQTT_TEMPLATE_H
#define VSCP_MQTT_TEMPLATE_H

#include "mqtt_ext.h"

#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <vector>

namespace vscpbroker {

/*!
  The variables a template can use. The name is parsed once, when the
  template is compiled.

    clientid username address listener protocol
    topic  topic.N (level N, from 0)  payload payloadlen qos retain
    timestamp timestamp_ms isotime date time
    json.a.b.0   a value in a JSON payload
    vscp.class vscp.type vscp.guid vscp.nickname vscp.head vscp.obid
    vscp.timestamp vscp.timestamp_ns vscp.datetime vscp.data vscp.sizedata vscp.value
    vscp.unit vscp.sensorindex   (a VSCP event payload, JSON or XML)
    env.NAME     an environment variable
    var.NAME or NAME   a variable from the configuration or a plugin
*/
struct TemplateVar {
  enum Kind {
    CLIENTID,
    USERNAME,
    ADDRESS,
    LISTENER,
    PROTOCOL,
    TOPIC,
    TOPIC_LEVEL,
    PAYLOAD,
    PAYLOADLEN,
    QOS,
    RETAIN,
    TIMESTAMP,
    TIMESTAMP_MS,
    ISOTIME,
    DATE,
    TIME,
    JSON,
    VSCP_CLASS,
    VSCP_TYPE,
    VSCP_GUID,
    VSCP_NICKNAME,
    VSCP_HEAD,
    VSCP_OBID,
    VSCP_TIMESTAMP,
    VSCP_TIMESTAMP_NS,
    VSCP_DATETIME,
    VSCP_DATA,
    VSCP_SIZEDATA,
    VSCP_VALUE,
    VSCP_UNIT,
    VSCP_SENSORINDEX,
    ENV,
    USER
  };
  Kind kind = USER;
  int index = 0;                 // TOPIC_LEVEL
  std::string name;              // ENV, USER: the name; JSON: the path
  std::vector<std::string> path; // JSON: the path split at '.'
};

/// Where the values come from
class TemplateContext {
public:
  virtual ~TemplateContext() {}
  /// Append the value of v to out. Return false when it has no value.
  virtual bool value(const TemplateVar &v, std::string &out) = 0;
};

/*!
  Variables set in the configuration ("variables") and by plugins. One set
  for the process. Thread safe.
*/
class TemplateVariables {
public:
  static TemplateVariables &instance(void);
  void set(const std::string &name, const std::string &value);
  bool get(const std::string &name, std::string &value) const;
  void erase(const std::string &name);
  void clear(void);

private:
  mutable std::shared_mutex m_mutex;
  std::map<std::string, std::string> m_vars;
};

/*!
  A compiled template.

    {{name}}            the value (no HTML escaping: this is MQTT)
    {{{name}}}, {{&name}}  the same
    {{name|json}}       filters: json (escaped for a JSON string), upper,
                        lower, trim, base64; several: {{name|trim|upper}}
    {{#name}}..{{/name}}  the part when name has a value that is not empty,
                        "0" or "false"
    {{^name}}..{{/name}}  the part when it has not
    {{! comment }}
*/
class Template {
public:
  Template();
  ~Template();
  Template(const Template &) = delete;
  Template &operator=(const Template &) = delete;

  /// Compile. Returns false with error on a syntax error.
  bool compile(const std::string &text, std::string &error);

  /// Render with the values of ctx
  void render(TemplateContext &ctx, std::string &out) const;

  /// True when the template has no variables (render gives the text)
  bool isConstant(void) const;
  /// True when a variable of the kind is used
  bool uses(TemplateVar::Kind kind) const;
  const std::string &source(void) const { return m_source; }

  /// Parse a variable name (without filters). False for an empty or bad name.
  static bool parseVar(const std::string &name, TemplateVar &v);

  struct Node;

private:
  std::string m_source;
  std::vector<std::unique_ptr<Node>> m_nodes;
};

using TemplatePtr = std::shared_ptr<Template>;

/*!
  The values of a client and a message (either may be null). The JSON and
  VSCP forms of the payload are parsed once, when first used.
*/
class MessageContext : public TemplateContext {
public:
  MessageContext(const ExtClient *client, const Message *msg);
  ~MessageContext();
  bool value(const TemplateVar &v, std::string &out) override;
  void setMessage(const Message *msg);

private:
  struct Parsed;
  const ExtClient *m_client;
  const Message *m_msg;
  std::unique_ptr<Parsed> m_parsed;
};

} // namespace vscpbroker

#endif

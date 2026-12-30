// mqtt_template.cpp
//
// Templates with mustache-like {{variables}}.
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

// Templates for topics and payloads ("{{clientid}}", "{{vscp.class}}",
// "{{#retain}}...{{/retain}}") used by rewrite rules, plugins and the
// daemon's own publishing.
//
// The syntax is a subset of Mustache: {{var}} and {{{var}}} insert a value
// (there is no HTML escaping, so both are the same), {{#var}}...{{/var}}
// renders its content when the value is set and true, {{^var}}...{{/var}}
// when it is not, and {{! text}} is a comment. A value can be passed through
// filters: {{payload|json}}, {{username|upper|trim}}.
//
// A template is compiled once into a tree of nodes and rendered many times
// against a TemplateContext, which supplies the values. MessageContext is
// the context for a message: it parses the payload as JSON or as a VSCP
// event only when a template asks for such a value, and only once.
//
#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#endif

#include "mqtt_template.h"
#include "mqtt_auth.h"
#include "mqtt_crypto.h"

#include <nlohmann/json.hpp>
#include <vscphelper.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <chrono>
#include <cstring>
#include <ctime>

namespace vscpbroker {

namespace {

/*!
  True when an event carries a Unix time stamp in nanoseconds (frame
  version 1) instead of the original date, time and relative time stamp.
  A year of 0xffff also marks such an event.
*/
bool
nsFrame(const vscpEventEx *ex)
{
  return (ex->head & VSCP_HEADER16_FRAME_VERSION_MASK) == VSCP_HEADER16_FRAME_VERSION_UNIX_NS || ex->year == 0xffff;
}

} // namespace

///////////////////////////////////////////////////////////////////////////////
// Variables
//

// User variables ("{{var.site}}" or "{{site}}"), set from the "variables"
// object of the configuration. One process-wide set; readers take a shared
// lock, so rendering in several threads does not serialize.

/// The process-wide variable set
TemplateVariables &
TemplateVariables::instance(void)
{
  static TemplateVariables vars;
  return vars;
}

/// Set (or replace) a variable
void
TemplateVariables::set(const std::string &name, const std::string &value)
{
  std::unique_lock<std::shared_mutex> lock(m_mutex);
  m_vars[name] = value;
}

/// Get a variable; false if it is not set
bool
TemplateVariables::get(const std::string &name, std::string &value) const
{
  std::shared_lock<std::shared_mutex> lock(m_mutex);
  auto it = m_vars.find(name);
  if (it == m_vars.end()) {
    return false;
  }
  value = it->second;
  return true;
}

/// Remove a variable
void
TemplateVariables::erase(const std::string &name)
{
  std::unique_lock<std::shared_mutex> lock(m_mutex);
  m_vars.erase(name);
}

/// Remove all variables
void
TemplateVariables::clear(void)
{
  std::unique_lock<std::shared_mutex> lock(m_mutex);
  m_vars.clear();
}

///////////////////////////////////////////////////////////////////////////////
// Template
//

namespace {

/// Value filters: |json (escape for a JSON string), |upper, |lower, |trim, |base64
enum Filter { F_JSON, F_UPPER, F_LOWER, F_TRIM, F_BASE64 };

/// Remove leading and trailing white space
std::string
trimStr(const std::string &s)
{
  size_t b = s.find_first_not_of(" \t\r\n");
  if (b == std::string::npos) {
    return "";
  }
  size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}

/*!
  Escape a value for use inside a JSON string: quotes, backslashes and
  control characters. Bytes of 0x80 and up (UTF-8) are kept as they are.
*/
void
jsonEscape(const std::string &in, std::string &out)
{
  static const char hex[] = "0123456789abcdef";
  for (unsigned char ch : in) {
    switch (ch) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      default:
        if (ch < 0x20) {
          out += "\\u00";
          out += hex[ch >> 4];
          out += hex[ch & 15];
        }
        else {
          out += (char) ch;
        }
    }
  }
}

/// A section value counts as true unless it is empty, "0" or "false"
bool
truthy(const std::string &v)
{
  return !v.empty() && v != "0" && v != "false";
}

} // namespace

/*!
  One element of a compiled template: literal text, a value with its
  filters, or a (normal or inverted) section with the nodes inside it.
*/
struct Template::Node {
  enum Type { TEXT, VAR, SECTION, INVERTED };
  Type type = TEXT;
  std::string text; // TEXT
  TemplateVar var;  // VAR, SECTION, INVERTED
  std::vector<Filter> filters;
  std::vector<std::unique_ptr<Node>> children;
};

Template::Template() {}
Template::~Template() {}

/*!
  Resolve a variable name to its kind. Besides the fixed names there are
  "topic.N" (level N of the topic, from 0), "json.a.b.0" (a value in a JSON
  payload), "env.NAME" (an environment variable) and "var.NAME" or a bare
  name (a user variable). An unknown "vscp.*" name is refused, as it is
  almost certainly a typing error.
  @param nameIn The name from the tag
  @param v Receives the variable
  @return false for an invalid name
*/
bool
Template::parseVar(const std::string &nameIn, TemplateVar &v)
{
  std::string name = trimStr(nameIn);
  if (name.empty()) {
    return false;
  }
  static const struct {
    const char *name;
    TemplateVar::Kind kind;
  } fixed[] = {
    { "clientid", TemplateVar::CLIENTID },
    { "username", TemplateVar::USERNAME },
    { "address", TemplateVar::ADDRESS },
    { "listener", TemplateVar::LISTENER },
    { "protocol", TemplateVar::PROTOCOL },
    { "topic", TemplateVar::TOPIC },
    { "payload", TemplateVar::PAYLOAD },
    { "payloadlen", TemplateVar::PAYLOADLEN },
    { "qos", TemplateVar::QOS },
    { "retain", TemplateVar::RETAIN },
    { "timestamp", TemplateVar::TIMESTAMP },
    { "timestamp_ms", TemplateVar::TIMESTAMP_MS },
    { "isotime", TemplateVar::ISOTIME },
    { "date", TemplateVar::DATE },
    { "time", TemplateVar::TIME },
    { "vscp.class", TemplateVar::VSCP_CLASS },
    { "vscp.type", TemplateVar::VSCP_TYPE },
    { "vscp.guid", TemplateVar::VSCP_GUID },
    { "vscp.nickname", TemplateVar::VSCP_NICKNAME },
    { "vscp.head", TemplateVar::VSCP_HEAD },
    { "vscp.obid", TemplateVar::VSCP_OBID },
    { "vscp.timestamp", TemplateVar::VSCP_TIMESTAMP },
    { "vscp.timestamp_ns", TemplateVar::VSCP_TIMESTAMP_NS },
    { "vscp.datetime", TemplateVar::VSCP_DATETIME },
    { "vscp.data", TemplateVar::VSCP_DATA },
    { "vscp.sizedata", TemplateVar::VSCP_SIZEDATA },
    { "vscp.value", TemplateVar::VSCP_VALUE },
    { "vscp.unit", TemplateVar::VSCP_UNIT },
    { "vscp.sensorindex", TemplateVar::VSCP_SENSORINDEX },
  };
  for (auto const &f : fixed) {
    if (name == f.name) {
      v.kind = f.kind;
      v.name = name;
      return true;
    }
  }
  if (name.compare(0, 6, "topic.") == 0) {
    std::string n = name.substr(6);
    if (n.empty() || n.find_first_not_of("0123456789") != std::string::npos) {
      return false;
    }
    v.kind  = TemplateVar::TOPIC_LEVEL;
    v.index = atoi(n.c_str());
    v.name  = name;
    return true;
  }
  if (name.compare(0, 5, "json.") == 0) {
    v.kind = TemplateVar::JSON;
    v.name = name.substr(5);
    v.path.clear();
    size_t start = 0;
    while (start <= v.name.size()) {
      size_t dot = v.name.find('.', start);
      std::string part = v.name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
      if (part.empty()) {
        return false;
      }
      v.path.push_back(part);
      if (dot == std::string::npos) {
        break;
      }
      start = dot + 1;
    }
    return !v.path.empty();
  }
  if (name.compare(0, 4, "env.") == 0) {
    v.kind = TemplateVar::ENV;
    v.name = name.substr(4);
    return !v.name.empty();
  }
  if (name.compare(0, 4, "var.") == 0) {
    v.kind = TemplateVar::USER;
    v.name = name.substr(4);
    return !v.name.empty();
  }
  if (name.compare(0, 5, "vscp.") == 0) {
    return false; // An unknown vscp.* variable is a mistake
  }
  v.kind = TemplateVar::USER;
  v.name = name;
  return true;
}

/*!
  Compile template text into a node tree. Errors (an unclosed tag or
  section, a section closed by another name, an unknown variable or
  filter) are reported with the position or name, so a configuration
  mistake is found when the configuration is loaded rather than when a
  message arrives.
  @param text Template source
  @param error Receives a description of the first error
  @return true on success
*/
bool
Template::compile(const std::string &text, std::string &error)
{
  m_source = text;
  m_nodes.clear();

  // Open sections while parsing
  // Sections still open, innermost last, with their names to check the closing tags
  std::vector<std::pair<Node *, std::string>> open;
  auto current = [&]() -> std::vector<std::unique_ptr<Node>> & {
    return open.empty() ? m_nodes : open.back().first->children;
  };

  size_t pos = 0;
  while (pos < text.size()) {
    size_t start = text.find("{{", pos);
    if (start == std::string::npos) {
      auto n  = std::make_unique<Node>();
      n->text = text.substr(pos);
      current().push_back(std::move(n));
      break;
    }
    if (start > pos) {
      auto n  = std::make_unique<Node>();
      n->text = text.substr(pos, start - pos);
      current().push_back(std::move(n));
    }
    bool triple = text.compare(start, 3, "{{{") == 0;
    size_t end  = text.find(triple ? "}}}" : "}}", start + (triple ? 3 : 2));
    if (end == std::string::npos) {
      error = "No closing }} for the tag at " + std::to_string(start);
      return false;
    }
    std::string tag = text.substr(start + (triple ? 3 : 2), end - start - (triple ? 3 : 2));
    pos             = end + (triple ? 3 : 2);
    tag             = trimStr(tag);
    if (tag.empty()) {
      error = "Empty tag at " + std::to_string(start);
      return false;
    }
    // The first character selects the tag type ({{{...}}} is always a value)
    char sigil = triple ? 0 : tag[0];
    if (sigil == '!') {
      continue; // Comment
    }
    if (sigil == '/') {
      std::string name = trimStr(tag.substr(1));
      if (open.empty() || open.back().second != name) {
        error = "{{/" + name + "}} does not close an open section";
        return false;
      }
      open.pop_back();
      continue;
    }
    if (sigil == '#' || sigil == '^') {
      auto n  = std::make_unique<Node>();
      n->type = sigil == '#' ? Node::SECTION : Node::INVERTED;
      std::string name = trimStr(tag.substr(1));
      if (!parseVar(name, n->var)) {
        error = "Unknown variable '" + name + "'";
        return false;
      }
      Node *raw = n.get();
      current().push_back(std::move(n));
      open.emplace_back(raw, name);
      continue;
    }
    if (sigil == '&') {
      tag = trimStr(tag.substr(1));
    }
    auto n  = std::make_unique<Node>();
    n->type = Node::VAR;
    // A value tag: the variable, then the filters separated by '|'
    std::vector<std::string> parts;
    size_t s = 0;
    while (true) {
      size_t bar = tag.find('|', s);
      parts.push_back(trimStr(tag.substr(s, bar == std::string::npos ? std::string::npos : bar - s)));
      if (bar == std::string::npos) {
        break;
      }
      s = bar + 1;
    }
    if (!parseVar(parts[0], n->var)) {
      error = "Unknown variable '" + parts[0] + "'";
      return false;
    }
    for (size_t i = 1; i < parts.size(); i++) {
      const std::string &f = parts[i];
      if (f == "json") {
        n->filters.push_back(F_JSON);
      }
      else if (f == "upper") {
        n->filters.push_back(F_UPPER);
      }
      else if (f == "lower") {
        n->filters.push_back(F_LOWER);
      }
      else if (f == "trim") {
        n->filters.push_back(F_TRIM);
      }
      else if (f == "base64") {
        n->filters.push_back(F_BASE64);
      }
      else {
        error = "Unknown filter '" + f + "'";
        return false;
      }
    }
    current().push_back(std::move(n));
  }
  if (!open.empty()) {
    error = "Section {{#" + open.back().second + "}} is not closed";
    return false;
  }
  return true;
}

namespace {

/*!
  Render nodes into out. Values without filters are appended directly;
  filtered values are built in a scratch string first. Sections recurse into
  their children (the depth is that of the template, not of the data).
*/
void
renderNodes(const std::vector<std::unique_ptr<Template::Node>> &nodes, TemplateContext &ctx, std::string &out)
{
  std::string v;
  for (auto const &n : nodes) {
    switch (n->type) {
      case Template::Node::TEXT:
        out += n->text;
        break;
      case Template::Node::VAR:
        if (n->filters.empty()) {
          ctx.value(n->var, out);
          break;
        }
        v.clear();
        ctx.value(n->var, v);
        for (Filter f : n->filters) {
          switch (f) {
            case F_JSON: {
              std::string e;
              jsonEscape(v, e);
              v.swap(e);
              break;
            }
            case F_UPPER:
              std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return (char) toupper(c); });
              break;
            case F_LOWER:
              std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return (char) tolower(c); });
              break;
            case F_TRIM:
              v = trimStr(v);
              break;
            case F_BASE64:
              v = crypto::base64Encode(v);
              break;
          }
        }
        out += v;
        break;
      case Template::Node::SECTION:
      case Template::Node::INVERTED: {
        v.clear();
        bool has = ctx.value(n->var, v) && truthy(v);
        if (has == (n->type == Template::Node::SECTION)) {
          renderNodes(n->children, ctx, out);
        }
        break;
      }
    }
  }
}

/*!
  Search the node tree for a variable of the given kind, or with any true
  for any variable at all.
*/
bool
usesKind(const std::vector<std::unique_ptr<Template::Node>> &nodes, TemplateVar::Kind kind, bool any)
{
  for (auto const &n : nodes) {
    if (n->type == Template::Node::TEXT) {
      continue;
    }
    if (any || n->var.kind == kind) {
      return true;
    }
    if (usesKind(n->children, kind, any)) {
      return true;
    }
  }
  return false;
}

} // namespace

/// Render the template with the values of ctx, appending to out
void
Template::render(TemplateContext &ctx, std::string &out) const
{
  renderNodes(m_nodes, ctx, out);
}

/// True if the template has no tags, so it renders the same every time
bool
Template::isConstant(void) const
{
  return !usesKind(m_nodes, TemplateVar::USER, true);
}

/// True if the template uses a variable of the given kind
bool
Template::uses(TemplateVar::Kind kind) const
{
  return usesKind(m_nodes, kind, false);
}

///////////////////////////////////////////////////////////////////////////////
// MessageContext
//

/*!
  Payload and topic data parsed on demand by MessageContext: the JSON
  document, the VSCP event and the topic level positions. Each is parsed at
  most once per message, however many variables use it.
*/
struct MessageContext::Parsed {
  bool jsonTried = false;
  nlohmann::json json;
  bool vscpTried = false;
  bool vscpOk    = false;
  vscpEventEx ex;
  bool levelsDone = false;
  std::vector<std::pair<size_t, size_t>> levels; // Start and length of the topic levels
};

/*!
  A context for one message and the client that sent or receives it.
  Either may be null; their variables are then not set.
*/
MessageContext::MessageContext(const ExtClient *client, const Message *msg) : m_client(client), m_msg(msg) {}

MessageContext::~MessageContext() {}

/// Switch to another message, dropping what was parsed for the previous one
void
MessageContext::setMessage(const Message *msg)
{
  m_msg = msg;
  m_parsed.reset();
}

namespace {

/// Append a Unix time in UTC, formatted with strftime()
void
appendUtc(std::string &out, int64_t secs, const char *fmt)
{
  time_t t = (time_t) secs;
  struct tm tm;
#ifdef _WIN32
  gmtime_s(&tm, &t);
#else
  gmtime_r(&t, &tm);
#endif
  char buf[40];
  strftime(buf, sizeof(buf), fmt, &tm);
  out += buf;
}

/// Append a JSON value: a string without quotes, anything else as JSON text, null as nothing
void
appendJsonValue(const nlohmann::json &j, std::string &out)
{
  if (j.is_string()) {
    out += j.get_ref<const std::string &>();
  }
  else if (!j.is_null()) {
    out += j.dump();
  }
}

} // namespace

/*!
  Get the value of a variable for the current message and client.
  @param v The variable
  @param out The value is appended here
  @return true if the value is set and not empty; sections use this to
          decide whether to render
*/
bool
MessageContext::value(const TemplateVar &v, std::string &out)
{
  const ExtClient *c = m_client;
  const Message *m   = m_msg;
  auto parsed        = [this]() -> Parsed & {
    if (!m_parsed) {
      m_parsed.reset(new Parsed());
    }
    return *m_parsed;
  };
  auto vscp = [&]() -> const vscpEventEx * {
    if (!m) {
      return nullptr;
    }
    Parsed &p = parsed();
    if (!p.vscpTried) {
      p.vscpTried = true;
      p.vscpOk    = AuthManager::parseVscpEvent(m->payload, p.ex);
    }
    return p.vscpOk ? &p.ex : nullptr;
  };
  auto num = [&](uint64_t n) {
    out += std::to_string(n);
    return true;
  };

  switch (v.kind) {
    case TemplateVar::CLIENTID:
      if (!c) {
        return false;
      }
      out += c->clientId;
      return !c->clientId.empty();
    case TemplateVar::USERNAME:
      if (!c) {
        return false;
      }
      out += c->username;
      return !c->username.empty();
    case TemplateVar::ADDRESS:
      if (!c) {
        return false;
      }
      out += c->address;
      return !c->address.empty();
    case TemplateVar::LISTENER:
      if (!c) {
        return false;
      }
      out += c->listener;
      return !c->listener.empty();
    case TemplateVar::PROTOCOL:
      if (!c || !c->protocolVersion) {
        return false;
      }
      out += c->protocolVersion == 5 ? "5" : (c->protocolVersion == 4 ? "3.1.1" : "3.1");
      return true;
    case TemplateVar::TOPIC:
      if (!m) {
        return false;
      }
      out += m->topic;
      return true;
    // Topic levels are split once and kept as (start, length) pairs
    case TemplateVar::TOPIC_LEVEL: {
      if (!m) {
        return false;
      }
      Parsed &p = parsed();
      if (!p.levelsDone) {
        p.levelsDone = true;
        size_t start = 0;
        while (true) {
          size_t slash = m->topic.find('/', start);
          if (slash == std::string::npos) {
            p.levels.emplace_back(start, m->topic.size() - start);
            break;
          }
          p.levels.emplace_back(start, slash - start);
          start = slash + 1;
        }
      }
      if (v.index < 0 || (size_t) v.index >= p.levels.size()) {
        return false;
      }
      out.append(m->topic, p.levels[v.index].first, p.levels[v.index].second);
      return p.levels[v.index].second > 0;
    }
    case TemplateVar::PAYLOAD:
      if (!m) {
        return false;
      }
      out += m->payload;
      return !m->payload.empty();
    case TemplateVar::PAYLOADLEN:
      return m ? num(m->payload.size()) : false;
    case TemplateVar::QOS:
      return m ? num(m->qos) : false;
    case TemplateVar::RETAIN:
      if (!m) {
        return false;
      }
      out += m->retain ? "1" : "0";
      return m->retain;
    case TemplateVar::TIMESTAMP:
      return num((uint64_t) time(nullptr));
    case TemplateVar::TIMESTAMP_MS:
      return num((uint64_t) std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count());
    case TemplateVar::ISOTIME:
      appendUtc(out, time(nullptr), "%Y-%m-%dT%H:%M:%SZ");
      return true;
    case TemplateVar::DATE:
      appendUtc(out, time(nullptr), "%Y-%m-%d");
      return true;
    case TemplateVar::TIME:
      appendUtc(out, time(nullptr), "%H:%M:%S");
      return true;
    // Walk the path through objects (by key) and arrays (by index)
    case TemplateVar::JSON: {
      if (!m) {
        return false;
      }
      Parsed &p = parsed();
      if (!p.jsonTried) {
        p.jsonTried = true;
        p.json      = nlohmann::json::parse(m->payload, nullptr, false);
      }
      const nlohmann::json *j = &p.json;
      if (j->is_discarded()) {
        return false;
      }
      for (auto const &key : v.path) {
        if (j->is_object()) {
          auto it = j->find(key);
          if (it == j->end()) {
            return false;
          }
          j = &*it;
        }
        else if (j->is_array() && key.find_first_not_of("0123456789") == std::string::npos) {
          size_t i = (size_t) strtoul(key.c_str(), nullptr, 10);
          if (i >= j->size()) {
            return false;
          }
          j = &(*j)[i];
        }
        else {
          return false;
        }
      }
      if (j->is_null()) {
        return false;
      }
      appendJsonValue(*j, out);
      return true;
    }
    case TemplateVar::VSCP_CLASS: {
      const vscpEventEx *ex = vscp();
      return ex ? num(ex->vscp_class) : false;
    }
    case TemplateVar::VSCP_TYPE: {
      const vscpEventEx *ex = vscp();
      return ex ? num(ex->vscp_type) : false;
    }
    case TemplateVar::VSCP_GUID: {
      const vscpEventEx *ex = vscp();
      if (!ex) {
        return false;
      }
      std::string g;
      vscp_writeGuidArrayToString(g, ex->GUID);
      out += g;
      return true;
    }
    case TemplateVar::VSCP_NICKNAME: {
      const vscpEventEx *ex = vscp();
      return ex ? num(ex->GUID[15]) : false;
    }
    case TemplateVar::VSCP_HEAD: {
      const vscpEventEx *ex = vscp();
      return ex ? num(ex->head) : false;
    }
    case TemplateVar::VSCP_OBID: {
      const vscpEventEx *ex = vscp();
      return ex ? num(ex->obid) : false;
    }
    // Events have either the original time block (date, time and a
    // relative time stamp in microseconds) or, in frame version 1, a Unix
    // time stamp in nanoseconds in the same bytes
    case TemplateVar::VSCP_TIMESTAMP: {
      const vscpEventEx *ex = vscp();
      if (!ex || nsFrame(ex)) {
        return false;
      }
      return num(ex->timestamp);
    }
    case TemplateVar::VSCP_TIMESTAMP_NS: {
      const vscpEventEx *ex = vscp();
      if (!ex || !nsFrame(ex) || !ex->timestamp_ns) {
        return false;
      }
      out += std::to_string((unsigned long long) ex->timestamp_ns);
      return true;
    }
    case TemplateVar::VSCP_DATETIME: {
      const vscpEventEx *ex = vscp();
      if (!ex) {
        return false;
      }
      char buf[40];
      if (nsFrame(ex)) {
        if (!ex->timestamp_ns) {
          return false;
        }
        time_t t = (time_t) (ex->timestamp_ns / 1000000000ULL);
        struct tm tmv;
#ifdef WIN32
        gmtime_s(&tmv, &t);
#else
        gmtime_r(&t, &tmv);
#endif
        strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
      }
      else {
        if (!ex->year || ex->month < 1 || ex->month > 12 || ex->day < 1 || ex->day > 31 || ex->hour > 23 ||
            ex->minute > 59 || ex->second > 60) {
          return false; // No date
        }
        snprintf(buf,
                 sizeof(buf),
                 "%04d-%02d-%02dT%02d:%02d:%02dZ",
                 ex->year,
                 ex->month,
                 ex->day,
                 ex->hour,
                 ex->minute,
                 ex->second);
      }
      out += buf;
      return true;
    }
    case TemplateVar::VSCP_DATA: {
      const vscpEventEx *ex = vscp();
      if (!ex) {
        return false;
      }
      for (uint16_t i = 0; i < ex->sizeData && i < VSCP_MAX_DATA; i++) {
        if (i) {
          out += ',';
        }
        out += std::to_string(ex->data[i]);
      }
      return ex->sizeData > 0;
    }
    case TemplateVar::VSCP_SIZEDATA: {
      const vscpEventEx *ex = vscp();
      return ex ? num(ex->sizeData) : false;
    }
    case TemplateVar::VSCP_VALUE: {
      const vscpEventEx *ex = vscp();
      double d = 0;
      if (!ex || !vscp_getMeasurementAsDoubleEx(&d, ex)) {
        return false;
      }
      char buf[40];
      snprintf(buf, sizeof(buf), "%.10g", d);
      out += buf;
      return true;
    }
    case TemplateVar::VSCP_UNIT: {
      const vscpEventEx *ex = vscp();
      int n = (ex && vscp_isMeasurementEx(ex)) ? vscp_getMeasurementUnitEx(ex) : -1;
      return n < 0 ? false : num((uint64_t) n);
    }
    case TemplateVar::VSCP_SENSORINDEX: {
      const vscpEventEx *ex = vscp();
      int n = (ex && vscp_isMeasurementEx(ex)) ? vscp_getMeasurementSensorIndexEx(ex) : -1;
      return n < 0 ? false : num((uint64_t) n);
    }
    case TemplateVar::ENV: {
      const char *e = getenv(v.name.c_str());
      if (!e) {
        return false;
      }
      out += e;
      return *e != 0;
    }
    case TemplateVar::USER: {
      std::string val;
      if (!TemplateVariables::instance().get(v.name, val)) {
        return false;
      }
      out += val;
      return !val.empty();
    }
  }
  return false;
}

} // namespace vscpbroker

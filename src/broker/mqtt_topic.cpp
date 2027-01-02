// mqtt_topic.cpp
//
// Topic names, topic filters, shared subscriptions and the subscription
// tree of the internal broker.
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

// Topic names, topic filters and the subscription tree of the built-in
// broker: validation, wildcard matching ('+' one level, '#' the rest),
// shared subscription parsing and the ACL pattern check.
//
#include "mqtt_topic.h"
#include "mqtt_packet.h"

namespace vscpbroker {

/*!
  Split a topic or filter at every '/'. Empty levels are kept, so "a//b"
  gives "a", "", "b" and "/" gives two empty levels, as MQTT requires.
*/
std::vector<std::string>
splitTopic(const std::string &topic)
{
  std::vector<std::string> levels;
  size_t start = 0;
  for (;;) {
    size_t pos = topic.find('/', start);
    if (pos == std::string::npos) {
      levels.push_back(topic.substr(start));
      break;
    }
    levels.push_back(topic.substr(start, pos - start));
    start = pos + 1;
  }
  return levels;
}

bool
isValidTopicName(const std::string &topic)
{
  // A topic is sent with a 16 bit length, so a longer one (built by a bridge
  // prefix, a rewrite template or a plugin) would corrupt the packet stream
  // and it must be UTF-8: a client closes the connection on a topic that
  // is not (topics from clients are checked when decoded, these are not)
  return !topic.empty() && topic.size() <= MAX_TOPIC_LENGTH &&
         topic.find_first_of(std::string("+#\0", 3)) == std::string::npos && isValidUtf8(topic);
}

/// True when the filter contains '+' or '#'
bool
hasWildcard(const std::string &filter)
{
  return filter.find_first_of("+#") != std::string::npos;
}

bool
isValidTopicFilter(const std::string &filter)
{
  if (filter.empty() || filter.size() > MAX_TOPIC_LENGTH || filter.find('\0') != std::string::npos) {
    return false;
  }
  std::vector<std::string> levels = splitTopic(filter);
  for (size_t i = 0; i < levels.size(); i++) {
    const std::string &l = levels[i];
    if (l.find('#') != std::string::npos) {
      if (l != "#" || i != levels.size() - 1) {
        return false;
      }
    }
    if (l.find('+') != std::string::npos && l != "+") {
      return false;
    }
  }
  return true;
}

/*!
  Split a shared subscription "$share/{group}/{filter}".
  @param filter The filter as the client sent it
  @param group Receives the share group name
  @param realFilter Receives the filter after the group
  @param valid Set false for a malformed shared subscription
  @return true if the filter is a shared subscription (valid or not)
*/
bool
parseSharedSubscription(const std::string &filter, std::string &group, std::string &realFilter, bool &valid)
{
  valid = true;
  if (filter.compare(0, 7, "$share/") != 0) {
    return false;
  }
  size_t slash = filter.find('/', 7);
  if (slash == std::string::npos) {
    valid = false;
    return true;
  }
  group      = filter.substr(7, slash - 7);
  realFilter = filter.substr(slash + 1);
  if (group.empty() || group.find_first_of("+#") != std::string::npos || !isValidTopicFilter(realFilter)) {
    valid = false;
  }
  return true;
}

/*!
  Match a topic name against a filter, level by level. '+' matches any one
  level, '#' (always last) matches the parent level and everything below,
  so "a/#" matches "a". Topics beginning with '$' (such as $SYS) are not
  matched by a filter whose first level is a wildcard.
*/
bool
topicMatches(const std::string &filter, const std::string &topic)
{
  if (!topic.empty() && topic[0] == '$' && !filter.empty() && (filter[0] == '+' || filter[0] == '#')) {
    return false;
  }
  std::vector<std::string> f = splitTopic(filter);
  std::vector<std::string> t = splitTopic(topic);
  size_t i                   = 0;
  for (; i < f.size(); i++) {
    if (f[i] == "#") {
      return true; // Matches the parent level and everything below
    }
    if (i >= t.size()) {
      return false;
    }
    if (f[i] != "+" && f[i] != t[i]) {
      return false;
    }
  }
  return i == t.size();
}

/*!
  Check that an ACL pattern grants access to everything a subscription
  filter can match. A '+' or '#' in the filter is only covered by a
  wildcard in the pattern at the same place; a literal in the pattern never
  covers a wildcard in the filter.
*/
bool
patternCoversFilter(const std::string &pattern, const std::string &filter)
{
  if (!filter.empty() && filter[0] == '$' && !pattern.empty() && (pattern[0] == '+' || pattern[0] == '#')) {
    return false;
  }
  std::vector<std::string> p = splitTopic(pattern);
  std::vector<std::string> f = splitTopic(filter);
  size_t i                   = 0;
  for (; i < p.size(); i++) {
    if (p[i] == "#") {
      return true;
    }
    if (i >= f.size() || f[i] == "#") {
      return false;
    }
    if (p[i] == "+") {
      continue;
    }
    if (f[i] != p[i]) {
      return false; // Also a '+' in the filter against a literal
    }
  }
  return i == f.size();
}

///////////////////////////////////////////////////////////////////////////////
// SubscriptionTree
//

// The tree has one node per filter level; the children of a node are keyed
// on the level text, with "+" and "#" as ordinary keys. A subscription is
// stored in the node where its filter ends.
SubscriptionTree::SubscriptionTree() : m_root(new Node) {}

SubscriptionTree::~SubscriptionTree()
{
  // Free the nodes from a work list instead of letting each node's map free
  // its children. A filter may have about 32000 levels ("+/+/+/..." in 65535
  // bytes), and a recursive teardown that deep can overflow a thread stack.
  std::vector<std::unique_ptr<Node>> work;
  work.push_back(std::move(m_root));
  while (!work.empty()) {
    std::unique_ptr<Node> node = std::move(work.back());
    work.pop_back();
    for (auto &child : node->children) {
      work.push_back(std::move(child.second));
    }
    // node is freed here; its children are already moved out
  }
}

/*!
  Add a subscription, creating the nodes of its filter as needed. Adding the
  same key twice is a no-op.
*/
void
SubscriptionTree::add(const std::string &filter, const Key &key)
{
  Node *node = m_root.get();
  for (auto const &level : splitTopic(filter)) {
    auto &child = node->children[level];
    if (!child) {
      child.reset(new Node);
    }
    node = child.get();
  }
  if (node->subs.insert(key).second) {
    m_count++;
  }
}

/*!
  Remove a subscription and prune the nodes that are left without
  subscriptions or children, from the leaf upwards.
*/
void
SubscriptionTree::remove(const std::string &filter, const Key &key)
{
  std::vector<std::string> levels = splitTopic(filter);
  std::vector<std::pair<Node *, std::string>> path;
  Node *node = m_root.get();
  for (auto const &level : levels) {
    auto it = node->children.find(level);
    if (it == node->children.end()) {
      return;
    }
    path.emplace_back(node, level);
    node = it->second.get();
  }
  if (node->subs.erase(key)) {
    m_count--;
  }
  // Prune empty branches
  for (size_t i = path.size(); i-- > 0;) {
    Node *parent = path[i].first;
    auto it      = parent->children.find(path[i].second);
    if (it->second->subs.empty() && it->second->children.empty()) {
      parent->children.erase(it);
    }
    else {
      break;
    }
  }
}

/*!
  Collect every subscription whose filter matches the topic. A subscription
  is reported once per matching filter.
*/
void
SubscriptionTree::match(const std::string &topic, std::vector<Key> &out) const
{
  const std::vector<std::string> levels = splitTopic(topic);

  // Depth first walk with an explicit stack instead of recursion, so a
  // topic and filter with tens of thousands of levels can not overflow the
  // thread stack. Each entry is a node and the index of the topic level
  // to match below it. The literal child is pushed after the '+' child so
  // it is visited first, which gives the same order as a recursive walk.
  std::vector<std::pair<const Node *, size_t>> stack;
  stack.emplace_back(m_root.get(), 0);
  while (!stack.empty()) {
    const Node *node = stack.back().first;
    size_t idx       = stack.back().second;
    stack.pop_back();

    // A topic starting with '$' is not matched by a wildcard at the first level
    bool wildOk = !(idx == 0 && !levels[0].empty() && levels[0][0] == '$');

    // '#' matches the parent level and every level below it
    if (wildOk) {
      auto hash = node->children.find("#");
      if (hash != node->children.end()) {
        out.insert(out.end(), hash->second->subs.begin(), hash->second->subs.end());
      }
    }

    // All levels matched: the subscriptions ending here match the topic
    if (idx == levels.size()) {
      out.insert(out.end(), node->subs.begin(), node->subs.end());
      continue;
    }

    // '+' matches exactly one level. A literal "+" level in a topic can not
    // occur (topic names have no wildcards); the test keeps the "+" child
    // from being visited twice.
    if (wildOk && levels[idx] != "+") {
      auto plus = node->children.find("+");
      if (plus != node->children.end()) {
        stack.emplace_back(plus->second.get(), idx + 1);
      }
    }
    auto lit = node->children.find(levels[idx]);
    if (lit != node->children.end()) {
      stack.emplace_back(lit->second.get(), idx + 1);
    }
  }
}

} // namespace vscpbroker

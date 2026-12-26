// mqtt_topic.cpp
//
// Topic names, topic filters, shared subscriptions and the subscription
// tree of the internal broker.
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

#include "mqtt_topic.h"

namespace vscpbroker {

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
  return !topic.empty() && topic.find_first_of(std::string("+#\0", 3)) == std::string::npos;
}

bool
hasWildcard(const std::string &filter)
{
  return filter.find_first_of("+#") != std::string::npos;
}

bool
isValidTopicFilter(const std::string &filter)
{
  if (filter.empty() || filter.find('\0') != std::string::npos) {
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

SubscriptionTree::SubscriptionTree() : m_root(new Node) {}

SubscriptionTree::~SubscriptionTree() {}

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

void
SubscriptionTree::match(const std::string &topic, std::vector<Key> &out) const
{
  matchNode(m_root.get(), splitTopic(topic), 0, out);
}

void
SubscriptionTree::matchNode(const Node *node,
                            const std::vector<std::string> &levels,
                            size_t idx,
                            std::vector<Key> &out) const
{
  // A topic starting with '$' is not matched by a wildcard at the first level
  bool wildOk = !(idx == 0 && !levels[0].empty() && levels[0][0] == '$');

  if (wildOk) {
    auto hash = node->children.find("#");
    if (hash != node->children.end()) {
      out.insert(out.end(), hash->second->subs.begin(), hash->second->subs.end());
    }
  }
  if (idx == levels.size()) {
    out.insert(out.end(), node->subs.begin(), node->subs.end());
    return;
  }
  auto lit = node->children.find(levels[idx]);
  if (lit != node->children.end()) {
    matchNode(lit->second.get(), levels, idx + 1, out);
  }
  if (wildOk && levels[idx] != "+") {
    auto plus = node->children.find("+");
    if (plus != node->children.end()) {
      matchNode(plus->second.get(), levels, idx + 1, out);
    }
  }
}

} // namespace vscpbroker

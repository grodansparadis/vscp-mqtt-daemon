// mqtt_topic.h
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

#ifndef VSCP_BROKER_MQTT_TOPIC_H
#define VSCP_BROKER_MQTT_TOPIC_H

#include <map>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace vscpbroker {

/// Longest topic name or filter in bytes: MQTT sends it with a 16 bit length
const size_t MAX_TOPIC_LENGTH = 65535;

/// Split a topic or filter into its levels ("a//b" gives "a", "", "b")
std::vector<std::string>
splitTopic(const std::string &topic);

/// A topic name a client may publish to: not empty, at most
/// MAX_TOPIC_LENGTH bytes, no wildcards and no U+0000, well formed UTF-8
bool
isValidTopicName(const std::string &topic);

/// A topic filter: not empty, at most MAX_TOPIC_LENGTH bytes, no U+0000,
/// '#' only as the last whole level, '+' only as a whole level
bool
isValidTopicFilter(const std::string &filter);

/// True when filter has a '+' or '#'
bool
hasWildcard(const std::string &filter);

/*!
  Split "$share/group/filter". Returns false for a filter that is not a
  shared subscription. valid is set false for a malformed one (empty or
  wildcard group, empty or invalid filter).
*/
bool
parseSharedSubscription(const std::string &filter, std::string &group, std::string &realFilter, bool &valid);

/// Does filter match topic? Topics starting with '$' are not matched by a
/// filter starting with a wildcard.
bool
topicMatches(const std::string &filter, const std::string &topic);

/*!
  Does an ACL pattern cover every topic a subscription filter can match?
  ("a/#" covers "a/b/+", "a/+" does not cover "a/#").
*/
bool
patternCoversFilter(const std::string &pattern, const std::string &filter);

/*!
  Subscriptions by filter, for fast matching of a topic. A subscription is
  a client identifier and the subscription's full filter (with a
  "$share/group/" prefix for a shared one); the tree is keyed on the
  filter without the prefix.
*/
class SubscriptionTree {
public:
  struct Key {
    std::string clientId;
    std::string fullFilter;
    bool operator<(const Key &o) const
    {
      return clientId < o.clientId || (clientId == o.clientId && fullFilter < o.fullFilter);
    }
  };

  SubscriptionTree();
  ~SubscriptionTree();

  void add(const std::string &filter, const Key &key);
  void remove(const std::string &filter, const Key &key);

  /// All subscriptions whose filter matches topic
  void match(const std::string &topic, std::vector<Key> &out) const;

  size_t size(void) const { return m_count; }

private:
  struct Node {
    std::map<std::string, std::unique_ptr<Node>> children;
    std::set<Key> subs;
  };

  std::unique_ptr<Node> m_root;
  size_t m_count = 0;
};

} // namespace vscpbroker

#endif

// Tests of topic names, filters and the subscription tree
//
// The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

#include <gtest/gtest.h>

#include "mqtt_topic.h"

#include <algorithm>

using namespace vscpbroker;

TEST(Topic, ValidNames)
{
  EXPECT_TRUE(isValidTopicName("a/b/c"));
  EXPECT_TRUE(isValidTopicName("/"));
  EXPECT_TRUE(isValidTopicName("a//b"));
  EXPECT_FALSE(isValidTopicName(""));
  EXPECT_FALSE(isValidTopicName("a/+/c"));
  EXPECT_FALSE(isValidTopicName("a/#"));
  EXPECT_FALSE(isValidTopicName(std::string("a\0b", 3)));
  // Topics from bridges, rewrites and plugins are not decoded from a packet:
  // they must be UTF-8 too, or a client closes the connection
  EXPECT_TRUE(isValidTopicName("r\xC3\xA4ksm\xC3\xB6rg\xC3\xA5s"));
  EXPECT_FALSE(isValidTopicName("a/\xFF"));
  EXPECT_FALSE(isValidTopicName("a/\xC3"));          // Cut in the middle of a character
  EXPECT_FALSE(isValidTopicName("a/\xED\xA0\x80")); // UTF-16 surrogate
}

// A topic goes on the wire with a 16 bit length, so names and filters
// longer than 65535 bytes are refused (a bridge prefix or a rewrite could
// otherwise build one and corrupt the packet stream)
TEST(Topic, MaximumLength)
{
  EXPECT_TRUE(isValidTopicName(std::string(MAX_TOPIC_LENGTH, 'a')));
  EXPECT_FALSE(isValidTopicName(std::string(MAX_TOPIC_LENGTH + 1, 'a')));
  EXPECT_TRUE(isValidTopicFilter(std::string(MAX_TOPIC_LENGTH - 2, 'a') + "/#"));
  EXPECT_FALSE(isValidTopicFilter(std::string(MAX_TOPIC_LENGTH - 1, 'a') + "/#"));
}
// A client can subscribe to a filter of about 32000 '+' levels. Matching
// and freeing the tree must not recurse per level (that overflowed the
// stack under AddressSanitizer).
TEST(Topic, DeepFilter)
{
  std::string filter = "+";
  while (filter.size() + 2 <= MAX_TOPIC_LENGTH) {
    filter += "/+";
  }
  std::string topic(filter.size(), '/');
  for (size_t i = 0; i < topic.size(); i += 2) {
    topic[i] = 'a';
  }
  ASSERT_TRUE(isValidTopicFilter(filter));
  ASSERT_TRUE(isValidTopicName(topic));
  EXPECT_TRUE(topicMatches(filter, topic));

  SubscriptionTree tree;
  tree.add(filter, { "c", filter });
  std::vector<SubscriptionTree::Key> out;
  tree.match(topic, out);
  EXPECT_EQ(out.size(), 1u);
  tree.remove(filter, { "c", filter });
  EXPECT_EQ(tree.size(), 0u);
  tree.add(filter, { "c", filter });
  // The tree is freed here with the deep branch in it
}
TEST(Topic, ValidFilters)
{
  EXPECT_TRUE(isValidTopicFilter("#"));
  EXPECT_TRUE(isValidTopicFilter("+"));
  EXPECT_TRUE(isValidTopicFilter("a/+/c/#"));
  EXPECT_TRUE(isValidTopicFilter("+/+"));
  EXPECT_FALSE(isValidTopicFilter(""));
  EXPECT_FALSE(isValidTopicFilter("a/#/c"));
  EXPECT_FALSE(isValidTopicFilter("a+"));
  EXPECT_FALSE(isValidTopicFilter("a/b#"));
}

TEST(Topic, Matching)
{
  EXPECT_TRUE(topicMatches("a/b/c", "a/b/c"));
  EXPECT_TRUE(topicMatches("a/+/c", "a/b/c"));
  EXPECT_TRUE(topicMatches("a/#", "a/b/c"));
  EXPECT_TRUE(topicMatches("a/#", "a"));       // # also matches the parent
  EXPECT_TRUE(topicMatches("+/+", "/b"));
  EXPECT_TRUE(topicMatches("+", ""));
  EXPECT_FALSE(topicMatches("a/+", "a/b/c"));
  EXPECT_FALSE(topicMatches("a/b", "a/b/c"));
  EXPECT_FALSE(topicMatches("#", "$SYS/broker/uptime"));
  EXPECT_FALSE(topicMatches("+/broker/uptime", "$SYS/broker/uptime"));
  EXPECT_TRUE(topicMatches("$SYS/#", "$SYS/broker/uptime"));
}

TEST(Topic, SharedSubscriptions)
{
  std::string group, filter;
  bool valid = false;
  EXPECT_TRUE(parseSharedSubscription("$share/g1/a/+", group, filter, valid));
  EXPECT_TRUE(valid);
  EXPECT_EQ(group, "g1");
  EXPECT_EQ(filter, "a/+");
  EXPECT_TRUE(parseSharedSubscription("$share/g1", group, filter, valid));
  EXPECT_FALSE(valid);
  EXPECT_TRUE(parseSharedSubscription("$share/g+/a", group, filter, valid));
  EXPECT_FALSE(valid);
  EXPECT_FALSE(parseSharedSubscription("a/b", group, filter, valid));
}

TEST(Topic, PatternCovers)
{
  EXPECT_TRUE(patternCoversFilter("#", "a/+/b"));
  EXPECT_TRUE(patternCoversFilter("a/+", "a/b"));
  EXPECT_TRUE(patternCoversFilter("a/+", "a/+"));
  EXPECT_FALSE(patternCoversFilter("a/b", "a/+"));
  EXPECT_FALSE(patternCoversFilter("a/+", "a/#"));
  EXPECT_TRUE(patternCoversFilter("a/#", "a/#"));
}

TEST(Topic, Tree)
{
  SubscriptionTree t;
  t.add("a/+/c", { "c1", "a/+/c" });
  t.add("a/#", { "c2", "a/#" });
  t.add("#", { "c3", "#" });
  t.add("$SYS/#", { "c4", "$SYS/#" });
  EXPECT_EQ(t.size(), 4u);

  std::vector<SubscriptionTree::Key> out;
  t.match("a/b/c", out);
  EXPECT_EQ(out.size(), 3u);

  out.clear();
  t.match("$SYS/x", out);
  ASSERT_EQ(out.size(), 1u);
  EXPECT_EQ(out[0].clientId, "c4");

  out.clear();
  t.match("a", out); // a/# matches a
  EXPECT_EQ(out.size(), 2u);

  t.remove("a/#", { "c2", "a/#" });
  out.clear();
  t.match("a/b/c", out);
  EXPECT_EQ(out.size(), 2u);
  EXPECT_EQ(t.size(), 3u);
}

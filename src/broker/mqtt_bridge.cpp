// mqtt_bridge.cpp
//
// Bridges from the internal broker to other MQTT brokers.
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

#include "mqtt_bridge.h"

#include <mosquitto.h>
#include <mqtt_protocol.h>
#include <spdlog/spdlog.h>

#include <algorithm>

namespace vscpbroker {

Bridge::Bridge(Broker &broker, const BridgeConfig &cfg) : m_broker(broker), m_cfg(cfg)
{
  if (m_cfg.notificationTopic.empty()) {
    m_cfg.notificationTopic = "$SYS/broker/connection/" + m_cfg.clientId + "/state";
  }
}

Bridge::~Bridge()
{
  stop();
}

bool
Bridge::start(std::string &error)
{
  if (m_cfg.address.empty()) {
    error = "Bridge " + m_cfg.name + " has no address";
    return false;
  }
  mosquitto_lib_init();
  m_mosq = mosquitto_new(m_cfg.clientId.c_str(), m_cfg.cleanSession, this);
  if (!m_mosq) {
    error = "Bridge " + m_cfg.name + ": mosquitto_new failed";
    return false;
  }
  int version = MQTT_PROTOCOL_V311;
  if (m_cfg.protocolVersion == 5) {
    version = MQTT_PROTOCOL_V5;
  }
  else if (m_cfg.protocolVersion == 31) {
    version = MQTT_PROTOCOL_V31;
  }
  mosquitto_int_option(m_mosq, MOSQ_OPT_PROTOCOL_VERSION, version);
  if (!m_cfg.username.empty()) {
    mosquitto_username_pw_set(m_mosq,
                              m_cfg.username.c_str(),
                              m_cfg.password.empty() ? nullptr : m_cfg.password.c_str());
  }
  if (m_cfg.tls) {
    int rc = mosquitto_tls_set(m_mosq,
                               m_cfg.caFile.empty() ? nullptr : m_cfg.caFile.c_str(),
                               m_cfg.caPath.empty() ? nullptr : m_cfg.caPath.c_str(),
                               m_cfg.certFile.empty() ? nullptr : m_cfg.certFile.c_str(),
                               m_cfg.keyFile.empty() ? nullptr : m_cfg.keyFile.c_str(),
                               nullptr);
    if (rc != MOSQ_ERR_SUCCESS) {
      error = "Bridge " + m_cfg.name + ": TLS setup failed: " + mosquitto_strerror(rc);
      return false;
    }
    mosquitto_tls_opts_set(m_mosq,
                           1,
                           m_cfg.tlsVersion.empty() ? nullptr : m_cfg.tlsVersion.c_str(),
                           m_cfg.ciphers.empty() ? nullptr : m_cfg.ciphers.c_str());
    mosquitto_tls_insecure_set(m_mosq, m_cfg.insecure);
  }
  if (m_cfg.notifications) {
    mosquitto_will_set(m_mosq, m_cfg.notificationTopic.c_str(), 1, "0", 1, true);
  }
  mosquitto_connect_callback_set(m_mosq, &Bridge::onConnect);
  mosquitto_disconnect_callback_set(m_mosq, &Bridge::onDisconnect);
  mosquitto_message_callback_set(m_mosq, &Bridge::onMessage);
  mosquitto_reconnect_delay_set(m_mosq, m_cfg.restartTimeout, m_cfg.restartTimeoutMax, true);

  int rc = mosquitto_connect_async(m_mosq, m_cfg.address.c_str(), m_cfg.port, m_cfg.keepalive);
  if (rc != MOSQ_ERR_SUCCESS) {
    // The loop keeps trying
    spdlog::warn("MQTT broker: bridge {} can not connect to {}:{} yet: {}",
                 m_cfg.name,
                 m_cfg.address,
                 m_cfg.port,
                 mosquitto_strerror(rc));
  }
  rc = mosquitto_loop_start(m_mosq);
  if (rc != MOSQ_ERR_SUCCESS) {
    error = "Bridge " + m_cfg.name + ": can not start its thread: " + mosquitto_strerror(rc);
    return false;
  }
  m_started = true;
  notify(false);
  return true;
}

void
Bridge::stop(void)
{
  if (!m_mosq) {
    return;
  }
  if (m_started) {
    if (m_connected && m_cfg.notifications) {
      mosquitto_publish(m_mosq, nullptr, m_cfg.notificationTopic.c_str(), 1, "0", 1, true);
    }
    mosquitto_disconnect(m_mosq);
    mosquitto_loop_stop(m_mosq, true);
    m_started = false;
  }
  mosquitto_destroy(m_mosq);
  m_mosq      = nullptr;
  m_connected = false;
}

void
Bridge::notify(bool up)
{
  if (!m_cfg.notifications) {
    return;
  }
  Message m;
  m.topic        = m_cfg.notificationTopic;
  m.payload      = up ? "1" : "0";
  m.retain       = true;
  m.qos          = 1;
  m.originBridge = m_cfg.name;
  m_broker.post([this, m]() { m_broker.publish(m); });
}

void
Bridge::onConnect(struct mosquitto *m, void *obj, int rc)
{
  Bridge *self = static_cast<Bridge *>(obj);
  if (rc != 0) {
    spdlog::warn("MQTT broker: bridge {} refused by {}: {}",
                 self->m_cfg.name,
                 self->m_cfg.address,
                 mosquitto_connack_string(rc));
    return;
  }
  spdlog::info("MQTT broker: bridge {} connected to {}:{}", self->m_cfg.name, self->m_cfg.address, self->m_cfg.port);
  self->m_connected = true;
  for (auto const &t : self->m_cfg.topics) {
    if (t.direction == BridgeTopic::DIR_OUT) {
      continue;
    }
    std::string remote = t.remotePrefix + t.pattern;
    if (self->m_cfg.protocolVersion == 5) {
      // No Local: what the bridge sends out does not come back
      mosquitto_subscribe_v5(m, nullptr, remote.c_str(), t.qos, MQTT_SUB_OPT_NO_LOCAL, nullptr);
    }
    else {
      mosquitto_subscribe(m, nullptr, remote.c_str(), t.qos);
    }
  }
  if (self->m_cfg.notifications) {
    mosquitto_publish(m, nullptr, self->m_cfg.notificationTopic.c_str(), 1, "1", 1, true);
  }
  self->notify(true);
}

void
Bridge::onDisconnect(struct mosquitto * /*m*/, void *obj, int rc)
{
  Bridge *self = static_cast<Bridge *>(obj);
  if (self->m_connected) {
    spdlog::info("MQTT broker: bridge {} disconnected ({})", self->m_cfg.name, rc);
  }
  self->m_connected = false;
  self->notify(false);
}

void
Bridge::onMessage(struct mosquitto * /*m*/, void *obj, const struct mosquitto_message *msg)
{
  Bridge *self = static_cast<Bridge *>(obj);
  std::string topic(msg->topic);
  for (auto const &t : self->m_cfg.topics) {
    if (t.direction == BridgeTopic::DIR_OUT) {
      continue;
    }
    if (!topicMatches(t.remotePrefix + t.pattern, topic)) {
      continue;
    }
    Message lm;
    lm.topic        = t.localPrefix + topic.substr(t.remotePrefix.size());
    lm.payload      = std::string((const char *) msg->payload, (size_t) msg->payloadlen);
    lm.qos          = (uint8_t) std::min(msg->qos, (int) t.qos);
    lm.retain       = msg->retain;
    lm.originBridge = self->m_cfg.name;
    if (!isValidTopicName(lm.topic)) {
      return;
    }
    self->m_broker.post([self, lm]() { self->m_broker.publish(lm); });
    return;
  }
}

void
Bridge::localMessage(const MessagePtr &msg)
{
  if (!m_mosq || msg->originBridge == m_cfg.name) {
    return; // Came in through this bridge
  }
  for (auto const &t : m_cfg.topics) {
    if (t.direction == BridgeTopic::DIR_IN) {
      continue;
    }
    if (!topicMatches(t.localPrefix + t.pattern, msg->topic)) {
      continue;
    }
    std::string remote = t.remotePrefix + msg->topic.substr(t.localPrefix.size());
    int qos            = std::min((int) msg->qos, (int) t.qos);
    mosquitto_publish(m_mosq,
                      nullptr,
                      remote.c_str(),
                      (int) msg->payload.size(),
                      msg->payload.data(),
                      qos,
                      m_cfg.outgoingRetain && msg->retain);
    return;
  }
}

} // namespace vscpbroker

// mqtt_mosquitto_plugin.h
//
// Loads Mosquitto plugins (plugin interface version 5, Mosquitto 2.0) into
// the internal broker. Linux and macOS only.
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
#ifndef VSCP_MQTT_MOSQUITTO_PLUGIN_H
#define VSCP_MQTT_MOSQUITTO_PLUGIN_H

#include "mqtt_auth.h"
#include "mqtt_ext.h"

#include <map>
#include <string>
#include <vector>

namespace vscpbroker {

/*!
  A Mosquitto plugin (mosquitto_plugin_version, mosquitto_plugin_init,
  mosquitto_plugin_cleanup; interface version 5). The broker gives it the
  functions of mosquitto_broker.h (mosquitto_callback_register,
  mosquitto_client_id, mosquitto_broker_publish, ...), and calls its
  callbacks for these events:

    MOSQ_EVT_BASIC_AUTH, MOSQ_EVT_ACL_CHECK, MOSQ_EVT_EXT_AUTH_START,
    MOSQ_EVT_EXT_AUTH_CONTINUE, MOSQ_EVT_CONTROL, MOSQ_EVT_MESSAGE,
    MOSQ_EVT_PSK_KEY, MOSQ_EVT_TICK, MOSQ_EVT_DISCONNECT, MOSQ_EVT_RELOAD

  Not on Windows: there a Mosquitto plugin links to mosquitto.exe.
*/
class MosquittoPlugin : public AuthExtension {
public:
  MosquittoPlugin();
  ~MosquittoPlugin();

  bool load(const std::string &path,
            const std::map<std::string, std::string> &options,
            uint32_t rights,
            std::string &error);

  std::string name(void) const override { return m_path; }
  std::string version(void) const override { return "mosquitto-plugin-5"; }
  /// The source of the users this plugin logs in
  std::string userSource(void) const { return "mosquitto-plugin:" + m_path; }
  unsigned hooks(void) const override;

  ExtDecision authenticate(const std::string &clientId,
                           const std::string &username,
                           const std::optional<std::string> &password,
                           const std::string &address,
                           BrokerUserPtr &user) override;
  ExtDecision aclCheck(const BrokerUser *user,
                       const std::string &username,
                       const std::string &clientId,
                       const std::string &topic,
                       uint8_t access) override;
  ExtAuthResult extendedAuth(bool start,
                             const ExtClient &client,
                             const std::string &method,
                             const std::string &dataIn,
                             std::string &dataOut,
                             BrokerUserPtr &user) override;
  bool pskKey(const std::string &hint, const std::string &identity, std::string &key) override;
  ExtDecision messageIn(const ExtClient &client, ExtMessage &msg) override;
  void disconnected(const ExtClient &client, int reason) override;
  void tick(int64_t nowMs) override;
  void reload(void) override;
  std::vector<std::string> controlTopics(void) const override;
  void control(const ExtClient &client, const std::string &topic, const std::string &payload) override;

  /// For the C functions of mosquitto_broker.h
  struct Callback {
    int event = 0;
    void *cb  = nullptr; // MOSQ_FUNC_generic_callback
    std::string data;    // CONTROL: the topic; EXT_AUTH: the method ("" for any)
    void *userdata = nullptr;
  };
  int registerCallback(int event, void *cb, const void *eventData, void *userdata);
  int unregisterCallback(int event, void *cb, const void *eventData);

private:
  void *symbol(const char *name);
  int call(const Callback &cb, int event, void *data);

  std::string m_path;
  void *m_handle    = nullptr;
  void *m_userdata  = nullptr;
  uint32_t m_rights = RIGHTS_USER;
  bool m_initDone   = false;
  std::vector<std::string> m_optStrings;
  std::vector<std::pair<char *, char *>> m_opts; // struct mosquitto_opt { char *key; char *value; }
  std::vector<Callback> m_callbacks;
};

} // namespace vscpbroker

#endif

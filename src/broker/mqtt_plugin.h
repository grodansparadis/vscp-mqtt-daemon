// mqtt_plugin.h
//
// Loads a broker plugin (see vscp_broker_plugin.h).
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

#ifndef VSCP_BROKER_MQTT_PLUGIN_H
#define VSCP_BROKER_MQTT_PLUGIN_H

#include "mqtt_auth.h"
#include "mqtt_ext.h"
#include "vscp_broker_plugin.h"

#include <map>
#include <string>

namespace vscpbroker {

class Plugin : public AuthExtension {
public:
  ~Plugin();

  /*!
    Load the library and call its init. rights are the VSCP rights of the
    users the plugin lets in.
  */
  bool load(const std::string &path, const std::map<std::string, std::string> &options, uint32_t rights, std::string &error);

  std::string name(void) const override { return "plugin " + m_path; }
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
  ExtDecision message(const std::string &clientId,
                      const std::string &username,
                      const std::string &topic,
                      const std::string &payload,
                      uint8_t qos,
                      bool retain) override;
  void clientEvent(int event, const std::string &clientId, const std::string &username) override;

private:
  void *symbol(const char *name);

  std::string m_path;
  void *m_handle    = nullptr;
  void *m_userdata  = nullptr;
  uint32_t m_rights = RIGHTS_USER;
  vscp_broker_plugin_cleanup_t m_cleanup         = nullptr;
  vscp_broker_plugin_basic_auth_t m_basicAuth    = nullptr;
  vscp_broker_plugin_acl_check_t m_aclCheck      = nullptr;
  vscp_broker_plugin_message_t m_message         = nullptr;
  vscp_broker_plugin_client_event_t m_clientEvent = nullptr;
};

} // namespace vscpbroker

#endif

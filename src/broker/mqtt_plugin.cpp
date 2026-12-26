// mqtt_plugin.cpp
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

#ifdef WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "mqtt_plugin.h"

#include <algorithm>
#include <vector>

namespace vscpbroker {

namespace {

ExtDecision
toDecision(int rc)
{
  if (rc == VSCP_BROKER_PLUGIN_ALLOW) {
    return EXT_ALLOW;
  }
  if (rc == VSCP_BROKER_PLUGIN_DENY) {
    return EXT_DENY;
  }
  return EXT_DEFER;
}

} // namespace

Plugin::~Plugin()
{
  if (m_cleanup) {
    m_cleanup(m_userdata);
  }
  if (m_handle) {
#ifdef WIN32
    FreeLibrary((HMODULE) m_handle);
#else
    dlclose(m_handle);
#endif
  }
}

void *
Plugin::symbol(const char *name)
{
#ifdef WIN32
  return (void *) GetProcAddress((HMODULE) m_handle, name);
#else
  return dlsym(m_handle, name);
#endif
}

bool
Plugin::load(const std::string &path, const std::map<std::string, std::string> &options, uint32_t rights, std::string &error)
{
  m_path   = path;
  m_rights = rights;
#ifdef WIN32
  std::string winPath = path;
  std::replace(winPath.begin(), winPath.end(), '/', '\\'); // LoadLibrary wants backslashes
  m_handle = (void *) LoadLibraryA(winPath.c_str());
  if (!m_handle) {
    error = "Can not load plugin " + path + " (error " + std::to_string(GetLastError()) + ")";
    return false;
  }
#else
  m_handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (!m_handle) {
    const char *e = dlerror();
    error         = "Can not load plugin " + path + ": " + (e ? e : "unknown error");
    return false;
  }
#endif
  auto version = (vscp_broker_plugin_version_t) symbol("vscp_broker_plugin_version");
  if (!version) {
    error = "Plugin " + path + " has no vscp_broker_plugin_version";
    return false;
  }
  int v = version();
  if (v != VSCP_BROKER_PLUGIN_VERSION) {
    error = "Plugin " + path + " is for interface version " + std::to_string(v) + ", the broker has " +
            std::to_string(VSCP_BROKER_PLUGIN_VERSION);
    return false;
  }
  auto init     = (vscp_broker_plugin_init_t) symbol("vscp_broker_plugin_init");
  m_basicAuth   = (vscp_broker_plugin_basic_auth_t) symbol("vscp_broker_plugin_basic_auth");
  m_aclCheck    = (vscp_broker_plugin_acl_check_t) symbol("vscp_broker_plugin_acl_check");
  m_message     = (vscp_broker_plugin_message_t) symbol("vscp_broker_plugin_message");
  m_clientEvent = (vscp_broker_plugin_client_event_t) symbol("vscp_broker_plugin_client_event");
  if (init) {
    std::vector<vscp_broker_plugin_opt> opts;
    for (auto const &o : options) {
      opts.push_back({ o.first.c_str(), o.second.c_str() });
    }
    int rc = init(&m_userdata, opts.empty() ? nullptr : opts.data(), (int) opts.size());
    if (rc != 0) {
      error = "Plugin " + path + " init failed (" + std::to_string(rc) + ")";
      return false;
    }
  }
  // Only after a successful init
  m_cleanup = (vscp_broker_plugin_cleanup_t) symbol("vscp_broker_plugin_cleanup");
  return true;
}

ExtDecision
Plugin::authenticate(const std::string &clientId,
                     const std::string &username,
                     const std::optional<std::string> &password,
                     const std::string &address,
                     BrokerUserPtr &user)
{
  if (!m_basicAuth) {
    return EXT_DEFER;
  }
  ExtDecision d = toDecision(m_basicAuth(m_userdata,
                                         clientId.c_str(),
                                         username.c_str(),
                                         password ? password->c_str() : nullptr,
                                         address.c_str()));
  if (d == EXT_ALLOW && !username.empty()) {
    user = makeExtensionUser(username, m_rights, "plugin");
  }
  return d;
}

ExtDecision
Plugin::aclCheck(const BrokerUser * /*user*/,
                 const std::string &username,
                 const std::string &clientId,
                 const std::string &topic,
                 uint8_t access)
{
  if (!m_aclCheck) {
    return EXT_DEFER;
  }
  int a = VSCP_BROKER_ACL_READ;
  if (access & ACL_WRITE) {
    a = VSCP_BROKER_ACL_WRITE;
  }
  else if (access & ACL_SUBSCRIBE) {
    a = VSCP_BROKER_ACL_SUBSCRIBE;
  }
  else if (access & ACL_UNSUBSCRIBE) {
    a = VSCP_BROKER_ACL_UNSUBSCRIBE;
  }
  return toDecision(m_aclCheck(m_userdata, clientId.c_str(), username.c_str(), topic.c_str(), a));
}

ExtDecision
Plugin::message(const std::string &clientId,
                const std::string &username,
                const std::string &topic,
                const std::string &payload,
                uint8_t qos,
                bool retain)
{
  if (!m_message) {
    return EXT_DEFER;
  }
  return toDecision(m_message(m_userdata,
                              clientId.c_str(),
                              username.c_str(),
                              topic.c_str(),
                              payload.data(),
                              (int) payload.size(),
                              qos,
                              retain ? 1 : 0));
}

void
Plugin::clientEvent(int event, const std::string &clientId, const std::string &username)
{
  if (m_clientEvent) {
    m_clientEvent(m_userdata, event, clientId.c_str(), username.c_str());
  }
}

} // namespace vscpbroker

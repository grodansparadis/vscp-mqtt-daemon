// ControlObject.cpp: implementation of the CControlObject
// class.
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright (C) 2000-2027 Ake Hedman,  contributors, the VSCP project
// <info@vscp.org>
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
//

// CControlObject: the daemon itself. It reads the JSON configuration, sets
// up logging, drops root privileges, finds the daemon's GUID, opens the
// databases, starts the built-in broker if enabled, connects the daemon's
// MQTT client, starts the drivers and runs the main loop (heartbeats every
// minute, SIGHUP reloads) until it is told to stop.
//
#define _POSIX

#ifdef WIN32
#include <winsock2.h>
#include <nb30.h>
#include <pch.h>
#endif

#include "controlobject.h"

#ifndef WIN32
#include <arpa/inet.h>
#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <ifaddrs.h>
#endif
#ifdef __APPLE__
#include <ifaddrs.h>
#include <net/if_dl.h>
#endif
#include <net/if.h>
#include <net/if_arp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <grp.h>
#include <pwd.h>
#include <sys/ioctl.h>
#include <sys/msg.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#else
#include <strstream>
#endif

#include <chrono>
#include <errno.h>
#include <pthread.h>

#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#ifdef WITH_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

#include <mosquitto.h>
#include <sqlite3.h>

#include <crc.h>
#include <devicelist.h>
#include <devicethread.h>
#include <mqttretry.h>
#include <randpassword.h>
#include <version.h>
#include <vscp.h>
#include <vscp-client-mqtt.h>
#include <vscpd-caps.h>
#include <vscphelper.h>

#include <algorithm>
#include <deque>
#include <fstream>
#include <iostream>
#include <list>
#include <map>
#include <set>
#include <string>
#include <array>

#include <mustache.hpp>
#include <nlohmann/json.hpp> // Needs C++11  -std=c++11

#include "spdlog/spdlog.h"
#include "spdlog/sinks/stdout_color_sinks.h"
#include "spdlog/sinks/basic_file_sink.h"
#include "spdlog/sinks/rotating_file_sink.h"
#include "spdlog/sinks/udp_sink.h"
#ifdef __linux__
#include "spdlog/sinks/syslog_sink.h"
#include <syslog.h> // for LOG_PID, LOG_USER, etc.
#endif

// https://github.com/nlohmann/json
using json = nlohmann::json;

using namespace kainjow::mustache;

#define UNUSED(x) (void) (x)
// Keeps the compiler quiet about an unused parameter
void
foo(const int i)
{ UNUSED(i); }

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#define XML_BUFF_SIZE 0xffff

// From vscp.cpp
extern uint8_t __vscp_key[32]; // (256 bits / 32 bytes)

// Prototypes

// ----------------------------------------------------------------------------

//////////////////////////////////////////////////////////////////////
// Construction/Destruction
//////////////////////////////////////////////////////////////////////

/// Sets the defaults; the configuration is read by init()
CControlObject::CControlObject()
{
  m_bQuit = false;


  {
    spdlog::debug("ControlObject: Starting the vscpd daemon");
  }

  if (0 != pthread_mutex_init(&m_mutex_DeviceList, NULL)) {
    spdlog::critical("ControlObject: Unable to init m_mutex_DeviceList. Abort!");
    return;
  }

  if (0 != pthread_mutex_init(&m_mutex_discovery, NULL)) {
    spdlog::critical("ControlObject: Unable to init m_mutex_discovery. Abort!");
    return;
  }

  m_strServerName = "VSCP MQTT daemon";
  m_rootFolder    = "/var/lib/vscp/mqttvscpd/";

  // Databases shared with the VSCP daemon (vscpd)
  m_pathClassTypeDefinitionDb = VSCP_DEFAULT_CLASSTYPE_DB;
  m_pathMainDb                = VSCP_DEFAULT_MAIN_DB;

  // Logging defaults
  m_bEnableFileLog   = false;
  m_fileLogLevel     = spdlog::level::info;
  m_fileLogPattern   = "[mqttvscpd] [%^%l%$] %v";
  m_path_to_log_file = "/var/log/vscp/mqttvscpd.log"; // Directory is created automatically if missing
  m_max_log_size     = 5242880;
  m_max_log_files    = 7;

  m_bEnableConsoleLog = true;
  m_consoleLogLevel   = spdlog::level::info;
  m_consoleLogPattern = "[mqttvscpd] [%^%l%$] %v";

  m_bEnableSysLog = false;
  m_sysLogLevel   = spdlog::level::info;
  m_sysLogIdent   = "mqttvscpd";

  m_bEnableUdpLog = false;
  m_udpLogHost    = "127.0.0.1";
  m_udpLogPort    = 9999;
  m_udpLogLevel   = spdlog::level::info;
  m_udpLogPattern = "[%Y-%m-%d %H:%M:%S.%e] [%l] %v";

  // Nill the GUID
  m_guid.clear();

  // Initialize the CRC
  crcInit();

  // Init daemon MQTT
  // m_mqtt_strHost                       = "localhost";
  // m_mqtt_port                          = 1883;
  // m_mqtt_strClientId                   = "";
  // m_mqtt_strUserName                   = "vscp";
  // m_mqtt_strPassword                   = "secret";
  // m_mqtt_qos                           = 0;
  // m_mqtt_bRetain                       = false;
  // m_mqtt_keepalive                     = 60;
  // m_mqtt_bCleanSession                 = false;
  // m_mqtt_reconnect_delay               = 2;
  // m_mqtt_reconnect_delay_max           = 30;
  // m_mqtt_reconnect_exponential_backoff = false;
  // m_mqtt_bTLS                          = false;
  // m_mqtt_cafile                        = "";
  // m_mqtt_capath                        = "";
  // m_mqtt_certfile                      = "";
  // m_mqtt_keyfile                       = "";
  // m_mqtt_pwKeyfile                     = "";
  // m_mqtt_format                        = jsonfmt;

  m_topicDaemonBase = "vscp-daemon/{{srvguid}}/";
  m_topicDrivers    = m_topicDaemonBase + "drivers";
  m_topicDiscovery  = m_topicDaemonBase + "discovery";

  // Initialize MQTT
  if (MOSQ_ERR_SUCCESS != mosquitto_lib_init()) {
    spdlog::debug("controlobject: Unable to initialize mosquitto library.");
    return;
  }
}

///////////////////////////////////////////////////////////////////////////////
// Destructor
//

/// Closes the database and frees the mutexes and SQLite
CControlObject::~CControlObject()
{

    spdlog::debug("controlobject:  Cleaning up");

  // Close the daemon database if open
  m_vscpdb.close();

  if (0 != pthread_mutex_destroy(&m_mutex_DeviceList)) {
    spdlog::error("controlobject:  Unable to destroy m_mutex_DeviceList");
    return;
  }

  if (0 != pthread_mutex_destroy(&m_mutex_discovery)) {
    spdlog::error("controlobject:  Unable to destroy m_mutex_discovery");
    return;
  }

  spdlog::info("controlobject:  Terminating the vscpd daemon.");

  // Clean up SQLite lib allocations
  sqlite3_shutdown();
}

/////////////////////////////////////////////////////////////////////////////
// init
//

/*!
  Everything before the daemon runs: read the configuration, set up the
  log sinks, change to the configured user (a failure stops the start),
  find the GUID (from the MAC or IP address if none is configured) and
  open the class/type and main databases.
  @param strcfgfile The JSON configuration file
  @param rootFolder The root folder (must exist)
  @return false if the daemon can not run
*/
bool
CControlObject::init(std::string &strcfgfile, std::string &rootFolder)
{
  std::string str;
  spdlog::debug("Initialization starting.");

  // Save root folder for later use.
  m_rootFolder = rootFolder;

  // Root folder must exist
  if (!vscp_fileExists(m_rootFolder.c_str())) {
    spdlog::critical("The specified rootfolder does not exist ({}).", (const char *) m_rootFolder.c_str());
    return false;
  }

  // Change locale to get the correct decimal point "."
  setlocale(LC_NUMERIC, "C");

  // A configuration file must be available
  if (!vscp_fileExists(strcfgfile.c_str())) {
    spdlog::critical("No configuration file. Can't initialize!. Path={}", strcfgfile.c_str());
    return false;
  }

  ////////////////////////////////////////////////////////////////////////////
  //                           Read configuration
  ////////////////////////////////////////////////////////////////////////////

  // Read JSON configuration
  spdlog::debug("Reading configuration file");

  // Read configuration
  m_configFile = strcfgfile;
  if (!readConfiguration(strcfgfile)) {
    spdlog::critical("Unable to open/parse/read configuration file. Can't initialize! Path ={}", strcfgfile.c_str());
    return FALSE;
  }

  spdlog::debug("Configuration file read successfully.");

  /////////////////////////////////////////////////////////////////////////////
  //                           Setup logging
  /////////////////////////////////////////////////////////////////////////////

  // Console sink — if one is available drop it first
  auto existing = spdlog::get("console");
  if (existing) {
    spdlog::drop("console");
  }

  auto console_sink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
  console_sink->set_level(spdlog::level::warn);
  console_sink->set_pattern("[%^%l%$] %v");

  auto logger = std::make_shared<spdlog::logger>("app", console_sink);
  logger->set_level(spdlog::level::trace); // permissive; each sink filters its own level
  spdlog::set_default_logger(logger);

  spdlog::info("starting up, console-only for now");

  // File sink, if file logging is enabled. A log file that cannot be opened
  // must not stop the daemon (spdlog throws): it then logs without it.
  if (m_bEnableFileLog) {
    try {
      auto file_sink =
        std::make_shared<spdlog::sinks::rotating_file_sink_mt>(m_path_to_log_file.c_str(), m_max_log_size, m_max_log_files);
      file_sink->set_level(spdlog::level::trace);
      file_sink->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%l] [%s:%#] %v");
      logger->sinks().push_back(file_sink);
    }
    catch (const std::exception &ex) {
      spdlog::error("No log file {}: {}", m_path_to_log_file, ex.what());
    }
  }

#ifdef __linux__
  // syslog
  if (m_bEnableSysLog) {
    auto syslog_sink = std::make_shared<spdlog::sinks::syslog_sink_mt>(
      m_sysLogIdent.c_str(), // ident — shows up as the program name in syslog entries
      LOG_PID,               // syslog_option — include PID in each message
      LOG_DAEMON,            // syslog_facility — LOG_USER, LOG_DAEMON, LOG_LOCAL0..7, etc.
      false                  // syslog set timestamp etc
    );
    syslog_sink->set_level(m_sysLogLevel);
    logger->sinks().push_back(syslog_sink);
    spdlog::info("Syslog logging initialized with ident '{}'", m_sysLogIdent);
  }
#endif

  // UDP sink — use only info to avoid flooding the network, terse pattern
  if (m_bEnableUdpLog) {
    try {
      spdlog::sinks::udp_sink_config udp_cfg(m_udpLogHost.c_str(), m_udpLogPort);
      auto udp_sink = std::make_shared<spdlog::sinks::udp_sink_mt>(udp_cfg);
      udp_sink->set_level(m_udpLogLevel);
      udp_sink->set_pattern(m_udpLogPattern.c_str());
      logger->sinks().push_back(udp_sink);
      spdlog::info("UDP logging initialized to {}:{}", m_udpLogHost, m_udpLogPort);
    }
    catch (const spdlog::spdlog_ex &ex) {
      spdlog::error("UDP logging init failed: {}", ex.what());
    }
  }

  spdlog::debug("Logging initialized. Log file: {}", m_path_to_log_file);
  spdlog::info("Starting mqttvscpd daemon, version {} ({})", MQTTVSCPD_DISPLAY_VERSION, MQTTVSCPD_COPYRIGHT);

#ifndef WIN32
  if (m_runAsUser.length()) {
    int rv;
    struct passwd pw;
    struct passwd *result;
    char pwbuf[16384];

    rv = getpwnam_r(m_runAsUser.c_str(), &pw, pwbuf, sizeof(pwbuf), &result);
    if (nullptr == result) {
      if (0 == rv) {
        spdlog::critical("Trying to run as user but user {} is unknown to the system", m_runAsUser);
      }
      else {
        errno = rv;
        spdlog::error("Unable to become requested user {}", m_runAsUser.c_str());
      }
      return false;
    }

    // Already that user (systemd User=): nothing to change. Otherwise the
    // supplementary groups (root's) are replaced by the user's, then the
    // group and the user are set. A failure stops the start: going on would
    // run the daemon with the privileges it was configured to give up.
    if (getuid() != pw.pw_uid || geteuid() != pw.pw_uid) {
      if (initgroups(pw.pw_name, pw.pw_gid) != 0) {
        spdlog::critical("initgroups() for user {} failed. [{}]", m_runAsUser, strerror(errno));
        return false;
      }
      if (setgid(pw.pw_gid) != 0) {
        spdlog::critical("setgid() failed. [{}]", strerror(errno));
        return false;
      }
      if (setuid(pw.pw_uid) != 0) {
        spdlog::critical("setuid() failed. [{}]", strerror(errno));
        return false;
      }
    }
  }
#endif

  spdlog::debug("Using configuration file: {}", strcfgfile);

  // Get GUID
  if (m_guid.isNULL()) {
    if (!getMacAddress(m_guid)) {
      // We failed to create GUID from MAC address use
      // 'localhost' IP instead as the base.
      spdlog::debug("Failed to get MAC address,. will use OP address instead.");
      getIPAddress(m_guid);
    }
  }

  

  // Load class/type definitions from database if they should be loaded

  // Initialize the SQLite library
  if (SQLITE_OK != sqlite3_initialize()) {
    spdlog::critical("Unable to initialize SQLite library.");
    return false;
  }

  // Class/type tokens and the main database (discovery), shared with vscpd.
  // Neither is required to run.
  CVscpDatabase::loadClassTypes(m_pathClassTypeDefinitionDb,
                                m_map_class_id2Token,
                                m_map_class_token2Id,
                                m_map_type_id2Token,
                                m_map_type_token2Id);
  m_vscpdb.openMainDb(m_pathMainDb, m_guid.getAsString(), "local-vscp-daemon", "The local VSCP MQTT Daemon");

  return true;
}

/////////////////////////////////////////////////////////////////////////////
// cleanup

/*!
  Stop the drivers, disconnect the MQTT client and stop the built-in broker
  (which saves its state). In this order, so no driver uses the broker after
  it is gone.
*/
bool
CControlObject::cleanup(void)
{
  spdlog::debug("controlobject:  cleanup - Giving worker threads time to stop "
                  "operations...");

  spdlog::debug("controlobject:   cleanup - Stopping device worker thread...");

  try {
    stopDeviceWorkerThreads();
  }
  catch (...) {
    spdlog::error("ControlObject: Exception occurred when stoping device worker threads.");
  }

  spdlog::debug("ControlObject: cleanup - Stopping VSCP Server worker thread...");

  // Disconnect in case were not
  m_mqttClient.disconnect();

  // Last: the internal broker (saves its state)
  m_broker.stop();

  return true;
}

/////////////////////////////////////////////////////////////////////////////
// startBroker
//

/*!
  Start the built-in broker if enabled, and point the daemon's client and
  the drivers' clients that ask for it at the internal listener.
  @return false if the broker could not be started
*/
bool
CControlObject::startBroker(void)
{
  if (!m_broker.isEnabled()) {
    return true;
  }

  std::string error;
  if (!m_broker.start(error)) {
    spdlog::critical("controlobject: internal MQTT broker: {}", error);
    return false;
  }

  // The daemon's own client
  if (m_mqttConfig.is_null() || vscpbroker::BrokerService::wantsInternal(m_mqttConfig)) {
    if (!m_mqttClient.initFromJson(m_broker.internalClientConfig(m_mqttConfig).dump())) {
      spdlog::error("controlobject: can not point the MQTT client at the internal broker.");
      return false;
    }
    spdlog::info("controlobject: MQTT client uses the internal broker (127.0.0.1:{})", m_broker.internalPort());
  }

  // Drivers
  for (auto pDriver : m_deviceList.m_devItemList) {
    if (nullptr == pDriver) {
      continue;
    }
    if (pDriver->m_mqttConfig.is_object() && vscpbroker::BrokerService::wantsInternal(pDriver->m_mqttConfig)) {
      if (!pDriver->m_mqttClient.initFromJson(m_broker.internalClientConfig(pDriver->m_mqttConfig).dump())) {
        spdlog::error("controlobject: can not point driver {} at the internal broker.", pDriver->m_strName);
        return false;
      }
      spdlog::debug("controlobject: driver {} uses the internal broker", pDriver->m_strName);
    }
  }

  return true;
}

/////////////////////////////////////////////////////////////////////////////
// reloadConfiguration
//

/*!
  SIGHUP: read the configuration again and reload the broker's users,
  ACLs, variables and rewrite rules. A file that can not be read, or that
  is invalid, leaves the running configuration as it is.
*/
void
CControlObject::reloadConfiguration(void)
{
  spdlog::info("controlobject: reloading {}", m_configFile);
  json j;
  try {
    std::ifstream in(m_configFile, std::ifstream::in);
    in >> j;
  }
  catch (...) {
    spdlog::error("controlobject: reload: can not parse {}; the old configuration is kept.", m_configFile);
    return;
  }
  // A value of the wrong type throws from json: it must not end the daemon
  // (this runs in the main loop), so the old configuration is kept then
  std::string error;
  std::vector<std::string> changes;
  try {
    bool enable = false;
    if (j.is_object() && j.contains("broker") && j["broker"].is_object() && j["broker"].contains("enable")) {
      enable = j["broker"]["enable"].is_boolean() && j["broker"]["enable"].get<bool>();
    }
    if (!m_broker.isEnabled() && !enable) {
      spdlog::info("controlobject: reload: the internal broker is not used, nothing to reload.");
      return;
    }
    if (!m_broker.reload((j.is_object() && j.contains("broker")) ? j["broker"] : json(),
                         (j.is_object() && j.contains("remoteuser")) ? j["remoteuser"] : json(),
                         error,
                         &changes)) {
      spdlog::error("controlobject: reload: {}; the old configuration is kept.", error);
      return;
    }
  }
  catch (const std::exception &ex) {
    spdlog::error("controlobject: reload: {}; the old configuration is kept.", ex.what());
    return;
  }
  for (auto const &c : changes) {
    spdlog::warn("controlobject: reload: changes of {} need a restart", c);
  }
}

/////////////////////////////////////////////////////////////////////////////
// init_mqtt
//
// Initialize MQTT sub system
//

/*!
  Connect the daemon's MQTT client (retrying until the broker answers or
  the daemon is stopped) and publish the retained daemon information:
  server name, version, start time, drivers and the name-to-GUID index.
  @return false if the daemon was stopped before it could connect
*/
bool
CControlObject::init_mqtt()
{
  int rv;

  // Set GUID
  m_mqttClient.setSrvGuid(m_guid);
  m_mqttClient.setIfGuid(m_guid);

  // Add user escapes
  m_mqttClient.setUserEscape("server-name", m_strServerName);
  m_mqttClient.setUserEscape("root-folder", m_rootFolder);
  m_mqttClient.setUserEscape("server-user", m_runAsUser);
  m_mqttClient.setUserEscape("server-version", MQTTVSCPD_DISPLAY_VERSION);

  time_t t = time(NULL);
  char buf[80];
  std::string startSrvTime;
  if (vscp_getISOTimeString(buf, sizeof(buf), &t)) {
    startSrvTime = std::string(buf);
    m_mqttClient.setUserEscape("utc-start-time", std::string(buf));
  }

  m_mqttClient.setUserEscape("server-debug-level", "enabled");

  // Add class/type tokens
  m_mqttClient.setTokenMaps(&m_map_class_id2Token, &m_map_type_id2Token);

  // Connect to server: keep trying while the broker can not be reached
  if (!mqttConnectWithRetry(m_mqttClient, m_bQuit, "controlobject", []() {
#ifdef WITH_SYSTEMD
        sd_notify(0, "WATCHDOG=1");
#endif
      })) {
    spdlog::info("controlobject: stopped before the MQTT broker could be reached.");
    return false;
  }

  // Publish server name
  {
    mustache subtemplate{ m_topicDaemonBase + "server-name" };
    data data;
    data.set("guid", m_guid.getAsString());
    data.set("srvguid", m_guid.getAsString());
    data.set("ifguid", m_guid.getAsString());
    std::string strTopic   = subtemplate.render(data);
    std::string strPayload = m_strServerName;
    if (MOSQ_ERR_SUCCESS != (rv = mosquitto_publish(m_mqttClient.getMqttHandle(),
                                                    NULL,
                                                    strTopic.c_str(),
                                                    (int) strPayload.length(),
                                                    strPayload.c_str(),
                                                    2,
                                                    true))) {
      spdlog::error("Failed to publish VSCP MQTT daemon name. error={0} {1}", rv, mosquitto_strerror(rv));
    }
  }

  // Publish server version
  {
    mustache subtemplate{ m_topicDaemonBase + "server-version" };
    data data;
    data.set("guid", m_guid.getAsString());
    data.set("srvguid", m_guid.getAsString());
    data.set("ifguid", m_guid.getAsString());
    std::string strTopic   = subtemplate.render(data);
    std::string strPayload = MQTTVSCPD_DISPLAY_VERSION;
    if (MOSQ_ERR_SUCCESS != (rv = mosquitto_publish(m_mqttClient.getMqttHandle(),
                                                    NULL,
                                                    strTopic.c_str(),
                                                    (int) strPayload.length(),
                                                    strPayload.c_str(),
                                                    2,
                                                    true))) {
      spdlog::error("Failed to publish VSCP MQTT daemon server version. error={0} {1}", rv, mosquitto_strerror(rv));
    }
  }

  // Publish server start date/time
  {
    mustache subtemplate{ m_topicDaemonBase + "server-started-utc" };
    data data;
    data.set("guid", m_guid.getAsString());
    data.set("srvguid", m_guid.getAsString());
    data.set("ifguid", m_guid.getAsString());
    std::string strTopic = subtemplate.render(data);
    spdlog::debug("drivers topic {}", strTopic);
    std::string strPayload = startSrvTime;
    spdlog::debug("drivers {}", strPayload);
    if (MOSQ_ERR_SUCCESS != (rv = mosquitto_publish(m_mqttClient.getMqttHandle(),
                                                    NULL,
                                                    strTopic.c_str(),
                                                    (int) strPayload.length(),
                                                    strPayload.c_str(),
                                                    2,
                                                    true))) {
      spdlog::error("Failed to publish VSCP MQTT daemon start time. error={0} {1}", rv, mosquitto_strerror(rv));
    }
  }

  // Publish loaded drivers
  {
    mustache subtemplate{ m_topicDrivers };
    data data;
    data.set("guid", m_guid.getAsString());
    data.set("srvguid", m_guid.getAsString());
    data.set("ifguid", m_guid.getAsString());
    std::string strTopic = subtemplate.render(data);
    spdlog::debug("drivers topic {}", strTopic);
    std::string strPayload = m_deviceList.getAllAsJSON();
    spdlog::debug("drivers {}", strPayload);
    if (MOSQ_ERR_SUCCESS != (rv = mosquitto_publish(m_mqttClient.getMqttHandle(),
                                                    NULL,
                                                    strTopic.c_str(),
                                                    (int) strPayload.length(),
                                                    strPayload.c_str(),
                                                    2,
                                                    true))) {
      spdlog::error("Failed to publish VSCP MQTT daemon drivers. error={0} {1}", rv, mosquitto_strerror(rv));
    }
  }

  // publish index (name to GUID)
  {
    mustache subtemplate{ "{{srvguid}}" };
    data data;
    data.set("guid", m_guid.getAsString());
    data.set("srvguid", m_guid.getAsString());
    data.set("ifguid", m_guid.getAsString());
    std::string strPayload = subtemplate.render(data);
    std::string strTopic   = "vscp-daemon/index/" + m_strServerName;
    if (MOSQ_ERR_SUCCESS != (rv = mosquitto_publish(m_mqttClient.getMqttHandle(),
                                                    NULL,
                                                    strTopic.c_str(),
                                                    (int) strPayload.length(),
                                                    strPayload.c_str(),
                                                    2,
                                                    true))) {
      spdlog::error("Failed to publish VSCP MQTT daemon name<->guid index. error={0} {1}", rv, mosquitto_strerror(rv));
    }
  }

  return true;
}

// ----------------------------------------------------------------------------

#ifdef WIN32

#define CLOCK_REALTIME 0 // dummy

// Windows replacements for clock_gettime() and usleep()
static LARGE_INTEGER
getFILETIMEoffset()
{
  SYSTEMTIME s;
  FILETIME f;
  LARGE_INTEGER t;

  s.wYear         = 1970;
  s.wMonth        = 1;
  s.wDay          = 1;
  s.wHour         = 0;
  s.wMinute       = 0;
  s.wSecond       = 0;
  s.wMilliseconds = 0;
  SystemTimeToFileTime(&s, &f);
  t.QuadPart = f.dwHighDateTime;
  t.QuadPart <<= 32;
  t.QuadPart |= f.dwLowDateTime;
  return (t);
}

static int
clock_gettime(int X, struct timeval *tv)
{
  LARGE_INTEGER t;
  FILETIME f;
  double microseconds;
  static LARGE_INTEGER offset;
  static double frequencyToMicroseconds;
  static int initialized            = 0;
  static BOOL usePerformanceCounter = 0;

  if (!initialized) {
    LARGE_INTEGER performanceFrequency;
    initialized           = 1;
    usePerformanceCounter = QueryPerformanceFrequency(&performanceFrequency);
    if (usePerformanceCounter) {
      QueryPerformanceCounter(&offset);
      frequencyToMicroseconds = (double) performanceFrequency.QuadPart / 1000000.;
    }
    else {
      offset                  = getFILETIMEoffset();
      frequencyToMicroseconds = 10.;
    }
  }
  if (usePerformanceCounter)
    QueryPerformanceCounter(&t);
  else {
    GetSystemTimeAsFileTime(&f);
    t.QuadPart = f.dwHighDateTime;
    t.QuadPart <<= 32;
    t.QuadPart |= f.dwLowDateTime;
  }

  t.QuadPart -= offset.QuadPart;
  microseconds = (double) t.QuadPart / frequencyToMicroseconds;
  t.QuadPart   = (LONGLONG) microseconds;
  tv->tv_sec   = (long) t.QuadPart / 1000000;
  tv->tv_usec  = t.QuadPart % 1000000;
  return (0);
}

static void
usleep(__int64 usec)
{
  HANDLE timer;
  LARGE_INTEGER ft;

  ft.QuadPart = -(10 * usec); // Convert to 100 nanosecond interval, negative value indicates relative time

  timer = CreateWaitableTimer(NULL, TRUE, NULL);
  SetWaitableTimer(timer, &ft, 0, NULL, NULL, 0);
  WaitForSingleObject(timer, INFINITE);
  CloseHandle(timer);
}
#endif

/////////////////////////////////////////////////////////////////////////////
// run - Program main loop
//
// Most work is done in the threads at the moment
//

/*!
  Start the broker, MQTT and the drivers, then run the main loop until
  m_bQuit is set: reloads on request, the periodic events once a minute and
  the systemd watchdog. Cleans up before it returns.
  @return false if something could not be started
*/
bool
CControlObject::run(void)
{
  std::deque<CClientItem *>::iterator nodeClient;

  // if (nullptr == spdlog::get("logger")) {
  //   fprintf(stderr, "[Controlobject:run] Fatal error: Unable to get logger!");
  //   return false;
  // }

#ifdef WITH_SYSTEMD
  sd_notify(0, "READY=1");
#endif

  std::string str;
  str = "VSCP MQTT Daemon started - ";
  str += "Version: ";
  str += MQTTVSCPD_DISPLAY_VERSION;
  str += " - ";
  str += MQTTVSCPD_COPYRIGHT;
  spdlog::info(str.c_str());
  spdlog::debug("run");

  // Internal broker
  if (!startBroker()) {
    spdlog::critical("controlobject: Failed to start the internal MQTT broker.");
    return false;
  }

  // init MQTT
  try {
    if (!init_mqtt()) {
      spdlog::critical("controlobject: Failed to initialize MQTT.");
      return false;
    }
  }
  catch (...) {
    spdlog::critical("controlobject: Exception when initializing MQTT.");
    return false;
  }

  spdlog::debug("init MQTT completed");

  // Load drivers
  try {
    if (!startDeviceWorkerThreads()) {
      spdlog::critical("controlobject: Failed to load drivers.");
      return false;
    }
  }
  catch (...) {
    spdlog::critical("controlobject: Exception when loading drivers.");
    return false;
  }

  spdlog::debug("startDeviceWorkerThreads completed");

  //-------------------------------------------------------------------------
  //                            MAIN - LOOP
  //-------------------------------------------------------------------------

  // The periodic events are timed with a monotonic clock: with the wall
  // clock a step backwards (NTP on a device without RTC, a manual change)
  // stopped the heartbeat until the clock had caught up again.
  using steady = std::chrono::steady_clock;
  steady::time_point lastPeriodic = steady::now() - std::chrono::seconds(61); // First send right away

  spdlog::debug("controlobject: Main loop starting...");

  while (!m_bQuit) {

    if (m_bReload.exchange(false)) {
      reloadConfiguration();
    }

    // We send heartbeat every minute
    if ((steady::now() - lastPeriodic) > std::chrono::seconds(60)) {

      // Save time
      lastPeriodic = steady::now();

      if (!periodicEvents()) {
        spdlog::error("Failed to send automation events.");
      }
    }

    usleep(5000);

#ifdef WITH_SYSTEMD
    sd_notify(0, "WATCHDOG=1");
#endif

  } // while

  spdlog::debug("controlobject: Main loop ending...");

  spdlog::debug("Controlobject: starting shutdown");

#ifdef WITH_SYSTEMD
  sd_notify(0, "STOPPING=1");
#endif

  // Clean up is called in main file
  try {
    cleanup();
  }
  catch (...) {
  }

  spdlog::debug("Controlobject: end run");

  return true;
}

/////////////////////////////////////////////////////////////////////////////
// sendEvent
//

/// Publish an event with the daemon's MQTT client
bool
CControlObject::sendEvent(vscpEventEx *pex)
{
  std::string strPayload;
  std::string strTopic;

  // Check pointer
  if (nullptr == pex) {
    spdlog::error("ControlObject: sendEvent: Event is NULL pointer");
    return false;
  }

  // send the event
  if (VSCP_ERROR_SUCCESS != m_mqttClient.send(*pex)) {
    return false;
  }

  return true;
}

/////////////////////////////////////////////////////////////////////////////
// periodicEvents
//

/*!
  The events sent once a minute: level I and level II heartbeats, the
  segment controller heartbeat and the high end server capabilities.
*/
bool
CControlObject::periodicEvents(void)
{
  vscpEventEx ex;

  // Send VSCP_CLASS1_INFORMATION,
  // Type=9/VSCP_TYPE_INFORMATION_NODE_HEARTBEAT
  ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
  ex.head      = 0;
  ex.timestamp = vscp_makeTimeStamp();
  vscp_setEventExToNow(&ex); // Set time to current time
  ex.vscp_class = VSCP_CLASS1_INFORMATION;
  ex.vscp_type  = VSCP_TYPE_INFORMATION_NODE_HEARTBEAT;
  ex.sizeData   = 3;
  m_guid.writeGUID(ex.GUID);

  // GUID
  memcpy(ex.data + VSCP_CAPABILITY_OFFSET_GUID, m_guid.getGUID(), 16);

  ex.data[0] = 0; // index
  ex.data[1] = 0; // zone
  ex.data[2] = 0; // subzone

  if (!sendEvent(&ex)) {
    spdlog::error("Controlobject: Failed to send Class1 heartbeat");
  }

  // Send VSCP_CLASS2_INFORMATION,
  // Type=2/VSCP2_TYPE_INFORMATION_HEART_BEAT
  ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
  ex.head      = 0;
  ex.timestamp = vscp_makeTimeStamp();
  vscp_setEventExToNow(&ex); // Set time to current time
  ex.vscp_class = VSCP_CLASS2_INFORMATION;
  ex.vscp_type  = VSCP2_TYPE_INFORMATION_HEART_BEAT;
  ex.sizeData   = 64;
  m_guid.writeGUID(ex.GUID);

  // GUID
  memcpy(ex.data + VSCP_CAPABILITY_OFFSET_GUID, m_guid.getGUID(), 16);

  memset(ex.data, 0, sizeof(ex.data));
  memcpy(ex.data,
         m_strServerName.c_str(),
#ifdef WIN32
         min((int) strlen(m_strServerName.c_str()), 64));
#else
         std::min((int) strlen(m_strServerName.c_str()), 64));
#endif

  if (!sendEvent(&ex)) {
    spdlog::error("Controlobject: Failed to send Class2 heartbeat");
  }

  // Send VSCP_CLASS1_PROTOCOL,
  // Type=1/VSCP_TYPE_PROTOCOL_SEGCTRL_HEARTBEAT
  ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
  ex.head      = 0;
  ex.timestamp = vscp_makeTimeStamp();
  vscp_setEventExToNow(&ex); // Set time to current time
  ex.vscp_class = VSCP_CLASS1_PROTOCOL;
  ex.vscp_type  = VSCP_TYPE_PROTOCOL_SEGCTRL_HEARTBEAT;
  ex.sizeData   = 5;
  m_guid.writeGUID(ex.GUID);

  // GUID
  memcpy(ex.data + VSCP_CAPABILITY_OFFSET_GUID, m_guid.getGUID(), 16);

  time_t tnow;
  time(&tnow);
  uint32_t time32 = (uint32_t) tnow;

  ex.data[0] = 0;                                 // 8 - bit crc for VSCP MQTT daemon GUID
  ex.data[1] = (uint8_t) ((time32 >> 24) & 0xff); // Time since epoch MSB
  ex.data[2] = (uint8_t) ((time32 >> 16) & 0xff);
  ex.data[3] = (uint8_t) ((time32 >> 8) & 0xff);
  ex.data[4] = (uint8_t) ((time32) & 0xff); // Time since epoch LSB

  if (!sendEvent(&ex)) {
    spdlog::error("Controlobject: Failed to send segment controller heartbeat");
  }

  // Send VSCP_CLASS2_PROTOCOL,
  // Type=20/VSCP2_TYPE_PROTOCOL_HIGH_END_SERVER_CAPS
  ex.obid      = 0; // IMPORTANT Must be set by caller before event is sent
  ex.head      = 0;
  ex.timestamp = vscp_makeTimeStamp();
  vscp_setEventExToNow(&ex); // Set time to current time
  ex.vscp_class = VSCP_CLASS2_PROTOCOL;
  ex.vscp_type  = VSCP2_TYPE_PROTOCOL_HIGH_END_SERVER_CAPS;
  m_guid.writeGUID(ex.GUID);

  // Fill in data
  memset(ex.data, 0, sizeof(ex.data));

  // GUID
  memcpy(ex.data + VSCP_CAPABILITY_OFFSET_GUID, m_guid.getGUID(), 16);

  // Server ip address
  cguid guid;
  if (getIPAddress(guid)) {
    ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR]     = guid.getAt(8);
    ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR + 1] = guid.getAt(9);
    ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR + 2] = guid.getAt(10);
    ex.data[VSCP_CAPABILITY_OFFSET_IP_ADDR + 3] = guid.getAt(11);
  }

  // Server name
  memcpy(ex.data + VSCP_CAPABILITY_OFFSET_SRV_NAME,
         (const char *) m_strServerName.c_str(),
#ifdef WIN32
         min((int) strlen((const char *) m_strServerName.c_str()), 64));
#else
         std::min((int) strlen((const char *) m_strServerName.c_str()), 64));
#endif

  // Capabilities array
  getVscpCapabilities(ex.data);

  // non-standard ports
  // TODO(AKHE)

  ex.sizeData = 104;
  m_guid.writeGUID(ex.GUID);

  if (!sendEvent(&ex)) {
    spdlog::error("Controlobject: Failed to send high end server capabilities.");
  }

  return true;
}

////////////////////////////////////////////////////////////////////////////////
// discovery
//

/*!
  Called by the driver threads for every event: a node seen for the first
  time is added to the discovery table and published (retained) on the
  discovery topic.
*/
void
CControlObject::discovery(vscpEvent *pev)
{
  int rv;

  // Check pointer
  if (nullptr == pev) {
    spdlog::error("ControlObject: node discover: Event is NULL pointer.");
    return;
  }

  // If not used - skip out
  if (!m_vscpdb.isOpen()) {
    return;
  }

  cguid guid(pev->GUID);
  std::string isoTime;

  // Only a node that is new to the discovery table is published
  if (1 != m_vscpdb.discover(guid.getAsString(), isoTime)) {
    return;
  }

  // Called from all device threads - serialize publish access
  pthread_mutex_lock(&m_mutex_discovery);
  {
    const char *buf = isoTime.c_str();

    // Publish on discovery topic
    // Fix publish topics
    json j;
    j["guid"] = guid.getAsString();
    j["time"] = buf;
    mustache subtemplate{ m_topicDiscovery };
    data data;
    data.set("guid", m_guid.getAsString());
    data.set("srvguid", m_guid.getAsString());
    data.set("ifguid", m_guid.getAsString());
    std::string strTopic = subtemplate.render(data);

    if (MOSQ_ERR_SUCCESS != (rv = mosquitto_publish(m_mqttClient.getMqttHandle(),
                                                    NULL,
                                                    strTopic.c_str(),
                                                    (int) j.dump().length(),
                                                    j.dump().c_str(),
                                                    1,
                                                    true))) {
      spdlog::error("Failed to publish VSCP MQTT daemon discovery. error={0} {1}", rv, mosquitto_strerror(rv));
    }

  }

  pthread_mutex_unlock(&m_mutex_discovery);
}

////////////////////////////////////////////////////////////////////////////////
// getVscpCapabilities
//

/// Fill in the VSCP capabilities array of the high end server capabilities event
bool
CControlObject::getVscpCapabilities(uint8_t *pCaps)
{
  // Check pointer
  if (nullptr == pCaps) {
    spdlog::error("ControObject: getVscpCapabilities: NULL pointer.");
    return false;
  }

  // TODO(AKHE)

  return true;
}

////////////////////////////////////////////////////////////////////////////////
// startDeviceWorkerThreads
//

/// Start the enabled drivers (each in threads of its own)
bool
CControlObject::startDeviceWorkerThreads(void)
{
  CDeviceItem *pDeviceItem;
  spdlog::debug("controlobject: [Driver] - Starting drivers...");

  std::deque<CDeviceItem *>::iterator it;
  for (it = m_deviceList.m_devItemList.begin(); it != m_deviceList.m_devItemList.end(); ++it) {

    pDeviceItem = *it;
    if (NULL != pDeviceItem) {

      spdlog::debug("Controlobject: [Driver] - Preparing: {} ", pDeviceItem->m_strName);

      // Just start if enabled
      if (!pDeviceItem->m_bEnable)
        continue;

      spdlog::debug("Controlobject: [Driver] - Starting: {} ", pDeviceItem->m_strName);

      // Start  the driver logic
      pDeviceItem->startDriver(this);

    } // Valid device item
  }

  spdlog::debug("controlobject: [Driver] - Drivers started (if any)");

  return true;
}

////////////////////////////////////////////////////////////////////////////////
// stopDeviceWorkerThreads
//

/// Stop all drivers and wait for their threads
bool
CControlObject::stopDeviceWorkerThreads(void)
{
  CDeviceItem *pDeviceItem;

  spdlog::debug("controlobject: [Driver] - Stopping drivers...");
  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_deviceList.m_devItemList.begin(); iter != m_deviceList.m_devItemList.end(); ++iter) {

    pDeviceItem = *iter;
    if (NULL != pDeviceItem) {
      spdlog::debug("Controlobject: [Driver] - Stopping: {} ", pDeviceItem->m_strName);
      pDeviceItem->stopDriver();
    }
  }

  return true;
}

// ----------------------------------------------------------------------------

#ifdef WIN32
static bool
GetAdapterInfo(int nAdapterNum, std::string &sMAC)
{
  // Reset the LAN adapter so that we can begin querying it
  NCB Ncb;
  memset(&Ncb, 0, sizeof(Ncb));
  Ncb.ncb_command  = NCBRESET;
  Ncb.ncb_lana_num = nAdapterNum;
  if (Netbios(&Ncb) != NRC_GOODRET) {
    char acTemp[80];
    std::ostrstream outs(acTemp, sizeof(acTemp));
    outs << "error " << Ncb.ncb_retcode << " on reset" << std::ends;
    sMAC = acTemp;
    return false;
  }

  // Prepare to get the adapter status block
  memset(&Ncb, 0, sizeof(Ncb));
  Ncb.ncb_command  = NCBASTAT;
  Ncb.ncb_lana_num = nAdapterNum;
  strcpy((char *) Ncb.ncb_callname, "*");
  struct ASTAT {
    ADAPTER_STATUS adapt;
    NAME_BUFFER NameBuff[30];
  } Adapter;
  memset(&Adapter, 0, sizeof(Adapter));
  Ncb.ncb_buffer = (unsigned char *) &Adapter;
  Ncb.ncb_length = sizeof(Adapter);

  // Get the adapter's info and, if this works, return it in standard,
  // colon-delimited form.
  if (Netbios(&Ncb) == 0) {
    char acMAC[18];
    sprintf(acMAC,
            "%02X:%02X:%02X:%02X:%02X:%02X",
            int(Adapter.adapt.adapter_address[0]),
            int(Adapter.adapt.adapter_address[1]),
            int(Adapter.adapt.adapter_address[2]),
            int(Adapter.adapt.adapter_address[3]),
            int(Adapter.adapt.adapter_address[4]),
            int(Adapter.adapt.adapter_address[5]));
    sMAC = acMAC;
    return true;
  }
  else {
    char acTemp[80];
    std::ostrstream outs(acTemp, sizeof(acTemp));
    outs << "error " << Ncb.ncb_retcode << " on ASTAT" << std::ends;
    sMAC = acTemp;
    return false;
  }
}
#endif

///////////////////////////////////////////////////////////////////////////////
//  getMacAddress
//

/*!
  A GUID from the MAC address: FF:FF:FF:FF:FF:FF:FF:FE followed by the six
  MAC bytes and two zero bytes. On Linux eth0 is used when there is one (so
  the GUID of an existing installation stays the same); otherwise the first
  interface, in name order, with a factory assigned (universally administered)
  address, and only if there is none one with a locally administered address
  (bridges, docker, veth: often random at every boot). Loopback interfaces
  and all-zero addresses are skipped.
  @return false if no hardware address was found
*/
bool
CControlObject::getMacAddress(cguid &guid)
{
#ifdef WIN32
  // https://tangentsoft.net/wskfaq/examples/getmac-netbios.html
  bool rv = false;
  std::string strMac;
  if (!GetAdapterInfo(0, strMac)) {
    return false;
  }

  // Construct MAC GUID
  strMac = "FF:FF:FF:FF:FF:FF:FF:FE:" + strMac + ":00:00";

  // NCB Ncb;
  // UCHAR uRetCode;
  // LANA_ENUM lenum;
  // int i;

  // // Clear the GUID
  // guid.clear();

  // memset(&Ncb, 0, sizeof(Ncb));
  // Ncb.ncb_command = NCBENUM;
  // Ncb.ncb_buffer  = (UCHAR*)&lenum;
  // Ncb.ncb_length  = sizeof(lenum);
  // uRetCode        = Netbios(&Ncb);
  // // printf( "The NCBENUM return code is: 0x%x ", uRetCode );

  // for (i = 0; i < lenum.length; i++) {
  //     memset(&Ncb, 0, sizeof(Ncb));
  //     Ncb.ncb_command  = NCBRESET;
  //     Ncb.ncb_lana_num = lenum.lana[i];

  //     uRetCode = Netbios(&Ncb);

  //     memset(&Ncb, 0, sizeof(Ncb));
  //     Ncb.ncb_command  = NCBASTAT;
  //     Ncb.ncb_lana_num = lenum.lana[i];

  //     strcpy((char*)Ncb.ncb_callname, "*               ");
  //     struct ASTAT {
  //         ADAPTER_STATUS adapt;
  //         NAME_BUFFER NameBuff[30];
  //     } Adapter;
  //     memset(&Adapter, 0, sizeof(Adapter));
  //     Ncb.ncb_buffer = (unsigned char*)&Adapter;
  //     Ncb.ncb_length = sizeof(Adapter);

  //     uRetCode = Netbios(&Ncb);

  //     if (uRetCode == 0) {
  //         guid.setAt(0, 0xff);
  //         guid.setAt(1, 0xff);
  //         guid.setAt(2, 0xff);
  //         guid.setAt(3, 0xff);
  //         guid.setAt(4, 0xff);
  //         guid.setAt(5, 0xff);
  //         guid.setAt(6, 0xff);
  //         guid.setAt(7, 0xfe);
  //         guid.setAt(8, Adapter.adapt.adapter_address[0]);
  //         guid.setAt(9, Adapter.adapt.adapter_address[1]);
  //         guid.setAt(10, Adapter.adapt.adapter_address[2]);
  //         guid.setAt(11, Adapter.adapt.adapter_address[3]);
  //         guid.setAt(12, Adapter.adapt.adapter_address[4]);
  //         guid.setAt(13, Adapter.adapt.adapter_address[5]);
  //         guid.setAt(14, 0);
  //         guid.setAt(15, 0);
#ifdef DEBUG__
  char buf[256];
  sprintf(buf,
          "The Ethernet MAC Address: %02x:%02x:%02x:%02x:%02x:%02x",
          guid.getAt(2),
          guid.getAt(3),
          guid.getAt(4),
          guid.getAt(5),
          guid.getAt(6),
          guid.getAt(7));

  std::string str = std::string(buf);
#endif

  //         rv = true;
  //     }
  // }

  return rv;

#elif defined(__APPLE__)
  // macOS implementation using getifaddrs
  bool rv = false;
  struct ifaddrs *iflist, *cur;

  // Clear the GUID
  guid.clear();

  if (getifaddrs(&iflist) == 0) {
    for (cur = iflist; cur; cur = cur->ifa_next) {
      if (cur->ifa_addr && (cur->ifa_addr->sa_family == AF_LINK)) {
        struct sockaddr_dl *sdl = (struct sockaddr_dl *) cur->ifa_addr;
        if (sdl->sdl_alen == 6) {
          unsigned char *mac = (unsigned char *) LLADDR(sdl);
          // Skip loopback and other non-ethernet interfaces
          if (mac[0] == 0 && mac[1] == 0 && mac[2] == 0 && mac[3] == 0 && mac[4] == 0 && mac[5] == 0) {
            continue;
          }

          spdlog::debug("Ethernet MAC address: {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                          mac[0],
                          mac[1],
                          mac[2],
                          mac[3],
                          mac[4],
                          mac[5]);

          guid.setAt(0, 0xff);
          guid.setAt(1, 0xff);
          guid.setAt(2, 0xff);
          guid.setAt(3, 0xff);
          guid.setAt(4, 0xff);
          guid.setAt(5, 0xff);
          guid.setAt(6, 0xff);
          guid.setAt(7, 0xfe);
          guid.setAt(8, mac[0]);
          guid.setAt(9, mac[1]);
          guid.setAt(10, mac[2]);
          guid.setAt(11, mac[3]);
          guid.setAt(12, mac[4]);
          guid.setAt(13, mac[5]);
          guid.setAt(14, 0);
          guid.setAt(15, 0);
          rv = true;
          break;
        }
      }
    }
    freeifaddrs(iflist);
  }

  if (!rv) {
    spdlog::error("Failed to get hardware address.");
  }

  return rv;

#else
  // Clear the GUID
  guid.clear();

  struct ifaddrs *iflist = nullptr;
  if (getifaddrs(&iflist) != 0) {
    spdlog::error("Failed to get hardware address (getifaddrs: {}).", strerror(errno));
    return false;
  }

  // name -> MAC of the usable interfaces (std::map: in name order)
  std::map<std::string, std::array<uint8_t, 6>> macs;
  for (struct ifaddrs *cur = iflist; cur; cur = cur->ifa_next) {
    if (!cur->ifa_addr || (cur->ifa_addr->sa_family != AF_PACKET) || !cur->ifa_name ||
        (cur->ifa_flags & IFF_LOOPBACK)) {
      continue;
    }
    const struct sockaddr_ll *sll = (const struct sockaddr_ll *) cur->ifa_addr;
    if (sll->sll_halen != 6) {
      continue;
    }
    std::array<uint8_t, 6> mac;
    memcpy(mac.data(), sll->sll_addr, 6);
    if (std::all_of(mac.begin(), mac.end(), [](uint8_t b) { return b == 0; })) {
      continue;
    }
    macs[cur->ifa_name] = mac;
  }
  freeifaddrs(iflist);

  // eth0 first, then a universally administered address, then any
  const std::array<uint8_t, 6> *pmac = nullptr;
  std::string ifname;
  auto eth0 = macs.find("eth0");
  if (eth0 != macs.end()) {
    ifname = eth0->first;
    pmac   = &eth0->second;
  }
  for (int pass = 0; !pmac && (pass < 2); pass++) {
    for (auto const &it : macs) {
      bool local = (it.second[0] & 0x02) != 0; // Locally administered bit
      if ((0 == pass) && local) {
        continue;
      }
      ifname = it.first;
      pmac   = &it.second;
      break;
    }
  }
  if (!pmac) {
    spdlog::error("Failed to get hardware address (no network interface with one).");
    return false;
  }

  const std::array<uint8_t, 6> &mac = *pmac;
  spdlog::debug("Ethernet MAC address of {}: {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                ifname,
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]);

  guid.setAt(0, 0xff);
  guid.setAt(1, 0xff);
  guid.setAt(2, 0xff);
  guid.setAt(3, 0xff);
  guid.setAt(4, 0xff);
  guid.setAt(5, 0xff);
  guid.setAt(6, 0xff);
  guid.setAt(7, 0xfe);
  for (int k = 0; k < 6; k++) {
    guid.setAt(8 + k, mac[k]);
  }
  guid.setAt(14, 0);
  guid.setAt(15, 0);
  return true;

#endif
}

///////////////////////////////////////////////////////////////////////////////
//  getIPAddress
//

/*!
  A GUID from the IPv4 address of the host name: FF:FF:FF:FF:FF:FF:FF:FD,
  the four address bytes and four zero bytes. Also used for the address in
  the capabilities event.
  @return false if the host name has no IPv4 address
*/
bool
CControlObject::getIPAddress(cguid &guid)
{
  // Clear the GUID
  guid.clear();

  guid.setAt(0, 0xff);
  guid.setAt(1, 0xff);
  guid.setAt(2, 0xff);
  guid.setAt(3, 0xff);
  guid.setAt(4, 0xff);
  guid.setAt(5, 0xff);
  guid.setAt(6, 0xff);
  guid.setAt(7, 0xfd);

  char szName[128] = { 0 };
  gethostname(szName, sizeof(szName) - 1); // May not terminate a truncated name
#if defined(_WIN32)
  LPHOSTENT lpLocalHostEntry;
#else
  struct hostent *lpLocalHostEntry;
#endif
  lpLocalHostEntry = gethostbyname(szName);
  if (nullptr == lpLocalHostEntry || AF_INET != lpLocalHostEntry->h_addrtype || lpLocalHostEntry->h_length < 4 ||
      nullptr == lpLocalHostEntry->h_addr_list[0]) {
    return false;
  }

  // The first address, in network order (a.b.c.d), as vscp-tcpip-daemon.
  // It was read as an unsigned long: eight bytes from a four byte address,
  // and on little endian machines the bytes ended up reversed (d.c.b.a).
  uint8_t ip[4];
  memcpy(ip, lpLocalHostEntry->h_addr_list[0], 4);
  guid.setAt(8, ip[0]);
  guid.setAt(9, ip[1]);
  guid.setAt(10, ip[2]);
  guid.setAt(11, ip[3]);

  guid.setAt(12, 0);
  guid.setAt(13, 0);
  guid.setAt(14, 0);
  guid.setAt(15, 0);

  return true;
}

/////////////////////////////////////////////////////////////////////////////
// readEncryptionKey
//

/// Read the 32 byte system key (64 hex digits) from a file; false if the
/// file can not be read or the key is too short
bool
CControlObject::readEncryptionKey(const std::string &path)
{
  bool rv = true;
  spdlog::debug("Reading encryption key {}", path);
  try {
    std::ifstream in(path, std::ifstream::in);
    std::stringstream strStream;
    strStream << in.rdbuf();
    std::string hexstr = strStream.str();
    // The key itself is never logged
    rv = (32 == vscp_hexStr2ByteArray(__vscp_key, 32, hexstr.c_str()));
  }
  catch (...) {
    spdlog::error("Failed to read encryption key file {}", path.c_str());
    rv = false;
  }

  return rv;
}

///////////////////////////////////////////////////////////////////////////////
// readJSON
//
// Read the configuration JSON data
//

/*!
  Apply the configuration: general settings, logging, databases, the key,
  the MQTT client, drivers and the built-in broker. A value of the wrong
  type makes the configuration invalid.
  @return false for an invalid configuration
*/
bool
CControlObject::readJSON(const json &j)
{
  // ********************************************************************************
  //                                Main General
  // ********************************************************************************
  try {
    if (j.contains("runasuser")) {
      m_runAsUser = j["runasuser"].get<std::string>();
    }
    else {
      spdlog::error("ReadConfig: Failed to read 'runasuser'. Must be present.");
      return false;
    }

    spdlog::debug("ReadConfig: 'runasuser' set to {}", m_runAsUser.c_str());
  }
  catch (...) {
    spdlog::error("ReadConfig: Failed to read 'runasuser'. Must be present.");
    return false;
  }

  try {
    if (j.contains("guid")) {
      m_guid.getFromString(j["guid"].get<std::string>());
    }
    else {
      spdlog::error("ReadConfig: Failed to read 'guid'. Must be present.");
      return false;
    }

    spdlog::debug("ReadConfig: 'guid' set to {}", m_guid.getAsString());
  }
  catch (...) {
    spdlog::error("ReadConfig: Failed to read 'guid'. Must be present.");
    return false;
  }

  try {
    if (j.contains("servername")) {
      m_strServerName = j["servername"].get<std::string>();
    }
    else {
      spdlog::error("ReadConfig: Failed to read 'servername'. Must be present.");
      return false;
    }

    spdlog::debug("ReadConfig: 'servername' set to {}", m_strServerName);
  }
  catch (...) {
    spdlog::error("ReadConfig: Failed to read 'servername'. Must be present.");
    return false;
  }

  try {
    if (j.contains("classtypedb")) {
      m_pathClassTypeDefinitionDb = j["classtypedb"].get<std::string>();
    }
    else {
      spdlog::error("ReadConfig: Failed to read 'classtypedb'. Must be present.");
      return false;
    }

    spdlog::debug("ReadConfig: 'classtypedb' set to {}", m_pathClassTypeDefinitionDb);
  }
  catch (...) {
    spdlog::error("ReadConfig: Failed to read 'classtypedb'. Must be present.");
    return false;
  }

  try {
    if (j.contains("maindb")) {
      m_pathMainDb = j["maindb"].get<std::string>();
    }
    else {
      spdlog::error("ReadConfig: Failed to read 'maindb'. Must be present.");
      return false;
    }

    spdlog::debug("ReadConfig: 'maindb' set to {}", m_pathMainDb);
  }
  catch (...) {
    spdlog::error("ReadConfig: Failed to read 'maindb'. Must be present.");
    return false;
  }

  try {
    std::string pathvscpkey;
    if (j.contains("vscpkey")) {
      pathvscpkey = j["vscpkey"].get<std::string>();
    }
    else {
      spdlog::error("ReadConfig: 'Failed to read in encryption key {}", pathvscpkey);
    }

    spdlog::debug("ReadConfig: 'path to vscp key' set to {}", pathvscpkey);

    if (!readEncryptionKey(pathvscpkey)) {
      spdlog::error(
        "ReadConfig: 'Failed to read in encryption key {} (default key will be used). Not secure. MUST be fixed!",
        pathvscpkey);
    }
  }
  catch (...) {
    spdlog::error("ReadConfig: Failed to read 'vscpkey'. Must be present.");
    return false;
  }

  // Logging
  if (!(j.contains("logging") && j["logging"].is_object())) {
    spdlog::debug("ReadConfig: logging object. Defaults will be used for all values.");
  }
  else {

    // Logging: file-enable-log
    if (j["logging"].contains("file-enable-log")) {
      try {
        m_bEnableFileLog = j["logging"]["file-enable-log"].get<bool>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'file-enable-log' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'file-enable-log' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'file-enable-log' set to {}", m_bEnableFileLog ? "true" : "false");
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-enable-log' Defaults will be used.");
    }

    // Logging: file-log-level
    if (j["logging"].contains("file-log-level")) {
      std::string str;
      try {
        str = j["logging"]["file-log-level"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'file-log-level' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'file-log-level' due to unknown error.");
      }
      vscp_makeLower(str);
      if (std::string::npos != str.find("off")) {
        m_fileLogLevel = spdlog::level::off;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'off'.");
      }
      else if (std::string::npos != str.find("critical")) {
        m_fileLogLevel = spdlog::level::critical;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'critical'.");
      }
      else if (std::string::npos != str.find("err")) {
        m_fileLogLevel = spdlog::level::err;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'err'.");
      }
      else if (std::string::npos != str.find("warn")) {
        m_fileLogLevel = spdlog::level::warn;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'warn'.");
      }
      else if (std::string::npos != str.find("info")) {
        m_fileLogLevel = spdlog::level::info;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'info'.");
      }
      else if (std::string::npos != str.find("debug")) {
        m_fileLogLevel = spdlog::level::debug;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'debug'.");
      }
      else if (std::string::npos != str.find("trace")) {
        m_fileLogLevel = spdlog::level::trace;
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' set to 'trace'.");
      }
      else {
        spdlog::debug("ReadConfig: LOGGING 'file-log-level' has invalid value [{}]. Default value used.", str);
      }
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-log-level' Defaults will be used.");
    }

    // Logging: file-pattern
    if (j["logging"].contains("file-pattern")) {
      try {
        m_fileLogPattern = j["logging"]["file-pattern"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'file-pattern' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'file-pattern' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'file-pattern' set to {}.", m_fileLogPattern);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-pattern' Defaults will be used.");
    }

    // Logging: file-path
    if (j["logging"].contains("file-path")) {
      try {
        m_path_to_log_file = j["logging"]["file-path"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'file-path' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'file-path' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'file-path' set to '{}'.", m_path_to_log_file);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-path' Defaults will be used.");
    }

    // Logging: file-max-size
    if (j["logging"].contains("file-max-size")) {
      try {
        m_max_log_size = j["logging"]["file-max-size"].get<uint32_t>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'file-max-size' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'file-max-size' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'file-max-size' set to '{}'.", m_max_log_size);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-max-size' Defaults will be used.");
    }

    // Logging: file-max-files
    if (j["logging"].contains("file-max-files")) {
      try {
        m_max_log_files = j["logging"]["file-max-files"].get<uint16_t>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'file-max-files' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'file-max-files' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'file-max-files' set to '{}'.", m_max_log_files);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-max-files' Defaults will be used.");
    }

    // Console

    // Logging: console-enable-log
    if (j["logging"].contains("console-enable-log")) {
      try {
        m_bEnableConsoleLog = j["logging"]["console-enable-log"].get<bool>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'console-enable-log' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'console-enable-log' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'console-enable-log' set to {}", m_bEnableConsoleLog ? "true" : "false");
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'console-enable-log' Defaults will be used.");
    }

    // Logging: console-log-level
    if (j["logging"].contains("console-log-level")) {
      std::string str;
      try {
        str = j["logging"]["console-log-level"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'console-enable-level' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'console-enable-level' due to unknown error.");
      }
      vscp_makeLower(str);
      if (std::string::npos != str.find("off")) {
        m_consoleLogLevel = spdlog::level::off;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'off'.");
      }
      else if (std::string::npos != str.find("critical")) {
        m_consoleLogLevel = spdlog::level::critical;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'critical'.");
      }
      else if (std::string::npos != str.find("err")) {
        m_consoleLogLevel = spdlog::level::err;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'err'.");
      }
      else if (std::string::npos != str.find("warn")) {
        m_consoleLogLevel = spdlog::level::warn;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'warn'.");
      }
      else if (std::string::npos != str.find("info")) {
        m_consoleLogLevel = spdlog::level::info;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'info'.");
      }
      else if (std::string::npos != str.find("debug")) {
        m_consoleLogLevel = spdlog::level::debug;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'debug'.");
      }
      else if (std::string::npos != str.find("trace")) {
        m_consoleLogLevel = spdlog::level::trace;
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' set to 'trace'.");
      }
      else {
        spdlog::debug("ReadConfig: LOGGING 'console-log-level' has invalid value [{}]. Default value used.", str);
      }
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'file-log-level' Defaults will be used.");
    }

    // Logging: console-pattern
    if (j["logging"].contains("console-pattern")) {
      try {
        m_consoleLogPattern = j["logging"]["console-pattern"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'console-pattern' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'console-pattern' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'console-pattern' set to {}.", m_consoleLogPattern);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'console-pattern' Defaults will be used.");
    }

    // syslog

    // Logging: syslog-enable-log
    if (j["logging"].contains("syslog-enable-log")) {
      try {
        m_bEnableSysLog = j["logging"]["syslog-enable-log"].get<bool>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'syslog-enable-log' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'syslog-enable-log' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'syslog-enable-log' set to {}", m_bEnableSysLog ? "true" : "false");
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'syslog-enable-log' Defaults will be used.");
    }

    // Logging: syslog-log-level
    if (j["logging"].contains("syslog-log-level")) {
      std::string str;
      try {
        str = j["logging"]["syslog-log-level"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'syslog-log-level' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'syslog-log-level' due to unknown error.");
      }
      vscp_makeLower(str);
      if (std::string::npos != str.find("off")) {
        m_sysLogLevel = spdlog::level::off;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'off'.");
      }
      else if (std::string::npos != str.find("critical")) {
        m_sysLogLevel = spdlog::level::critical;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'critical'.");
      }
      else if (std::string::npos != str.find("err")) {
        m_sysLogLevel = spdlog::level::err;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'err'.");
      }
      else if (std::string::npos != str.find("warn")) {
        m_sysLogLevel = spdlog::level::warn;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'warn'.");
      }
      else if (std::string::npos != str.find("info")) {
        m_sysLogLevel = spdlog::level::info;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'info'.");
      }
      else if (std::string::npos != str.find("debug")) {
        m_sysLogLevel = spdlog::level::debug;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'debug'.");
      }
      else if (std::string::npos != str.find("trace")) {
        m_sysLogLevel = spdlog::level::trace;
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' set to 'trace'.");
      }
      else {
        spdlog::debug("ReadConfig: LOGGING 'syslog-log-level' has invalid value [{}]. Default value used.", str);
      }
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'syslog-log-level' Defaults will be used.");
    }

    // Logging: syslog-ident
    if (j["logging"].contains("syslog-ident")) {
      try {
        m_sysLogIdent = j["logging"]["syslog-ident"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'syslog-ident' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'syslog-ident' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'syslog-ident' set to {}.", m_sysLogIdent);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'syslog-ident' Defaults will be used.");
    }

    // UDP logging
    if (j["logging"].contains("udp-enable-log")) {
      try {
        m_bEnableUdpLog = j["logging"]["udp-enable-log"].get<bool>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'udp-enable-log' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'udp-enable-log' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'udp-enable-log' set to {}", m_bEnableUdpLog ? "true" : "false");
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-enable-log' Defaults will be used.");
    }

    // UDP logging level
    if (j["logging"].contains("udp-log-level")) {
      std::string str;
      try {
        str = j["logging"]["udp-log-level"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'udp-log-level' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'udp-log-level' due to unknown error.");
      }
      vscp_makeLower(str);
      if (std::string::npos != str.find("off")) {
        m_udpLogLevel = spdlog::level::off;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'off'.");
      }
      else if (std::string::npos != str.find("critical")) {
        m_udpLogLevel = spdlog::level::critical;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'critical'.");
      }
      else if (std::string::npos != str.find("err")) {
        m_udpLogLevel = spdlog::level::err;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'err'.");
      }
      else if (std::string::npos != str.find("warn")) {
        m_udpLogLevel = spdlog::level::warn;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'warn'.");
      }
      else if (std::string::npos != str.find("info")) {
        m_udpLogLevel = spdlog::level::info;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'info'.");
      }
      else if (std::string::npos != str.find("debug")) {
        m_udpLogLevel = spdlog::level::debug;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'debug'.");
      }
      else if (std::string::npos != str.find("trace")) {
        m_udpLogLevel = spdlog::level::trace;
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' set to 'trace'.");
      }
      else {
        spdlog::debug("ReadConfig: LOGGING 'udp-log-level' has invalid value [{}]. Default value used.", str);
      }
    } // UDP logging level

    // Logging: udp-pattern
    if (j["logging"].contains("udp-pattern")) {
      try {
        m_udpLogPattern = j["logging"]["udp-pattern"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'udp-pattern' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'udp-pattern' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'udp-pattern' set to {}.", m_udpLogPattern);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-pattern'. Defaults will be used.");
    }

    // Logging: udp-host
    if (j["logging"].contains("udp-host")) {
      try {
        m_udpLogHost = j["logging"]["udp-host"].get<std::string>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'udp-host' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("ReadConfig: Failed to read 'udp-host' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'udp-host' set to {}.", m_udpLogHost);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-host' Defaults will be used.");
    }

    // Logging: udp-port
    if (j["logging"].contains("udp-port")) {
      try {
        m_udpLogPort = j["logging"]["udp-port"].get<uint16_t>();
      }
      catch (const std::exception &ex) {
        spdlog::error("ReadConfig: Failed to read 'udp-port' Error='{}'", ex.what());
      }
      catch (...) {
        spdlog::error("Failed to read 'udp-port' due to unknown error.");
      }
      spdlog::debug("ReadConfig: LOGGING 'udp-port' set to {}.", m_udpLogPort);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read LOGGING 'udp-port' Defaults will be used.");
    }

  } // logging

  // ********************************************************************************
  //                                     Main MQTT
  // ********************************************************************************

  if (!(j.contains("mqtt") && j["mqtt"].is_object())) {
    spdlog::debug("ReadConfig: mqtt object. Defaults will be used.");
  }
  else {

    m_mqttConfig = j["mqtt"];

    // Do MQTT configuration
    if (!m_mqttClient.initFromJson(j["mqtt"].dump())) {
      spdlog::error("ReadConfig: Failed to initialize MQTT.");
      return false;
    }

    // * * * Extra MQTT info * * *

    // MQTT topic-drivers && j["mqtt"]["topic-deamon-base"].is_string()

    if (j["mqtt"].contains("topic-daemon-base")) {
      m_topicDaemonBase = j["mqtt"]["topic-daemon-base"].get<std::string>();
      spdlog::debug("ReadConfig: MQTT 'topic-daemon-base' set to {}", m_topicDaemonBase);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read MQTT 'topic-daemon-base'. Defaults will be used \"\".");
    }

    if (j["mqtt"].contains("topic-drivers")) {
      m_topicDrivers = j["mqtt"]["topic-drivers"].get<std::string>();
      spdlog::debug("ReadConfig: MQTT 'topic-drivers' set to {}", m_topicDrivers);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read MQTT 'topic-drivers'. Defaults will be used.");
    }

    // MQTT topic-discovery
    if (j["mqtt"].contains("topic-discovery")) {
      m_topicDiscovery = j["mqtt"]["topic-discovery"].get<std::string>();
      spdlog::debug("ReadConfig: MQTT 'topic-discovery' set to {}", m_topicDiscovery);
    }
    else {
      spdlog::debug("ReadConfig: Failed to read MQTT 'topic-discovery'. Defaults will be used.");
    }

    // Add base as prefix if defined
    if (m_topicDaemonBase.length()) {
      m_topicDrivers   = m_topicDaemonBase + m_topicDrivers;
      m_topicDiscovery = m_topicDaemonBase + m_topicDiscovery;
    }

  } //    end MQTT block

  // ------------------------------------------------------------------------------------------------------------------------
  //                                             Level I Drivers
  // ------------------------------------------------------------------------------------------------------------------------

  if (!(j.contains("drivers") && j["drivers"].is_object())) {
    spdlog::debug("ReadConfig: drivers object. No drivers will be used.");
  }
  else {
    // Level I drivers: an array. The test was inverted (not an object), so
    // a configuration without "level1" read a missing key of a const json,
    // which is undefined and aborts.
    if (j["drivers"].contains("level1") && j["drivers"]["level1"].is_array()) {

      spdlog::debug("ReadConfig: Level I driver config.");

      json sub = j["drivers"]["level1"];
      for (json::iterator it = sub.begin(); it != sub.end(); ++it) {

        if ((*it).value("enable", false) && (*it)["name"].is_string() && (*it)["config"].is_string() &&
            (*it)["path"].is_string()  && (*it)["guid"].is_string() &&
            (*it)["translation"].is_number()) {

          uint32_t flags = 0;
          if ((*it)["flags"].is_number()) {
            flags = (*it)["flags"].get<uint32_t>();
          }
          else if ((*it)["flags"].is_string()) {
            flags = vscp_readStringValue((*it)["flags"]);
          }
      

          spdlog::debug("ReadConfig: Adding Level I driver with name = {} and config = {} and path = {} and flags = {} and guid = {} and translation = {}",
                        (*it)["name"].get<std::string>(),
                        (*it)["config"].get<std::string>(),
                        (*it)["path"].get<std::string>(),
                        flags, // Configuration flags
                        (*it)["guid"].get<std::string>(),
                        (*it)["translation"].get<uint8_t>());

          // Add the level I device
          if (!m_deviceList.addItem(this,
                                    (*it)["name"].get<std::string>(),
                                    (*it)["config"].get<std::string>(),
                                    (*it)["path"].get<std::string>(),
                                    flags, // Configuration flags
                                    (*it)["guid"].get<std::string>(),
                                    VSCP_DRIVER_LEVEL1,
                                    (*it)["translation"].get<uint8_t>())) {
            spdlog::debug("ReadConfig: Level I driver not added name={}. "
                          "Path does not exist. - [{}]",
                          (*it)["name"].get<std::string>(),
                          (*it)["path"].get<std::string>());
          }
          else {

            spdlog::debug("ReadConfig: Level I driver added. name = {} - [{}]",
                            (*it)["name"].get<std::string>(),
                            (*it)["path"].get<std::string>());

            // ********************************************************************************
            //                               Level I driver MQTT
            // ********************************************************************************

            if (!((*it).contains("mqtt") && (*it)["mqtt"].is_object())) {
              spdlog::debug("ReadConfig: mqtt object. Defaults will be used.");
            }
            else {

              // Get driver data
              CDeviceItem *pDriver = m_deviceList.getDeviceItemFromName((*it)["name"]);
              if (nullptr == pDriver) {
                spdlog::debug("ReadConfig: Driver MQTT info can not be added. Driver not found.");
              }
              else {

                pDriver->m_mqttConfig = (*it)["mqtt"];

                spdlog::debug("ReadConfig: mqtt object for driver {}. No drivers will be used. Path = {}", (*it)["name"].get<std::string>(), (*it)["path"].get<std::string>());

                // Do MQTT configuration
                if (!pDriver->m_mqttClient.initFromJson(pDriver->m_mqttConfig.dump())) {
                  spdlog::error("ReadConfig: Level I Driver: Failed to initialize MQTT.");
                  return false;
                }
              }
            }
          }
        }
      }
    } // end - level I drivers

    // ------------------------------------------------------------------------------------------------------------------------
    //                                             Level II Drivers
    // ------------------------------------------------------------------------------------------------------------------------

    // Level II drivers: an array (see level I)
    if (j["drivers"].contains("level2") && j["drivers"]["level2"].is_array()) {
      spdlog::debug("ReadConfig: Level II driver config.");
      json sub = j["drivers"]["level2"];
      for (json::iterator it = sub.begin(); it != sub.end(); ++it) {
        // std::cout << (*it)["name"] << '\n';
        if ((*it).value("enable", false) && (*it)["name"].is_string() && (*it)["path-config"].is_string() &&
            (*it)["path-driver"].is_string() && (*it)["guid"].is_string()) {
          // Add the level II device
          spdlog::trace("ReadConfig: Adding Level II driver with name = {} and path = {}",
                        (*it)["name"].get<std::string>(),
                        (*it)["path-driver"].get<std::string>());
          if (!m_deviceList.addItem(this,
                                    (*it)["name"].get<std::string>(),
                                    (*it)["path-config"].get<std::string>(),
                                    (*it)["path-driver"].get<std::string>(),
                                    0,
                                    (*it)["guid"].get<std::string>(),
                                    VSCP_DRIVER_LEVEL2)) {
            spdlog::debug("ReadConfig: Level II driver not added name={}. "
                          "Path does not exist. - [{}]",
                          (*it)["name"].get<std::string>(),
                          (*it)["path-driver"].get<std::string>());
          }
          else {
            spdlog::debug("ReadConfig: Level II driver added. name = {}- [{}]",
                            (*it)["name"].get<std::string>(),
                            (*it)["path-driver"].get<std::string>());

            // ********************************************************************************
            //                               Level II driver MQTT
            // ********************************************************************************

            if (!((*it).contains("mqtt") && (*it)["mqtt"].is_object())) {
              spdlog::debug("ReadConfig: mqtt object. Defaults will be used.");
            }
            else {
              // Get driver data
              CDeviceItem *pDriver = m_deviceList.getDeviceItemFromName((*it)["name"]);
              if (nullptr == pDriver) {
                spdlog::debug("ReadConfig: Driver MQTT info can not be added. Driver not found.");
              }
              else {

                pDriver->m_mqttConfig = (*it)["mqtt"];

                // Do MQTT configuration
                if (!pDriver->m_mqttClient.initFromJson(pDriver->m_mqttConfig.dump())) {
                  spdlog::error("ReadConfig: Level II Driver: Failed to initialize MQTT.");
                  return false;
                }

              } // MQTT block driver II
            }
          }
        }
      }
    } // level II drivers

  } // drivers block

  // ********************************************************************************
  //                              Internal MQTT broker
  // ********************************************************************************

  if (j.contains("broker")) {
    std::string error;
    if (!m_broker.configure(j["broker"], j.contains("remoteuser") ? j["remoteuser"] : json(), error)) {
      spdlog::error("ReadConfig: {}", error);
      return false;
    }
    m_broker.setVersionString(std::string("mqttvscpd ") + MQTTVSCPD_DISPLAY_VERSION);
    spdlog::debug("ReadConfig: internal broker is {}", m_broker.isEnabled() ? "enabled" : "disabled");
  }

  return true;
}

///////////////////////////////////////////////////////////////////////////////
// readConfiguration
//
// Read the configuration JSON file
//

/// Read and apply the JSON configuration file
bool
CControlObject::readConfiguration(const std::string &strcfgfile)
{
  spdlog::debug("Reading full JSON configuration from {}", strcfgfile);

  json j;

  try {
    std::ifstream in(strcfgfile, std::ifstream::in);
    in >> j;
  }
  catch (...) {
    spdlog::error("controlobject:  Failed to parse JSON configuration.");
    return false;
  }

  return readJSON(j);

} // JSON config

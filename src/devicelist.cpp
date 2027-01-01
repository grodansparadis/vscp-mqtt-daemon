// DeviceList.cpp:
//
// This file is part of the VSCP (https://www.vscp.org)
//
// The MIT License (MIT)
//
// Copyright (C) 2000-2027 Ake Hedman,  contributors,, the VSCP project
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

// The drivers: CDeviceItem is one configured level I (CANAL) or level II
// driver with its own thread and MQTT client; CDeviceList holds them all.
//
#define _POSIX

#ifdef WIN32
#include <pch.h>
#else
#include <unistd.h>
#endif

#include "devicelist.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <canal.h>
#include <controlobject.h>
#include <devicethread.h>
#include <guid.h>
#include <vscp.h>
#include <vscp-client-mqtt.h>

#include <vscphelper.h>

#include <nlohmann/json.hpp> // Needs C++11  -std=c++11
#include <mustache.hpp>

// https://github.com/nlohmann/json
using json = nlohmann::json;

using namespace kainjow::mustache;

#ifndef FALSE
#define FALSE 0
#endif

///////////////////////////////////////////////////
//                 GLOBALS
///////////////////////////////////////////////////

//////////////////////////////////////////////////////////////////////
// Construction/Destruction CDeviceList
//////////////////////////////////////////////////////////////////////

///////////////////////////////////////////////////////////////////////////////
// CDeviceItem -- Constructor
//

/// A disabled driver with no library; addItem() fills it in
CDeviceItem::CDeviceItem()
{
  m_bQuit   = false;
  m_bEnable = false; // Default is that driver should not be started
  m_bActive = true;  // Not paused

  m_bThreadStarted = false;
  m_openHandle     = 0;

  pthread_mutex_init(&m_mutexdeviceThread, NULL);
  pthread_mutex_init(&m_deviceMutex, NULL);
  pthread_mutex_init(&m_mutexinputQueue, NULL);
  sem_init(&m_seminputQueue, 0, 0);

  m_translation = NO_TRANSLATION; // Default is no translation

  bJsonMeasurementAdd = false;

  m_strName.clear();      // No Device Name
  m_strParameter.clear(); // No Parameters
  m_strPath.clear();      // No path
  m_DeviceFlags = 0;      // Default: No flags.
  m_driverLevel = 0;      // Standard Canal messages is the default

  // m_mqtt_format = jsonfmt; // JSON is default format

  // m_mqtt_reconnect_delay               = 2;
  // m_mqtt_reconnect_delay_max           = 30;
  // m_mqtt_reconnect_exponential_backoff = false;

  // VSCP Level I
  m_proc_CanalOpen            = NULL;
  m_proc_CanalClose           = NULL;
  m_proc_CanalGetLevel        = NULL;
  m_proc_CanalSend            = NULL;
  m_proc_CanalDataAvailable   = NULL;
  m_proc_CanalReceive         = NULL;
  m_proc_CanalGetStatus       = NULL;
  m_proc_CanalGetStatistics   = NULL;
  m_proc_CanalSetFilter       = NULL;
  m_proc_CanalSetMask         = NULL;
  m_proc_CanalSetBaudrate     = NULL;
  m_proc_CanalGetVersion      = NULL;
  m_proc_CanalGetDllVersion   = NULL;
  m_proc_CanalGetVendorString = NULL;

  // Generation 2
  m_proc_CanalBlockingSend    = NULL;
  m_proc_CanalBlockingReceive = NULL;
  m_proc_CanalGetdriverInfo   = NULL;

  // VSCP Level II
  m_proc_VSCPOpen       = NULL;
  m_proc_VSCPClose      = NULL;
  m_proc_VSCPWrite      = NULL;
  m_proc_VSCPRead       = NULL;
  m_proc_VSCPGetVersion = NULL;
  m_proc_VSCPGetVersion = NULL;
}

///////////////////////////////////////////////////////////////////////////////
// ~CDeviceItem -- Destructor

/// Frees the mutexes and the semaphore (the thread must be stopped)
CDeviceItem::~CDeviceItem(void)
{
  sem_destroy(&m_seminputQueue);
  pthread_mutex_destroy(&m_mutexinputQueue);
  pthread_mutex_destroy(&m_deviceMutex);
  pthread_mutex_destroy(&m_mutexdeviceThread);
}

///////////////////////////////////////////////////////////////////////////////
// getAsString
//
// bEnable,bActive,name,path,param,level,flags,guid,translation
//

/// The driver as one comma separated line
std::string
CDeviceItem::getAsString(void)
{
  std::string str;

  str = m_bEnable ? "true," : "false,";
  str += m_bActive ? "true," : "false,";
  str += m_strName + ",";
  str += m_strPath + ",";
  str += m_strParameter + ",";
  str += vscp_str_format("%d,%u,", (int) m_driverLevel, (unsigned) m_DeviceFlags);
  str += m_guid.getAsString() + ",";
  str += vscp_str_format("%04X", m_translation);

  return str;
}

///////////////////////////////////////////////////////////////////////////////
// getAsJSON
//

/// The driver as a JSON object (published on the drivers topic)
std::string
CDeviceItem::getAsJSON(void)
{
  // Built with the JSON library: a name, path or parameter with a quote or
  // a backslash (a Windows path) made the hand written text invalid JSON
  json j;
  j["enable"]      = (bool) m_bEnable;
  j["active"]      = (bool) m_bActive;
  j["name"]        = m_strName;
  j["path"]        = m_strPath;
  j["param"]       = m_strParameter;
  j["level"]       = (int) m_driverLevel;
  j["flags"]       = m_DeviceFlags;
  j["guid"]        = m_guid.getAsString();
  j["translation"] = m_translation;
  return j.dump();
}

///////////////////////////////////////////////////////////////////////////////
// startDriver
//
/// Start the driver's thread, which loads the library and moves the
/// events. A disabled driver is not started.
bool
CDeviceItem::startDriver(CControlObject *pCtrlObject)
{
  // Just start if enabled
  if (!m_bEnable) {
    spdlog::info("[Driver {}] Start - VSCP driver is disabled.", m_strName);
    return true;
  }

  // *****************************************
  //  Create the worker thread for the device
  // *****************************************

  spdlog::trace("[Driver {}] - Creating the worker thread for the device.", m_strName);
  if (pthread_create(&m_deviceThreadHandle, NULL, deviceThread, this)) {
    spdlog::error("[Driver {}] - Unable to start the device thread.", m_strName);
    return false;
  }

  m_bThreadStarted = true;

  spdlog::trace("[Driver {}] - Started VSCP device driver.", m_strName);
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// stopDriver
//

/// Ask the driver's thread to stop and wait for it
bool
CDeviceItem::stopDriver()
{
  if (m_bEnable) {
    m_bQuit = true;
    spdlog::trace("Driver {}: Driver asked to stop operation.", m_strName);

    pthread_mutex_lock(&m_mutexdeviceThread);
    if (m_bThreadStarted) {
      pthread_join(m_deviceThreadHandle, NULL);
      m_bThreadStarted = false;
    }
    pthread_mutex_unlock(&m_mutexdeviceThread);

    spdlog::trace("CDeviceItem: Driver stopping. {}\n", m_strName);
  }
  else {
    if (!m_bEnable) {
      spdlog::trace("[Driver {}] Stop - VSCP driver is disabled.", m_strName);
      return true;
    }
  }

  return true;
}

///////////////////////////////////////////////////////////////////////////////
// pauseDriver
//

/// Pause the driver (it stays loaded)
bool
CDeviceItem::pauseDriver(void)
{
  m_bActive = false;
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// resumeDriver
//

/// Resume a paused driver
bool
CDeviceItem::resumeDriver(void)
{
  m_bActive = true;
  return true;
}

/////////////////////////////////////////////////////////////////////////////
// sendEvent
//

/// An event from the driver: give it to node discovery and publish it with
/// the driver's MQTT client. A failed publish is not reported here (the
/// client logs it).
bool
CDeviceItem::sendEvent(vscpEvent *pev)
{
  int rv        = 0;
  uint8_t *pbuf = NULL; // Used for binary payload
  std::string strPayload;
  std::string strTopic;

  // Check pointer
  if (NULL == pev) {
    spdlog::error("ControlObject: sendEvent: Event is NULL pointer");
    return false;
  }

  // Send the event to the discovery routine
  spdlog::trace("ControlObject: Sending event to discovery routine.");
  m_pCtrlObj->discovery(pev);

  // Send the event
  spdlog::trace("ControlObject: Sending event to MQTT client.");
  m_mqttClient.send(*pev);

  return (0 == rv);
}

//////////////////////////////////////////////////////////////////////
// Construction/Destruction CDeviceList
//////////////////////////////////////////////////////////////////////

///////////////////////////////////////////////////////////////////////////////
// CDeviceList - Constructor
//

/// An empty list
CDeviceList::CDeviceList(void)
{
  ;
}

///////////////////////////////////////////////////////////////////////////////
// ~CDeviceList Destructor

/// Deletes the drivers (their threads must be stopped)
CDeviceList::~CDeviceList(void)
{
  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_devItemList.begin(); iter != m_devItemList.end(); ++iter) {
    CDeviceItem *pItem = *iter;
    if (pItem)
      delete pItem;
  }

  m_devItemList.clear();
}

///////////////////////////////////////////////////////////////////////////////
// addItem
//
// An one device to the list
//

/*!
  Add a driver. It is enabled and gets its GUID, translation and flags.
  @param pCtrlObj The control object
  @param strName The driver's name (unique)
  @param strParameter The configuration string (level I) or file (level II)
  @param strPath The driver library
  @param flags Driver flags
  @param guid The interface GUID
  @param level VSCP_DRIVER_LEVEL1 or VSCP_DRIVER_LEVEL2
  @param translation Event translation flags
  @return false if there is no file at strPath (the driver is not added)
*/
bool
CDeviceList::addItem(CControlObject *pCtrlObj,
                     const std::string &strName,
                     const std::string &strParameter,
                     const std::string &strPath,
                     uint32_t flags,
                     const cguid &guid,
                     uint8_t level,
                     uint32_t translation)
{
  bool rv = true;
  spdlog::trace("CDeviceList: Creating new device item for '{}'", strName);

  CDeviceItem *pDeviceItem = new CDeviceItem();
  if (NULL == pDeviceItem) {
    return false;
  }

  spdlog::trace("CDeviceList: Adding device item '{}'", strName);
  if (vscp_fileExists(strPath)) {

    spdlog::trace("CDeviceList: Device item '{}' exists at path '{}'", strName, strPath);
    m_devItemList.push_back(pDeviceItem);

    pDeviceItem->m_bEnable  = true;
    pDeviceItem->m_pCtrlObj = pCtrlObj;

    pDeviceItem->m_driverLevel  = level;
    pDeviceItem->m_strName      = strName;
    pDeviceItem->m_strParameter = strParameter;
    pDeviceItem->m_strPath      = strPath;
    pDeviceItem->m_guid         = guid;
    pDeviceItem->m_mqttClient.setIfGuid(guid);
    pDeviceItem->m_mqttClient.setSrvGuid(pCtrlObj->m_guid);
    pDeviceItem->m_translation  = translation;

    // Set buffer sizes and flags
    pDeviceItem->m_DeviceFlags = flags;
  }
  else {
    spdlog::error("Driver '{}' is not available at this path {}. Dropped!", strName, strPath);

    // Driver does not exist at this path
    delete pDeviceItem;
    rv = false;
  }

  return rv;
}

///////////////////////////////////////////////////////////////////////////////
// removeItem
//

/// Not implemented (drivers are not removed while the daemon runs)
bool
CDeviceList::removeItem(uint16_t id)
{
  return true;
}

///////////////////////////////////////////////////////////////////////////////
// getDeviceItemFromGUID
//

/// The driver with this GUID, or null
CDeviceItem *
CDeviceList::getDeviceItemFromGUID(cguid &guid)
{
  CDeviceItem *returnItem = NULL;

  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_devItemList.begin(); iter != m_devItemList.end(); ++iter) {
    CDeviceItem *pItem = *iter;
    if (pItem->m_guid == guid) {
      returnItem = pItem;
      break;
    }
  }

  return returnItem;
}

///////////////////////////////////////////////////////////////////////////////
// getDeviceItemFromName
//

/// The driver with this name, or null
CDeviceItem *
CDeviceList::getDeviceItemFromName(const std::string &name)
{
  CDeviceItem *returnItem = NULL;

  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_devItemList.begin(); iter != m_devItemList.end(); ++iter) {
    CDeviceItem *pItem = *iter;
    if (pItem->m_strName == name) {
      returnItem = pItem;
      break;
    }
  }

  return returnItem;
}

///////////////////////////////////////////////////////////////////////////////
// getAllAsString
//

/// All drivers, one line each (see CDeviceItem::getAsString)
std::string
CDeviceList::getAllAsString(void)
{
  std::string str;

  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_devItemList.begin(); iter != m_devItemList.end(); ++iter) {
    CDeviceItem *pItem = *iter;
    if (NULL != pItem) {
      str += pItem->getAsString() + "\r\n";
    }
  }

  return str;
}

///////////////////////////////////////////////////////////////////////////////
// getAllAsJSON
//

/// All drivers as {"drivers": [...]}
std::string
CDeviceList::getAllAsJSON(void)
{
  json j;
  j["drivers"] = json::array();

  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_devItemList.begin(); iter != m_devItemList.end(); ++iter) {
    CDeviceItem *pItem = *iter;
    if (NULL != pItem) {
      j["drivers"].push_back(json::parse(pItem->getAsJSON()));
    }
  }

  return j.dump();
}

///////////////////////////////////////////////////////////////////////////////
// getCountDrivers
//

/// The number of enabled drivers of a level (0: all levels); with
/// bOnlyActive only those that are not paused
uint16_t
CDeviceList::getCountDrivers(uint8_t type, bool bOnlyActive)
{
  // type 0 counts all levels, otherwise only drivers of that level. Before,
  // a level I or level II count included every driver, and bOnlyActive was
  // not used.
  uint16_t count = 0;

  std::deque<CDeviceItem *>::iterator iter;
  for (iter = m_devItemList.begin(); iter != m_devItemList.end(); ++iter) {
    CDeviceItem *pItem = *iter;
    if (NULL == pItem || !pItem->m_bEnable) {
      continue;
    }
    if (bOnlyActive && !pItem->m_bActive) {
      continue;
    }
    if (0 == type || type == pItem->m_driverLevel) {
      count++;
    }
  }

  return count;
}
// mqttretry.h
//
// Connect an MQTT client, retrying while the broker can not be reached.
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

#ifndef MQTTVSCPD_MQTTRETRY_H
#define MQTTVSCPD_MQTTRETRY_H

#include <vscp-client-mqtt.h>
#include <vscp.h>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>

/*!
  Connect client. While the broker can not be reached, try again after 2 s,
  4 s, ... up to 60 s between the attempts, until it works or quit is set.
  tick, when set, is called about once a second while waiting (systemd
  watchdog). Returns false only when quit was set first.
*/
inline bool
mqttConnectWithRetry(vscpClientMqtt &client,
                     const std::atomic<bool> &quit,
                     const std::string &who,
                     const std::function<void()> &tick = nullptr)
{
  int delay = 2;
  while (!quit) {
    if (VSCP_ERROR_SUCCESS == client.connect()) {
      if (delay > 2) {
        spdlog::info("{}: connected to the MQTT broker", who);
      }
      return true;
    }
    spdlog::warn("{}: can not connect to the MQTT broker (check host, port and credentials), "
                 "trying again in {} s",
                 who,
                 delay);
    for (int i = 0; i < delay * 10 && !quit; i++) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      if (tick && (i % 10) == 0) {
        tick();
      }
    }
    delay = (std::min)(delay * 2, 60); // (std::min): min is a macro on Windows
  }
  return false;
}

#endif

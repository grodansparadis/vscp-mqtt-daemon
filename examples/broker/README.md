# Examples for the internal MQTT broker

Plugins and configurations for the internal MQTT broker of vscp-mqtt-daemon. The documentation is [docs/internal_mqtt_broker_examples.md](../../docs/internal_mqtt_broker_examples.md); the reference is [docs/internal_mqtt_broker.md](../../docs/internal_mqtt_broker.md).

| Plugin | Hooks |
| ------ | ----- |
| [plugins/example_auth.c](plugins/example_auth.c) | `on_connecting` (refuse, set the user name), `basic_auth`, `acl_check` |
| [plugins/example_presence.c](plugins/example_presence.c) | `on_connected`, `on_disconnected`, `api->publish`, a template |
| [plugins/example_subscribe.c](plugins/example_subscribe.c) | `on_subscribe`, `on_unsubscribe`, VSCP rights |
| [plugins/example_message_in.c](plugins/example_message_in.c) | `on_message_in`: topic, payload, QoS and retain changes, drops, sections, variables |
| [plugins/example_message_out.c](plugins/example_message_out.c) | `on_message_out`: changes for one receiver, skipping receivers |
| [plugins/example_tick_reload.c](plugins/example_tick_reload.c) | `on_tick`, `on_reload`, `kick_client`, `kick_user`, `set_variable`, `get_variable` |
| [plugins/example_vscp.c](plugins/example_vscp.c) | VSCP events in templates |
| [plugins/example_mosquitto.c](plugins/example_mosquitto.c) | Mosquitto's plugin interface (version 5): basic auth, ACL, message, control, tick, disconnect, reload |

| Configuration | |
| ------------- | - |
| [config/rewrite.json](config/rewrite.json) | Variables and rewrite rules |
| [config/plugins.json](config/plugins.json) | The example plugins |
| [config/mosquitto-plugins.json](config/mosquitto-plugins.json) | Mosquitto plugins |
| [config/control-api.json](config/control-api.json) | `$CONTROL/broker/v1` |
| [config/bridge-primary.json](config/bridge-primary.json) | A bridge that goes back to its first address |

The configurations are the `broker` part of the daemon's configuration file.

## Building

They are built with the tests, which load each plugin and check what it does (`tests/test_examples.cpp`):

```bash
cmake -S . -B build -DMQTTVSCPD_BUILD_TESTS=ON
cmake --build build -j4
ctest --test-dir build -R Example --output-on-failure
```

The plugins are then in `build/examples-broker`. One plugin by itself:

```bash
gcc -shared -fPIC -o example_auth.so plugins/example_auth.c -I../../src/broker
```

`example_mosquitto.c` needs Mosquitto's plugin headers (`mosquitto-dev` on Debian and Ubuntu, `mosquitto` on Homebrew) and is not built on Windows.

The examples are under the MIT license, as the rest of the daemon: copy and change them.

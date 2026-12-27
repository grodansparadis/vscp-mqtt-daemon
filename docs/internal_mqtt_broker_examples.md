# Internal MQTT broker: examples

Examples for each part of the [internal MQTT broker](internal_mqtt_broker.md) that changes or checks messages: templates, rewrite rules, plugins for each hook, Mosquitto plugins, the control API and the bridge's return to its first address.

The code and configuration files are in the source, in `examples/broker`:

| File | Shows |
| ---- | ----- |
| `config/rewrite.json` | Variables and rewrite rules |
| `config/plugins.json` | All the example plugins, with their hooks and options |
| `config/mosquitto-plugins.json` | Mosquitto's dynamic security plugin and a Mosquitto plugin of your own, with the control API |
| `config/control-api.json` | `$CONTROL/broker/v1` |
| `config/bridge-primary.json` | A bridge that goes back to its first address |
| `plugins/example_auth.c` | Connecting, validating, topic access |
| `plugins/example_presence.c` | Connected and disconnected |
| `plugins/example_subscribe.c` | Subscribe and unsubscribe |
| `plugins/example_message_in.c` | Changing and dropping messages before they are routed |
| `plugins/example_message_out.c` | Changing messages for one receiver |
| `plugins/example_tick_reload.c` | Tick, reload, kicking clients, variables |
| `plugins/example_vscp.c` | VSCP events in templates |
| `plugins/example_mosquitto.c` | A plugin with Mosquitto's interface |

All of them are built and tested with the broker's tests (`-DMQTTVSCPD_BUILD_TESTS=ON`, the tests are in `tests/test_examples.cpp`), so what this page shows is what they do.

## Building the example plugins

With the tests:

```bash
cmake -S . -B build -DMQTTVSCPD_BUILD_TESTS=ON
cmake --build build -j4
ls build/examples-broker/*.so
```

Or one by one. A plugin needs only the header `vscp_broker_plugin.h`:

```bash
# Linux
gcc -shared -fPIC -o example_auth.so examples/broker/plugins/example_auth.c -Isrc/broker
# macOS
cc -bundle -o example_auth.so examples/broker/plugins/example_auth.c -Isrc/broker
# Windows (Visual Studio command prompt)
cl /LD /Isrc\broker examples\broker\plugins\example_auth.c /Fe:example_auth.dll
```

The Mosquitto example needs Mosquitto's plugin headers (the Debian and Ubuntu package `mosquitto-dev`, or Homebrew's `mosquitto`):

```bash
gcc -shared -fPIC -o example_mosquitto.so examples/broker/plugins/example_mosquitto.c          # Linux
cc -bundle -undefined dynamic_lookup -o example_mosquitto.so examples/broker/plugins/example_mosquitto.c   # macOS
```

Copy the library somewhere the daemon's user can read (for example `/usr/lib/vscp/broker/`) and add it to `plugins` in the `broker` section of the configuration.

## Templates

A template is text with `{{tags}}`. The broker compiles it once (when the configuration is read, or when a plugin calls `template_compile`) and renders it for each message.

These are rendered for client `dev-7`, user `alice`, address `10.0.0.1`, listener `main`, and a QoS 1 message on `home/kitchen/temp` with the payload

```json
{"value":21.5,"unit":"C","tags":["a","b"],"text":"say \"hi\""}
```

and the variable `site` set to `home`:

| Template | Result |
| -------- | ------ |
| `{{topic}}` | `home/kitchen/temp` |
| `{{topic.0}}` | `home` |
| `{{topic.2}}` | `temp` |
| `[{{topic.5}}]` | `[]` (no such level: empty) |
| `{{clientid}}@{{address}} on {{listener}}` | `dev-7@10.0.0.1 on main` |
| `{{username\|upper}}` | `ALICE` |
| `qos {{qos}} retain {{retain}}` | `qos 1 retain 0` |
| `{{json.value}}` | `21.5` |
| `{{json.unit\|lower}}` | `c` |
| `{{json.tags.1}}` | `b` |
| `{{json.tags}}` | `["a","b"]` (objects and arrays as JSON) |
| `{{json.text}}` | `say "hi"` |
| `{"t":"{{json.text\|json}}"}` | `{"t":"say \"hi\""}` |
| `[{{json.missing}}]` | `[]` |
| `{{ json.value }}` | `21.5` (spaces are allowed) |
| `{{#json.value}}value {{json.value}}{{/json.value}}` | `value 21.5` |
| `{{^json.missing}}no such field{{/json.missing}}` | `no such field` |
| `{{site}}/{{var.site}}` | `home/home` |
| `{{json.unit\|base64}}` | `Qw==` |
| `a{{! a comment }}b` | `ab` |

The same for a VSCP measurement event on `vscp/node`, a temperature of 22.5 °C from node 2 (CLASS1.MEASUREMENT, type 6):

```json
{"vscpHead":0,"vscpClass":10,"vscpType":6,"vscpObId":0,"vscpTimeStamp":0,
 "vscpGuid":"FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02","vscpData":[168,65,180,0,0]}
```

| Template | Result |
| -------- | ------ |
| `{{vscp.class}}:{{vscp.type}}` | `10:6` |
| `{{vscp.guid}}` | `FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02` |
| `{{vscp.nickname}}` | `2` |
| `{{vscp.value}} {{vscp.unit}} {{vscp.sensorindex}}` | `22.5 1 0` |
| `{{vscp.sizedata}}` | `5` |
| `{{vscp.data}}` | `168,65,180,0,0` |
| `[{{vscp.class}}]` for a payload that is no VSCP event | `[]` |

VSCP events in JSON, XML and string form are understood. `{{vscp.head}}` is the head as the VSCP library reads it: events with a Unix time stamp in nanoseconds (frame version 1) have bit 8 set (256). For such events `{{vscp.timestamp_ns}}` is that time stamp and `{{vscp.datetime}}` the time as `2026-01-02T03:04:05Z`; `{{vscp.timestamp}}` (the relative time stamp in microseconds of the original frame format) is then empty. An event without a time gets the time it was read.

The time of the broker, in UTC: `{{isotime}}` `2026-12-27T14:06:12Z`, `{{date}}` `2026-12-27`, `{{time}}` `14:06:12`, `{{timestamp}}` `1798380372` (seconds) and `{{timestamp_ms}}` `1798380372338`.

Remember:

* Values are put in as they are; nothing is escaped unless you ask for it with `|json`. Put `{{x|json}}` inside quotes for text in JSON (`"name":"{{username|json}}"`), and use `{{payload}}` without quotes for a payload that is already a number or JSON.
* A missing value is empty, so a topic template can come out empty or with an empty level. A rewrite rule drops a message whose new topic is empty or not valid; a plugin should check what it renders.
* Sections (`{{#x}}..{{/x}}`) show their text when the value is there and is not empty, `0` or `false`. Use them to make a template that renders only for some messages, as `example_vscp.c` does.
* Variables come from `variables` in the configuration and from plugins (`set_variable`). They are shared by everything in the broker, and `variables` is read again on reload (SIGHUP).
* `{{env.NAME}}` is an environment variable of the daemon.

## Rewrite rules

`examples/broker/config/rewrite.json`, rule by rule. The variables are `"site": "home"` and `"building": "b1"`.

**1. Move old topics into a new tree**

```json
{ "topic": "old/+/temperature",
  "new-topic": "{{site}}/{{building}}/{{topic.1}}/temperature" }
```

`old/kitchen/temperature` becomes `home/b1/kitchen/temperature`.

**2. Wrap raw values in JSON**

```json
{ "topic": "sensor/+/raw",
  "new-topic": "sensor/{{topic.1}}/value",
  "payload": "{\"value\":{{payload}},\"from\":\"{{clientid|json}}\",\"time\":\"{{isotime}}\"}" }
```

`21.5` published by `pub` on `sensor/s1/raw` becomes `{"value":21.5,"from":"pub","time":"2026-12-27T14:06:12Z"}` on `sensor/s1/value`.

**3. Pick one value out of a JSON payload**

```json
{ "topic": "json/+/full",
  "new-topic": "json/{{topic.1}}/temperature",
  "payload": "{{json.sensors.0.value}}" }
```

`{"sensors":[{"value":22.1},{"value":40}]}` on `json/k/full` becomes `22.1` on `json/k/temperature`.

**4. Sort VSCP events by GUID, class and type**

```json
{ "topic": "vscp/#",
  "new-topic": "{{site}}/vscp/{{vscp.guid}}/{{vscp.class}}/{{vscp.type}}" }
```

The temperature event above on `vscp/node1` goes to `home/vscp/FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02/10/6`. A payload that is no VSCP event gives the topic `home/vscp///`, which is valid; add a `{{#vscp.class}}` section, or a `topic` filter that only VSCP publishers use, when that matters.

**5. Keep some topics away from the rules after this one**

```json
{ "topic": "protected/#", "last": true }
```

A rule with only `last` changes nothing; it stops the rules after it for the messages it matches. Here rule 7 does not touch `protected/status`.

**6. Drop debug messages from test clients**

```json
{ "topic": "debug/#", "clientid": "^test-", "drop": true }
```

`test-1` publishing on `debug/x` gets "not authorized" (QoS 1 and 2); other clients' debug messages go through.

**7. Status messages are never retained and at most QoS 1**

```json
{ "topic": "+/status", "retain": false, "qos": 1 }
```

A retained QoS 2 message on `room/status` is delivered at QoS 1 and is not kept for later subscribers.

**8. The pager gets alarms as short text, at QoS 0**

```json
{ "direction": "out", "topic": "alarm/#", "username": "^pager$",
  "payload": "ALARM {{topic.1|upper}}: {{payload}}", "qos": 0 }
```

`smoke in the kitchen` on `alarm/fire` reaches the user `pager` as `ALARM FIRE: smoke in the kitchen` at QoS 0. Every other subscriber gets the message as it was published.

Rules may have a `comment`; keys the broker does not know are ignored. The rules are read again on reload (SIGHUP).

## Plugins

A plugin exports the hooks it needs, and the configuration may turn some of them off with `hooks`. `examples/broker/config/plugins.json` loads all the example plugins:

```json
"variables": { "site": "home" },
"plugins": [
  { "path": "/usr/lib/vscp/broker/example_auth.so",
    "options": { "users": "alice:secret1,bob:secret2", "sensor-network": "192.168.1." } },
  { "path": "/usr/lib/vscp/broker/example_presence.so",
    "hooks": [ "connected", "disconnected" ], "options": { "topic": "home/presence" } },
  { "path": "/usr/lib/vscp/broker/example_subscribe.so",
    "hooks": [ "subscribe", "unsubscribe" ], "options": { "max-subscriptions": "20" } },
  { "path": "/usr/lib/vscp/broker/example_message_in.so", "hooks": [ "message_in", "tick" ] },
  { "path": "/usr/lib/vscp/broker/example_message_out.so", "hooks": [ "message_out" ] },
  { "path": "/usr/lib/vscp/broker/example_tick_reload.so",
    "hooks": [ "connected", "disconnected", "tick", "reload" ],
    "options": { "interval": "30", "banned": "mallory" } },
  { "path": "/usr/lib/vscp/broker/example_vscp.so", "hooks": [ "message_in" ] }
]
```

The order matters: for the checks, the first plugin that does not answer `DEFER` decides; each message passes through the message hooks of all plugins in turn.

Each plugin starts the same way:

```c
#include "vscp_broker_plugin.h"

VSCP_BROKER_PLUGIN_EXPORT int vscp_broker_plugin_version(void) { return VSCP_BROKER_PLUGIN_VERSION; }

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_init(void **userdata, const struct vscp_broker_plugin_opt *opts, int count,
                        const struct vscp_broker_api *api)
{
  /* Read opts, keep api, compile templates, set *userdata. Not 0: the broker does not start. */
}

VSCP_BROKER_PLUGIN_EXPORT void vscp_broker_plugin_cleanup(void *userdata) { /* free what init made */ }
```

`cleanup` is not called when `init` fails: free what `init` made before it returns an error.

### Connecting and validating (example_auth.c)

`on_connecting` sees each CONNECT before the user name and password are checked. It can refuse the client, or give it a user name to be validated as:

```c
VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_connecting(void *userdata, struct vscp_broker_client *client)
{
  struct state *st = userdata;
  if (st->prefix[0] && !startsWith(client->clientid, st->prefix)) {
    return VSCP_BROKER_PLUGIN_DENY;                  /* CONNACK "not authorized" */
  }
  if (client->username[0] == 0 && startsWith(client->address, st->sensorNetwork)) {
    st->api->client_set_username(client, "sensors"); /* basic_auth gets "sensors" */
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}
```

`basic_auth` validates the user name and password; `DEFER` leaves users that are not the plugin's to the broker's own users (`remoteuser`, password files, dynamic security). `acl_check` decides topic access for reading, writing, subscribing and unsubscribing:

| Client | Result |
| ------ | ------ |
| `alice` / `secret1` | connected |
| `alice` / `nope` | refused, "bad user name or password" |
| no user name from 127.0.0.1, with `sensor-network` `127.0.0.` | connected as `sensors` |
| no user name from 10.0.0.5 | refused |
| `sensors` publishing `sensors/t1` / `other/t1` | allowed / "not authorized" |
| `alice` publishing `users/alice/x` / `users/bob/x` | allowed / "not authorized" |
| `alice` subscribing `private/alice/#` / `private/bob/#` | granted / "not authorized" |
| `prefix` `dev-`: client id `x` / `dev-1` | refused / connected |

Users the plugin lets in get the VSCP rights of `vscp-rights` (default `user`).

### Connected and disconnected (example_presence.c)

```c
VSCP_BROKER_PLUGIN_EXPORT void
vscp_broker_plugin_on_connected(void *userdata, const struct vscp_broker_client *client)
{
  struct state *st = userdata;
  char topic[512];
  int len;
  if (client->bridge) {
    return;
  }
  snprintf(topic, sizeof(topic), "%s/%s", st->prefix, client->clientid);
  const char *payload = st->api->template_render(st->online, client, NULL, &len);
  st->api->publish(topic, payload, len, 1, 1);
}
```

The template is `{"state":"online","user":"{{username|json}}","address":"{{address}}","time":"{{isotime}}"}`. A client `dev` of user `carol` gives the retained message `{"state":"online","user":"carol","address":"127.0.0.1","time":"..."}` on `home/presence/dev`. `on_disconnected` publishes `{"state":"offline"}` when the client sent DISCONNECT (`VSCP_BROKER_DISCONNECT_NORMAL`) and `{"state":"lost"}` when the connection broke or the broker closed it (`VSCP_BROKER_DISCONNECT_LOST`).

`api->publish` queues the message; the broker routes it when the hook has returned.

### Subscribe and unsubscribe (example_subscribe.c)

These hooks come after the access checks:

```c
VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_subscribe(void *userdata, const struct vscp_broker_client *client, const char *filter, int qos)
{
  if (client->vscp_rights & VSCP_BROKER_RIGHT_SHUTDOWN) {
    return VSCP_BROKER_PLUGIN_DEFER;   /* Admins may do anything */
  }
  if (strcmp(filter, "#") == 0 || strcmp(filter, "$SYS/#") == 0) {
    return VSCP_BROKER_PLUGIN_DENY;    /* SUBACK "not authorized" for this filter */
  }
  if (g_max > 0 && client->subscriptions >= g_max) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}
```

With `max-subscriptions` 2, a user without admin rights gets "not authorized" for `#` and for its third subscription, and can not unsubscribe from `alerts/#` (`on_unsubscribe` answers `DENY`, the UNSUBACK says "not authorized" with MQTT 5). `client->vscp_rights` has the bits `VSCP_BROKER_RIGHT_*` of the header; anonymous clients have the broker's `anonymous-rights`.

### Messages in (example_message_in.c)

`on_message_in` is called for each message a client publishes, after the access check and before the message is routed and retained. What it changes, every subscriber sees:

```c
if (msg->payloadlen == 0) {
  return msg->retain ? VSCP_BROKER_PLUGIN_DEFER : VSCP_BROKER_PLUGIN_DENY;
}
if (startsWith(msg->topic, "raw/")) {
  st->api->msg_set_topic(msg, st->api->template_render(st->rawTopic, client, msg, NULL));
}
else if (startsWith(msg->topic, "measure/")) {
  const char *payload = st->api->template_render(st->envelope, client, msg, &len);
  st->api->msg_set_payload(msg, payload, len);
}
else if (startsWith(msg->topic, "bulk/") && msg->qos == 2) {
  st->api->msg_set_qos(msg, 1);
}
else if (startsWith(msg->topic, "events/") && msg->retain) {
  st->api->msg_set_retain(msg, 0);
}
```

| Published by `pub` | Routed |
| ------------------ | ------ |
| `5` on `raw/dev1/temp` | `5` on `home/dev1/temp` (template `{{site}}/{{topic.1}}/{{topic.2}}`) |
| `21.5` on `measure/t` | `{"site":"home","from":"pub","time":"...","value":21.5}` |
| QoS 2 on `bulk/x` | QoS 1 |
| retained on `events/e` | delivered, not retained |
| `{"debug":true,"x":1}` | dropped ("not authorized"); `{"debug":false,...}` goes through |
| an empty, not retained payload | dropped |

The plugin tests for `debug` with a section, `{{#json.debug}}1{{/json.debug}}`: the result is empty unless `debug` is set and not `false` or `0`. It counts the messages and sets the variable `messages-in` on tick, once a second, not for each message.

After `msg_set_*` the fields of `msg` show the new values at once, so later code in the hook, and later plugins, see the change. The broker copies the message only when a hook changes it.

### Messages out (example_message_out.c)

`on_message_out` is called for each message the broker sends to a client; a change is for that receiver only, and `DENY` skips it:

| Receiver | Gets `{"value":21.5,"unit":"C"}` (QoS 1) as |
| -------- | ------------------------------------------- |
| user `legacy` | `21.5`, QoS 0 |
| a WebSocket client | `{"topic":"data/t","payload":"{\"value\":21.5,\"unit\":\"C\"}"}` |
| anyone else | as published |

and `direct/c1/cmd` goes only to the client `c1`. The QoS of a message out can only go down (it is never more than the receiver subscribed with).

### Tick, reload, kicking clients and variables (example_tick_reload.c)

`on_tick` is called about ten times a second with a millisecond clock. Do the work only when it is due:

```c
if (now_ms < st->next) {
  return;
}
st->next = now_ms + (int64_t) st->interval * 1000;
...
st->api->set_variable("uptime", value);
const char *payload = st->api->template_render(st->heartbeat, NULL, NULL, &len);
st->api->publish(st->topic, payload, len, 0, 1);
if (st->api->get_variable("kick", value, sizeof(value)) > 0) {
  /* api->kick_client for each name */
}
```

With `interval` 1 the heartbeat `{"uptime":1,"connected":3,"site":"lab","time":"..."}` is published on `broker/heartbeat`, and a client named in the variable `kick` is disconnected. `on_reload` is called after SIGHUP with the plugin's options; this one disconnects the users of `banned` with `api->kick_user`. A kicked client gets DISCONNECT with "administrative action" (MQTT 5) and the connection is closed.

Templates rendered without a client or message (`NULL, NULL`) can use variables, `env.` and the time.

### VSCP events (example_vscp.c)

A VSCP measurement event published below `vscp/` is published again as plain values:

| Topic | Payload |
| ----- | ------- |
| `measurements/FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02/0/10/6` | `22.5` |
| `measurements/FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02/0/unit` | `1` |

The topic template is wrapped in a section, `{{#vscp.value}}...{{/vscp.value}}`, so it renders empty for anything that is not a measurement, and the plugin then does nothing.

## Mosquitto plugins

### Mosquitto's dynamic security plugin

On Linux, with Mosquitto 2.0 installed (`mosquitto` and `mosquitto-clients`):

```bash
mosquitto_ctrl dynsec init /var/lib/vscp/mqttvscpd/dynamic-security.json admin-user admin-password
```

```json
"broker": {
  "enable": true,
  "allow-anonymous": false,
  "plugins": [
    { "type": "mosquitto",
      "path": "/usr/lib/x86_64-linux-gnu/mosquitto_dynamic_security.so",
      "options": { "config_file": "/var/lib/vscp/mqttvscpd/dynamic-security.json" } }
  ]
}
```

Then manage clients, groups and roles as with Mosquitto:

```bash
CTRL="mosquitto_ctrl -h localhost -u admin-user -P admin-password dynsec"
$CTRL createClient dave -p davepw
$CTRL createRole daves
$CTRL addRoleACL daves publishClientSend dave/# allow
$CTRL addClientRole dave daves
$CTRL listClients
```

`dave` can then log in and publish below `dave/`. As in Mosquitto, what the plugin has no rule for is refused for its own clients; the daemon's own users (`remoteuser`) keep the broker's ACLs. The plugin file must be readable by the daemon's user, and the path is `/usr/lib/aarch64-linux-gnu/...` on a 64-bit Raspberry Pi. Mosquitto 2.1's plugin (Homebrew) does not load: it calls broker functions that are not there.

The broker also has its own dynamic security (`dynamic-security` in the configuration), which needs no Mosquitto installed; see [Dynamic security](internal_mqtt_broker.md#dynamic-security). Use one of them.

### A Mosquitto plugin of your own (example_mosquitto.c)

Written against Mosquitto's headers, it runs in Mosquitto and in the internal broker:

```c
#include <mosquitto.h>
#include <mosquitto_broker.h>
#include <mosquitto_plugin.h>

int mosquitto_plugin_version(int count, const int *versions) { /* return 5 */ }

int
mosquitto_plugin_init(mosquitto_plugin_id_t *identifier, void **userdata, struct mosquitto_opt *options, int option_count)
{
  g_id = identifier;
  mosquitto_callback_register(g_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_ACL_CHECK, on_acl_check, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_MESSAGE, on_message, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_CONTROL, on_control, "$CONTROL/example/v1", NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_TICK, on_tick, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL, NULL);
  mosquitto_callback_register(g_id, MOSQ_EVT_RELOAD, on_reload, NULL, NULL);
  return MOSQ_ERR_SUCCESS;
}
```

| | Result |
| - | ------ |
| `alice` / `secret1`, `alice` / `x` | connected, refused |
| `alice` publishing `alice/x` / `bob/x` | allowed / "not authorized" |
| `hi` on `stamp/x` from client `other` | routed as `other: hi` (MOSQ_EVT_MESSAGE replaces the payload; the broker frees the old one) |
| `{"command":"kick","username":"alice"}` on `$CONTROL/example/v1` | alice is disconnected, `{"result":"kicked"}` on `$CONTROL/example/v1/response` |

Configuration, in Mosquitto and in the daemon:

```
plugin /usr/lib/mosquitto/example_mosquitto.so
plugin_opt_users alice:secret1,bob:secret2
```

```json
{ "type": "mosquitto", "path": "/usr/lib/vscp/broker/example_mosquitto.so",
  "options": { "users": "alice:secret1,bob:secret2" } }
```

A client may publish to a plugin's `$CONTROL` topic when it is a VSCP admin, or when a plugin's ACL check allows it (as Mosquitto's dynamic security plugin does for its admin role).

## Control API

`examples/broker/config/control-api.json` turns it on:

```json
"broker": {
  "enable": true,
  "enable-control-api": true,
  "listeners": [ { "type": "mqtt", "port": 1883 }, { "type": "ws", "port": 9001 } ]
}
```

Ask with any MQTT client, as a VSCP admin user:

```bash
mosquitto_sub -u admin -P secret -t '$CONTROL/broker/v1/response' -C 1 &
mosquitto_pub -u admin -P secret -t '$CONTROL/broker/v1' \
  -m '{"commands":[{"command":"listPlugins"},{"command":"listListeners","correlationData":"42"}]}'
```

```json
{"responses":[
  {"command":"listPlugins","data":{"plugins":[
    {"name":"rewrite","control-endpoints":[]},
    {"name":"/usr/lib/x86_64-linux-gnu/mosquitto_dynamic_security.so","version":"mosquitto-plugin-5",
     "control-endpoints":["$CONTROL/dynamic-security/v1"]}]}},
  {"command":"listListeners","correlationData":"42","data":{"listeners":[
    {"port":1883,"protocol":"mqtt","tls":false},
    {"port":9001,"protocol":"mqtt+websockets","tls":false}]}}]}
```

Errors are answered as Mosquitto does: `{"responses":[{"command":"Unknown command","error":"Payload not valid JSON"}]}`, `"Unknown command"` for a command the broker does not have, and `{"error":"endpoint not available"}` on `<topic>/response` for a `$CONTROL` topic nobody serves.

## A bridge that goes back to its first address

`examples/broker/config/bridge-primary.json`:

```json
"bridges": [
  { "name": "cloud",
    "addresses": [ "primary.example.com:1883", "backup.example.com:1883" ],
    "round-robin": false,
    "primary-retry": 10,
    "topics": [ { "pattern": "vscp/#", "direction": "out", "qos": 1, "remote-prefix": "home/" } ] }
]
```

When `primary.example.com` can not be reached, the bridge connects to `backup.example.com`. While it is there, it tries a TCP connection to the first address every 10 seconds (it sends nothing). When the first address answers, the bridge leaves the backup and connects to it, and the log says

```
MQTT broker: bridge cloud: primary.example.com:1883 is reachable again, moving back to it
MQTT broker: bridge cloud connected to primary.example.com:1883
```

With `"round-robin": true` the bridge stays where it is until the connection is lost, and then tries the next address. `"primary-retry": 0` turns the checks off. Messages that wait while the bridge moves are kept in its queue (`queue-size`).

[filename](./bottom_copyright.md ':include')

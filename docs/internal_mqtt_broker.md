# The internal MQTT broker

The VSCP MQTT daemon has an MQTT broker of its own. With it, one program is all you need: the daemon, its drivers and your MQTT clients all talk to the broker inside the daemon, and no Mosquitto (or other broker) has to be installed.

The broker is optional. It is off unless the configuration turns it on, and the daemon works with an external broker as before. You choose per MQTT client: the daemon's own client and every driver can connect to the internal broker or to any other broker.

The broker is written for the daemon (MIT license) and works as Mosquitto does in most things:

* MQTT 3.1, 3.1.1 and 5.0, with QoS 0, 1 and 2
* Retained messages, last wills (with will delay on MQTT 5) and persistent sessions
* Plain TCP, TLS, WebSocket, secure WebSocket and Unix socket listeners, as many as you need
* Users from the daemon configuration (`remoteuser`, the same as for the VSCP TCP/IP daemon) and from Mosquitto password files
* Access control lists, as JSON in the configuration or as a Mosquitto ACL file
* Client certificates, with the certificate's name as the user name
* VSCP rights: who may send and receive which VSCP events
* $SYS topics
* Shared subscriptions, subscription identifiers, topic aliases, message expiry, request/response and the other MQTT 5 features
* Persistence: retained messages and persistent sessions are saved to disk and reloaded at start
* Bridges to other brokers, in, out or both ways, with topic prefixes, several addresses and lazy or once start
* Mosquitto bridges that connect to it with `try_private`
* MQTT 5 enhanced authentication with SCRAM-SHA-512, and re-authentication
* TLS-PSK (pre-shared keys)
* Users and ACLs per listener (`per-listener-settings`)
* Dynamic security: clients, groups and roles managed at run time with `mosquitto_ctrl dynsec`, in Mosquitto's file format
* Plugins: shared libraries that check logins, topic access and messages
* Reload of users and ACLs while running (`systemctl reload mqttvscpd`, SIGHUP)

## Turning it on

Add a `broker` object to the configuration file (`/etc/vscp/mqttvscpd.json`) and set `enable` to true:

```json
"broker": {
  "enable": true,
  "listeners": [
    { "type": "mqtt", "address": "", "port": 1883 }
  ]
}
```

Then point the daemon's MQTT client at it. Set `host` to `"internal"` (or leave `host` out, or make it empty):

```json
"mqtt": {
  "host": "internal",
  "clientid": "mqttvscpd",
  ...
}
```

Do the same in the `mqtt` object of each driver that should use the internal broker. A driver (or the daemon) whose `host` names another broker still connects to that broker.

The daemon starts the broker before its own MQTT client and the drivers, and stops it last. Internally it opens a loopback listener (127.0.0.1, a free port) that only the daemon's clients use. They log in as the user `mqttvscpd-internal` with a password made at random each time the daemon starts. If a client's `mqtt` object has a `user`, that user and password are used instead. The internal user has all rights and is not limited by ACLs. It can only log in from the loopback address.

!> Only one program can listen on a port. If Mosquitto is running on port 1883, stop it (`sudo systemctl disable --now mosquitto`) or give the internal broker another port. When a listener cannot be opened, the daemon does not start, and the log tells why.

## Configuration reference

All keys are optional, except `enable` to turn the broker on.

### General

| Key | Default | Description |
| --- | ------- | ----------- |
| enable | false | Run the internal broker. |
| listeners | one MQTT listener on port 1883, all interfaces | The listeners, see below. |
| internal-port | 0 (a free port) | Port of the loopback listener for the daemon's own clients. |
| allow-anonymous | false | Allow clients without a user name. |
| anonymous-rights | "user" | VSCP rights of anonymous clients (as `privilege` of a user). |
| users-from-config | true | Use the users in `remoteuser`. |
| password-file | | A Mosquitto password file (made with `mosquitto_passwd`). Its users are added to those in `remoteuser`. They have user rights. |
| acl | [] | Access rules, see [Access control](#access-control). |
| acl-file | | A Mosquitto ACL file. Its rules are added to those in `acl`. |
| psk-file | | TLS-PSK keys, as Mosquitto's `psk_file`: lines of `identity:key`, the key in hex. See [TLS-PSK](#tls-psk). |
| per-listener-settings | false | Each listener has its own users and ACLs. See [Users and ACLs per listener](#users-and-acls-per-listener). |
| dynamic-security | | Dynamic security, see [Dynamic security](#dynamic-security). |
| plugins | [] | Plugins, see [Plugins](#plugins) and [Mosquitto plugins](#mosquitto-plugins). |
| rewrite | [] | Rules that change messages, see [Rewrite rules](#rewrite-rules). |
| variables | {} | Names and values for templates, see [Templates](#templates). |
| enable-control-api | false | Answer Mosquitto's `$CONTROL/broker/v1` requests, see [Control API](#control-api). |
| check-vscp-rights | true | Apply the VSCP event rights to payloads that are VSCP events. |
| persistence | false | Save retained messages and persistent sessions. |
| persistence-file | /var/lib/vscp/mqttvscpd/broker.json | Where the state is saved. The daemon's user (`runasuser`) must be able to write the folder. |
| autosave-interval | 1800 | Seconds between saves while running (0: only when the daemon stops). |
| sys-interval | 10 | Seconds between updates of the $SYS topics (0: no $SYS topics). |

### Limits

| Key | Default | Description |
| --- | ------- | ----------- |
| max-connections | -1 | Most clients at the same time (-1: no limit). Each listener can have its own limit too. |
| max-keepalive | 65535 | Largest keep alive (seconds). When it is below 65535, an MQTT 5 client that asks for more, or for 0 (no keep alive), is told to use this value. |
| max-packet-size | 0 | Largest MQTT packet in bytes (0: the protocol limit, 256 MB). |
| message-size-limit | 0 | Largest payload in bytes (0: no limit). |
| max-inflight-messages | 20 | QoS 1 and 2 messages on their way to a client at the same time. |
| max-queued-messages | 1000 | Messages kept for a client that is offline or busy (0: no limit). For a connected client that reads slower than messages come, QoS 0 messages are dropped when this many are waiting to be sent, as in Mosquitto (see [capacity](internal_mqtt_broker_performance.md#when-subscribers-can-not-keep-up)). |
| max-queued-bytes | 0 | The same as bytes (0: no limit). |
| queue-qos0-messages | false | Keep QoS 0 messages for offline persistent clients too. |
| max-qos | 2 | Highest QoS the broker grants. |
| retain-available | true | Allow retained messages. |
| max-retained-messages | 0 | Most retained messages (0: no limit). |
| max-topic-alias | 10 | Topic aliases a client may use (MQTT 5). |
| persistent-client-expiration | 0 | How long the session of an MQTT 3 persistent client is kept while it is offline: seconds or a time such as "2h", "14d", "1w", "1m" (30 days), "1y". 0 keeps it for ever. MQTT 5 clients set their own session expiry. A session is resumed only by the user that made it: a client of another user with the same client identifier gets a new session. |
| connect-timeout | 20 | Seconds a new connection has to send its CONNECT. |
| upgrade-outgoing-qos | false | Send with the QoS of the subscription even when the message was published with a lower QoS. |
| wildcard-subscriptions | true | Allow + and # in subscriptions. |
| subscription-identifiers | true | Allow MQTT 5 subscription identifiers. |
| shared-subscriptions | true | Allow `$share/group/filter` subscriptions. |
| allow-zero-length-clientid | true | Give a client that has no client identifier one of its own. |
| auto-id-prefix | "auto-" | Prefix of those client identifiers. |

### Listeners

`listeners` is an array. Each listener is an object:

| Key | Default | Description |
| --- | ------- | ----------- |
| type | "mqtt" | `mqtt` (TCP), `mqtts` (TLS), `ws` (WebSocket), `wss` (WebSocket over TLS) or `unix` (Unix socket, not on Windows). |
| address | "" | Address to listen on. Empty: all interfaces, IPv4 and IPv6. |
| port | 1883, 8883, 8080 or 8081 by type | Port to listen on. |
| socket | | Path of the socket of a `unix` listener. Clients on it have no address, so `allowed_remotes` does not stop them. |
| path | "" | WebSocket: the only request path accepted, such as "/mqtt" (empty: any path). |
| bind-interface | | Linux: listen only on this network interface (as SO_BINDTODEVICE). |
| tcp-nodelay | false | Turn off Nagle's algorithm on the connections. |
| name | address:port | Name of the listener in the log. |
| mount-point | | A prefix for every topic of the listener's clients. With "site1/", a client that publishes to "temp" publishes to "site1/temp", and only sees topics under "site1/" (without the prefix). A topic that is longer than 65535 bytes with the prefix is refused. |
| max-connections | -1 | Most clients on this listener. |
| use-username-as-clientid | false | The client identifier is the user name, so a user can have only one connection. |
| use-identity-as-username | false | TLS: the client must have a certificate, and its name is the user name. No password is needed. |
| identity | "cn" | Which name `use-identity-as-username` uses: "cn" (the common name) or "subject" (the whole subject). |
| psk-hint | | `mqtts`: turn on TLS-PSK with this hint. See [TLS-PSK](#tls-psk). |
| tls | | TLS settings for `mqtts` and `wss`, see below. |
| allow-anonymous, anonymous-rights, users-from-config, password-file, acl, acl-file, psk-file | as the broker's | With `per-listener-settings`: the users and ACLs of this listener. |

The `tls` object of a listener:

| Key | Description |
| --- | ----------- |
| certfile | The server certificate (PEM), with the chain if there is one. Required, except on a TLS-PSK listener. |
| keyfile | The private key (PEM). Required, except on a TLS-PSK listener. |
| keyfile-password | Password of an encrypted private key. |
| cafile | CA certificates (PEM) that client certificates are checked against. |
| capath | A folder with CA certificates (hashed names, as made by `openssl rehash`). |
| crlfile | A certificate revocation list (PEM). |
| require-certificate | Clients must have a certificate signed by the CA. Without this, a client certificate is checked if the client has one. |
| tls-version | Lowest TLS version: "tlsv1.2" (default) or "tlsv1.3". |
| ciphers | OpenSSL cipher list for TLS 1.2. |
| ciphersuites | Cipher suites for TLS 1.3. |

### Users

Users are the same as for the VSCP TCP/IP daemon, in a `remoteuser` array at the top level of the configuration file:

```json
"remoteuser": [
  {
    "username": "admin",
    "password": "$argon2id$v=19$m=65536,t=3,p=1$...",
    "fullname": "Full name",
    "note": "Note about the user",
    "privilege": "admin",
    "allowed_remotes": "-0.0.0.0/0,+127.0.0.1,+192.168.1.0/24",
    "allowed_events": "*:*",
    "filter": "",
    "mask": ""
  }
]
```

* **password** is an argon2id hash. Make it with `vscp-mkpasswd` (part of VSCP). A user without a user name or a password is skipped.
* **privilege**: `admin`, `user`, `driver` or rights separated by "/": `send-events`, `receive-events`, `l1ctrl-events`, `l2ctrl-events`, `hlo-events`, `shutdown`, `restart`, `interface`, `test`. A number gives the rights as a bit mask.
* **allowed_remotes**: addresses the user can log in from, separated by commas, each "+" (allow) or "-" (deny) with an address or a network such as `192.168.1.0/24` or `fe80::/64`. The last entry that matches decides. An address that no entry matches is allowed. Without the key, every address is allowed.
* **allowed_events**: VSCP events the user may send, separated by commas: `CCCC:TTTT` (class and type in hex), `CCCC:*` (all types of a class) or `*:*`. Without the key, all events are allowed.
* **filter** and **mask**: a VSCP filter. The user only receives VSCP events that pass it.

Users in a Mosquitto password file (`password-file`) can log in too. Both hash forms of `mosquitto_passwd` are read: `$7$` (Mosquitto 2) and `$6$` (Mosquitto 1). These users have user rights.

A failed login gets "bad user name or password" (or "not authorized" when the address is not allowed). The log tells which.

#### SCRAM-SHA-512

An MQTT 5 client can log in without sending its password: with the authentication method `SCRAM-SHA-512` (RFC 5802 and RFC 7677) in its CONNECT, the client and the broker prove to each other that they know the password, over AUTH packets. The client can also log in again on a running connection (re-authentication); it then gets the rights its user has at that time.

SCRAM works for users with a `$7$` hash in a `password-file` (`mosquitto_passwd` of Mosquitto 2), and for the clients of dynamic security. Their hash is the PBKDF2-SHA512 salted password that SCRAM uses. Users of `remoteuser` (argon2) and `$6$` users can not use SCRAM; they log in with their password. A SCRAM login for such a user, or for a user that does not exist, gets a challenge like any other and is refused at the end as for a wrong password, so user names can not be probed (the log says why). A client that asks for another method is refused with "bad authentication method".

#### TLS-PSK

With TLS-PSK the client and the broker share a key instead of using certificates. Put the keys in a `psk-file`:

```
# identity:key (hex)
sensor1:00112233445566778899aabbccddeeff
```

and give an `mqtts` listener a `psk-hint`:

```json
{ "type": "mqtts", "port": 8885, "psk-hint": "vscp", "use-identity-as-username": true }
```

A listener with only a `psk-hint` takes only PSK clients. With `certfile` and `keyfile` too, it takes both. With `use-identity-as-username`, the PSK identity is the user name: there must be a user of that name (for its rights), and no password is needed. Without it, PSK clients log in as any other client.

```bash
mosquitto_pub -h localhost -p 8885 --psk-identity sensor1 --psk 00112233445566778899aabbccddeeff -t test -m hello
```

#### Users and ACLs per listener

With `per-listener-settings` set to true, each listener has its own users, ACLs and PSK keys. The keys `allow-anonymous`, `anonymous-rights`, `users-from-config`, `password-file`, `acl`, `acl-file` and `psk-file` of a listener are used for it; a key that a listener does not have is taken from the broker object. A user of one listener can not log in on another listener that does not have the user.

```json
"broker": {
  "enable": true,
  "per-listener-settings": true,
  "allow-anonymous": false,
  "listeners": [
    { "type": "mqtt", "address": "127.0.0.1", "port": 1883, "allow-anonymous": true },
    { "type": "mqtts", "port": 8883, "users-from-config": false, "password-file": "/etc/vscp/broker.passwd",
      "tls": { "certfile": "/etc/vscp/certs/server.crt", "keyfile": "/etc/vscp/certs/server.key" } }
  ]
}
```

The daemon's own clients use their loopback listener, which has the broker's users.

#### Reload

`systemctl reload mqttvscpd` (or `kill -HUP` the daemon) reads the configuration file again and gives the broker its new users, password, ACL and PSK files and anonymous settings, for the broker and each listener. Connected clients get the rights their user has now. A client whose user is gone, or may no longer log in from its address, is disconnected (MQTT 5 clients are told "administrative action"). A configuration with an error is not used: the old one stays, and the log tells why.

Other changes, such as listeners, bridges, plugins and limits, need a restart. The log names them after a reload.

### VSCP rights

With `check-vscp-rights` on (the default), the broker looks at every payload. When the payload is a VSCP event, in JSON, XML or string form, the VSCP rights of the user apply:

* To publish it, the user needs `send-events`, and the event must be in `allowed_events`. Level I protocol events (CLASS1.PROTOCOL) also need `l1ctrl-events`, Level II protocol events (CLASS2.PROTOCOL) need `l2ctrl-events`, and CLASS2.HLO events need `hlo-events`.
* To receive it, the user needs `receive-events`, and the event must pass the user's filter.

Payloads that are not VSCP events are not affected. A refused publish is dropped. An MQTT 5 client is told with the reason code "not authorized" when it published with QoS 1 or 2.

The rights are bits, the same as in the VSCP TCP/IP daemon: `send-events` 0x00010000, `l1ctrl-events` 0x00020000, `l2ctrl-events` 0x00040000, `hlo-events` 0x00080000, `receive-events` 0x00100000. (Before version 26.12.159 `l2ctrl-events` and `hlo-events` were the same bit, 0x00040000; a numeric privilege that relied on that now needs both bits.)

### Access control

ACLs decide who may publish to, receive from and subscribe to which topics. Without any rules, everyone may use every topic. With rules, a client may only do what a rule allows.

```json
"acl": [
  { "user": "admin", "topic": "#", "access": "readwrite" },
  { "user": "admin", "topic": "$SYS/#", "access": "read" },
  { "user": "sensor", "topic": "vscp/sensors/#", "access": "write" },
  { "user": "*", "pattern": "clients/%c/#", "access": "readwrite" },
  { "user": "*", "topic": "vscp/secret/#", "access": "deny" },
  { "user": "$anonymous", "topic": "public/#", "access": "read" }
]
```

* **user**: a user name, `*` for every client (anonymous ones too) or `$anonymous` for clients without a user name.
* **topic** or **pattern**: a topic filter. In a pattern, `%c` is replaced by the client identifier and `%u` by the user name. A rule is not used for a client whose identifier or user name is empty or has a `+`, `#` or `/` in it, so such a client can not widen the rule.
* **access**: `read` (receive), `write` (publish), `readwrite`, `subscribe` or `deny`. A `deny` rule wins over every other rule. To subscribe, a client needs a `read` or `subscribe` rule that covers the whole filter.

`#` and `+` do not match topics that start with `$`, so `$SYS` needs a rule of its own. No client can publish to `$` topics. The exceptions are a bridge, which may publish its own connection state to `$SYS/broker/connection/<client id>/state`, and the dynamic security topic `$CONTROL/dynamic-security/v1`.

A Mosquitto ACL file (`acl-file`) is read too:

```
# Topics for anonymous clients
topic read public/#

user sensor
topic write vscp/sensors/#

pattern readwrite clients/%c/#
```

As in Mosquitto, `topic` lines before the first `user` line are for anonymous clients.

### Bridges

A bridge connects the internal broker to another broker, as a Mosquitto bridge does. Messages go out (`out`), come in (`in`) or both (`both`).

```json
"bridges": [
  {
    "name": "cloud",
    "address": "broker.example.com",
    "port": 8883,
    "protocol-version": 311,
    "clientid": "home.cloud",
    "username": "home",
    "password": "secret",
    "keepalive": 60,
    "cleansession": true,
    "notifications": true,
    "tls": { "cafile": "/etc/ssl/certs/ca-certificates.crt" },
    "topics": [
      { "pattern": "vscp/#", "direction": "out", "qos": 1, "remote-prefix": "home/" },
      { "pattern": "#", "direction": "in", "qos": 1, "local-prefix": "cloud/", "remote-prefix": "to-home/" }
    ]
  }
]
```

| Key | Default | Description |
| --- | ------- | ----------- |
| name | address | Name of the bridge. |
| address | | Host name or address of the other broker. Required, unless `addresses` is there. |
| port | 1883 | Its port. |
| addresses | | More addresses of the other broker (after `address`): "host", "host:port", "[ipv6]:port" or `{ "address": "host", "port": 1883 }`. When a connection fails, the next one is tried. |
| round-robin | false | false: after a lost connection, start again with the first address, and while connected to another address, check the first one every `primary-retry` seconds and move back to it when it answers (as Mosquitto does). true: go on with the next address each time. |
| primary-retry | 5 | Seconds between checks of the first address (0: no checks). Not used with `round-robin`. |
| start-type | "automatic" | `automatic`: connect at start and always reconnect. `lazy`: connect when `threshold` messages wait to go out, and disconnect after `idle-timeout` seconds without messages. `once`: connect at start, and do not reconnect after the connection is lost. |
| threshold | 10 | Lazy: messages that start the connection. |
| idle-timeout | 60 | Lazy: seconds without messages before the bridge disconnects. |
| queue-size | 1000 | Messages kept to go out while the bridge is not connected (the oldest are dropped). |
| protocol-version | 311 | 31, 311 or 5. With 5, messages that came in through the bridge are not sent back to the other broker. |
| clientid | hostname.name | Client identifier on the other broker. |
| username, password | | Login on the other broker. |
| keepalive | 60 | Keep alive in seconds. |
| cleansession | true | Clean session on the other broker. |
| outgoing-retain | true | Send the retain flag of messages that go out. |
| notifications | true | Publish the state of the bridge (1 connected, 0 not) to `notification-topic`, on both brokers, retained. |
| notification-topic | $SYS/broker/connection/clientid/state | |
| restart-timeout | 5 | Seconds before the first reconnect. |
| restart-timeout-max | 60 | Longest wait between reconnects (the wait doubles each time). |
| tls | | `cafile`, `capath`, `certfile`, `keyfile`, `tls-version`, `ciphers` and `insecure` (do not check the server's name), or `identity` and `psk` (the key in hex) for TLS-PSK. TLS is used when the object is there. |
| topics | | The topics. Required. |

A Mosquitto bridge can connect to the internal broker. When it uses `try_private` (the default), the broker knows it is a bridge: what the bridge publishes is not sent back to it, and the retain flag of messages it gets is kept as it was published, also with MQTT 3.1.1.

Each topic has a `pattern` (a topic filter, "#" when left out), a `direction` (`out`, `in` or `both`, default `out`), a `qos` (the highest QoS used, default 0) and a `local-prefix` and `remote-prefix`. A topic is `local-prefix` + topic on the internal broker and `remote-prefix` + topic on the other broker. With the example above, `vscp/temp` here is `home/vscp/temp` there, and `to-home/lamp` there is `cloud/lamp` here.

## Dynamic security

Dynamic security manages clients, groups and roles while the broker runs, as Mosquitto's dynamic security plugin does. It is configured with commands to the topic `$CONTROL/dynamic-security/v1`, for example with `mosquitto_ctrl`, and kept in a JSON file in Mosquitto's format, so a file can be moved between Mosquitto and the internal broker.

```json
"dynamic-security": {
  "enable": true,
  "file": "/var/lib/vscp/mqttvscpd/dynamic-security.json",
  "admin-username": "admin",
  "admin-password": "change-me"
}
```

| Key | Default | Description |
| --- | ------- | ----------- |
| enable | true | Use dynamic security (when the object is there). |
| file | /var/lib/vscp/mqttvscpd/dynamic-security.json | The file. It is written after every change. |
| admin-username, admin-password | | When the file does not exist, it is made with this client in an `admin` role, as `mosquitto_ctrl dynsec init` does. The admin role may use `$CONTROL/dynamic-security/#` and read and subscribe to everything. |

```bash
CTRL="mosquitto_ctrl -h localhost -u admin -P change-me dynsec"
$CTRL createClient sensor -p sensorpw
$CTRL createRole sensors
$CTRL addRoleACL sensors publishClientSend 'vscp/sensors/#' allow
$CTRL addClientRole sensor sensors
$CTRL listClients
```

All commands of Mosquitto 2 are there: clients (`createClient`, `deleteClient`, `setClientPassword`, `setClientId`, `modifyClient`, `enableClient`, `disableClient`, `addClientRole`, `removeClientRole`, `getClient`, `listClients`), groups (`createGroup`, `deleteGroup`, `modifyGroup`, `addGroupClient`, `removeGroupClient`, `addGroupRole`, `removeGroupRole`, `getGroup`, `listGroups`, `setAnonymousGroup`, `getAnonymousGroup`), roles (`createRole`, `deleteRole`, `modifyRole`, `addRoleACL`, `removeRoleACL`, `getRole`, `listRoles`) and `setDefaultACLAccess` / `getDefaultACLAccess`.

How it works with the rest of the broker:

* A client that logs in with the user name of a dynamic security client is checked by dynamic security; other user names are checked against the broker's users. A disabled client can not log in, and one with a `clientid` must use that client identifier.
* The topic access of dynamic security clients comes from their roles (and the roles of their groups), highest priority first, and then from the default access. Anonymous clients use the anonymous group when one is set. `%c` and `%u` in ACL topics are the client identifier and the user name. When one of them is empty or has a `+`, `#` or `/` in it, an allow ACL with it does not match and a deny ACL with it denies, so a client can not widen its access by its choice of identifier.
* Deleting or disabling a client, or changing its password or client identifier (also with `modifyClient`), disconnects it. Changes of roles, groups and ACLs apply at once, also to connected clients.
* Dynamic security clients have user rights for VSCP events. A `vscp-rights` key in `createClient` or `modifyClient` (as `privilege` of a user) gives them others; Mosquitto ignores the key. The admin client made with the file has all rights.
* A client may send commands when a role lets it publish to `$CONTROL/dynamic-security/v1`, or when it is a user of the configuration with admin rights. The answer is published to `$CONTROL/dynamic-security/v1/response`.

## Plugins

See [Internal MQTT broker: examples](internal_mqtt_broker_examples.md) for a plugin for each hook, rewrite rules, templates with their results, Mosquitto plugins and the control API, all from `examples/broker` in the source.

A plugin is a shared library that the broker loads at start. It can check logins and topic access, and it can hook into each step of a client's life: connecting, validating, connected, subscribing, each message received from a client (to change or drop it before it is routed), each message sent to a client (to change it for that client), and disconnecting. Its interface is the C header `vscp_broker_plugin.h` in the source (`src/broker`).

```json
"plugins": [
  { "path": "/usr/lib/vscp/broker/my-plugin.so", "vscp-rights": "user",
    "hooks": [ "message_in", "connected" ],
    "options": { "server": "ldap://ldap.example.com" } }
]
```

| Key | Description |
| --- | ----------- |
| path | The library (.so, .dylib or .dll). |
| type | `vscp` (the default) or `mosquitto`, see [Mosquitto plugins](#mosquitto-plugins). |
| options | Strings given to the plugin's init function. |
| vscp-rights | VSCP rights of the users the plugin lets in (as `privilege`), default "user". |
| hooks | The hooks to call, from `connecting`, `connected`, `subscribe`, `unsubscribe`, `message_in`, `message_out`, `disconnected`, `tick` and `reload`. Default: all the plugin exports. The login and access checks are always called. |
| enable | false to skip the plugin. |

A plugin exports these C functions. Only `vscp_broker_plugin_version` is required; export only the hooks you need, since the broker skips the hooks no plugin has.

| Function | When |
| -------- | ---- |
| `int vscp_broker_plugin_version(void)` | Return `VSCP_BROKER_PLUGIN_VERSION` (2). |
| `int vscp_broker_plugin_init(void **userdata, const struct vscp_broker_plugin_opt *opts, int count, const struct vscp_broker_api *api)` | Called once. Not 0: the broker does not start. Keep `api`. |
| `void vscp_broker_plugin_cleanup(void *userdata)` | When the broker stops. |
| `int vscp_broker_plugin_on_connecting(void *ud, struct vscp_broker_client *client)` | A CONNECT, before validation. `DENY` refuses the client; `api->client_set_username` changes the user name it is validated as. |
| `int vscp_broker_plugin_basic_auth(void *ud, const char *clientid, const char *username, const char *password, const char *address)` | Validating a user name and password. password is NULL when the client sent none. |
| `void vscp_broker_plugin_on_connected(void *ud, const struct vscp_broker_client *client)` | The client is connected. |
| `int vscp_broker_plugin_acl_check(void *ud, const char *clientid, const char *username, const char *topic, int access)` | Topic access: `VSCP_BROKER_ACL_READ`, `_WRITE`, `_SUBSCRIBE` or `_UNSUBSCRIBE`. |
| `int vscp_broker_plugin_on_subscribe(void *ud, const struct vscp_broker_client *client, const char *filter, int qos)` | After the access check. `DENY` refuses the subscription. |
| `int vscp_broker_plugin_on_unsubscribe(void *ud, const struct vscp_broker_client *client, const char *filter)` | `DENY` refuses the unsubscribe. |
| `int vscp_broker_plugin_on_message_in(void *ud, const struct vscp_broker_client *client, struct vscp_broker_message *msg)` | A message received from a client, after the access check and before it is routed and retained. Change it with `api->msg_set_*`, or `DENY` to drop it (QoS 1 and 2 publishers get "not authorized"). |
| `int vscp_broker_plugin_on_message_out(void *ud, const struct vscp_broker_client *receiver, struct vscp_broker_message *msg)` | A message about to be sent to a client. A change is for that client only; `DENY` skips the client. |
| `void vscp_broker_plugin_on_disconnected(void *ud, const struct vscp_broker_client *client, int reason)` | The client is gone: `VSCP_BROKER_DISCONNECT_NORMAL` or `_LOST`. |
| `void vscp_broker_plugin_on_tick(void *ud, int64_t now_ms)` | About ten times a second. |
| `void vscp_broker_plugin_on_reload(void *ud, const struct vscp_broker_plugin_opt *opts, int count)` | After a reload (SIGHUP). |

`struct vscp_broker_client` has the client id, user name, address, listener, protocol version, keep alive, clean start, whether it is a WebSocket client or a bridge, its number of subscriptions and `vscp_rights`: the bits `VSCP_BROKER_RIGHT_*` of the user's VSCP rights (the broker's `anonymous-rights` for anonymous clients, 0 in `on_connecting`). `struct vscp_broker_message` has the topic, payload, QoS, retain flag and the publisher's client id.

The checks and hooks return `VSCP_BROKER_PLUGIN_ALLOW`, `VSCP_BROKER_PLUGIN_DENY` or `VSCP_BROKER_PLUGIN_DEFER`. Dynamic security is asked first, then the rewrite rules, then the plugins in their order; for the checks, the first that does not defer decides, and when all defer, the broker's own users and ACLs do. A message passes through every message hook in turn, each seeing the changes of the ones before.

The `api` a plugin gets in init has:

| Function | |
| -------- | - |
| `log(level, text)` | Write to the daemon's log. |
| `publish(topic, payload, len, qos, retain)` | Publish a message. |
| `kick_client(clientid)`, `kick_user(username)` | Disconnect clients. |
| `msg_set_topic`, `msg_set_payload`, `msg_set_qos`, `msg_set_retain` | Change a message in `on_message_in` and `on_message_out`. The fields of `msg` show the change at once. |
| `client_set_username(client, name)` | In `on_connecting`. |
| `set_variable(name, value)`, `get_variable(name, buf, len)` | The variables of the [templates](#templates), shared with the configuration and other plugins. |
| `template_compile(text, err, errlen)`, `template_render(tpl, client, msg, &len)`, `template_free(tpl)` | Templates: compile once in init, render in the hooks. |

Speed: the broker calls the hooks from its own thread, one at a time, so a slow plugin slows the whole broker down. A message is copied only when a hook changes it, the C structures are filled once per message, and a compiled template renders in a couple of microseconds. Do slow work (a database, the network) in a thread of the plugin's own, and publish the result with `api->publish`.

A small plugin that puts the site in front of every topic below `sensor/` and drops empty messages:

```c
#include "vscp_broker_plugin.h"
#include <string.h>

static const struct vscp_broker_api *api;
static struct vscp_broker_template *topic;

VSCP_BROKER_PLUGIN_EXPORT int vscp_broker_plugin_version(void) { return VSCP_BROKER_PLUGIN_VERSION; }

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_init(void **ud, const struct vscp_broker_plugin_opt *opts, int count, const struct vscp_broker_api *a)
{
  char err[200];
  api   = a;
  topic = api->template_compile("{{site}}/{{topic}}", err, sizeof(err));
  return topic ? 0 : 1;
}

VSCP_BROKER_PLUGIN_EXPORT void vscp_broker_plugin_cleanup(void *ud) { api->template_free(topic); }

VSCP_BROKER_PLUGIN_EXPORT int
vscp_broker_plugin_on_message_in(void *ud, const struct vscp_broker_client *client, struct vscp_broker_message *msg)
{
  if (msg->payloadlen == 0) {
    return VSCP_BROKER_PLUGIN_DENY;
  }
  if (strncmp(msg->topic, "sensor/", 7) == 0) {
    api->msg_set_topic(msg, api->template_render(topic, client, msg, NULL));
  }
  return VSCP_BROKER_PLUGIN_DEFER;
}
```

```bash
gcc -shared -fPIC -o my-plugin.so my-plugin.c -I/path/to/vscp-mqtt-daemon/src/broker
```

Version 1 plugins (init with three arguments, `vscp_broker_plugin_message` and `vscp_broker_plugin_client_event`) are still loaded.

### Templates

Templates are text with `{{name}}` tags, as in Mustache. The rewrite rules and plugins use them. A template is compiled once, when the configuration is read, so rendering is fast.

| Tag | Value |
| --- | ----- |
| `{{clientid}}`, `{{username}}`, `{{address}}`, `{{listener}}`, `{{protocol}}` | The client (in a rewrite rule `out`: the receiver). |
| `{{topic}}`, `{{topic.0}}`, `{{topic.1}}` ... | The topic, or one level of it (from 0). |
| `{{payload}}`, `{{payloadlen}}`, `{{qos}}`, `{{retain}}` | The message. |
| `{{json.a.b.0}}` | A value in a JSON payload (objects and arrays as JSON). |
| `{{vscp.class}}`, `vscp.type`, `vscp.guid`, `vscp.nickname`, `vscp.head`, `vscp.obid`, `vscp.datetime`, `vscp.timestamp_ns`, `vscp.timestamp`, `vscp.data`, `vscp.sizedata` | A VSCP event in the payload (JSON, XML or string form). `vscp.datetime` is the event's time in UTC (`2026-01-02T03:04:05Z`); `vscp.timestamp_ns` its Unix time stamp in nanoseconds (frame version 1); `vscp.timestamp` the relative time stamp in microseconds of the original frame format. |
| `{{vscp.value}}`, `{{vscp.unit}}`, `{{vscp.sensorindex}}` | The value of a VSCP measurement event. |
| `{{timestamp}}`, `{{timestamp_ms}}`, `{{isotime}}`, `{{date}}`, `{{time}}` | Now (UTC). |
| `{{env.NAME}}` | An environment variable. |
| `{{name}}` or `{{var.name}}` | A variable from `variables` or a plugin. |

Values are put in as they are (this is not HTML: `{{x}}`, `{{{x}}}` and `{{&x}}` are the same). Filters change a value: `{{payload|json}}` (escaped for a JSON string), `upper`, `lower`, `trim` and `base64`, several as `{{payload|trim|upper}}`. A value that is not there is empty. Sections: `{{#vscp.class}}...{{/vscp.class}}` is shown when the value is there and is not empty, `0` or `false`, and `{{^name}}...{{/name}}` when it is not. `{{! a comment }}` is left out.

```json
"variables": { "site": "home", "building": "b1" }
```

Variables are reloaded with SIGHUP.

### Rewrite rules

Rewrite rules change topics and payloads without a plugin. Rules with `direction` `in` (the default) work on each message received from a client, before it is routed and retained; rules with `out` work on each message sent to a client, for that client only. The rules are tried in order and each rule whose `topic` filter matches is used (stop with `last`).

```json
"rewrite": [
  { "topic": "vscp/#",
    "new-topic": "{{site}}/{{vscp.guid}}/{{vscp.class}}/{{vscp.type}}" },
  { "topic": "sensor/+/raw",
    "new-topic": "sensor/{{topic.1}}/value",
    "payload": "{\"value\":{{{payload}}},\"from\":\"{{clientid}}\",\"time\":\"{{isotime}}\"}" },
  { "topic": "debug/#", "clientid": "^test-", "drop": true },
  { "direction": "out", "topic": "alarm/#", "username": "^pager$",
    "payload": "ALARM {{topic.1}}: {{payload}}", "qos": 1, "retain": false }
]
```

| Key | Description |
| --- | ----------- |
| topic | The topic filter the rule is for (wildcards allowed). Required. |
| direction | `in` (default) or `out`. |
| clientid, username | Regular expressions the client id or user name must match (for `out`, those of the receiver). A client id or user name longer than 1024 bytes is not matched: a rule with such a test drops the message. |
| new-topic | A template for the new topic. A topic that comes out empty or with wildcards drops the message. |
| payload | A template for the new payload. |
| qos, retain | New QoS and retain flag (out: the QoS can only go down). |
| drop | true: drop the message (in: QoS 1 and 2 publishers get "not authorized"). |
| last | true: no rules after this one when it matches. A rule with only `topic` and `last` keeps the messages it matches away from the rules after it. |
| comment | Text for you; keys the broker does not know are ignored. |

Both templates of a rule see the message as it was before that rule. The rules are reloaded with SIGHUP. They are not used for messages from the broker itself ($SYS) or that come in through the broker's own bridges.

### Mosquitto plugins

On Linux and macOS the broker loads plugins made for Mosquitto 2.0 (plugin interface version 5), such as Mosquitto's own `mosquitto_dynamic_security.so`, with `"type": "mosquitto"`. The options are given to the plugin as in `plugin_opt_*`.

```json
"plugins": [
  { "type": "mosquitto", "path": "/usr/lib/x86_64-linux-gnu/mosquitto_dynamic_security.so",
    "options": { "config_file": "/var/lib/vscp/mqttvscpd/dynamic-security.json" } }
]
```

The events `MOSQ_EVT_BASIC_AUTH`, `ACL_CHECK`, `EXT_AUTH_START`, `EXT_AUTH_CONTINUE`, `PSK_KEY`, `CONTROL`, `MESSAGE`, `TICK`, `DISCONNECT` and `RELOAD` are called, and the broker functions of `mosquitto_broker.h` that plugins use are there: `mosquitto_callback_register`, the `mosquitto_client_*` functions, `mosquitto_broker_publish` and `_copy`, `mosquitto_kick_client_by_clientid` and `_by_username`, `mosquitto_log_printf` and the memory functions. A plugin's `$CONTROL` topics work with `mosquitto_ctrl`.

As in Mosquitto, a topic check that all of a plugin's callbacks defer is refused for the clients that plugin logged in. The daemon's own users go on to the broker's ACLs.

Plugins built for Mosquitto 2.1 that call its newer broker functions (such as 2.1's own dynamic security plugin, which uses `mosquitto_apply_on_all_clients`) do not load; the error names the missing function. Not there either: plugin interface versions 2 to 4, `MOSQ_EVT_CONNECT` and `MOSQ_EVT_SUBSCRIBE` (Mosquitto 2.1), `mosquitto_set_username`, client certificates for plugins, and MQTT 5 properties (plugins get none). On Windows, Mosquitto plugins can not be loaded.

### Control API

With `"enable-control-api": true` the broker answers Mosquitto's `$CONTROL/broker/v1` requests on `$CONTROL/broker/v1/response`, as Mosquitto 2.1 does (`mosquitto_ctrl broker`):

```bash
mosquitto_pub -u admin -P secret -t '$CONTROL/broker/v1' -m '{"commands":[{"command":"listListeners"}]}'
```

| Command | Answer |
| ------- | ------ |
| `listPlugins` | The extensions (dynamic security, rewrite rules, plugins): `name`, `version` and `control-endpoints`. |
| `listListeners` | Each listener: `port`, `protocol` (`mqtt` or `mqtt+websockets`), `bind-address` or `socket-path`, and `tls`. |

A client may use `$CONTROL` topics when it has the VSCP right to shut down (`admin` privilege), or when a plugin's topic check allows it. A request to a `$CONTROL` topic that nobody serves gets `{"error":"endpoint not available"}` on its `/response` topic, as in Mosquitto.

## $SYS topics

When `sys-interval` is not 0, the broker publishes these retained topics. A topic is only sent again when its value has changed.

| Topic | |
| ----- | - |
| $SYS/broker/version | Broker version (the daemon version) |
| $SYS/broker/uptime | Seconds since the broker started |
| $SYS/broker/clients/connected, active | Connected clients |
| $SYS/broker/clients/disconnected, inactive | Persistent sessions with no connection |
| $SYS/broker/clients/total | All sessions |
| $SYS/broker/clients/maximum | Most clients connected at the same time |
| $SYS/broker/clients/expired | Sessions removed because they expired |
| $SYS/broker/messages/received, sent | MQTT packets |
| $SYS/broker/messages/stored, $SYS/broker/store/messages/count | Messages held (retained and queued) |
| $SYS/broker/publish/messages/received, sent, dropped | PUBLISH packets |
| $SYS/broker/bytes/received, sent | Bytes |
| $SYS/broker/subscriptions/count | Subscriptions |
| $SYS/broker/retained messages/count | Retained messages |
| $SYS/broker/load/X/1min, 5min, 15min | Per minute, as moving averages, for X: messages/received, messages/sent, publish/received, publish/sent, publish/dropped, bytes/received, bytes/sent, connections |

```bash
mosquitto_sub -h localhost -u admin -P secret -t '$SYS/#' -v
```

## Persistence

With `persistence` on, the broker saves its retained messages and the sessions of persistent clients (their subscriptions and the messages waiting for them) to `persistence-file`. It saves every `autosave-interval` seconds and when the daemon stops, and it reads the file when it starts. The file is JSON. It is written to a temporary file first and then renamed, so a crash never leaves half a file. $SYS topics are not saved.

## Examples

The broker on port 1883, users from `remoteuser`, and the daemon on the internal broker:

```json
"remoteuser": [
  { "username": "admin", "password": "$argon2id$...", "privilege": "admin" },
  { "username": "node-red", "password": "$argon2id$...", "privilege": "user",
    "allowed_remotes": "-0.0.0.0/0,+127.0.0.1,+192.168.1.0/24" }
],
"broker": {
  "enable": true,
  "persistence": true,
  "listeners": [
    { "type": "mqtt", "port": 1883 },
    { "type": "ws", "port": 8080, "path": "/mqtt" }
  ]
},
"mqtt": { "host": "internal", ... }
```

TLS on port 8883, with client certificates as the user name on port 8884:

```json
"listeners": [
  { "type": "mqtts", "port": 8883,
    "tls": { "certfile": "/etc/vscp/certs/server.crt", "keyfile": "/etc/vscp/certs/server.key" } },
  { "type": "mqtts", "port": 8884, "use-identity-as-username": true,
    "tls": { "certfile": "/etc/vscp/certs/server.crt", "keyfile": "/etc/vscp/certs/server.key",
             "cafile": "/etc/vscp/certs/ca.crt", "require-certificate": true } }
]
```

Try it with the Mosquitto clients:

```bash
mosquitto_sub -h localhost -u admin -P secret -t 'vscp/#' -v
mosquitto_pub -h localhost -u admin -P secret -t vscp/test -m hello
mosquitto_sub -h localhost -p 8883 --cafile ca.crt -u admin -P secret -t '#' -v
```

## Capacity

The broker handles all clients in one thread. On a 2012 desktop CPU it moved about 100 000 – 130 000 small QoS 0 messages a second from one client to another, 75 000 with QoS 1, and 450 000 or more deliveries a second to many subscribers: 1.5 to 5 times what Mosquitto 2.0 did on the same machine. [Internal MQTT broker: capacity](internal_mqtt_broker_performance.md) has the measurements, what happens when subscribers can not keep up, and the load tool `mqtt-bench` to measure it yourself.

## Compared with Mosquitto

What works as in Mosquitto: the MQTT protocol versions and features above, `mosquitto_passwd` files, ACL files, listeners with mount points, `use_identity_as_username`, `use_username_as_client_id`, `per_listener_settings`, TLS-PSK, bridges (several addresses, round robin or a return to the first address, lazy and once start), Mosquitto bridges with `try_private`, $SYS, persistence, reload on SIGHUP, dynamic security with `mosquitto_ctrl`, Mosquitto plugins (version 5, not on Windows) and `$CONTROL/broker/v1`.

What is different:

* Mosquitto plugins get the events listed in [Mosquitto plugins](#mosquitto-plugins), without MQTT 5 properties; Mosquitto 2.1's `MOSQ_EVT_CONNECT` and `MOSQ_EVT_SUBSCRIBE` are not there.
* The broker has things of its own: its own plugin interface with hooks for each step and message changes (`vscp_broker_plugin.h`), rewrite rules, templates, and the VSCP rights.
* Enhanced authentication has the method SCRAM-SHA-512. Mosquitto has no method of its own; it leaves them to plugins (which work here too).

## Testing

The source has tests of the broker: unit tests of the packet code, topics, users, ACLs, SCRAM, dynamic security, plugins (version 1, version 2 with every hook, and a Mosquitto plugin with every event), templates, rewrite rules, the control API, reload, bridges (with the return to the first address) and the broker itself, and tests against a running daemon with the Mosquitto clients, which cover all listener types, TLS, client certificates, TLS-PSK, `mosquitto_ctrl dynsec`, reload on SIGHUP, persistence over a restart, a bridge between two daemons, a daemon that waits for its broker, rewrite rules with variables, `$CONTROL/broker/v1` and Mosquitto's own dynamic security plugin (when it is installed).

```bash
cmake -S . -B build -DMQTTVSCPD_BUILD_TESTS=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

The tests need googletest, and for the tests against the daemon `mosquitto_pub`, `mosquitto_sub`, `mosquitto_ctrl`, `openssl` and Python 3.

[filename](./bottom_copyright.md ':include')

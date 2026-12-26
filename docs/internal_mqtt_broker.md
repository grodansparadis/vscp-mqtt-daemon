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
* Bridges to other brokers, in, out or both ways, with topic prefixes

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
| max-queued-messages | 1000 | Messages kept for a client that is offline or busy (0: no limit). |
| max-queued-bytes | 0 | The same as bytes (0: no limit). |
| queue-qos0-messages | false | Keep QoS 0 messages for offline persistent clients too. |
| max-qos | 2 | Highest QoS the broker grants. |
| retain-available | true | Allow retained messages. |
| max-retained-messages | 0 | Most retained messages (0: no limit). |
| max-topic-alias | 10 | Topic aliases a client may use (MQTT 5). |
| persistent-client-expiration | 0 | How long the session of an MQTT 3 persistent client is kept while it is offline: seconds or a time such as "2h", "14d", "1w", "1m" (30 days), "1y". 0 keeps it for ever. MQTT 5 clients set their own session expiry. |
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
| mount-point | | A prefix for every topic of the listener's clients. With "site1/", a client that publishes to "temp" publishes to "site1/temp", and only sees topics under "site1/" (without the prefix). |
| max-connections | -1 | Most clients on this listener. |
| use-username-as-clientid | false | The client identifier is the user name, so a user can have only one connection. |
| use-identity-as-username | false | TLS: the client must have a certificate, and its name is the user name. No password is needed. |
| identity | "cn" | Which name `use-identity-as-username` uses: "cn" (the common name) or "subject" (the whole subject). |
| tls | | TLS settings for `mqtts` and `wss`, see below. |

The `tls` object of a listener:

| Key | Description |
| --- | ----------- |
| certfile | The server certificate (PEM), with the chain if there is one. Required. |
| keyfile | The private key (PEM). Required. |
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

### VSCP rights

With `check-vscp-rights` on (the default), the broker looks at every payload. When the payload is a VSCP event, in JSON, XML or string form, the VSCP rights of the user apply:

* To publish it, the user needs `send-events`, and the event must be in `allowed_events`. Level I protocol events (CLASS1.PROTOCOL) also need `l1ctrl-events`, Level II protocol events (CLASS2.PROTOCOL) need `l2ctrl-events`, and CLASS2.HLO events need `hlo-events`.
* To receive it, the user needs `receive-events`, and the event must pass the user's filter.

Payloads that are not VSCP events are not affected. A refused publish is dropped. An MQTT 5 client is told with the reason code "not authorized" when it published with QoS 1 or 2.

!> As in the VSCP TCP/IP daemon, `l2ctrl-events` and `hlo-events` are the same bit (0x00040000), so either one gives both rights.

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
* **topic** or **pattern**: a topic filter. In a pattern, `%c` is replaced by the client identifier and `%u` by the user name.
* **access**: `read` (receive), `write` (publish), `readwrite`, `subscribe` or `deny`. A `deny` rule wins over every other rule. To subscribe, a client needs a `read` or `subscribe` rule that covers the whole filter.

`#` and `+` do not match topics that start with `$`, so `$SYS` needs a rule of its own. No client can publish to `$` topics. The one exception is a bridge, which may publish its own connection state to `$SYS/broker/connection/<client id>/state`.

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
| address | | Host name or address of the other broker. Required. |
| port | 1883 | Its port. |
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
| tls | | `cafile`, `capath`, `certfile`, `keyfile`, `tls-version`, `ciphers` and `insecure` (do not check the server's name). TLS is used when the object is there. |
| topics | | The topics. Required. |

Each topic has a `pattern` (a topic filter, "#" when left out), a `direction` (`out`, `in` or `both`, default `out`), a `qos` (the highest QoS used, default 0) and a `local-prefix` and `remote-prefix`. A topic is `local-prefix` + topic on the internal broker and `remote-prefix` + topic on the other broker. With the example above, `vscp/temp` here is `home/vscp/temp` there, and `to-home/lamp` there is `cloud/lamp` here.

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

## Compared with Mosquitto

What works as in Mosquitto: the MQTT protocol versions and features above, `mosquitto_passwd` files, ACL files, listeners with mount points, `use_identity_as_username`, `use_username_as_client_id`, bridges, $SYS and persistence.

What the internal broker does not have:

* Plugins, the dynamic security plugin and `$CONTROL` topics
* MQTT 5 enhanced authentication (the AUTH packet). A client that asks for an authentication method is refused with "bad authentication method".
* TLS-PSK
* Per-listener users and ACLs (`per_listener_settings`). Users and ACLs are the same for all listeners.
* Bridge round robin between several addresses, `try_private` and lazy or once start types

## Testing

The source has tests of the broker: unit tests of the packet code, topics, users, ACLs and the broker itself, and tests against a running daemon with the Mosquitto clients, which cover all listener types, TLS, client certificates, persistence over a restart and a bridge between two daemons.

```bash
cmake -S . -B build -DMQTTVSCPD_BUILD_TESTS=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

The tests need googletest, and for the tests against the daemon `mosquitto_pub`, `mosquitto_sub`, `openssl` and Python 3.

[filename](./bottom_copyright.md ':include')

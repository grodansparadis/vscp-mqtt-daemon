# Changes in vscp-mqtt-daemon

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

- Dynamic security: loading the file is all or nothing. A file with an error part way through (a bad ACL, a value of the wrong type) left the clients, groups and roles read before the error in place and dropped the rest; the configuration is now built aside and only replaces the current one when the whole file is valid
- The dynamic security file (password hashes) and the broker persistence file (queued messages) are created readable by their owner only (0600); they got the process umask, usually 0644. On Windows they are replaced with MoveFileEx, so a failed replace no longer deletes the old file
- Plugins: what a plugin gives the broker is checked as a client's PUBLISH would be. A Mosquitto plugin's message hook could return a wildcard or empty topic or a QoS above 2, and both plugin interfaces accepted payloads too big for a packet (over 256 MiB, encoded with a broken length) and, for the native interface, a user name that is not UTF-8; such messages and values are refused. Topic names from bridges, rewrites and plugins must be UTF-8 too (a client closes the connection on one that is not)
- The GUID made from the MAC address (no `guid` in the configuration) used only `eth0` on Linux, so on systems with other interface names (`enp2s0`, `end0`, `wlan0`) it fell back to the IP address. `eth0` is still used when there is one, so existing GUIDs do not change; otherwise the first interface in name order with a factory assigned address, then one with a locally administered address (bridges, docker). On macOS an interface without an address could crash the lookup

- Docs: rewrote the setup guide (`docs/setting_up_the_system.md`) for the
  current packages, apt repository, service, macOS and Windows downloads,
  build and internal broker
- Docs: corrected the startup switches page and the man page (options,
  defaults, files and signals of mqttvscpd)
- Configuration: added the missing `/` after `{{guid}}` in the example
  publish topics of `mqttvscpd.json`
- Configuration: `mqttvscpd.json.min-example` uses the shared database folder
  `/var/lib/vscp`

## v26.12.187 - 2026-12-30

- Docs: link to the documentation at the top of the README
- Broker security fix: a persistent session (clean start not set) could be resumed by another user with the same client identifier, who then got the messages queued for the first user and its subscriptions. Now a session is resumed only by the user that made it; for another user a new session is started (logged)
- Broker security fix: with a `mount-point`, a topic of up to 65535 bytes became longer than MQTT allows once the mount point was put in front, and was sent with a wrong length, so a client could put packets of its own into the stream to other subscribers. Such a publish, or a will with such a topic, is now refused
- Broker security fix: a dynamic security ACL pattern with `%c` or `%u` was matched with the client identifier or user name put in as it is, so a client named `+` or `#` matched every client's topics and one with a `/` reached into another client's levels. Such a value, or an empty one, now makes the pattern match nothing (as Mosquitto does, CVE-2017-7650)
- Broker security fix: SCRAM told an unknown user apart from a wrong password (the challenge failed at once); now an unknown user gets a made-up challenge and fails only at the proof, and an iteration count above 10 000 000 is refused. A refused CONNECT no longer sends the internal reason text to the client (only "Bad user name or password" or "Not authorized"), and a refused address gets the same reason code as a bad password
- Broker fix: crashes from clients: a topic or filter with very many levels overflowed the stack (matching and freeing the subscription tree are no longer recursive, and topics and filters longer than 65535 bytes are refused); a `rewrite` rule with a regular expression on the client identifier or user name overflowed the stack on long values (values over 1024 bytes no longer match, and the message is dropped); a bridge topic that matched the parent level of a `#` pattern (`r` for `r/#`) threw an exception; a dynamic security command with a value of the wrong type (`"count": "ten"`) threw an exception (now an error reply, and the other commands of the request still run)
- Broker fix: service durations with more than 19 digits threw an exception; long values now saturate. Client identifiers assigned by the broker come from OpenSSL's random generator (they came from `std::mt19937_64`, which can be predicted), and the internal user's secret no longer falls back to a value from the clock when there is no randomness (the daemon stops instead)
- Broker fix: a bridge could send a message twice, or break its connection (the remote then dropped it), when messages went out while it was connected: libmosquitto was not told that two threads use the bridge's client (`mosquitto_threaded_set`), so both wrote to the socket. Seen on macOS (ServiceNetTest.BridgePrefixParentLevel)
- Fix: `runasuser` is fail-closed: an unknown user, or a failed `initgroups()`, `setgid()` or `setuid()`, now stops the daemon at start (before, it logged an error and went on as root). The supplementary groups of root are dropped. Nothing is done when the daemon already runs as that user
- Fix: the pid file is `/var/run/mqttvscpd.pid`; it was `/var/run/vscpd.pid`, the pid file of vscp-tcpip-daemon, which mqttvscpd overwrote and removed. It is removed at exit only if the daemon wrote it. The signal handlers only set flags (they called `fprintf` and could hang)
- Fix: reloading a configuration with a value of the wrong type (`"enable": "yes"`) ended the daemon; now the reload fails with an error and the daemon goes on. A configuration without `level1` or `level2` drivers ended the daemon at start
- Fix: the drivers list published on `.../drivers` was not valid JSON when a driver's name or path held a quote or a backslash; it is now made with a JSON library. The driver count (`getCountDrivers`) was wrong
- Fix: the GUID made from the IP address (when no GUID is configured and there is no `eth0`) read 8 bytes of a 4 byte address, had them in reverse order, and could write past a buffer: now it has the address in network order. **On such hosts the made GUID changes**; configure a GUID to keep the old one
- Fix: the encryption key is no longer written to the log, a socket was not closed when the MAC address was read, driver libraries are unloaded when a driver fails to start, the periodic work uses a monotonic clock (a change of the system time could stop it), and two driver log messages had a wrong format and threw
- Code: comments for the source files (file overviews, functions and classes), and license headers restored in `mqtt_plugin.cpp`, `mqtt_plugin.h` and `mqtt_dynsec.h`
- Test: Topic.MaximumLength, Topic.DeepFilter, DynSec.WrongValueTypes, DynSec.PatternValuesWithWildcards, Service.Durations, ServiceNetTest.BridgePrefixParentLevel, HookBrokerTest.RewriteLongClientId, BrokerTest.MountPointTopicTooLong, BrokerTest.SessionNotResumedByAnotherUser. The test client no longer waits forever when other packets come before a SUBACK

- CI: a release workflow (`.github/workflows/release.yml`): a pushed version tag builds everything with the build workflows, checks the checksums and every Debian package (bookworm, trixie and Ubuntu; amd64, arm64, armhf), names the files by distribution as before, publishes the release with its section of README_CHANGES.md as the notes, and starts the PDF manual. Run by hand it is a dry run
- Test: ServiceNetTest.BridgePrefixParentLevel publishes on the remote broker again until the message comes in (it failed on macOS when the bridge reconnected before its subscription was in place)

## v26.12.177 - 2026-12-28

- Broker: a subscriber that reads slower than messages come no longer makes the daemon keep QoS 0 messages for it up to 64 MB (with seconds of delay): when `max-queued-messages` (1000) messages, or `max-queued-bytes`, wait to be sent to it, more QoS 0 messages for it are dropped and counted in `$SYS/broker/publish/messages/dropped`, as Mosquitto does. Under overload the daemon used 26 MB instead of more than 200 MB
- Docs: docs/internal_mqtt_broker_performance.md, the broker's capacity (measured, and compared with Mosquitto), and the load tool `mqtt-bench` (tests/bench, built with the tests)
## v26.12.171 - 2026-12-27

- vscp library b77097bc: VSCP event dates read from JSON and XML were one month late (also in templates and the VSCP rights checks of the broker), and the legacy JSON key `vscpObId` is read
- Broker: plugin interface version 2 with hooks at each step: connecting (refuse, change the user name), validating, connected, subscribe, unsubscribe, message in (change the topic, payload, QoS or retain, or drop it, before it is routed), message out (change a message for one receiver, or skip it), disconnected, tick and reload. Plugins get an API to publish, kick clients, change messages, set variables and use templates. The `hooks` list of a plugin turns hooks off. Version 1 plugins still load
- Broker: templates with Mustache syntax (`{{topic.1}}`, `{{clientid}}`, `{{json.a.b}}`, `{{vscp.class}}`, `{{vscp.value}}`, `{{isotime}}`, `{{env.X}}`, filters, sections), compiled once, and `variables` in the configuration
- Broker: `rewrite` rules that change topics and payloads with templates, or drop messages, for messages in or (per receiver) out, without a plugin
- Broker: Mosquitto plugins (interface version 5, Linux and macOS) with `"type": "mosquitto"`, such as Mosquitto's own dynamic security plugin: basic and extended authentication, ACL checks, PSK keys, $CONTROL topics, message changes, tick, disconnect and reload events
- Broker: Mosquitto's `$CONTROL/broker/v1` (`listPlugins`, `listListeners`) with `enable-control-api`, and `{"error":"endpoint not available"}` for other `$CONTROL` topics
- Broker: example plugins for each hook (`examples/broker/plugins`), example configurations (`examples/broker/config`) and docs/internal_mqtt_broker_examples.md, all built and checked by the tests
- Broker: `vscp_rights` of plugins' clients is the anonymous rights for anonymous clients (was 0), and `VSCP_BROKER_RIGHT_*` constants are in `vscp_broker_plugin.h`
- Broker: templates handle VSCP events with a nanosecond time stamp (frame version 1): `{{vscp.datetime}}` is right for them and `{{vscp.timestamp_ns}}` is new
- Broker: a rewrite rule with only `last` keeps messages away from the rules after it
- Broker: without `round-robin`, a bridge on another address checks the first address every `primary-retry` seconds (5) and moves back to it when it answers, as Mosquitto does

## v26.12.159 - 2026-12-26

- New: an optional internal MQTT broker, so no separate broker (such as Mosquitto) is needed. Turn it on with `"broker": { "enable": true }`; the daemon and each driver use it when their `mqtt` `host` is `"internal"`, empty or not given, and other brokers as before. MQTT 3.1, 3.1.1 and 5.0 with QoS 0-2, retained messages, wills (with will delay), persistent sessions, shared subscriptions, subscription identifiers, topic aliases and message expiry. Listeners for MQTT, MQTT over TLS (client certificates, certificate name as user name), WebSockets, secure WebSockets and Unix sockets, each with an optional mount point and connection limit. Users are the `remoteuser` users of the configuration, as in the VSCP TCP/IP daemon (argon2 passwords from vscp-mkpasswd, privileges, allowed remotes, allowed events and filters), plus Mosquitto password files. ACLs as JSON or a Mosquitto ACL file, VSCP send and receive rights for VSCP event payloads, $SYS topics, persistence to disk, and bridges to other brokers. See docs/internal_mqtt_broker.md
- Build: needs libsodium (libsodium-dev, Homebrew libsodium, vcpkg libsodium) and C++17
- Broker: MQTT 5 enhanced authentication with SCRAM-SHA-512 and re-authentication, for `$7$` password-file users and dynamic security clients
- Broker: TLS-PSK listeners (`psk-hint`, `psk-file`, PSK identity as user name); bridges can use TLS-PSK too
- Broker: users, ACLs and PSK keys per listener (`per-listener-settings`)
- Broker: dynamic security compatible with Mosquitto's plugin: clients, groups, roles and default access managed with `mosquitto_ctrl dynsec` over `$CONTROL/dynamic-security/v1`, kept in Mosquitto's JSON file format
- Broker: plugins, shared libraries with a C interface (`src/broker/vscp_broker_plugin.h`) that check logins, topic access, unsubscribes and messages, and get client events
- Broker: Mosquitto bridges that connect with `try_private` get no loops and the retain flag as published
- Broker: bridges with several addresses (`addresses`, `round-robin`), the start types `automatic`, `lazy` (`threshold`, `idle-timeout`) and `once`, and a queue for messages while the bridge is down (`queue-size`)
- New: `systemctl reload mqttvscpd` (SIGHUP) reloads the users, password, ACL and PSK files of the internal broker; clients of removed users are disconnected and the others get their new rights. SIGHUP used to stop the daemon
- New: when the MQTT broker can not be reached at start, the daemon and each driver try again (every 2 s, doubling up to 60 s) instead of stopping
- Fix: the rights `l2ctrl-events` and `hlo-events` are separate bits: `hlo-events` is 0x00080000 (it was 0x00040000, the same as `l2ctrl-events`). The `driver` privilege has both; `user` has `l2ctrl-events` only. The VSCP TCP/IP daemon got the same change
- Fix: build against vscp 03b5b5ce (was dedd2a08b): the MQTT client frees its libmosquitto connection when it disconnects or is deleted (it was never freed), and can connect again after a failed connect
- Fix: compiler warnings in the daemon (unused callbacks and variables)
- debug/linux/mqttvscpd.json has a `remoteuser` and a (disabled) `broker` block for development
- Tests: unit tests of the broker and tests against the running daemon with the Mosquitto clients (`-DMQTTVSCPD_BUILD_TESTS=ON`, `ctest`); CI runs them on Linux, macOS and Windows

## v26.12.145 - 2026-12-23

- Fix: a log file that cannot be opened no longer stops the daemon: it is reported, and the daemon logs without it. The log file is only opened when file logging is enabled.

## v26.12.141 - 2026-12-18

- Docs: install with apt from the VSCP apt repository, https://apt.vscp.org
- CI: Debian amd64 packages for bookworm and trixie, built in Debian containers (only Ubuntu x64 packages were built before, so Debian amd64 had no package of its own)
- README: install with apt from the VSCP apt repository, https://apt.vscp.org

## v26.12.131 - 2026-12-17

- Raspberry Pi packages for both Debian releases: `_bookworm` and `_trixie` (Raspberry Pi OS 13). The armhf package did not install on trixie: trixie renamed libssl3 and libcurl4 (libssl3t64, libcurl4t64), and on 32-bit ARM they are not compatible with the old ones. CI builds each architecture in a bookworm and a trixie container
## v26.12.128 - 2026-12-17

- Build against vscp dedd2a08b (was 1071f20f5). Fixes the MQTT connection: the clean-session flag and the last-will QoS and retain flags were never set unless they were in the configuration, so without "bcleansession" the CONNECT packet now and then had random flag bits and the broker refused it ("Invalid Will QoS"). Clean session now defaults to false, as documented. Also brings the newer class and type definitions and the vscp TCP client and MDF fixes

## v26.12.126 - 2026-12-17

- The database code (class and type tokens, the main database with the discovery table) is the same as in the VSCP daemon (src/vscp_database.*), so both daemons can share /var/lib/vscp/vscp.sqlite3 at the same time: tables are created if they are missing, a busy timeout waits for the other daemon, and a node the other daemon recorded is not added twice. The daemon starts also when the main database cannot be created. The package keeps the class and type database in /usr/share/mqttvscp/database and installs it in /var/lib/vscp unless a newer one is there (a file there owned by both packages would make them conflict)
- The databases are in /var/lib/vscp, shared with the VSCP daemon (classtypedb /var/lib/vscp/vscp_events.sqlite3, maindb and discoverydb /var/lib/vscp/vscp.sqlite3); they were in /var/lib/vscp/mqttvscpd. New script mqttvscpd-move-databases moves existing databases and updates /etc/vscp/mqttvscpd.json after asking (a copy of the file is kept); the Debian package runs it on upgrade when it can ask
- Docs: daemon names and paths that read "mqttmqttvscpd::" and "mqttvscpd:.json" are fixed

## v26.12.109 - 2026-12-01

- Build against vscp v26.12.1.3 (was d75d4f5c6). For the daemon this means among others: the `zone` in the JSON measurement block of CLASS2.MEASUREMENT_STR/FLOAT events is data byte 1 (it was the subzone), and floating point measurement values are read and written MSB first, as the specification says
- CI: GitHub Actions off the deprecated Node 20 runtime

## v26.11.103

- Build against the latest vscp master (d75d4f5c6)
- Man pages: only mqttvscpd(8) is built (with pandoc) and installed. Removed the generated pages, old scripts and the copied pages for commands and files the daemon does not have
- Add scripts/download-artifacts.sh to download and verify the newest CI build artifacts
- Fixed info image (e434539)
- Changed repository image (982270f)
- Initial plan (b4ad57f)
- Workflow version update (8490992)
- third party folder removed (644d02e)
- Fixed editing (fb3bc7a)
- Removed custom UDP logging (27825dd)
- Updated install section (4e69705)
- Changed to an earlier runner for the Linux build (952ccfc)
- Testing with other image (0835495)
- Testing raspberry pi build on bookworm (2bd557d)
- Added debug messages (fdf1428)
- Removed unneeded trace msg (2f7b089)
- Removed space that made version extracting fail (7465538)
- Added hex/ocytal/binary driver flag functionality (19386cf)
- Adding debug info to config read (c09d8bb)
- Fixed formatting error (b8dd112)
- Added curl to deps (483e75c)
- Removed junk (0b57dbe)
- VSCPD_DEFAULT_CONFIG_FILE now ponts to /etc/vscp (f6cb584)

## v26.09.70 - 2026-09-11

- Fixed versioning (9cc6ecf)
- Harden Windows NSIS install step against transient choco failures (f4ec7fc)
- Fix Windows CI pch.h include path for VSCP targets (3304cf6)
- Fix Windows vscp_sockettcp include path for pch.h (045be7b)
- Initial plan (3c22b05)
- Added batch (4321007)
- Removed history page (is redundant) (a8bddbc)
- Made bottom logon smaller (3d91b0f)
- Fixed versioning format (ed3ec86)
- Fixed CI artifact versioning (093de0d)
- Renamed (27e0856)
- Define optarg for MSVC builds (a85c4a8)
- Remove generated packaging artifacts from repository (69ae418)
- Include VSCP runtime libraries in package install (efec74c)
- Initial plan (bc1d40b)
- Added extra handling for unix timestamp (f67ef65)
- removed terminating breaks in driver receive loop (afd43ce)
- Updated submodules to latest (a3830cf)
- CI artifacts now use the correct naming (85626b2)
- Digest files (sha256) is now cretaed (3c63da8)
- Fixes potential lock/race points (9060269)
- Fixed memory leaks (36523b9)
- Validate normalized SARIF run count in CI (468a358)
- Preserve numeric run order before SARIF cap (405a50e)
- Make Codacy SARIF truncation deterministic (6ebabea)
- Limit Codacy SARIF upload to 20 runs (c1f72ac)
- Fix Codacy SARIF upload category collision (9cfd1e4)
- Initial plan (7a31311)
- Added Raspberry Pi OS info (8216097)
- Renamed CI artifacts (f02e86a)
- Added code analysing CI (9b2b2c2)
- Separated CI's to one for each platform (dbdc552)
- Index for server name <-> GUID now under topic vscp-daemon (a8785ac)
- Message id is now logged for message publishing (87821a4)
- Debug flag removed (71da701)
- Added syslog and udp logging (a0b9373)
- Fixed missewd intellisearch paths (991504c)
- Debug flags file is now local (094257c)
- UDP debug system (b2c0bb6)
- Make Windows directory creation portable (2ee5bd9)
- Fix Windows CI generator selection (c0bc4e7)
- Fix Windows pthread target detection (28d630b)
- Fix Windows CI build (0d1b730)
- Updated json and vscp submodules to latest (3004543)
- Added local debug defines (235d10f)
- Log directory is now created if not available (f82467c)
- Added debug files (3c4781e)
- Changed daemon name in docs (cc4119a)
- Add trailing newline to update-version.sh (b1ed95e)
- Fix macOS sed compatibility in update-version.sh (a55a8a8)
- ...and 50 earlier commits (see `git log`)

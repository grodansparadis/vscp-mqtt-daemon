% MQTTVSCPD(8) VSCP MQTT Daemon
% Åke Hedman, the VSCP project
% January 1, 2027

# NAME

mqttvscpd - The VSCP MQTT Daemon

# SYNOPSIS

mqttvscpd [-s] [-c *file*] [-r *folder*] [-k *key*] [-d *flags*] [-v] [-g] [-h]

# DESCRIPTION

The VSCP MQTT daemon connects VSCP devices and drivers to MQTT. Level I and
level II drivers talk to the real world, and the daemon publishes their VSCP
events to one or more MQTT brokers and sends events that it receives from the
brokers to the drivers. It can also be the MQTT broker itself: an optional
internal broker (MQTT 3.1, 3.1.1 and 5, TLS, WebSockets, users, access
control, bridges and persistence) lets the daemon, its drivers and other MQTT
clients work without a separate broker.

On Linux the daemon is normally run by systemd as the service
**mqttvscpd.service**, as user *vscp*. It reads its configuration from
*/etc/vscp/mqttvscpd.json*.

# OPTIONS

-s
: Run in the foreground instead of as a background daemon. Terminate with ctrl+c.

-c *file*
: The configuration file. Default is */etc/vscp/mqttvscpd.json*.

-r *folder*
: The root folder for the daemon's own files. Default is */var/lib/vscp/mqttvscpd/*.

-k *key*
: The 32-byte encryption key as 64 hexadecimal characters, used instead of the key file.

-d *flags*
: Debug flags, hex (0x...) or decimal. They are only written to the log.

-v
: Print the version and exit.

-g
: Print copyright and license information and exit.

-h
: Print the available options and exit.

# SIGNALS

SIGHUP
: Reload the users and access rules (**systemctl reload mqttvscpd**).

SIGINT, SIGTERM
: Stop the daemon.

# FILES

*/etc/vscp/mqttvscpd.json*
: The configuration file.

*/etc/vscp/vscp.key*
: The encryption key.

*/var/lib/vscp/vscp_events.sqlite3*, */var/lib/vscp/vscp.sqlite3*
: The VSCP class and type database, and the daemon's database.

*/var/lib/vscp/drivers/level1*, */var/lib/vscp/drivers/level2*
: Drivers.

*/var/log/vscp/mqttvscpd.log*
: The log file.

# SEE ALSO

`vscpd` (8), `mosquitto` (8), `mosquitto_sub` (1), `mosquitto_pub` (1)

The manual is at <https://grodansparadis.github.io/vscp-mqtt-daemon/>.
The source code is at <https://github.com/grodansparadis/vscp-mqtt-daemon>.
The VSCP project homepage is <https://www.vscp.org>.

# COPYRIGHT

Copyright (C) 2000-2027 Ake Hedman, contributors, the VSCP project - MIT license.

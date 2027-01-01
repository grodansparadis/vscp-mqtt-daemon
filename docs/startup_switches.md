# Startup switches

## Command line switches

```
mqttvscpd [-s] [-c file] [-r folder] [-k key] [-d flags] [-v] [-g] [-h]
```

 | Switch | Description  |
 | :------: | ----------- |
 | -s     | Run in the foreground instead of as a background daemon, with messages in the terminal. Stop with **ctrl+c**. The systemd service uses this switch too, as systemd keeps the daemon in the background. |
 | -c     | The configuration file. **Default:** `/etc/vscp/mqttvscpd.json` on Linux and macOS, `C:\ProgramData\vscp\mqttvscpd.json` on Windows. |
 | -r     | The root folder for the daemon's own files. **Default:** `/var/lib/vscp/mqttvscpd/` on Linux and macOS, `C:\ProgramData\vscp\mqttvscpd\` on Windows. |
 | -k     | The 256-bit (32-byte) encryption key as 64 hexadecimal characters, used instead of the key file (`vscpkey` in the configuration file). |
 | -d     | Debug flags, hex (0x...) or decimal. They are only written to the log. |
 | -v     | Print the version of the VSCP MQTT daemon and exit. |
 | -g     | Print copyright and license information and exit. |
 | -h     | Print the available switches and exit. |

A typical test run on Linux, with the service stopped, is

```bash
sudo systemctl stop mqttvscpd
sudo -u vscp /usr/sbin/mqttvscpd -s -c /etc/vscp/mqttvscpd.json
```

[filename](./bottom_copyright.md ':include')

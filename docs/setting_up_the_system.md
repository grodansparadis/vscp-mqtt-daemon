# Setting up the system

The VSCP MQTT daemon (`mqttvscpd`) runs on Linux (including Raspberry Pi),
macOS and Windows. Setting it up takes three steps:

1. Install the daemon: from the VSCP apt repository, from a release download
   or built from source.
2. Give it an MQTT broker: its own [internal broker](internal_mqtt_broker.md)
   or an external one such as Mosquitto.
3. Edit the configuration file and start the daemon.

## Linux

### Install with apt (recommended)

Released packages are served by the signed VSCP apt repository
[apt.vscp.org](https://apt.vscp.org), for Debian and Raspberry Pi OS (bookworm
and trixie) and Ubuntu (jammy and noble). The package is called `mqttvscpd`.
Add the repository once:

```bash
curl -fsSL https://apt.vscp.org/vscp-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/vscp-archive-keyring.gpg >/dev/null
. /etc/os-release
echo "deb [signed-by=/usr/share/keyrings/vscp-archive-keyring.gpg] https://apt.vscp.org/ $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/vscp.list
sudo apt update
```

then install the daemon with

```bash
sudo apt install mqttvscpd
```

From then on `sudo apt upgrade` brings new releases. See the
[VSCP apt repository](https://github.com/grodansparadis/vscp/wiki/VSCP-apt-repository)
wiki page for more.

Debian and Raspberry Pi OS get packages for amd64, arm64 and armhf. Ubuntu
gets amd64 only.

### Install a downloaded package

Every release on the
[releases page](https://github.com/grodansparadis/vscp-mqtt-daemon/releases)
has a Debian package for each distribution and architecture:

| File name ends with | For |
| --- | --- |
| `-Linux-x64_bookworm.deb` | Debian 12 bookworm, 64-bit PC |
| `-Linux-x64_trixie.deb` | Debian 13 trixie, 64-bit PC |
| `-Linux-x64_ubuntu22.deb` | Ubuntu 22.04 jammy, 64-bit PC |
| `-Linux-x64_ubuntu24.deb` | Ubuntu 24.04 noble, 64-bit PC |
| `-Linux-arm64_bookworm.deb`, `-Linux-arm64_trixie.deb` | 64-bit Raspberry Pi OS and other arm64 boards |
| `-Linux-armhf_bookworm.deb`, `-Linux-armhf_trixie.deb` | 32-bit Raspberry Pi OS and other armv7 boards |

Take the package for your release: `cat /etc/os-release` shows it
(`VERSION_CODENAME`). Packages are not interchangeable between releases:
trixie renamed the OpenSSL and curl library packages, so a bookworm package
stops on trixie with "Depends: libssl3 but it is not installable". Install
with apt so that the dependencies are installed too, for example

```bash
sudo apt install ./mqttvscpd-26.12.187-Linux-x64_trixie.deb
```

Each file has a `.sha256` file next to it, and `SHA256SUMS` lists them all.

### What the package installs

| What | Where |
| --- | --- |
| The daemon | `/usr/sbin/mqttvscpd` |
| Configuration | `/etc/vscp/mqttvscpd.json` (kept on upgrade), with a short example in `/etc/vscp/mqttvscpd.json.min-example` |
| Encryption key | `/etc/vscp/vscp.key` (readable only by the `vscp` user) |
| Certificates | `/etc/vscp/certs` |
| Databases | `/var/lib/vscp/vscp_events.sqlite3` (the VSCP class and type database) and `/var/lib/vscp/vscp.sqlite3`, shared with the VSCP TCP/IP daemon |
| Daemon data (broker persistence and more) | `/var/lib/vscp/mqttvscpd` |
| Drivers | `/var/lib/vscp/drivers/level1` and `/var/lib/vscp/drivers/level2` |
| Log | `/var/log/vscp/mqttvscpd.log`, rotated by logrotate |
| Service | `/lib/systemd/system/mqttvscpd.service` |
| Helper programs | `/usr/bin/download-event-db`, `/usr/bin/vscp_eth_to_guid`, `/usr/bin/vscp_ip_to_guid`, `/usr/sbin/mqttvscpd-move-databases` |

The package also creates the system user and group `vscp`, which the daemon
runs as, and enables and starts the service. More on the layout is in
[Files and directory structure](files_and_directory_structure.md).

Versions before the databases moved kept them in `/var/lib/vscp/mqttvscpd`.
On an upgrade the package runs `mqttvscpd-move-databases`, which offers to
move them and update the configuration file. You can run it yourself later:
`sudo mqttvscpd-move-databases`.

### Start, stop and check the service

```bash
sudo systemctl status mqttvscpd     # is it running?
sudo systemctl restart mqttvscpd    # after a change to the configuration file
sudo systemctl reload mqttvscpd     # reload users and access rules only
sudo systemctl stop mqttvscpd
sudo systemctl disable mqttvscpd    # do not start at boot
journalctl -u mqttvscpd -f          # follow the service log
```

The service runs `/usr/sbin/mqttvscpd -s -c /etc/vscp/mqttvscpd.json` as user
`vscp`, tells systemd when it is ready (`Type=notify`) and is restarted 20
seconds after a crash.

### Run it in a terminal

To see why the daemon does not start, stop the service and run the daemon in
the foreground as the `vscp` user. Messages are then written to the terminal:

```bash
sudo systemctl stop mqttvscpd
sudo -u vscp /usr/sbin/mqttvscpd -s -c /etc/vscp/mqttvscpd.json
```

Stop it with **ctrl+c**. The daemon becomes the user named by `runasuser` in
the configuration file. So if you start it as root, it switches to that user,
and it stops if the user does not exist. If you start it as another user, it
cannot switch, so start it as that user or set `runasuser` to `""`.

The command line options are:

| Option | Meaning |
| --- | --- |
| `-s` | Run in the foreground instead of as a background daemon. |
| `-c file` | The configuration file. Default `/etc/vscp/mqttvscpd.json` (`C:\ProgramData\vscp\mqttvscpd.json` on Windows). |
| `-r folder` | The root folder for the daemon's files. Default `/var/lib/vscp/mqttvscpd/`. |
| `-k key` | The 32-byte encryption key as 64 hexadecimal characters, instead of the key file. |
| `-d flags` | Debug flags (only logged). |
| `-v` | Print the version and exit. |
| `-g` | Print the license and exit. |
| `-h` | Print help and exit. |

See also [Startup switches](startup_switches.md) and
[Solving problems](solving_problems.md).

## Raspberry Pi

The daemon runs on every Raspberry Pi with Raspberry Pi OS, and setting it up
is the same as on other Linux systems: use apt, or take the `arm64` or
`armhf` package for your release from the releases page.

- **arm64** is for the 64-bit Raspberry Pi OS.
- **armhf** is for the 32-bit Raspberry Pi OS (armv7 with hardware floating
  point).

`dpkg --print-architecture` shows which one you have (`arm64` or `armhf`), and
`cat /etc/os-release` shows the release (bookworm or trixie).

The same packages work on other boards with Debian bookworm or trixie, such
as BeagleBone.

## macOS

Each release has `mqttvscpd-<version>-Darwin-arm64.tar.gz` (and a `.zip`) for
Macs with Apple silicon. The archive has the installed layout under
`usr/local`:

| What | Where in the archive |
| --- | --- |
| The daemon | `usr/local/sbin/mqttvscpd` |
| Libraries | `usr/local/lib/libvscp_*.dylib` |
| Configuration and key | `usr/local/etc/vscp/mqttvscpd.json`, `usr/local/etc/vscp/vscp.key` |
| Databases and certificates | `usr/local/share/mqttvscp/` |
| Man page | `usr/local/share/man/man8/mqttvscpd.8` |

The daemon uses libraries from [Homebrew](https://brew.sh). Install them, and
then the files:

```bash
brew install mosquitto libsodium openssl expat cjson
tar -xzf mqttvscpd-26.12.187-Darwin-arm64.tar.gz
sudo cp -R mqttvscpd-26.12.187-Darwin-arm64/usr/local/ /usr/local/
```

The configuration file has Linux paths (`/var/lib/vscp`, `/var/log/vscp`) and
runs as user `vscp`. Create the folders or change the paths, and set
`runasuser` to `""` or to an existing user. Copy the class and type database
in place:

```bash
sudo mkdir -p /var/lib/vscp/mqttvscpd /var/log/vscp
sudo cp /usr/local/share/mqttvscp/database/vscp_events.sqlite3 /var/lib/vscp/
```

Then run the daemon in the foreground:

```bash
sudo /usr/local/sbin/mqttvscpd -s -c /usr/local/etc/vscp/mqttvscpd.json
```

No launchd service is installed. To start the daemon at boot, write a
launchd property list that runs the command above.

## Windows

Each release has an installer, `mqttvscpd-<version>-Windows-x64.exe`, and a
`.zip` with the same files, for 64-bit Windows. The installer puts the files
in `C:\Program Files\vscp`:

| What | Where |
| --- | --- |
| The daemon and its DLLs | `bin\mqttvscpd.exe` |
| Configuration and key | `config\mqttvscpd.json`, `config\vscp.key` |
| Databases and certificates | `share\mqttvscp\` |

Without `-c` the daemon reads `C:\ProgramData\vscp\mqttvscpd.json`. Copy the
configuration file there, or give its path with `-c`. The configuration file
has Linux paths: change the database, key, certificate and log paths to
Windows ones. `runasuser` is not used on Windows. Then run the daemon in a
terminal:

```powershell
& "C:\Program Files\vscp\bin\mqttvscpd.exe" -s -c C:\ProgramData\vscp\mqttvscpd.json
```

The daemon is not a Windows service itself. To run it as one, use a service
wrapper such as [NSSM](https://nssm.cc/) or
[WinSW](https://github.com/winsw/winsw), with the command above.

## Build from source

The source is on [GitHub](https://github.com/grodansparadis/vscp-mqtt-daemon).
Take a release tag for a production system. The main branch has the newest
code.

```bash
git clone https://github.com/grodansparadis/vscp-mqtt-daemon.git
cd vscp-mqtt-daemon
```

No submodules are needed: CMake downloads the VSCP common code and its
third-party libraries when it configures the build.

### Linux

Install the build tools and libraries (Debian, Ubuntu and Raspberry Pi OS):

```bash
sudo apt install build-essential cmake pkg-config git \
  libmosquitto-dev libsodium-dev libssl-dev libsqlite3-dev libsystemd-dev \
  libexpat1-dev libcurl4-openssl-dev pandoc
```

`pandoc` builds the man pages. Without it, add `-DMQTTVSCPD_BUILD_MANPAGES=OFF`
to the first cmake command below. Then build:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The best way to install your own build is as a Debian package. The package
creates the `vscp` user and the folders, installs the service and starts it,
as a released package does:

```bash
cd build
cpack -G DEB
sudo apt install ./mqttvscpd-*.deb
```

`sudo cmake --install build` also works, but only copies files. It installs
to `/usr/local` by default, while the service file runs `/usr/sbin/mqttvscpd`
and the package scripts are not run. Use `-DCMAKE_INSTALL_PREFIX=/usr` when
you configure, and create the `vscp` user and the folders yourself.

To build and run the tests of the internal broker:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMQTTVSCPD_BUILD_TESTS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The tests need `libgtest-dev` and `mosquitto-clients`.

### macOS

```bash
brew install openssl expat mosquitto curl cjson libsodium pkgconf
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$(brew --prefix openssl);$(brew --prefix expat);$(brew --prefix mosquitto);$(brew --prefix curl);$(brew --prefix cjson);$(brew --prefix libsodium)"
cmake --build build --parallel
```

`cd build && cpack` makes the `.tar.gz` archive.

### Windows

You need Visual Studio (with C++) and [vcpkg](https://vcpkg.io). vcpkg
installs the libraries listed in `vcpkg.json` when CMake configures:

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=C:/src/vcpkg/scripts/buildsystems/vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release --parallel
```

Change the vcpkg path to where you installed it. `cd build; cpack -C Release`
makes the `.zip` archive, and also the installer when
[NSIS](https://nsis.sourceforge.io) is installed.

## The MQTT broker

The daemon needs an MQTT broker. It can be the daemon's own:

- **The internal broker.** Set `enable` to `true` in the `broker` section of
  the configuration file, and point the `mqtt` section (`host`, `port`, `user`
  and `password`) at it. It supports MQTT 3.1, 3.1.1 and 5, TLS, WebSockets,
  users, access control, bridges and persistence. See
  [The internal MQTT broker](internal_mqtt_broker.md).
- **An external broker**, such as [Mosquitto](https://mosquitto.org), on the
  same machine or elsewhere. Set `host` and `port` in the `mqtt` section. To
  install Mosquitto on Debian, Ubuntu or Raspberry Pi OS:
  `sudo apt install mosquitto`. See
  [Setting up a Mosquitto MQTT broker](mosquitto_set_up_broker.md).

The installed configuration file points at the public test broker
`test.mosquitto.org`. That is fine for a first try, but anyone can read what
is sent there, so use your own broker for real work.

To watch and send messages, install the Mosquitto command line clients
[mosquitto_sub](https://mosquitto.org/man/mosquitto_sub-1.html) and
[mosquitto_pub](https://mosquitto.org/man/mosquitto_pub-1.html), which most
examples in this documentation use:

```bash
sudo apt install mosquitto-clients
mosquitto_sub -h localhost -t 'vscp/#' -t 'vscp-daemon/#' -v
```

This shows the events that the installed configuration publishes
(`vscp/...`) and the daemon's own status topics (`vscp-daemon/...`).

[VSCP Works](https://github.com/grodansparadis/vscp-works-qt) and
[MQTT Explorer](http://mqtt-explorer.com/) are graphical tools for the same
work.

## Next step

Read [The configuration file](configuring_the_vscp_daemon.md) to set the
daemon's GUID, broker, topics and drivers.

[filename](./bottom_copyright.md ':include')

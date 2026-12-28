# vscp-mqtt-daemon

![License](https://img.shields.io/badge/license-MIT-blue.svg)
[![CI Codacy](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-codacy.yml/badge.svg)](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-codacy.yml) [![CI Linux](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-linux.yml/badge.svg)](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-linux.yml) [![CI macOS](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-macos.yml/badge.svg)](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-macos.yml)  [![CI Windows](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-windows.yml/badge.svg)](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-windows.yml)  [![CI Raspberry Pi](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-raspberry-pi.yml/badge.svg)](https://github.com/grodansparadis/vscp-mqtt-daemon/actions/workflows/ci-raspberry-pi.yml)


![](./docs/images/vscp-mqtt-daemon.jpeg)

**Documentation:** <https://grodansparadis.github.io/vscp-mqtt-daemon/>

There are currently two daemons (servers) for the VSCP protocol. The VSCP MQTT daemon (**vscp-mqtt-daemon**) and the [VSCP tcp/ip daemon (vscp-tcpip-daemon)](https://github.com/grodansparadis/vscp-tcpip-daemon). They manily differ in the way they expose VSCP events.

The **vscp-mqtt-daemon** is oriented around the MQTT protocol. It can be used to connect different VSCP transports semlessly to a MQTT server or to many MQTT servers and get data from a MQTT server. It support all level I and level II drivers. It can also be the MQTT broker: an optional [internal MQTT broker](docs/internal_mqtt_broker.md) (MQTT 3.1, 3.1.1 and 5, TLS, WebSockets, users, ACLs, bridges and persistence) lets the daemon, its drivers and other MQTT clients work without a separate broker such as Mosquitto

The **vscp-tcpip-daemon** export the VSCP tcp/ip link protocol and can just as the __vscp-mqtt-daemon__ connect to different VSCP transport mechanism but instead of transfering data to a MQTT server it serves other devices through it's own server interface. It support all level I and level II drivers. As there is a MQTT driver ([vscpl2drv-mqtt](https://github.com/grodansparadis/vscpl2drv-mqtt)) it is also possible to connect to MQTT servers with this daemon.

This repository is for the __vscp-mqtt-daemon__.  The vscp-mqtt-daemon is available for Linux, Windows and Macintosh. Binaries is available for all platforms including Raspberrey Pi.

## Install

### With apt (Debian, Raspberry Pi OS, Ubuntu)

Released packages are served by the signed VSCP apt repository
[https://apt.vscp.org](https://apt.vscp.org), so `apt upgrade` brings new
releases. The package is called `mqttvscpd`:

```bash
curl -fsSL https://apt.vscp.org/vscp-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/vscp-archive-keyring.gpg >/dev/null
. /etc/os-release
echo "deb [signed-by=/usr/share/keyrings/vscp-archive-keyring.gpg] https://apt.vscp.org/ $VERSION_CODENAME main" \
  | sudo tee /etc/apt/sources.list.d/vscp.list
sudo apt update
sudo apt install mqttvscpd
```

The repository has bookworm and trixie (Debian and Raspberry Pi OS) and
Ubuntu jammy and noble. See the
[VSCP apt repository](https://github.com/grodansparadis/vscp/wiki/VSCP-apt-repository)
wiki page for more.

### Downloads

Binary installs for Linux, macOS, Windows and Raspberry Pi is available under [releases](https://github.com/grodansparadis/vscp-mqtt-daemon/releases) in the repository. For older releases check the [vscp main repository](https://github.com/grodansparadis/vscp).

## Build

Fetch the source code with

```bash
git clone https://github.com/grodansparadis/vscp-mqtt-daemon.git
```

The VSCP common sources and their third-party dependencies (nlohmann/json, Mustache, spdlog, maddy) are downloaded automatically by CMake (FetchContent) at configure time, so no submodules are needed. SQLite3 development files must be installed on the system (e.g. `libsqlite3-dev` on Debian/Ubuntu; included in the macOS SDK; `sqlite3` via vcpkg on Windows).

### Linux

```sh
sudo apt install build-essential cmake pkg-config libmosquitto-dev libsodium-dev libssl-dev \
                 libsqlite3-dev libsystemd-dev libexpat1-dev libcurl4-openssl-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release|debug
cmake --build build --parallel
```

### macOS

Install the required dependencies with Homebrew first.

```sh
brew install openssl expat mosquitto curl cjson libsodium pkgconf
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$(brew --prefix openssl);$(brew --prefix expat);$(brew --prefix mosquitto);$(brew --prefix curl);$(brew --prefix cjson);$(brew --prefix libsodium)"
cmake --build build --parallel
```

### Windows

Use `vcpkg` manifest mode with the repository `vcpkg.json`.

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64 `
	-DCMAKE_TOOLCHAIN_FILE=C:/src/vcpkg/scripts/buildsystems/vcpkg.cmake `
	-DVCPKG_TARGET_TRIPLET=x64-windows
cmake --build build --config Release --parallel
```

## Packages

Create binary packages with CPack after a successful build.

```sh
cd build
cpack -C Release
```

Default generators are:

- Linux: `TGZ` and `DEB`
- macOS: `TGZ`
- Windows: `ZIP` and `NSIS` when `makensis` is available

CI builds Linux packages for Ubuntu 22.04 and 24.04 (x64), Debian 12 bookworm and 13
trixie (amd64, in Debian containers), and Raspberry Pi OS bookworm and trixie (arm64
and armhf). Take the package that matches your release: trixie renamed the OpenSSL
and curl library packages, so a package built for another release may not install.

### Raspberry Pi

Raspberry Pi OS (or old Rasspian) can be 64-bit or 32-bit. We supply a binary for both as arm64 and armhf, for each Raspberry Pi OS release: take the `_trixie` package for Raspberry Pi OS 13 and `_bookworm` for 12. `cat /etc/os-release` shows the release (`VERSION_CODENAME`). Trixie renamed the OpenSSL and curl library packages (`libssl3t64`, `libcurl4t64`), so a bookworm package stops with "Depends: libssl3 but it is not installable" on trixie.

ARMHF stands for "ARM hard float", and is the name given to a Debian port for ARM processors (armv7+) that have hardware floating point support, which is found on most modern 32-bit ARM boards. ARM64 (also known as AArch64) is the 64-bit extension of the ARM architecture. Raspberry Pi unveiled the beta of its 64-bit version of its Debian-based OS alongside its then new 8GB Raspberry Pi 4 in mid-2020, and is now gradually becoming more commonplace.

In short, ARMHF is 32-bit, and ARM64 is 64-bit. You'll need to install the right version for your Raspberry Pi OS (formerly Raspbian).
 

>How do you know whether you're using the 32-bit or 64-bit version of Raspberry Pi OS or Raspbian?

If you have a Raspberry Pi 4, then you may have installed the 64-bit version of Raspberry Pi OS.

However, rather than guessing, there are a few commands you can run to find this out:

```bash
    sudo apt install lshw
    sudo lshw | head -6
``

The value of width indicates 32 or 64 (meaning 32-bit and 64-bit respectively).

## Versioning

Versioning is **year.month.patch** where year is last two digits of the release year and month is the two digits of the release month (01-12) and patch is a push counter that is updated on each push to the repositories main branch.

## License

The whole source code is published under the MIT license. Consider the different licenses of possible third party libraries too!

## Contribution
Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, shall be licensed as above, without any additional terms or conditions.

-----
Copyright (C) 2000-2026 Åke Hedman and contributors, the VSCP project - MIT license.

## Manual as PDF

The whole manual is available as a PDF:
[vscp-mqtt-daemon.pdf](https://github.com/grodansparadis/vscp-mqtt-daemon/releases/download/docs-latest/vscp-mqtt-daemon.pdf) (latest, made from the docs on main).
Every release includes the PDF manual of its own version, made by the
**PDF manual** workflow; see [docs/tools/README.md](docs/tools/README.md).

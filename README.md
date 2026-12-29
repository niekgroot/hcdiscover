# hcdiscover: HControl Discovery Tool

`hcdiscover.py` finds Harman HControl devices on the network and keeps a live log of them: when each device is discovered, when its details change, and when it stops responding.

It uses the same discovery mechanism as the AVX Manager and the MUSE VS Code Extension, and reads from devices but never changes anything on them. It asks controllers over secure HControl where they support it (see [Secure HControl](#secure-hcontrol)).

![hcdiscover discovering a MUSE controller on another subnet and the devices it lists](screenshot.png)

## Getting started

The tool needs Python 3.9 or later and nothing else: it uses only the Python standard library, so there are no packages to install. Run it from the directory that contains `hcdiscover.py`:

```shell
python hcdiscover.py
```

On macOS and Linux, use `python3` if `python` is not found.

Press **Enter** at any time to list the devices currently responding, and **Ctrl+C** to quit. The screen shows events as they happen; to show the date and time of each, add `--timestamps`. Nothing is written to disk unless you add `--log` (see [Troubleshooting](#troubleshooting)), so the tool can be run from any directory.

### Running it from any terminal

To run the tool by name from any terminal and folder, without typing its path, install it as a command:

```shell
python hcdiscover.py --install
```

Then open a new terminal and type `hcdiscover`, with any options; Tab completes the name after the first few letters. The command runs `hcdiscover.py` from where it is now, so changes to the script apply straight away. After moving the script, run `--install` again. To remove the command, run `python hcdiscover.py --uninstall`.

| System | What `--install` does |
|---|---|
| macOS and Linux | Adds a link named `hcdiscover` to `~/.local/bin`, the folder pipx and uv also use. If that folder is not on your PATH yet, as on a new Mac, it prints the line to add to your shell's startup file (for example `~/.zshrc`) |
| Windows | Adds a small `hcdiscover.cmd` to `%USERPROFILE%\.local\bin` that runs the script with the `py` launcher, and adds that folder to your user PATH. Works in Command Prompt and PowerShell. After Ctrl+C, Command Prompt may ask `Terminate batch job (Y/N)?`: either answer is fine |

If `XDG_BIN_HOME` is set, the command goes there instead. `--install` never replaces a file it did not make, and `--uninstall` leaves PATH as it is.

## Reading the output

```text
Discovering HControl devices...
  Local:     172.16.1.78 on en0 (172.16.1.0/24)
  Interval:  5s between rounds
Enter to list devices, Ctrl+C to quit

    #  IP Address      Name                            Model                   MAC Address       Serial Number     Firmware
+   1  172.16.1.74     CE-COM2-AB1041                  CE-Series               00:60:9F:AB:10:41 15500138485       1.2.3.0
+   2  172.16.1.88     MUSE-ABDC10                     MU-3300                 00:60:9F:AB:DC:10 15500158266       1.4.118
```

The header shows what is being discovered:

- **Local**: each network connection discovery is broadcast on, with its subnet.
- **Targets**: any extra addresses given with `--target` (see below).
- **Interval**: the pause between discovery rounds.
- **Children**: shown only with `--no-children` (see [Child devices hosted by a controller](#child-devices-hosted-by-a-controller)).

Lines wider than the window are cut at its edge and end in `…`, so they don't wrap (add `--wrap` to let them wrap). To choose the columns and their order, use `--columns`, for example `--columns ip,name,model,firmware` for a narrow window. The columns are `ip`, `name`, `model`, `class`, `mac`, `serial`, `firmware` and `status` (the device state, nearly always `Running`). All but `class` (the HControl device class) and `status` are shown by default. The notes (`via`, `child of`, `port`) always come last, and the log file always has every column.

With `--timestamps`, each line starts with the date and time, in the same format as the log file (see `--log`):

```text
Time                        #  IP Address      Name                            Model                   MAC Address       Serial Number     Firmware
2026-12-11 23:10:32,123 +   1  172.16.1.74     CE-COM2-AB1041                  CE-Series               00:60:9F:AB:10:41 15500138485       1.2.3.0
```

Each line starts with a mark:

| Mark | Meaning |
|---|---|
| `+` | Device discovered |
| `~` | Device reported new or changed details (name, model, MAC address, serial number, firmware or status) |
| `-` | Device disconnected: no reply for three rounds (about 17 seconds by default) |

## Example: a unit updating its firmware

The log continues from the example above while CE-COM2-AB1041 is updated from 1.2.3.0 to 1.2.12.0:

```text
-   1  172.16.1.74     CE-COM2-AB1041                  CE-Series               00:60:9F:AB:10:41 15500138485       1.2.3.0
+   1  172.16.1.74     CE-COM2-AB1041                  CE-COM2                 -                 -                 -            via 172.16.1.88
~   1  172.16.1.74     CE-COM2-AB1041                  CE-COM2                 00:60:9F:AB:10:41 15500138485       1.2.12.0     via 172.16.1.88
```

1. `-`: the unit stopped replying while it restarted.
2. `+`: it is back, still as `#1`. The controller at 172.16.1.88 listed it before it answered the broadcast, so the line shows `via` and the controller. The first reply only carried some details, so the rest show as `-`.
3. `~`: the full details arrived, with the new firmware version. The new firmware also reports its model as `CE-COM2` instead of `CE-Series`.

## Listing the devices

Press **Enter** while the tool runs to list every device currently responding:

```text
    #  IP Address      Name                            Model                   MAC Address       Serial Number     Firmware
    1  172.16.1.74     CE-COM2-AB1041                  CE-COM2                 00:60:9F:AB:10:41 15500138485       1.2.12.0     via 172.16.1.88
    2  172.16.1.88     MUSE-ABDC10                     MU-3300                 00:60:9F:AB:DC:10 15500158266       1.4.118
```

To discover for two rounds (about 10 seconds), print the list once and exit, use `--list`:

```shell
python hcdiscover.py --list
```

## Discovering other subnets and remote sites

By default discovery is broadcast on every network connection: Ethernet, Wi-Fi and VPN. Broadcasts do not pass through routers, so devices on other subnets need `--target`. This is the equivalent of **Managing Subnet Devices** in AVX Manager: as there, giving the IP address of an OMNI or MUSE is usually enough, because the devices it lists are discovered too (see [Devices behind a controller](#devices-behind-a-controller)). Targets are sent discovery in addition to the broadcast, and can be given as:

| Target | Example |
|---|---|
| Single address | `172.16.2.12` |
| Subnet broadcast address | `172.16.3.255` |
| Last-octet range | `172.16.3.1-254` |
| Full range | `172.16.3.1-172.16.4.254` |
| Subnet | `172.16.3.0/24` |

Separate several targets with commas, or repeat `--target`:

```shell
python hcdiscover.py --target 172.16.3.1-254,172.16.2.12
python hcdiscover.py --target 172.16.3.0/24 --target 172.16.4.255
```

To discover only the targets, for example a remote site over a VPN, without broadcasting on the local networks, add `--no-local`:

```shell
python hcdiscover.py --target 172.16.2.83 --no-local
```

```text
Discovering HControl devices...
  Local:     off (--no-local)
  Targets:   172.16.2.83 (1 address)
  Interval:  5s between rounds
Enter to list devices, Ctrl+C to quit

    #  IP Address      Name                            Model                   MAC Address       Serial Number     Firmware
+   1  172.16.2.83     MUSE-ABC991                     MU-1300                 00:60:9F:AB:C9:91 15500122222       1.4.87
+   2  172.16.2.81     N2622S-8B6DCA                   N2622S-SA               00:19:0B:8B:6D:CA N2622S15601302235 2.0.13.0     via 172.16.2.83
+   3  172.16.2.80     N2612S-8B725A                   N2612S-SA               00:19:0B:8B:72:5A N2612S15601302819 2.0.13.0     via 172.16.2.83
+   4  172.16.2.70     N2612S-000001                   N2612S-SA               00:19:0B:8B:FB:66 N2612S15601322429 2.0.21.0     via 172.16.2.83
```

Only the controller at 172.16.2.83 was targeted; the other devices were found through its device list.

Devices on other subnets reply directly to the computer's address, so they must be able to reach it over the network.

The tool follows changes to the computer's network connections while it runs. When a connection is added or removed, or its IP address changes (for example a USB Ethernet adapter plugged in, or Wi-Fi joining another network), discovery switches over by the next round. In the live view this is shown as `Network changed:` followed by the connections now used, and devices on a newly connected network are discovered.

### Larger systems

Each round sends discovery to every target, then pauses. For large ranges, lengthen the pause with `--interval` (in seconds, default 5). Devices are reported disconnected after three rounds without a reply, so a longer interval also means disconnected devices are reported later.

```shell
python hcdiscover.py --target 172.16.0.0/22 --interval 30
```

## Devices behind a controller

Controllers keep a list of the HControl devices they can see: MUSE controllers (model MU-…) and BSS Soundweb OMNI. When the tool discovers a controller, it asks for that list at the start of every round, and sends discovery directly to any listed device that is not already replying. This finds devices on subnets that the broadcast does not reach, without needing `--target` for them.

A listed device that does not answer keeps being sent discovery for as long as a controller lists it. Once it has gone three rounds without answering or being listed, the tool stops sending to it, until a controller lists it again. If a controller still answers discovery but its list cannot be fetched, the devices it listed keep being sent discovery until the controller itself disconnects. A controller found from its own announcements (see [the MUSE in a Soundweb OMNI](#the-muse-in-a-soundweb-omni)) stops being sent discovery the same way, once it stops announcing itself and answering. Addresses given with `--target` are always sent discovery.

The last column shows `via` and the controller that listed the device. A device on the local network can also show `via` a controller, if the controller listed it before it answered the broadcast, as in the [firmware update example](#example-a-unit-updating-its-firmware).

### Child devices hosted by a controller

A MUSE controller also hosts endpoints of its own, such as `idevice`, `led` and the drivers for devices it controls. They share the controller's IP address and do not answer discovery themselves, so they are listed from the controller's list, with the controller's IP address and `child of <controller IP>` in the last column. The Class column (`--columns` with `class`) shows the endpoint's driver. Child devices report no model of their own, and MAC address and serial number are left empty, as they would be the controller's:

```text
   12  172.16.2.113    MUSE-ABC991                     MU-1300                 00:60:9F:AB:C9:91 15500122222       1.4.87
   13  172.16.2.113    SoundwebLondonBLU-50v2-12088    -                       -                 -                 1.15.45      child of 172.16.2.113
   14  172.16.2.113    idevice                         -                       -                 -                 -            child of 172.16.2.113
   15  172.16.2.113    led                             -                       -                 -                 -            child of 172.16.2.113
```

A child device is reported disconnected when the controller stops listing it, or when the controller itself disconnects.

To leave child devices out, add `--no-children`.

### The MUSE in a Soundweb OMNI

A BSS Soundweb OMNI has a MUSE controller built in. It has the OMNI's IP address but is a device of its own, on HControl port 54197 instead of 4197, so it is shown on its own line with `port 54197` in the last column. Its child devices show `child of <IP address>:54197`:

```text
    5  172.16.2.241    OMNI256p-ACA6C0                 256p                    00:60:9f:ac:a6:c0 15500265720       2.2.294.9
   11  172.16.2.241    MUSE-ACA6C0                     Soundweb OMNI Processor 00:60:9F:AC:A6:C0 15500265720       2.2.294.9    port 54197
   17  172.16.2.241    SoundwebLondonBLU-50v2-12088    -                       -                 -                 1.15.72      child of 172.16.2.241:54197
```

On the OMNI's own subnet, the MUSE announces itself every 10 seconds and is discovered from that, as in AVX Manager. On other subnets, the tool sends discovery to port 54197 of every OMNI it finds. Any other controller that announces itself the same way, from a port other than 4197 with that port as its reply port, is discovered the same way; discovery requests from HControl tools such as AVX Manager are not mistaken for one.

### Secure HControl

Controllers are asked for the devices they can see and the endpoints they host via HControl on TCP port 4197, using secure HControl: the tool sends HControl's `starttls` command, and the rest of the connection is encrypted with TLS. This also works with controllers that have insecure HControl disabled. No login is needed.

If a controller does not support secure HControl, it is asked over plain HControl instead. That happens when it answers `starttls` with an error, closes the connection, or does not answer within 5 seconds. With `--log`, the log file records each controller that uses plain HControl, with the reason, and the tool keeps using plain HControl for it until it is restarted. If a controller accepts `starttls` but the TLS connection then fails, the tool does not switch to plain HControl: the controller's list is logged as failed and tried again the next round.

The controller's certificate is not checked, because controllers usually have a self-signed or privately issued certificate. The connection is encrypted, but the tool does not confirm the controller's identity.

## Acting as an HControl router for other tools

With `--proxy`, the tool also acts as an HControl router, the way a MUSE controller does. It answers discovery requests, and lists the devices it has found to any HControl client that asks, such as AVX Manager on another computer. AVX Manager fetches the device list of every router it finds, so through the proxy it also sees devices it can reach but cannot discover itself, for example on other subnets:

```shell
python hcdiscover.py --target 172.16.3.0/24 --proxy
```

The proxy is in a file of its own, `hcdiscover_proxy.py`, which must be next to `hcdiscover.py` (also when run through `--install`). Discovery itself needs only `hcdiscover.py`.

The header then shows the proxy:

```text
  Proxy:     router "hcdiscover-studio-mac" on all addresses, port 4197 (secure or plain HControl, self-signed certificate)
```

With `--log`, every list request is recorded in the log file, for example `Proxy: list of 12 devices sent to 172.16.1.50 (secure HControl)`.

What the proxy does and does not do:

- **It lists, it does not relay.** The list gives each device's own address, as controllers list the devices they see. Clients then talk to the devices directly, so they must be able to reach them; no traffic passes through this computer.
- **Child devices are not listed.** Controllers list only the endpoints they host themselves; a client finds a controller's children by asking that controller, which is in the list. The proxy never lists itself either.
- **Secure HControl.** Clients can switch the connection to TLS with `starttls`, as with a MUSE. To use your own certificate, put it in the tool's folder as a `.pem` file (the certificate, followed by any intermediate certificates), with its private key in a `.key` file or in the `.pem` itself: the first of each, by name, is used. Or give them with `--proxy-cert` and `--proxy-key`, from anywhere. Both must be PEM (text starting with `-----BEGIN`), and the key must not be encrypted. Without one, the proxy makes a self-signed certificate each time it starts (nothing is stored on disk). The header says which is used. `.pem` and `.key` files in the folder are left out of git. Plain HControl is accepted too, unless you add `--proxy-tls-only`.
- **Port.** The proxy uses port 4197. If another program on this computer already serves HControl on TCP port 4197, it uses port 54197 instead, as the MUSE in a Soundweb OMNI does, and says so in the header. Choose another with `--proxy-port`.
- **Exposure.** Anyone who can reach this computer can fetch the list of devices it has found. To serve only one network, give the addresses to serve on, for example `--proxy 172.16.1.102`.
- **Other controllers find it too.** A MUSE that discovers devices on the network lists the proxy as a device, as it would any other.

Other HControl tools on the same computer may not receive the proxy's answers to their discovery requests, which are sent to this computer's port 4197; use them from another computer.

### With AVX Manager

AVX Manager finds the proxy by itself, by broadcast, as it finds a MUSE: it does not need to be added under Managing Subnet Devices. It is shown as a device of its own (manufacturer, family and model `hcdiscover`; firmware version the tool's version), and the devices it lists are shown alongside the others, not as its children. What we found in testing with AVX Manager:

- **AVX Manager uses plain HControl**, also to fetch the proxy's list. Do not use `--proxy-tls-only` with it.
- **It shows a listed device only if it can reach it.** The computer running AVX Manager needs a route to the device's subnet; without one, the device is left out, even though it is in the list.
- **Devices that accept only secure HControl** (insecure HControl disabled) are shown from the list, but AVX Manager cannot manage them: it talks to them over plain HControl, which they refuse. The proxy passes on discovery only, not the connections themselves.
- **A device listed under Managing Subnet Devices** that AVX Manager cannot talk to, such as one that accepts only secure HControl, was not shown from the proxy's list either. Remove it there to see it.
- **Other controllers fetch the list too.** A Soundweb OMNI passes the devices it finds there on in its own list (not the controllers), so AVX Manager may also see them through the OMNI.

### Advertising to a remote controller (tested, not built)

The proxy answers only clients that find it on the networks this computer is on. The reverse, making this computer's devices appear at a remote site, was tested by hand on 2026-12-29 and not built. The idea: send this tool's own `@disco` (what the proxy answers discovery with) to a controller at the remote site, each round, so that the controller finds the proxy and passes its list on. Findings, with hcdiscover on 172.16.1.102 running `--proxy 172.16.1.102 --target 172.16.2.243`, and controllers on 172.16.2.0/24:

- **An unsolicited `@disco` works; an announcement does not.** A `disco` request with `"replyport":4197`, sent from port 4197 (how the MUSE in a Soundweb OMNI announces itself), was answered but did not get the proxy listed. An `@disco` reply nobody asked for, with the proxy's details (`Proxy.disco_info`), sent from port 4197 to the controller's port 4197, got it listed by both a MUSE (MU-1300) and a Soundweb OMNI.
- **Only the OMNI passed the devices on.** It fetched the proxy's list every 10 seconds, over plain HControl, and listed the devices found there that use plain HControl (the 1.x SVSI units, not the secure-only MUSE at 172.16.1.88). The MUSE listed the proxy but never fetched its list.
- **Both forget the proxy about 45 to 75 seconds after its last `@disco`.** Sending it every round (5 seconds) would be plenty.
- **The OMNI keeps the devices.** It adds the devices from the list as discovery targets of its own and keeps them after the proxy has stopped and been forgotten, listing each while it replies: with the 1.x uplink cut they went, and came back as soon as it was restored, with no proxy running. Only restarting the OMNI clears them. Advertising therefore changes the remote controller until its next restart, so it should be opt-in, to controllers named explicitly (for example `--advertise 172.16.2.243`), and documented as such.
- **Not tested:** the smallest `@disco` the OMNI accepts; a proxy port other than 4197; secure HControl for the fetch (the OMNI used plain, so `--proxy-tls-only` would probably stop it).

## Other programs using UDP port 4197

Replies always arrive on UDP port 4197. If another program uses that port at the same time (a second copy of this tool, AVX Manager, or the MUSE VS Code Extension), only one of them receives the replies. On macOS that is the program that opened the port most recently.

To recover from this, the tool re-opens its listeners if no device has replied for two rounds, which makes them the most recent again. This happens without a message on screen, because devices that are restarting or offline cause the same silence and re-opening does no harm then. With `--log`, it is recorded in the log file. If devices keep being reported disconnected and discovered again while another such program is running, close that program.

## Troubleshooting

If a device does not appear, check that:

- the computer is on the same network as the device, or the device's subnet is given with `--target`;
- Python is allowed through the firewall. Discovery replies arrive as incoming UDP on port 4197; allow the prompt from macOS or Windows Defender Firewall if one appears;
- no other program is listening on UDP port 4197, such as Packet Sender's UDP server.

To keep a log, add `--log`. Each run then writes a new log file under `logs/` next to `hcdiscover.py`, for example `logs/hcdiscover-20261207-123515.log`, or in another directory given as `--log DIR`. Its path is shown on the last line when the tool exits. The log records every event, where discovery was broadcast, the controllers found, the devices added from their lists, and controllers whose list could not be fetched, with the reason. If the log file's drive becomes unavailable while the tool runs, discovery carries on: events in the meantime are not logged, and when the drive is back the log continues with a line saying from when events are missing.

## Options

| Option | Description |
|---|---|
| `--list` | Discover for two rounds, list the devices, then exit |
| `--target ADDRS` | Also send discovery to these addresses, ranges or subnets, like AVX Manager's Managing Subnet Devices. Comma-separated and/or repeated |
| `--no-local` | Do not broadcast on the local networks; only discover the `--target` addresses and devices listed by controllers found there. Needs `--target` |
| `--interval SECONDS` | Pause between discovery rounds, at least 1 (default 5) |
| `--no-children` | Leave out child devices (the endpoints a controller hosts, shown as `child of <controller IP>`) |
| `--timestamps` | Start each live `+`, `~` and `-` line with the date and time, in the same format as the log file. Not with `--list` |
| `--columns LIST` | The columns to show, comma-separated, in that order: any of `ip`, `name`, `model`, `class`, `mac`, `serial`, `firmware`, `status` (default: all but `class` and `status`) |
| `--wrap` | Let lines wider than the window wrap, instead of cutting them at its edge |
| `--log [DIR]` | Also write a log file of every event and what discovery did, in `DIR` (default `logs/` next to `hcdiscover.py`). Without it, nothing is written |
| `--proxy [ADDRS]` | Also act as an HControl router: answer discovery and list the devices found to clients such as AVX Manager (see [Acting as an HControl router for other tools](#acting-as-an-hcontrol-router-for-other-tools)). Served on every local address, or only on `ADDRS`, comma-separated. Not with `--list` |
| `--proxy-port PORT` | HControl port for `--proxy` (default 4197, or 54197 if 4197 is in use on this computer) |
| `--proxy-name NAME` | Device name for `--proxy` (default `hcdiscover-<computer name>`) |
| `--proxy-cert FILE` | Certificate (PEM) for `--proxy`'s secure HControl, followed by any intermediate certificates; may include the key. Default: the first `.pem` file in the tool's folder (with the first `.key` file there), else a self-signed certificate made at start |
| `--proxy-key FILE` | Private key (PEM) for `--proxy-cert`, if it is in a separate file |
| `--proxy-tls-only` | Make `--proxy` refuse plain HControl, as controllers with insecure HControl turned off do |
| `--install` | Make `hcdiscover` a command you can run by name from any terminal (see [Running it from any terminal](#running-it-from-any-terminal)), then exit |
| `--uninstall` | Remove the command `--install` made, then exit |
| `--version` | Show the version and exit: the date of the last change to the script (from git, else the file's date), and its commit |

## Tests

The tests in `tests/` need only Python and no network: controllers, devices and clients are simulated on this computer. From the tool's folder, run:

```
python3 -m unittest discover -s tests
```

On Windows, use `py` instead of `python3`.

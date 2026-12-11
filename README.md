# hcdiscover: HControl Discovery Tool

`hcdiscover.py` finds Harman HControl devices on the network and keeps a live log of them: when each device is discovered, when its details change, and when it stops responding.

It uses the same discovery as the MUSE VS Code Extension. It reads from devices and never changes anything on them. It logs in only to controllers that have insecure HControl disabled: when only Secure HControl is available, it asks them for their device list with an authenticated request (see [Controllers with insecure HControl disabled](#controllers-with-insecure-hcontrol-disabled)).

![hcdiscover discovering a MUSE controller on another subnet and the devices it lists](screenshot.png)

## Getting started

The tool needs Python 3.9 or later and nothing else: it uses only the Python standard library, so there is nothing to install. Run it from the directory that contains `hcdiscover.py`:

```shell
python hcdiscover.py
```

On macOS and Linux, use `python3` if `python` is not found.

Press **Enter** at any time to list the devices currently responding, and **Ctrl+C** to quit. The path of the log file is shown on the last line when the tool exits. The screen shows events as they happen; the log file records every event with its date and time. To show the date and time on screen too, add `--timestamps`.

## Reading the output

```text
Discovering HControl devices...
  Local:     172.16.1.78 on en0 (172.16.1.0/24)
  Interval:  5s between rounds
Enter to list devices, Ctrl+C to quit

    #  IP Address      Name                            Model           Class                        MAC Address       Serial Number     Firmware     Status
+   1  172.16.1.74     CE-COM2-AB1041                  CE-Series       amx.ceseries.ce-com2         00:60:9F:AB:10:41 15500138485       1.2.3.0      Running
+   2  172.16.1.88     MUSE-ABDC10                     MU-3300         amx.museries.mu              00:60:9F:AB:DC:10 15500158266       1.4.118      Running
```

The header shows what is being discovered:

- **Local**: each network connection discovery is broadcast on, with its subnet.
- **Targets**: any extra addresses given with `--target` (see below).
- **Interval**: the pause between discovery rounds.
- **Children**: shown only with `--no-children` (see [Child devices hosted by a controller](#child-devices-hosted-by-a-controller)).

With `--timestamps`, each line starts with the date and time, in the same format as the log file:

```text
Time                        #  IP Address      Name                            Model           Class                        MAC Address       Serial Number     Firmware     Status
2026-12-11 23:10:32,123 +   1  172.16.1.74     CE-COM2-AB1041                  CE-Series       amx.ceseries.ce-com2         00:60:9F:AB:10:41 15500138485       1.2.3.0      Running
```

Each line starts with a mark:

| Mark | Meaning |
|---|---|
| `+` | Device discovered |
| `~` | Device reported new or changed details (name, model, MAC address, serial number, firmware or status), or a controller refused the login credentials |
| `-` | Device disconnected: no reply for three rounds (about 17 seconds by default) |

## Example: a unit updating its firmware

The log continues from the example above while CE-COM2-AB1041 is updated from 1.2.3.0 to 1.2.12.0:

```text
-   1  172.16.1.74     CE-COM2-AB1041                  CE-Series       amx.ceseries.ce-com2         00:60:9F:AB:10:41 15500138485       1.2.3.0      Running
+   1  172.16.1.74     CE-COM2-AB1041                  CE-COM2         amx.ceseries.ce-com2         -                 -                 -            -            via 172.16.1.88
~   1  172.16.1.74     CE-COM2-AB1041                  CE-COM2         amx.ceseries.ce-com2         00:60:9F:AB:10:41 15500138485       1.2.12.0     Running      via 172.16.1.88
```

1. `-`: the unit stopped replying while it restarted.
2. `+`: it is back, still as `#1`. The controller at 172.16.1.88 listed it before it answered the broadcast, so the line shows `via` and the controller. The first reply only carried some details, so the rest show as `-`.
3. `~`: the full details arrived, with the new firmware version. The new firmware also reports its model as `CE-COM2` instead of `CE-Series`.

## Listing the devices

Press **Enter** while the tool runs to list every device currently responding:

```text
    #  IP Address      Name                            Model           Class                        MAC Address       Serial Number     Firmware     Status
    1  172.16.1.74     CE-COM2-AB1041                  CE-COM2         amx.ceseries.ce-com2         00:60:9F:AB:10:41 15500138485       1.2.12.0     Running      via 172.16.1.88
    2  172.16.1.88     MUSE-ABDC10                     MU-3300         amx.museries.mu              00:60:9F:AB:DC:10 15500158266       1.4.118      Running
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

    #  IP Address      Name                            Model           Class                        MAC Address       Serial Number     Firmware     Status
+   1  172.16.2.83     MUSE-ABC991                     MU-1300         amx.museries.mu              00:60:9F:AB:C9:91 15500122222       1.4.87       Running
+   2  172.16.2.81     N2622S-8B6DCA                   N2622S-SA       amx.svsi.n2600s              00:19:0B:8B:6D:CA N2622S15601302235 2.0.13.0     Running      via 172.16.2.83
+   3  172.16.2.80     N2612S-8B725A                   N2612S-SA       amx.svsi.n2600s              00:19:0B:8B:72:5A N2612S15601302819 2.0.13.0     Running      via 172.16.2.83
+   4  172.16.2.70     N2612S-000001                   N2612S-SA       amx.svsi.n2600s              00:19:0B:8B:FB:66 N2612S15601322429 2.0.21.0     Running      via 172.16.2.83
```

Only the controller at 172.16.2.83 was targeted; the other devices were found through its device list.

Devices on other subnets reply directly to the computer's address, so they must be able to reach it over the network.

### Larger systems

Each round sends discovery to every target, then pauses. For large ranges, lengthen the pause with `--interval` (in seconds, default 5). Devices are reported disconnected after three rounds without a reply, so a longer interval also means disconnected devices are reported later.

```shell
python hcdiscover.py --target 172.16.0.0/22 --interval 30
```

## Devices behind a controller

Controllers keep a list of the HControl devices they can see: MUSE controllers (model MU-…) and BSS Soundweb OMNI. When the tool discovers a controller, it asks for that list at the start of every round, and sends discovery directly to any listed device that is not already replying. This finds devices on subnets that the broadcast does not reach, without needing `--target` for them.

The last column shows `via` and the controller that listed the device. A device on the local network can also show `via` a controller, if the controller listed it before it answered the broadcast, as in the [firmware update example](#example-a-unit-updating-its-firmware).

### Child devices hosted by a controller

A MUSE controller also hosts endpoints of its own, such as `idevice`, `led` and the drivers for devices it controls. They share the controller's IP address and do not answer discovery themselves, so they are listed from the controller's list, with the controller's IP address and `child of <controller IP>` in the last column. The Class column shows the endpoint's driver. Child devices report no model of their own, and MAC address and serial number are left empty, as they would be the controller's:

```text
   12  172.16.2.113    MUSE-ABC991                     MU-1300         amx.museries.mu              00:60:9F:AB:C9:91 15500122222       1.4.87       Running
   13  172.16.2.113    SoundwebLondonBLU-50v2-12088    -               com.amx.thing.hiqnet         -                 -                 1.15.45      Running      child of 172.16.2.113
   14  172.16.2.113    idevice                         -               com.amx.thing.idevice        -                 -                 -            Running      child of 172.16.2.113
   15  172.16.2.113    led                             -               com.amx.thing.led            -                 -                 -            Running      child of 172.16.2.113
```

A child device is reported disconnected when the controller stops listing it, or when the controller itself disconnects.

To leave child devices out, add `--no-children`.

### Controllers with insecure HControl disabled

Controllers are asked for devices they can see and the endpoints they host via HControl on TCP port 4197. No login is needed while **HControl** (insecure HControl) is enabled, as it is by default.

When only **Secure HControl** is enabled, the web API is used instead (HTTPS, else HTTP). It logs in as `admin` with the factory default password `password`. If the controllers use another password, give it with `--password`, or set it in the environment so it stays out of the shell history. Give another user with `--user` or `HCONTROL_USER`:

```shell
export HCONTROL_PASSWORD='the-controller-password'   # macOS / Linux
python hcdiscover.py
```

```powershell
$env:HCONTROL_PASSWORD = 'the-controller-password'   # Windows PowerShell
python hcdiscover.py
```

The credentials are only used for controllers that refuse the HControl list, and the same credentials are used for each of them. With `--no-children` they are not used at all: the list of devices a controller can see needs no login, only its child devices do. If a controller refuses them, its line is reported again with `~` and `login failed` in the last column, and that controller is not tried again until the tool is restarted so the user account is not locked:

```text
~   2  172.16.1.88     MUSE-ABDC10                     MU-3300         amx.museries.mu              00:60:9F:AB:DC:10 15500158266       1.4.118      Running      login failed
```

Child devices listed through the web API include configured devices that are not online, shown with Status `Offline`:

```text
    4  172.16.1.88     AMX-6100                        -               com.amx.thing.icsp           -                 -                 -            Running      child of 172.16.1.88
    5  172.16.1.88     dvTP                            -               -                            -                 -                 -            Offline      child of 172.16.1.88
```

When one comes online or goes offline, it is reported with `~`. With HTTP and HTTPS also disabled, the controller gives no list at all; it is still discovered itself.

## Other programs using UDP port 4197

Replies always arrive on UDP port 4197. If another program uses that port at the same time (a second copy of this tool, AVX Manager, or the MUSE VS Code Extension), only one of them receives the replies. On macOS that is the program that opened the port most recently.

To recover from this, the tool re-opens its listeners if no device has replied for two rounds, which makes them the most recent again. This happens without a message on screen, because devices that are restarting or offline cause the same silence and re-opening does no harm then. It is recorded in the log file. If devices keep being reported disconnected and discovered again while another such program is running, close that program.

## Troubleshooting

If a device does not appear, check that:

- the computer is on the same network as the device, or the device's subnet is given with `--target`;
- Python is allowed through the firewall. Discovery replies arrive as incoming UDP on port 4197; allow the prompt from macOS or Windows Defender Firewall if one appears;
- no other program is listening on UDP port 4197, such as Packet Sender's UDP server.

Each run writes a log under `logs/`, for example `logs/hcdiscover-20261207-123515.log`. It records every event, where discovery was broadcast, the controllers found, the devices added from their lists, and controllers whose list could not be fetched, with the reason. Passwords are never logged.

## Options

| Option | Description |
|---|---|
| `--list` | Discover for two rounds, list the devices, then exit |
| `--target ADDRS` | Also send discovery to these addresses, ranges or subnets, like AVX Manager's Managing Subnet Devices. Comma-separated and/or repeated |
| `--no-local` | Do not broadcast on the local networks; only discover the `--target` addresses and devices listed by controllers found there. Needs `--target` |
| `--interval SECONDS` | Pause between discovery rounds, at least 1 (default 5) |
| `--no-children` | Leave out child devices (the endpoints a controller hosts, shown as `child of <controller IP>`). Controllers are then not logged in to |
| `--timestamps` | Start each live `+`, `~` and `-` line with the date and time, in the same format as the log file. Not with `--list` |
| `--password PASSWORD` | Password to log in to controllers with insecure HControl disabled, to list the devices behind them (default `$HCONTROL_PASSWORD`, else `password`) |
| `--user USER` | User to log in to those controllers with (default `$HCONTROL_USER`, else `admin`) |

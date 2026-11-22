# dt_combined

A self-contained PS5 payload combining the hardware-check patch, network-gate patches, TLS certificate-verification bypass, and NCDT oracle server. It also includes a mitmproxy script for spoofing connectivity and update responses.

**This payload targets PS5 firmware 13.60.** Several patches use firmware-specific offsets. Do not use it on another firmware version without first validating and updating those offsets. Use it only on a console and network you are authorized to test.

## Project layout

- `main.c` - combines the four payload components and starts them in sequence.
- `src/dthardware.c` - patches the ShellCore hardware check.
- `src/dtnetwork.c` - patches ShellCore network/update gates.
- `src/ssl_pin_bypass.c` - disables TLS verification in supported processes.
- `src/ncdt_oracle.c` - serves NCDT ioctl requests on TCP port 9022.
- `dt_spoof.py` - mitmproxy response-spoofing script.
- `command.txt` - the proxy launch command.
- `Makefile` - cross-compiles and loads the payload.

All C source dependencies are inside this folder. The PS5 Payload SDK is the only external build dependency.

## Requirements

- PS5 Payload SDK, including `toolchain/prospero.mk` and `prospero-clang`.
- `make` and a POSIX shell.
- Python 3 and `mitmproxy` for response spoofing.
- `nc` (netcat) for the Makefile's payload-loading target.
- A compatible PS5 running a payload listener on TCP port 9021.
- Network connectivity between the computer and PS5.

Set `PS5_PAYLOAD_SDK` if it is not already set. For example:

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
```

## Build

From this directory:

```sh
make clean
make
```

The output is `dt_combined.elf`. To remove generated binaries:

```sh
make clean
```

## Configure and start the proxy

The update URL in `dt_spoof.py` currently points to `192.168.0.111:8080`. Replace `192.168.0.111` with the LAN address of the computer running mitmproxy; it must be an address the PS5 can reach. The port must also match the proxy listening port.

Start the proxy from this directory:

```sh
mitmproxy -s dt_spoof.py --ssl-insecure \
  --set connection_strategy=lazy \
  --set tls_version_client_min=TLS1_2 \
  --set tls_version_client_max=TLS1_2 \
  --set tls_version_server_min=TLS1_2 \
  --set tls_version_server_max=TLS1_2 \
  -vv
```

By default, mitmproxy listens on port 8080. Configure the PS5 network connection to use the computer's LAN address and port 8080 as its HTTP proxy.

The script responds to:

- `ena.net.playstation.net` connectivity checks with `Success`.
- `fuk01.ps5.update.playstation.net` update-list requests with a spoofed PS5 13.60 update response.
- Requests for `fake_update.pup` with an empty HTTP 200 response; it does not serve a real firmware update.

The spoofed region is derived from the requested update-list URL.

## Load the payload

With the PS5 payload listener running on port 9021, run:

```sh
make test PS5_HOST=192.168.0.125
```

Replace `192.168.0.125` with the PS5 address. Despite its name, `test` is a deployment target: it sends `dt_combined.elf` to the listener with netcat; it does not run host-side tests.

To override the listener port as well:

```sh
make test PS5_HOST=192.168.0.125 PS5_PORT=9021
```

The payload applies the hardware and network patches, applies the TLS bypass, and then starts the oracle server. The oracle loop remains running, so the payload does not return to a shell prompt after a successful start. Expected output includes patch status messages followed by:

```text
oracle ready on 9022
```

The TLS bypass modifies running processes and weakens certificate verification on the console. Reboot the PS5 after testing to clear the runtime modifications.

## NCDT oracle interface

The server listens on all PS5 interfaces at TCP port 9022. A client must send exactly 32 request bytes. The server passes the request to the NCDT ioctl and, when that ioctl succeeds, returns 40 response bytes before closing the connection. Failed or incomplete requests are closed without a response.

No separate oracle client is included in this project.

## Troubleshooting

- **`prospero.mk` not found:** set `PS5_PAYLOAD_SDK` to the SDK root and verify that `$PS5_PAYLOAD_SDK/toolchain/prospero.mk` exists.
- **Connection refused on port 9021:** confirm the PS5 address and that its payload listener is running.
- **No requests appear in mitmproxy:** check the PS5 proxy settings, the computer's firewall, and that both devices are on a reachable network.
- **Patches are not found or writes fail:** confirm the console is running the intended firmware and that the expected modules are loaded. Fixed offsets and patterns may not match other firmware versions.
- **Update spoof uses the wrong address:** update the hard-coded `fake_update.pup` URL in `dt_spoof.py` to the proxy computer's LAN address.

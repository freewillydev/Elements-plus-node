Sample configuration files for:
```
systemd: bitcoind.service
Upstart: bitcoind.conf
OpenRC:  bitcoind.openrc
         bitcoind.openrcconf
CentOS:  bitcoind.init
macOS:   org.bitcoin.bitcoind.plist
```
have been made available to assist packagers in creating node packages here.

See [doc/init.md](../../doc/init.md) for more information.

## Starting Elements+ v2 with ECX mainnet

When ECX and Elements+ start together, systemd can mark the parent active
while its RPC still returns error `-28` during block index loading. The
optional [service drop-in](ecx-parent-ready.conf) waits for an authenticated
ECX mainnet RPC, the ECX fork block and a synchronized tip before starting
the child. This works with a local replay relay or direct RPC. Elements+
still authenticates and replays the parent using its own consensus checks.

Install [wait-ecx-parent.py](wait-ecx-parent.py) under
`/usr/local/libexec/elementsplus/` with root ownership and mode 0644.
Copy the example into the Elements+ service's `.service.d/` directory.
Set the service names, ECX CLI path, parent data directory and RPC port to
match the actual child endpoint. For a direct parent, omit the relay unit.
Run the preflight as the Elements+ service user. It needs permission to read
the ECX RPC cookie. Keep RPC on loopback. Reload systemd after editing the
unit. A failed check leaves the child waiting and systemd retries after the
startup timeout. Check the parent and relay logs if this persists.

On a quiet chain, compare the child tip hash, height, parent commitment and
replay state with a trusted peer before diagnosing a stale-tip initial
download warning. Do not reset chain data to recover from a parent warmup.

If an independently verified v2 tip is older than the default threshold,
`maxtipage=604800` in `elements.conf` allows up to seven days between child
blocks at startup. This is a local initial-download setting. A node can then
report ready despite missing a more recent block. Compare the child hash
and its ECX anchor on both endpoints before enabling a producer. Keep the
default on chains that do not need the wider window.

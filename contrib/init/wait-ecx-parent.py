#!/usr/bin/env python3
"""Wait for ECX mainnet via the same loopback RPC endpoint as elementsd."""
import argparse
import json
import subprocess
import time

FORK_HEIGHT = 973728
FORK_HASH = "0000000000000001441a6a4ae49d679d4a30581db3e3eaeeb2fba5da6dc146ed"


def ready(rpc):
    info = json.loads(rpc("getblockchaininfo"))
    if not isinstance(info, dict) or info.get("chain") != "main":
        return False
    height = info.get("blocks")
    if (type(height) is not int or height < FORK_HEIGHT
            or info.get("headers") != height or info.get("initialblockdownload") is not False):
        return False
    return (rpc("getblockhash", str(FORK_HEIGHT)).strip() == FORK_HASH
            and rpc("getblockhash", str(height)).strip() == info.get("bestblockhash"))


def wait(rpc, delay=time.sleep):
    while True:
        try:
            if ready(rpc):
                return
        except (OSError, ValueError, subprocess.SubprocessError):
            # At boot both the cookie and block index may still be unavailable.
            # Never log raw RPC output or put credentials on the command line.
            pass
        delay(5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--datadir", required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    command = [args.cli, "-datadir=" + args.datadir, "-rpcconnect=127.0.0.1",
               "-rpcport=" + str(args.port), "-rpcclienttimeout=10"]

    def rpc(*params):
        return subprocess.check_output(command + list(params), timeout=15,
                                       stderr=subprocess.DEVNULL, text=True)

    wait(rpc)


if __name__ == "__main__":
    main()

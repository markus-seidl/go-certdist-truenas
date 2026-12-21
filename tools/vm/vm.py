#!/usr/bin/env python3
"""Manage the smolvm development machine. Standard library only."""

import subprocess
import sys
from pathlib import Path

NAME = "dev_vm-go-certdist-truenas"
HERE = Path(__file__).resolve().parent
VM_FILE = "./vm.toml"


def run(*cmd, check=True):
    return subprocess.run(cmd, cwd=HERE, check=check)


def state():
    """Machine state as printed by `smolvm machine ls`, or None if absent."""
    out = subprocess.run(
        ["smolvm", "machine", "ls"], cwd=HERE, check=True, capture_output=True, text=True
    ).stdout
    for line in out.splitlines():
        cols = line.split()
        if len(cols) > 1 and cols[0] == NAME:
            return cols[1]
    return None


def create():
    if state() is not None:
        sys.exit(f"{NAME} already exists; run 'vm.py delete' first")
    run("smolvm", "machine", "create", "--name", NAME, "--smolfile", VM_FILE)


def start():
    current = state()
    if current is None:
        create()
    elif current == "running":
        print(f"{NAME} is already running")
        return
    run("smolvm", "machine", "start", "--name", NAME)


def shell():
    current = state()
    if current is None:
        create()
    if current == "stopped":
        start()

    if current == "running":
        run("smolvm", "machine", "exec", "--name", NAME, "-it", "-w", "/workspace", "bash")
    else:
        sys.exit(f"machine in unknown state: {current}")


def stop():
    current = state()
    if current is None:
        print(f"{NAME} does not exist")
        return
    if current == "stopped":
        print(f"{NAME} is already stopped")
        return

    run("smolvm", "machine", "stop", "--name", NAME, check=False)


def delete():
    if state() is None:
        print(f"{NAME} does not exist")
        return
    stop()
    run("smolvm", "machine", "delete", "--name", NAME, "--force")


COMMANDS = {"create": create, "start": start, "shell": shell, "delete": delete, "stop": stop}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit(f"usage: vm.py {{{'|'.join(COMMANDS)}}}")
    try:
        COMMANDS[sys.argv[1]]()
    except subprocess.CalledProcessError as e:
        sys.exit(e.returncode)
    except FileNotFoundError as e:
        sys.exit(f"{e.filename} not found on PATH")


if __name__ == "__main__":
    main()

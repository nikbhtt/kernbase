"""Read the per-host exports that collect.sh writes.

A host is a set of files sharing a stem in one directory:

  HOST.sysctl   output of `sysctl -a` ("key = value" per line)
  HOST.mounts   a copy of /proc/mounts ("device mountpoint fstype options 0 0")
  HOST.modules  optional, a copy of /proc/modules or `lsmod` output
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


class LoadError(ValueError):
    pass


@dataclass
class Mount:
    device: str
    path: str
    fstype: str
    options: frozenset


@dataclass
class Host:
    name: str
    sysctl: dict = field(default_factory=dict)
    mounts: dict = field(default_factory=dict)  # mount point -> Mount (last one wins, like the kernel)
    modules: set | None = None  # None means "not collected", which is different from "none loaded"


def _unescape(path: str) -> str:
    # /proc/mounts escapes space, tab, newline and backslash as octal
    for code, ch in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        path = path.replace(code, ch)
    return path


def parse_sysctl(text: str, source: str = "sysctl") -> dict:
    out = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" not in line:
            # `sysctl -a` prints permission warnings to stderr; anything else is a broken export
            if line.startswith("sysctl:"):
                continue
            raise LoadError(f"{source}:{n}: expected 'key = value', got {line[:60]!r}")
        key, value = line.split("=", 1)
        key = key.strip().replace("/", ".")
        out[key] = " ".join(value.split())
    if not out:
        raise LoadError(f"{source}: no sysctl values found")
    return out


def parse_mounts(text: str, source: str = "mounts") -> dict:
    out = {}
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            raise LoadError(f"{source}:{n}: expected at least 4 fields, got {len(parts)}")
        dev, path, fstype, opts = parts[:4]
        path = _unescape(path)
        out[path] = Mount(dev, path, fstype, frozenset(o.split("=", 1)[0] for o in opts.split(",")))
    if "/" not in out:
        raise LoadError(f"{source}: no root (/) mount, this does not look like /proc/mounts")
    return out


def parse_modules(text: str) -> set:
    mods = set()
    for raw in text.splitlines():
        parts = raw.split()
        if not parts or parts[0] == "Module":  # lsmod header
            continue
        mods.add(parts[0].replace("-", "_"))
    return mods


def load_host(directory: str, name: str) -> Host:
    def read(ext):
        p = os.path.join(directory, f"{name}.{ext}")
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()

    sysctl_txt = read("sysctl")
    mounts_txt = read("mounts")
    if sysctl_txt is None or mounts_txt is None:
        raise LoadError(f"{name}: need both {name}.sysctl and {name}.mounts")
    mods_txt = read("modules")
    return Host(
        name=name,
        sysctl=parse_sysctl(sysctl_txt, f"{name}.sysctl"),
        mounts=parse_mounts(mounts_txt, f"{name}.mounts"),
        modules=None if mods_txt is None else parse_modules(mods_txt),
    )


def load_fleet(directory: str) -> list:
    names = sorted({f.rsplit(".", 1)[0] for f in os.listdir(directory) if f.endswith((".sysctl", ".mounts"))})
    if not names:
        raise LoadError(f"{directory}: no *.sysctl / *.mounts files found")
    return [load_host(directory, n) for n in names]

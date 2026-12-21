"""Baseline rules and their evaluation.

The rules follow the intent of the common Linux hardening benchmarks (CIS, the
kernel self-protection project). Thresholds are the usual recommended values;
anything a team deliberately runs differently belongs in a waiver, not in a
silently edited rule.
"""
from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field

from .load import Host

PENALTY = {"high": 20, "medium": 8, "low": 3}
SEV_ORDER = {"low": 1, "medium": 2, "high": 3}
FORWARDING_ROLES = {"router", "container-host", "vpn-gateway"}


@dataclass
class Finding:
    host: str
    check: str
    severity: str
    title: str
    detail: str
    fix: str
    subject: str = ""          # what exactly failed (key, interface list, mount point)
    status: str = "fail"       # fail | waived | unknown
    note: str = ""

    def key(self):
        return (self.host, self.check, self.subject)


# ---------------------------------------------------------------- sysctl rules
@dataclass(frozen=True)
class Rule:
    id: str
    key: str
    op: str            # eq | ge
    want: int
    severity: str
    title: str
    why: str
    roles_allow: frozenset = frozenset()


SYSCTL_RULES = [
    Rule("KB-S01", "kernel.randomize_va_space", "eq", 2, "high", "Full ASLR",
         "Without full address-space randomisation, memory-corruption exploits get reliable addresses."),
    Rule("KB-S02", "kernel.kptr_restrict", "ge", 1, "medium", "Hide kernel pointers",
         "Kernel addresses in /proc help an attacker defeat KASLR."),
    Rule("KB-S03", "kernel.dmesg_restrict", "eq", 1, "low", "Restrict dmesg to root",
         "The kernel log leaks addresses and hardware details to any local user."),
    Rule("KB-S04", "kernel.yama.ptrace_scope", "ge", 1, "medium", "Restrict ptrace",
         "With scope 0 any process can attach to another process of the same user and read its secrets."),
    Rule("KB-S05", "kernel.unprivileged_bpf_disabled", "ge", 1, "medium", "Block unprivileged eBPF",
         "Unprivileged BPF has been the entry point for several local privilege escalations."),
    Rule("KB-S06", "net.core.bpf_jit_harden", "eq", 2, "low", "Harden the BPF JIT",
         "Constant blinding makes JIT spraying attacks harder."),
    Rule("KB-S07", "fs.suid_dumpable", "eq", 0, "medium", "No core dumps from setuid programs",
         "Core dumps of privileged programs can contain password hashes and keys."),
    Rule("KB-S08", "fs.protected_hardlinks", "eq", 1, "medium", "Protected hardlinks",
         "Stops hardlink tricks against files the attacker does not own."),
    Rule("KB-S09", "fs.protected_symlinks", "eq", 1, "medium", "Protected symlinks",
         "Stops symlink races in world-writable sticky directories such as /tmp."),
    Rule("KB-S10", "fs.protected_fifos", "ge", 1, "low", "Protected FIFOs",
         "Blocks writes to attacker-owned FIFOs in sticky directories."),
    Rule("KB-S11", "fs.protected_regular", "ge", 1, "low", "Protected regular files",
         "Blocks O_CREAT opens of attacker-owned files in sticky directories."),
    Rule("KB-S12", "kernel.sysrq", "eq", 0, "low", "Disable magic SysRq",
         "SysRq lets anyone at the console reboot or dump memory."),
    Rule("KB-S13", "kernel.perf_event_paranoid", "ge", 2, "low", "Restrict perf events",
         "perf access for normal users exposes kernel profiling data and attack surface."),
    Rule("KB-S14", "net.ipv4.tcp_syncookies", "eq", 1, "medium", "TCP SYN cookies",
         "Keeps the host reachable during a SYN flood."),
    Rule("KB-S15", "net.ipv4.icmp_echo_ignore_broadcasts", "eq", 1, "low", "Ignore broadcast pings",
         "Prevents the host from joining smurf amplification."),
    Rule("KB-S16", "net.ipv4.icmp_ignore_bogus_error_responses", "eq", 1, "low", "Ignore bogus ICMP errors",
         "Keeps the log free of noise an attacker can generate."),
    Rule("KB-F01", "net.ipv4.ip_forward", "eq", 0, "high", "IPv4 forwarding off",
         "A host that forwards packets can be used to pivot between networks.", frozenset(FORWARDING_ROLES)),
    Rule("KB-F02", "net.ipv6.conf.all.forwarding", "eq", 0, "high", "IPv6 forwarding off",
         "A host that forwards packets can be used to pivot between networks.", frozenset(FORWARDING_ROLES)),
]


# ------------------------------------------------- per-interface network rules
# How the kernel combines conf/all/<x> with conf/<iface>/<x> (net/ipv4/devinet.c, IN_DEV_* macros):
#   OR   effective = all || iface           (send_redirects, secure_redirects, log_martians)
#   AND  effective = all && iface           (accept_source_route)
#   MAX  effective = max(all, iface)        (rp_filter)
#   RX   accept_redirects: AND when forwarding, OR otherwise
#   IFACE  IPv6: the interface value is what counts
@dataclass(frozen=True)
class ConfRule:
    id: str
    family: str
    field: str
    want: int
    combine: str
    severity: str
    title: str
    why: str


CONF_RULES = [
    ConfRule("KB-N01", "ipv4", "send_redirects", 0, "OR", "medium", "Do not send ICMP redirects",
             "Only routers should send redirects; a host that does can be abused to reroute traffic."),
    ConfRule("KB-N02", "ipv4", "accept_redirects", 0, "RX", "medium", "Ignore ICMP redirects",
             "Accepted redirects let anyone on the segment change this host's routes."),
    ConfRule("KB-N03", "ipv4", "secure_redirects", 0, "OR", "low", "Ignore redirects from gateways too",
             "Gateway addresses are easy to spoof on a shared segment."),
    ConfRule("KB-N04", "ipv4", "accept_source_route", 0, "AND", "medium", "Drop source-routed packets",
             "Source routing lets a sender choose the path and bypass filtering."),
    ConfRule("KB-N05", "ipv4", "rp_filter", 1, "MAX", "medium", "Strict reverse-path filtering",
             "Drops packets with spoofed source addresses (loose mode 2 lets most of them through)."),
    ConfRule("KB-N06", "ipv4", "log_martians", 1, "OR", "low", "Log martian packets",
             "Impossible source addresses are a sign of spoofing or misrouting worth seeing in the log."),
    ConfRule("KB-N07", "ipv6", "accept_redirects", 0, "IFACE", "medium", "Ignore IPv6 redirects",
             "Accepted redirects let anyone on the segment change this host's routes."),
    ConfRule("KB-N08", "ipv6", "accept_source_route", 0, "IFACE", "medium", "Drop IPv6 source-routed packets",
             "Source routing lets a sender choose the path and bypass filtering."),
    ConfRule("KB-N09", "ipv6", "accept_ra", 0, "IFACE", "low", "Ignore router advertisements",
             "A rogue router advertisement can make this host route through an attacker. Waive on hosts that rely on SLAAC."),
]

# ------------------------------------------------------------- mount rules
@dataclass(frozen=True)
class MountRule:
    id: str
    path: str
    options: tuple
    severity: str
    required: bool     # must the path be its own mount?
    why: str


MOUNT_RULES = [
    MountRule("KB-M01", "/tmp", ("nodev", "nosuid", "noexec"), "medium", True,
              "World-writable; noexec and nosuid stop dropped binaries and setuid tricks from running there."),
    MountRule("KB-M02", "/dev/shm", ("nodev", "nosuid", "noexec"), "medium", True,
              "World-writable shared memory is a favourite place to stage payloads."),
    MountRule("KB-M03", "/var/tmp", ("nodev", "nosuid", "noexec"), "low", True,
              "Survives reboots and is world-writable, so it is used for persistence."),
    MountRule("KB-M04", "/home", ("nodev",), "low", False,
              "Device files have no business in home directories."),
]

UNUSUAL_FS = {"cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf"}
UNUSUAL_NET = {"dccp", "sctp", "rds", "tipc"}


# ---------------------------------------------------------------- helpers
def _int(v):
    try:
        return int(str(v).split()[0])
    except (ValueError, IndexError):
        return None


def _ok(value, op, want):
    if value is None:
        return False
    return value == want if op == "eq" else value >= want


def interfaces(host: Host, family: str) -> list:
    pat = re.compile(rf"^net\.{family}\.conf\.([^.]+)\.")
    names = {m.group(1) for k in host.sysctl if (m := pat.match(k))}
    return sorted(names - {"all", "default", "lo"})


def effective(host: Host, rule: ConfRule, iface: str, forwarding: bool):
    base = f"net.{rule.family}.conf"
    a = _int(host.sysctl.get(f"{base}.all.{rule.field}"))
    i = _int(host.sysctl.get(f"{base}.{iface}.{rule.field}"))
    if i is None:
        return a
    if rule.combine == "IFACE" or a is None:
        return i
    mode = rule.combine
    if mode == "RX":
        mode = "AND" if forwarding else "OR"
    if mode == "OR":
        return 1 if (a or i) else 0
    if mode == "AND":
        return 1 if (a and i) else 0
    return max(a, i)


def _mode(rule: ConfRule, forwarding: bool) -> str:
    m = rule.combine
    if m == "RX":
        m = "AND" if forwarding else "OR"
    return {"OR": "OR", "AND": "AND", "MAX": "the maximum", "IFACE": "the interface value only"}[m]


# ---------------------------------------------------------------- evaluation
def evaluate(host: Host, role: str = "") -> list:
    out = []
    s = host.sysctl
    forwarding = _int(s.get("net.ipv4.ip_forward")) == 1

    for r in SYSCTL_RULES:
        v = _int(s.get(r.key))
        if r.key not in s:
            out.append(Finding(host.name, r.id, r.severity, r.title, f"{r.key} is not in the export (older kernel, or the feature is not built in).",
                               "Check whether the kernel supports it; if not, record a waiver.", r.key, status="unknown"))
            continue
        if _ok(v, r.op, r.want):
            continue
        if role in r.roles_allow:
            continue
        want = f"{r.want}" if r.op == "eq" else f">= {r.want}"
        out.append(Finding(host.name, r.id, r.severity, r.title, f"{r.key} = {s[r.key]} (want {want}). {r.why}",
                           f"echo '{r.key} = {r.want}' > /etc/sysctl.d/60-hardening.conf && sysctl --system", r.key))

    ipv6_off = _int(s.get("net.ipv6.conf.all.disable_ipv6")) == 1
    for r in CONF_RULES:
        if r.family == "ipv6" and ipv6_off:
            continue
        base = f"net.{r.family}.conf"
        akey, dkey = f"{base}.all.{r.field}", f"{base}.default.{r.field}"
        if akey not in s and dkey not in s:
            continue
        bad_if = []
        ifs = interfaces(host, r.family)
        for name in ifs:
            e = effective(host, r, name, forwarding)
            if e is not None and e != r.want:
                bad_if.append(f"{name}={e}")
        if not ifs and akey in s and _int(s[akey]) != r.want:
            bad_if.append(f"all={s[akey]}")
        a, d = _int(s.get(akey)), _int(s.get(dkey))
        problems = []
        if bad_if:
            problems.append("effective value wrong on " + ", ".join(bad_if))
        if d is not None and d != r.want:
            problems.append(f"default={d}, so new interfaces start wrong")
        fix = f"set {akey} = {r.want} and {dkey} = {r.want}, and remove per-interface overrides"
        if problems:
            # an override on one interface while 'all' looks right is the case a key-by-key check misses
            note = ""
            if bad_if and a == r.want and ifs:
                note = f"{akey} is {a}, which looks compliant, but the per-interface value overrides it."
            out.append(Finding(host.name, r.id, r.severity, r.title, "; ".join(problems) + f". {r.why}", fix,
                               f"{r.family}.{r.field}", note=note))
        elif a is not None and a != r.want:
            out.append(Finding(host.name, r.id, "low", r.title,
                               f"{akey} = {a} but no interface is affected today, because the kernel combines it with the interface value using {_mode(r, forwarding)}. "
                               "A new interface or a changed per-interface value would make it live.", fix, f"{r.family}.{r.field}"))

    for r in MOUNT_RULES:
        m = host.mounts.get(r.path)
        if m is None:
            if r.required:
                out.append(Finding(host.name, r.id, r.severity, f"{r.path} on its own mount",
                                   f"{r.path} is not a separate mount, so {', '.join(r.options)} cannot be applied. {r.why}",
                                   f"mount {r.path} as tmpfs or its own partition with {','.join(r.options)}", r.path))
            continue
        missing = [o for o in r.options if o not in m.options]
        if missing:
            out.append(Finding(host.name, r.id, r.severity, f"{r.path} mount options",
                               f"{r.path} ({m.fstype}) is missing {', '.join(missing)}. {r.why}",
                               f"add {','.join(missing)} to the {r.path} entry in /etc/fstab and remount", r.path))

    if host.modules is not None:
        fs = sorted(host.modules & UNUSUAL_FS)
        if fs:
            out.append(Finding(host.name, "KB-K01", "low", "Unusual filesystem modules loaded",
                               f"Loaded: {', '.join(fs)}. Rarely used filesystem drivers add kernel attack surface for a mounted crafted image.",
                               "add 'install <name> /bin/false' and 'blacklist <name>' to /etc/modprobe.d/ and unload", ",".join(fs)))
        net = sorted(host.modules & UNUSUAL_NET)
        if net:
            out.append(Finding(host.name, "KB-K02", "medium", "Unusual network protocol modules loaded",
                               f"Loaded: {', '.join(net)}. These protocols have had remotely reachable kernel bugs and are rarely needed.",
                               "add 'install <name> /bin/false' and 'blacklist <name>' to /etc/modprobe.d/ and unload", ",".join(net)))
    return out


# ---------------------------------------------------------------- waivers
def apply_policy(findings: list, policy: dict, today: _dt.date) -> list:
    waivers = policy.get("waivers", [])
    for f in findings:
        for w in waivers:
            if w.get("check") != f.check or w.get("host", "*") not in ("*", f.host):
                continue
            if "subject" in w and w["subject"] != f.subject:
                continue
            exp = _dt.date.fromisoformat(w["expires"]) if w.get("expires") else None
            if exp is None:
                f.note = (f.note + " " if f.note else "") + "Waiver without an expiry date ignored: every waiver needs one."
            elif exp < today:
                f.note = (f.note + " " if f.note else "") + f"Waiver expired on {exp.isoformat()} ({w.get('reason', 'no reason given')})."
            elif f.status == "fail":
                f.status = "waived"
                f.note = f"Waived until {exp.isoformat()}: {w.get('reason', 'no reason given')}"
            break
    return findings


def score(findings: list) -> int:
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings if f.status == "fail"))


def grade(points: int) -> str:
    for g, lo in (("A", 90), ("B", 75), ("C", 60), ("D", 40)):
        if points >= lo:
            return g
    return "F"

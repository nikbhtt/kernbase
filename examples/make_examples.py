"""Write the synthetic example fleet in examples/fleet/.

Four made-up hosts, each starting from the same hardened baseline and then
drifting the way real hosts do:

  bastion-01   hardened, passes
  web-02       hardened, but eth1 carries a per-interface send_redirects=1 and
               accept_source_route on, and /dev/shm lost noexec
  db-03        close to a stock distribution install: many defaults, /tmp on /
  k8s-node-04  container host: forwarding is expected (role), sctp loaded,
               an accept_ra waiver that has expired and a /var/tmp waiver still valid
"""
import os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fleet")

HARDENED = {
    "kernel.randomize_va_space": 2, "kernel.kptr_restrict": 2, "kernel.dmesg_restrict": 1,
    "kernel.yama.ptrace_scope": 1, "kernel.unprivileged_bpf_disabled": 1, "net.core.bpf_jit_harden": 2,
    "fs.suid_dumpable": 0, "fs.protected_hardlinks": 1, "fs.protected_symlinks": 1,
    "fs.protected_fifos": 1, "fs.protected_regular": 2, "kernel.sysrq": 0, "kernel.perf_event_paranoid": 3,
    "net.ipv4.tcp_syncookies": 1, "net.ipv4.icmp_echo_ignore_broadcasts": 1,
    "net.ipv4.icmp_ignore_bogus_error_responses": 1, "net.ipv4.ip_forward": 0,
    "net.ipv6.conf.all.forwarding": 0, "net.ipv6.conf.all.disable_ipv6": 0,
    "kernel.hostname": "HOST", "vm.swappiness": 10, "net.core.somaxconn": 4096,
}
CONF4 = {"send_redirects": 0, "accept_redirects": 0, "secure_redirects": 0, "accept_source_route": 0,
         "rp_filter": 1, "log_martians": 1}
CONF6 = {"accept_redirects": 0, "accept_source_route": 0, "accept_ra": 0}
STOCK4 = {"send_redirects": 1, "accept_redirects": 1, "secure_redirects": 1, "accept_source_route": 0,
          "rp_filter": 2, "log_martians": 0}
STOCK6 = {"accept_redirects": 1, "accept_source_route": 0, "accept_ra": 1}

MOUNTS_HARD = [
    "/dev/mapper/vg0-root / ext4 rw,relatime 0 0",
    "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
    "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,size=2g 0 0",
    "tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0",
    "/dev/mapper/vg0-vartmp /var/tmp ext4 rw,nosuid,nodev,noexec,relatime 0 0",
    "/dev/mapper/vg0-home /home ext4 rw,nodev,relatime 0 0",
    "/dev/sda1 /boot ext4 rw,relatime 0 0",
]
MODULES = ["ext4", "xfs", "nf_tables", "overlay", "br_netfilter", "ip_tables", "dm_mod"]


def sysctl(base, ifaces, conf4, conf6, over=None):
    v = dict(base)
    for scope in ["all", "default"] + ifaces + ["lo"]:
        for k, x in conf4.items():
            v[f"net.ipv4.conf.{scope}.{k}"] = x
        for k, x in conf6.items():
            v[f"net.ipv6.conf.{scope}.{k}"] = x
    v.update(over or {})
    return "".join(f"{k} = {x}\n" for k, x in sorted(v.items()))


def modules(names):
    return "".join(f"{n} 65536 1 - Live 0x0000000000000000\n" for n in names)


def write(name, sc, mounts, mods):
    for ext, text in (("sysctl", sc.replace("HOST", name)), ("mounts", "\n".join(mounts) + "\n"), ("modules", mods)):
        with open(os.path.join(HERE, f"{name}.{ext}"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def main():
    os.makedirs(HERE, exist_ok=True)
    write("bastion-01", sysctl(HARDENED, ["eth0"], CONF4, CONF6), MOUNTS_HARD, modules(MODULES))

    web_over = {"net.ipv4.conf.eth1.send_redirects": 1, "net.ipv4.conf.all.accept_source_route": 1,
                "net.ipv4.conf.eth1.accept_source_route": 1}
    web_mounts = [m.replace("tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec", "tmpfs /dev/shm tmpfs rw,nosuid,nodev") for m in MOUNTS_HARD]
    write("web-02", sysctl(HARDENED, ["eth0", "eth1"], CONF4, CONF6, web_over), web_mounts, modules(MODULES))

    stock = dict(HARDENED, **{"kernel.kptr_restrict": 0, "kernel.dmesg_restrict": 0, "kernel.yama.ptrace_scope": 0,
                              "kernel.unprivileged_bpf_disabled": 0, "net.core.bpf_jit_harden": 0, "fs.suid_dumpable": 2,
                              "fs.protected_fifos": 0, "fs.protected_regular": 0, "kernel.sysrq": 176,
                              "kernel.perf_event_paranoid": 2})
    del stock["fs.protected_regular"]
    db_mounts = [m for m in MOUNTS_HARD if " /tmp " not in m and " /var/tmp " not in m and " /home " not in m]
    db_mounts = [m.replace("tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec", "tmpfs /dev/shm tmpfs rw,nosuid,nodev") for m in db_mounts]
    write("db-03", sysctl(stock, ["ens3"], STOCK4, STOCK6), db_mounts, modules(MODULES + ["udf", "hfsplus"]))

    k8s_over = {"net.ipv4.ip_forward": 1, "net.ipv4.conf.all.accept_redirects": 1, "net.ipv4.conf.cni0.accept_redirects": 0,
                "net.ipv6.conf.all.accept_ra": 1, "net.ipv6.conf.ens5.accept_ra": 1, "net.ipv6.conf.cni0.accept_ra": 1}
    k8s_mounts = [m.replace("rw,nosuid,nodev,noexec,relatime 0 0", "rw,nosuid,nodev,relatime 0 0") if " /var/tmp " in m else m for m in MOUNTS_HARD]
    write("k8s-node-04", sysctl(HARDENED, ["ens5", "cni0"], CONF4, CONF6, k8s_over), k8s_mounts, modules(MODULES + ["sctp"]))


if __name__ == "__main__":
    main()

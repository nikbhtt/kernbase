# kernbase

Check your Linux hosts against a kernel, mount and module hardening baseline, and see the settings that are actually in effect, not just the ones that look right.

Most baseline scripts compare `net.ipv4.conf.all.*` with a list of wanted values. The kernel does not work that way: for each interface it combines the `all` value with the interface's own value, and the rule differs per setting (OR for `send_redirects`, AND for `accept_source_route`, the maximum for `rp_filter`, and for `accept_redirects` it depends on whether the host forwards). So a host can show `all.send_redirects = 0` and still send redirects on `eth1`, or show `all.accept_source_route = 1` and be safe everywhere. kernbase computes the effective value per interface and reports both cases correctly.

It is pure Python with no dependencies, reads plain exports, and changes nothing on the hosts.

## Collect

Run the read-only collector on each of your own hosts (or the same three commands from your config management tool) and copy the files into one folder:

```sh
sh collect.sh /tmp/kernbase-export     # writes HOST.sysctl, HOST.mounts, HOST.modules
```

`HOST.sysctl` is `sysctl -a`, `HOST.mounts` is `/proc/mounts`, `HOST.modules` is `/proc/modules` (optional).

## Scan

```bash
pip install -e .
kernbase scan exports/ --policy policy.json --md report.md --json report.json --csv findings.csv --fail-on medium
```

Exit code 1 means a finding at or above `--fail-on` (default `high`), 2 means the input could not be read.

## What it checks

| Area | Checks |
|---|---|
| Kernel (KB-S01 to S13) | full ASLR, kernel pointer and dmesg restriction, Yama ptrace scope, unprivileged eBPF, BPF JIT hardening, setuid core dumps, protected hardlinks / symlinks / FIFOs / regular files, SysRq, perf events |
| Network stack (KB-S14 to S16, KB-F01/F02) | SYN cookies, broadcast and bogus ICMP, IPv4 and IPv6 forwarding |
| Per interface (KB-N01 to N09) | ICMP redirects (send, accept, secure), source routing, strict reverse-path filtering, martian logging, IPv6 redirects, source routing and router advertisements, using the kernel's effective value per interface, plus the `default` value new interfaces inherit |
| Mounts (KB-M01 to M04) | `/tmp`, `/dev/shm` and `/var/tmp` mounted separately with nodev, nosuid, noexec; nodev on a separate `/home` |
| Modules (KB-K01/K02) | rarely needed filesystem drivers (cramfs, hfs, udf...) and network protocols (dccp, sctp, rds, tipc) loaded |

Every finding has the reason it matters and the fix. A key missing from the export (older kernel, feature not built in) is reported as UNKNOWN instead of being guessed. IPv6 rules are skipped when IPv6 is disabled.

## Roles and waivers

Real fleets have exceptions. Put them in a policy file instead of editing the rules:

```json
{
  "roles": {"k8s-node-04": "container-host"},
  "waivers": [
    {"host": "k8s-node-04", "check": "KB-M03", "reason": "build cache in /var/tmp (CHG-1077)", "expires": "2027-03-31"}
  ]
}
```

- Roles `router`, `container-host` and `vpn-gateway` may forward packets; on other hosts forwarding is a high finding.
- A waiver turns a finding into WAIVED until its expiry date. An expired waiver is reported next to the finding it no longer covers, and a waiver without an expiry date is ignored, so exceptions cannot quietly become permanent.

## Score and drift

Each host gets 100 minus 20 per high, 8 per medium and 3 per low failing finding (waived and unknown findings are free), and a grade from A (90+) to F (below 40). Save the JSON report from each run and compare two runs:

```bash
kernbase diff last-week.json today.json --md drift.md --fail-on-new
```

The drift report lists new and resolved findings per host, score changes, and hosts that appeared or disappeared.

## Example

`examples/make_examples.py` writes a synthetic four-host fleet:

| Host | Score | What is wrong |
|---|---|---|
| bastion-01 | 100 (A) | nothing |
| k8s-node-04 | 86 (B) | sctp loaded, router advertisements accepted after the waiver expired on 30 Nov; forwarding allowed by its container-host role, /var/tmp waived until March |
| web-02 | 76 (B) | `eth1` overrides a compliant `all.send_redirects = 0`, source routing on for `eth1`, `/dev/shm` lost noexec |
| db-03 | 0 (F) | close to a stock install: 19 failing settings, `/tmp` on the root filesystem |

On k8s-node-04, `all.accept_redirects = 1` is reported as LOW, not MEDIUM: the host forwards, so the kernel ANDs it with the interface values, which are all 0. It is not exploitable today, but a new interface would make it live.

## Limits

- It reads exports; it does not log in to hosts or apply fixes.
- `accept_redirects` uses the host-wide `ip_forward` value to choose between AND and OR; per-interface forwarding is not modelled.
- The baseline covers settings that apply to most servers. Desktop, embedded and router builds will need waivers or roles.
- Example hosts are synthetic.

## Tests

```bash
pip install -e ".[dev]" && pytest -q
```

12 tests (19 cases) cover the parsers and their edge cases (permission warnings, escaped mount paths), effective values for each kernel combine rule, the per-interface override the `all` value hides, latent settings, roles, IPv6 disabled, mounts, modules, waiver expiry, scoring, the CLI exit codes and drift between two runs. CI also runs the collector on the GitHub runner and scans the result.

## License

MIT

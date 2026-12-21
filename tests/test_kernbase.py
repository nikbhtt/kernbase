import datetime as dt
import json
import os
import shutil

import pytest

from kernbase import report
from kernbase.checks import CONF_RULES, apply_policy, effective, evaluate, grade, score
from kernbase.cli import main
from kernbase.load import Host, LoadError, load_fleet, parse_modules, parse_mounts, parse_sysctl

HERE = os.path.dirname(os.path.abspath(__file__))
FLEET = os.path.join(HERE, "..", "examples", "fleet")
POLICY = os.path.join(HERE, "..", "examples", "policy.json")
TODAY = dt.date(2026, 12, 21)
RULE = {r.id: r for r in CONF_RULES}


def checks(findings, status="fail"):
    return {f.check for f in findings if f.status == status}


def fleet():
    return {h.name: h for h in load_fleet(FLEET)}


def test_parsers_handle_real_export_quirks():
    s = parse_sysctl("kernel.sysrq = 176\nsysctl: permission denied on key 'fs.protected_regular'\n"
                     "net/ipv4/ip_forward=0\nkernel.hostname =  web  02 \n")
    assert s == {"kernel.sysrq": "176", "net.ipv4.ip_forward": "0", "kernel.hostname": "web 02"}
    with pytest.raises(LoadError, match="line|:2"):
        parse_sysctl("kernel.sysrq = 1\nthis is not sysctl output\n", "x.sysctl")
    m = parse_mounts("/dev/sda2 / ext4 rw 0 0\n/dev/sdb1 /mnt/my\\040disk ext4 rw,nodev 0 0\n")
    assert m["/mnt/my disk"].options == frozenset({"rw", "nodev"})
    with pytest.raises(LoadError, match="root"):
        parse_mounts("tmpfs /tmp tmpfs rw 0 0\n")
    assert parse_modules("Module Size Used by\nusb-storage 1 0\nsctp 2 0\n") == {"usb_storage", "sctp"}


def test_interface_override_is_caught_even_when_all_looks_compliant():
    web = fleet()["web-02"]
    f = {x.check: x for x in evaluate(web)}
    assert "eth1=1" in f["KB-N01"].detail and "eth0" not in f["KB-N01"].detail
    assert "overrides" in f["KB-N01"].note
    # accept_source_route is AND: all=1 only matters where the interface is also 1
    assert "eth1=1" in f["KB-N04"].detail and "eth0" not in f["KB-N04"].detail


@pytest.mark.parametrize("rule,all_,iface,fwd,want", [
    ("KB-N01", 0, 1, False, 1),   # OR
    ("KB-N01", 1, 0, False, 1),
    ("KB-N04", 1, 0, False, 0),   # AND
    ("KB-N05", 1, 2, False, 2),   # MAX: loose on the interface wins
    ("KB-N05", 0, 1, False, 1),
    ("KB-N02", 1, 0, False, 1),   # accept_redirects: OR on a host
    ("KB-N02", 1, 0, True, 0),    # ... AND on a forwarding host
    ("KB-N07", 1, 0, False, 0),   # IPv6: interface value counts
])
def test_effective_value_follows_kernel_semantics(rule, all_, iface, fwd, want):
    r = RULE[rule]
    h = Host("h", sysctl={f"net.{r.family}.conf.all.{r.field}": str(all_), f"net.{r.family}.conf.eth0.{r.field}": str(iface)})
    assert effective(h, r, "eth0", fwd) == want


def test_latent_all_setting_is_reported_low_not_medium():
    k8s = fleet()["k8s-node-04"]
    f = {x.check: x for x in evaluate(k8s, "container-host")}
    assert f["KB-N02"].severity == "low" and "AND" in f["KB-N02"].detail


def test_forwarding_allowed_only_for_roles_that_need_it():
    k8s = fleet()["k8s-node-04"]
    assert "KB-F01" in checks(evaluate(k8s))
    assert "KB-F01" not in checks(evaluate(k8s, "container-host"))


def test_ipv6_rules_skipped_when_ipv6_disabled():
    db = fleet()["db-03"]
    assert "KB-N07" in checks(evaluate(db))
    db.sysctl["net.ipv6.conf.all.disable_ipv6"] = "1"
    assert not {"KB-N07", "KB-N08", "KB-N09"} & checks(evaluate(db))


def test_mounts_missing_and_missing_options():
    hosts = fleet()
    db = {x.check: x for x in evaluate(hosts["db-03"])}
    assert "not a separate mount" in db["KB-M01"].detail
    assert "KB-M04" not in db  # /home on / is allowed, only nodev on a separate /home is checked
    web = {x.check: x for x in evaluate(hosts["web-02"])}
    assert "missing noexec" in web["KB-M02"].detail
    assert evaluate(hosts["bastion-01"]) == []


def test_modules_and_missing_keys():
    hosts = fleet()
    db = evaluate(hosts["db-03"])
    assert "KB-K01" in checks(db) and "KB-S11" in checks(db, "unknown")
    k8s = evaluate(hosts["k8s-node-04"], "container-host")
    assert "KB-K02" in checks(k8s)
    hosts["k8s-node-04"].modules = None  # not collected: no module findings, no crash
    assert not {"KB-K01", "KB-K02"} & checks(evaluate(hosts["k8s-node-04"], "container-host"))


def test_waivers_need_expiry_and_expire():
    k8s = fleet()["k8s-node-04"]
    policy = json.load(open(POLICY))
    f = {x.check: x for x in apply_policy(evaluate(k8s, "container-host"), policy, TODAY)}
    assert f["KB-M03"].status == "waived" and "2027-03-31" in f["KB-M03"].note
    assert f["KB-N09"].status == "fail" and "expired on 2026-11-30" in f["KB-N09"].note
    later = {x.check: x for x in apply_policy(evaluate(k8s, "container-host"), policy, dt.date(2027, 4, 1))}
    assert later["KB-M03"].status == "fail"
    nodate = {"waivers": [{"host": "*", "check": "KB-K02", "reason": "x"}]}
    g = {x.check: x for x in apply_policy(evaluate(k8s, "container-host"), nodate, TODAY)}
    assert g["KB-K02"].status == "fail" and "needs one" in g["KB-K02"].note


def test_score_and_grade():
    k8s = fleet()["k8s-node-04"]
    fs = apply_policy(evaluate(k8s, "container-host"), json.load(open(POLICY)), TODAY)
    # sctp (medium 8) + latent accept_redirects (low 3) + accept_ra with expired waiver (low 3); waived /var/tmp is free
    assert score(fs) == 86 and grade(86) == "B"
    assert grade(100) == "A" and grade(39) == "F"


def test_cli_scan_reports_and_exit_codes(tmp_path):
    md, js, cs = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "r.csv"
    args = ["scan", FLEET, "--policy", POLICY, "--today", "2026-12-21", "--md", str(md), "--json", str(js), "--csv", str(cs)]
    assert main(args) == 0  # nothing high
    assert main(args + ["--fail-on", "medium"]) == 1
    rep = json.loads(js.read_text())
    assert [h["host"] for h in rep["hosts"]] == ["bastion-01", "db-03", "k8s-node-04", "web-02"]
    assert "| bastion-01 | - | 100 | A |" in md.read_text()
    assert cs.read_text().splitlines()[0].startswith("host,role,check")
    assert main(["scan", str(tmp_path / "nothing")]) == 2


def test_drift_between_runs(tmp_path):
    first = tmp_path / "first.json"
    main(["scan", FLEET, "--policy", POLICY, "--today", "2026-12-21", "--json", str(first)])
    fixed = tmp_path / "fleet"
    shutil.copytree(FLEET, fixed)
    p = fixed / "web-02.sysctl"
    p.write_text(p.read_text().replace("net.ipv4.conf.eth1.send_redirects = 1", "net.ipv4.conf.eth1.send_redirects = 0")
                 .replace("kernel.yama.ptrace_scope = 1", "kernel.yama.ptrace_scope = 0"))
    second = tmp_path / "second.json"
    main(["scan", str(fixed), "--policy", POLICY, "--today", "2026-12-21", "--json", str(second)])
    d = report.drift(json.loads(first.read_text()), json.loads(second.read_text()))
    assert [(f["host"], f["check"]) for f in d["new"]] == [("web-02", "KB-S04")]
    assert [(f["host"], f["check"]) for f in d["resolved"]] == [("web-02", "KB-N01")]
    assert d["score_changes"] == []  # one medium fixed, one medium introduced
    assert main(["diff", str(first), str(second), "--fail-on-new"]) == 1

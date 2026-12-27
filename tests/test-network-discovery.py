#!/usr/bin/env python3
"""Offline regression tests for AKWI's embedded Python collector.

Usage: python3 test-network-discovery.py /path/to/network-discovery.sh
No live network commands or privileged operations are executed by these tests.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(sys.argv.pop(1) if len(sys.argv) > 1 else "network-discovery.sh").resolve()
SOURCE = SCRIPT.read_text(encoding="utf-8").split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n",1)[0]
CODE = compile(SOURCE, str(SCRIPT), "exec")
SENTINEL = "TEST-CREDENTIAL-MUST-NOT-APPEAR"
ID = "a" * 64
REAL_EXISTS = Path.exists

def fake_exists(path):
    if str(path) in ("/var/run/docker.sock", "/dev/kvm", "/sys/module/kvm"):
        return True
    return REAL_EXISTS(path)

def result(args, value="", returncode=0):
    return subprocess.CompletedProcess(args, returncode, value if isinstance(value,str) else json.dumps(value), SENTINEL)

def fixture(args, **kwargs):
    assert kwargs["timeout"] == 1 and kwargs["stdin"] == subprocess.DEVNULL
    cmd = Path(args[0]).name
    rest = args[1:]
    if cmd == "sudo":
        assert rest[:2] == ["-n", "--"]
        assert Path(rest[2]).name in ("nft", "iptables", "ip6tables")
        cmd, rest = Path(rest[2]).name, rest[3:]
    if cmd == "ip":
        if "link" in rest:
            return result(args,[{"ifname":"wlan0","ifindex":2,"mtu":1500,"operstate":"UP","address":SENTINEL}])
        if "addr" in rest:
            return result(args,[{"ifname":"wlan0","addr_info":[{"family":"inet","local":"192.168.1.169","prefixlen":24,"scope":"global"},{"family":"inet6","local":"2001:db8::5","prefixlen":64,"scope":"global"}]}])
        if "route" in rest:
            return result(args,[{"dst":"default","gateway":"192.168.1.1" if "-4" in rest else "fe80::1","dev":"wlan0"}])
        if "rule" in rest:
            return result(args,[{"priority":32766,"src":"all","table":"main"}])
    if cmd == "resolvectl":
        return result(args, "Global: 1.1.1.1\nLink 2 (wlan0): 192.168.1.1\n")
    if cmd == "nmcli":
        if "device" in rest:
            return result(args,"wlan0:wifi:connected\n")
        return result(args,"802-11-wireless\n")
    if cmd == "iw":
        return result(args,"phy#0\n\tInterface wlan0\n\t\tssid "+SENTINEL+"\n\t\ttype managed\n")
    if cmd == "lspci":
        return result(args,"0000:03:00.0 0280: 8086:2723 (rev 1a)\n")
    if cmd == "ss":
        return result(args,'tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("docker-proxy",pid=12,fd=7))\n'
                      'tcp LISTEN 0 4096 127.0.0.1:8081 0.0.0.0:*\n'
                      'tcp LISTEN 0 4096 [::]:8080 [::]:*\n'
                      'udp UNCONN 0 0 *:5355 *:*\n')
    if cmd == "nft":
        return result(args,{"nftables":[{"chain":{"family":"inet","table":"filter","name":"input","hook":"input","policy":"accept","comment":SENTINEL}},
                                      {"rule":{"comment":SENTINEL}}]})
    if cmd in ("iptables","ip6tables"):
        return result(args,"-P INPUT ACCEPT\n-A INPUT -m comment --comment "+SENTINEL+"\n")
    if cmd == "docker":
        assert rest[:2] == ["--host","unix:///var/run/docker.sock"]
        if rest[2:4] == ["network","ls"] or rest[2] == "ps":
            return result(args,ID+"\n")
        if rest[2:4] == ["network","inspect"]:
            assert "--format" in rest
            return result(args,{"name":"institute_default","driver":"bridge","scope":"local","internal":False,"ipv6":False,"attached_count":3,"ipam":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}],"labels":SENTINEL})
        if rest[2:4] == ["container","inspect"]:
            assert "--format" in rest
            return result(args,{"name":"/frontend","ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"},{"HostIp":"::","HostPort":"8080"}],"81/tcp":[{"HostIp":"127.0.0.1","HostPort":"8081"}],"5432/tcp":None},"Env":SENTINEL})
    if cmd == "wg":
        assert rest == ["show","interfaces"]
        return result(args,"wg0\n")
    if cmd == "systemctl":
        active = "active" if rest[-1] in ("libvirtd.service","ssh.service") else "inactive"
        return result(args,"LoadState=loaded\nActiveState="+active+"\nUnitFileState=enabled\n")
    if cmd == "virsh":
        assert rest == ["--readonly","--connect","qemu:///system","net-list","--name"]
        return result(args,"default\n")
    raise AssertionError("Unexpected command: "+repr(args))

class CollectorTests(unittest.TestCase):
    def collect(self, fake, which, privileged="1"):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(sys,"argv",[str(SCRIPT),d,"0.3.0",privileged,"1"]), \
                 patch.object(shutil,"which",side_effect=which), \
                 patch.object(subprocess,"run",side_effect=fake), \
                 patch.object(Path,"exists",fake_exists), \
                 patch.object(os,"geteuid",return_value=1000):
                exec(CODE, {"__name__":"__main__"})
            j = Path(d,"network.json").read_text()
            t = Path(d,"network.txt").read_text()
            self.assertNotIn(SENTINEL,j+t)
            self.assertIn("NETWORK DISCOVERY REPORT",t)
            return json.loads(j)

    def test_kali_like_fixture(self):
        report = self.collect(fixture, lambda cmd: "/mock/"+cmd if cmd != "ethtool" else None)
        self.assertEqual(report["summary"]["interface_count"],1)
        self.assertEqual(report["summary"]["listener_count"],4)
        self.assertEqual(report["addresses"][0]["addresses"][0]["local"],"192.168.1.169")
        self.assertEqual(report["routes"]["ipv4"][0]["gateway"],"192.168.1.1")
        self.assertEqual(report["network_manager"]["devices"][0]["type"],"wifi")
        self.assertEqual(report["wireless"][0]["type"],"managed")
        self.assertEqual(report["hardware"]["pci"][0]["vendor_device"],"8086:2723")
        self.assertEqual(report["firewall"]["nft_rule_count"],1)
        self.assertEqual(report["docker"]["networks"][0]["subnets"][0]["subnet"],"172.18.0.0/16")
        self.assertEqual([p["scope"] for p in report["docker"]["containers"][0]["ports"]],["wildcard","wildcard","loopback"])
        self.assertEqual(report["vpn"]["wireguard_interfaces"],["wg0"])
        self.assertEqual(report["virtualization"]["active_networks"],["default"])
        self.assertEqual(report["remote_access"]["services"]["ssh.service"]["ActiveState"],"active")
        self.assertEqual(report["collection_status"]["ethtool"],"unavailable")
        self.assertTrue(any(x["id"]=="DOCKER_PUBLISHED" for x in report["security_findings"]))

    def test_default_never_elevates(self):
        def no_sudo(args,**kwargs):
            self.assertNotEqual(Path(args[0]).name,"sudo")
            return fixture(args,**kwargs)
        report = self.collect(no_sudo, lambda cmd: "/mock/"+cmd if cmd != "ethtool" else None, "0")
        self.assertTrue(report["collection_status"]["nftables"].startswith("skipped"))
        self.assertTrue(any(x["id"]=="FIREWALL_UNKNOWN" for x in report["security_findings"]))

    def test_missing_timeout_invalid_json(self):
        def faulty(args,**kwargs):
            if "link" in args:
                raise subprocess.TimeoutExpired(args,1)
            return result(args,"{invalid json")
        report = self.collect(faulty, lambda cmd: "/mock/ip" if cmd=="ip" else None, "0")
        self.assertEqual(report["collection_status"]["interfaces"],"timeout")
        self.assertEqual(report["collection_status"]["addresses"],"failed: unexpected JSON")
        self.assertEqual(report["collection_status"]["listening_sockets"],"unavailable")
        self.assertTrue(report["summary"]["partial_collection"])

if __name__ == "__main__":
    unittest.main(verbosity=2)

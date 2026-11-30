import pytest
from evidence.store import EvidenceStore
from target_agent.linux_collector import (
    ALLOWED_OPERATIONS, collect_host_evidence, parse_ip_addr, parse_ip_route,
    parse_iptables_rules, parse_ss, parse_systemctl_services, run_operation,
)

IP_ADDR = """1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
    inet6 ::1/128 scope host
2: eth0@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default
    link/ether 08:00:27:aa:bb:cc brd ff:ff:ff:ff:ff:ff
    inet 192.168.56.10/24 brd 192.168.56.255 scope global eth0
    inet6 fe80::a00:27ff:feaa:bbcc/64 scope link
"""
IP_ROUTE = """default via 192.168.56.1 dev eth0 proto dhcp metric 100
192.168.56.0/24 dev eth0 proto kernel scope link src 192.168.56.10
"""
SS = """Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*
tcp   LISTEN 0      128    127.0.0.1:5432     0.0.0.0:*
tcp   LISTEN 0      128    [::]:80            [::]:*
udp   UNCONN 0      0      0.0.0.0:68         0.0.0.0:*
"""
SERVICES = """ssh.service      loaded active running OpenBSD Secure Shell server
nginx.service    loaded active running A high performance web server
cron.service     loaded active running Regular background program processing daemon
"""
IPTABLES = """-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 80 -j ACCEPT
"""
NFT = """table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        tcp dport 22 accept
    }
}
"""
OUTPUTS = {
    "ip addr": IP_ADDR, "ip route": IP_ROUTE, "ss -tuln": SS,
    "systemctl list-units --type=service --state=running --no-legend --plain": SERVICES,
    "iptables -S": IPTABLES, "nft list ruleset": NFT,
}


def fake_runner(command, timeout):
    return 0, OUTPUTS[" ".join(command)], ""


def test_parse_ip_addr_ipv4_ipv6_and_suffix():
    ifaces = parse_ip_addr(IP_ADDR)
    assert [i["name"] for i in ifaces] == ["lo", "eth0"]
    eth0 = ifaces[1]
    assert eth0["state"] == "UP"
    assert eth0["ipv4"] == ["192.168.56.10/24"] and len(eth0["ipv6"]) == 1


def test_parse_ip_route():
    routes = parse_ip_route(IP_ROUTE)
    assert routes[0]["destination"] == "default" and routes[0]["via"] == "192.168.56.1"
    assert routes[1]["src"] == "192.168.56.10"


def test_parse_ss_scope():
    socks = {s["port"]: s for s in parse_ss(SS)}
    assert socks[22]["scope"] == "network" and socks[5432]["scope"] == "loopback"
    assert socks[80]["address"] == "::" and socks[68]["protocol"] == "udp"


def test_parse_services():
    services = parse_systemctl_services(SERVICES)
    assert [s["unit"] for s in services] == ["ssh.service", "nginx.service", "cron.service"]
    assert services[0]["sub"] == "running" and "Secure Shell" in services[0]["description"]


def test_parse_iptables():
    items = parse_iptables_rules(IPTABLES)
    policies = {i["chain"]: i["policy"] for i in items if i["kind"] == "policy"}
    assert policies == {"INPUT": "DROP", "FORWARD": "DROP", "OUTPUT": "ACCEPT"}
    rules = [i for i in items if i["kind"] == "rule"]
    assert len(rules) == 3
    ssh = next(r for r in rules if r["dport"] == "22")
    assert ssh["protocol"] == "tcp" and ssh["action"] == "ACCEPT"
    assert next(r for r in rules if r["dport"] == "80")["source"] == "10.0.0.0/8"


def test_disallowed_operation_refused():
    with pytest.raises(ValueError):
        run_operation("rm -rf /")


def test_failure_is_explicit_evidence():
    def broken(command, timeout):
        return 1, "", "permission denied"
    ev = collect_host_evidence("CASE-1", "192.168.56.10", runner=broken)
    assert {e.finding_type for e in ev} == {"collection_failed"}
    assert len(ev) == len(ALLOWED_OPERATIONS)
    fw = [e for e in ev if e.evidence_data["operation"].startswith("firewall")]
    assert len(fw) == 2 and "permission denied" in fw[0].description


def test_full_collection_with_store(tmp_path):
    store = EvidenceStore(str(tmp_path))
    ev = collect_host_evidence("CASE-1", "192.168.56.10", store=store, runner=fake_runner)
    kinds = [e.finding_type for e in ev]
    assert kinds.count("network_interface") == 2
    assert kinds.count("route") == 2 and kinds.count("listening_socket") == 4
    assert kinds.count("running_service") == 3
    assert kinds.count("firewall_policy") == 3 and kinds.count("firewall_rule") == 3
    assert kinds.count("firewall_ruleset") == 1
    assert "collection_failed" not in kinds
    assert store.add_many(ev) == len(ev)
    assert all(store.verify_raw(e.raw_ref) for e in ev)
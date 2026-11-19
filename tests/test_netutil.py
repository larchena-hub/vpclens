from vpclens.netutil import PortSet, is_internet_source, contains, overlaps


def test_portset_ops():
    a = PortSet.from_rule("tcp", 20, 30)
    b = PortSet.from_rule("tcp", 25, 40)
    assert a.intersect(b).describe() == ["tcp/25-30"]
    assert a.union(b).describe() == ["tcp/20-40"]
    assert a.minus(b).describe() == ["tcp/20-24"]
    assert PortSet.from_rule("-1", None, None).covers_all_tcp()
    assert PortSet.from_rule("6", 22, 22).has("tcp", 22)
    assert PortSet.from_rule("17", 53, 53).has("udp", 53)


def test_internet_source():
    assert is_internet_source("0.0.0.0/0")
    assert is_internet_source("203.0.113.0/24")
    assert is_internet_source("::/0")
    assert not is_internet_source("10.0.0.0/8")
    assert not is_internet_source("172.20.0.0/16")
    assert not is_internet_source("fd00::/8")


def test_cidr_relations():
    assert contains("0.0.0.0/0", "8.8.8.8/32")
    assert not contains("10.0.0.0/16", "0.0.0.0/0")
    assert overlaps("10.0.0.0/16", "10.0.5.0/24")
    assert not overlaps("10.0.0.0/16", "::/0")


def test_other_protocols_wildcard():
    allp = PortSet.from_rule("-1", None, None)
    esp = PortSet.from_rule("50", None, None)
    assert allp.has("50") and allp.has("47") and allp.has("tcp", 22)
    assert esp.intersect(allp).describe() == ["ESP (50)"]
    no_tcp = allp.minus(PortSet.from_rule("6", 0, 65535))
    assert not no_tcp.has("tcp", 22) and no_tcp.has("udp", 53) and no_tcp.has("50")
    assert allp.describe() == ["all traffic"]
    assert PortSet.from_rule("tcp", 22, 22).intersect(allp).describe() == ["tcp/22"]

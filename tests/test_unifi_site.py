"""In-memory request/response scripts. No socket, credentials or controller."""
from copy import deepcopy
from dataclasses import replace
from itertools import product
from ipaddress import IPv4Address
import json

import pytest

from hitl_mcp_proxy import unifi_site as site
from hitl_mcp_proxy.unifi_plan import Hold
from hitl_mcp_proxy.unifi_site import Reply, read_site
from test_unifi_diagnostic import assert_worker_refusal, example, large
from test_unifi_fixture import ip
from test_unifi_replay import encode, key

SITE = key(1)
BASE = "/v1/sites/" + SITE + "/"


class SyntheticGet:
    """Independent fixture routing for the closed 11.1.69 read set."""
    def __init__(self, *, scale=False):
        doc = large(policy_count=447) if scale else example()
        self.calls = []
        self.passes = 0
        self.pages = {path: [item for page in doc[name] for item in page["body"]["data"]]
                      for path, name in (("networks", "networks"), ("firewall/zones", "zones"),
                                         ("firewall/policies", "policies"))}
        self.orders = {(row["sourceFirewallZoneId"], row["destinationFirewallZoneId"]): row["body"]
                       for row in doc["ordering"]}
        self.by_path = {"networks/" + row["networkId"] + "/references": row["body"]
                        for row in doc["networkReferences"]}
        for i, row in enumerate(self.pages["networks"]):
            self.by_path["networks/" + row["id"]] = dict(
                deepcopy(row), cellularBackupEnabled=False, internetAccessEnabled=False,
                mdnsForwardingEnabled=False, isolationEnabled=True,
                ipv4Configuration=dict(hostIpAddress=ip(100+i, 1), prefixLength=24, autoScaleEnabled=False))

    def __call__(self, req):
        assert req.method == "GET"
        self.calls.append(req)
        if req.path == "/v1/info":
            assert req.query == ()
            self.passes += 1
            return Reply(req, 200, encode(dict(applicationVersion="11.1.69")))
        assert req.path.startswith(BASE)
        path = req.path[len(BASE):]
        q = dict(req.query)
        if path in self.pages:
            assert set(q) == {"offset", "limit"} and len(req.query) == 2
            rows = self.pages[path]
            data = rows[q["offset"]:q["offset"]+q["limit"]]
            body = dict(q, data=data, count=len(data), totalCount=len(rows))
        elif path == "firewall/policies/ordering":
            assert len(req.query) == 2
            body = self.orders[q["sourceFirewallZoneId"], q["destinationFirewallZoneId"]]
        else:
            assert req.query == ()
            body = self.by_path[path]
        return Reply(req, 200, encode(body))


def test_scale_and_worker_refusal(tmp_path):
    get = SyntheticGet(scale=True)
    report = read_site(get, site=SITE)
    assert len(get.calls) == 400 and get.calls[:200] == get.calls[200:]
    assert report["coverage"] == dict(networks=22, details=22, reference_reports=22, zones=12,
                                      policies=447, directed_pairs=144, network_pages=1, zone_pages=1,
                                      policy_pages=9, requests_per_pass=200)
    assert report["mode"] == "diagnostic_only" and report["status"] == "HOLD" and not report["grantable"]
    assert set(report["holds"]) == {"UNQUALIFIED_SITE", "EFFECTIVE_POLICY_UNVERIFIED",
                                    "UNRESOLVED_MEMBERS", "ACTIVE_DEPENDENCIES", "ZONE_ROLE_COUNT"}
    assert report["networks"][key(100)]["gateway"] == ip(100, 1)
    assert report["networks"][key(121)]["subnet"] == ip(121, 0) + "/24"
    assert report["zones"][key(10)]["networkIds"] == [key(100), key(112)]
    diag = report["diagnostic"]
    assert diag["references"][key(100)]["CLIENT"] == dict(count=1, ids=None)
    assert diag["unresolved_members"] == {key(21): [key(9999)]}
    assert {k: len(v) for k, v in diag["policies_by_origin"].items()} == {
        "USER_DEFINED": 300, "SYSTEM_DEFINED": 100, "DERIVED": 47}
    assert {(row["source"], row["destination"]) for row in diag["user_order"]} == set(product(report["zones"], repeat=2))
    assert_worker_refusal(tmp_path, report, diag)


def test_clean_and_empty_policy_page(tmp_path):
    get = SyntheticGet()
    get.pages["firewall/policies"].clear()
    get.orders[key(10), key(11)]["orderedFirewallPolicyIds"]["afterSystemDefined"].clear()
    report = read_site(get, site=SITE, page_size=1)
    assert report["holds"] == ["UNQUALIFIED_SITE", "EFFECTIVE_POLICY_UNVERIFIED"]
    assert report["coverage"]["policies"] == 0 and report["coverage"]["policy_pages"] == 1
    assert report["coverage"]["zone_pages"] == 6
    assert_worker_refusal(tmp_path, report)


def test_partial_pages_for_every_collection():
    report = read_site(SyntheticGet(scale=True), site=SITE, page_size=7)
    assert report["coverage"]["network_pages"] == 4
    assert report["coverage"]["zone_pages"] == 2
    assert report["coverage"]["policy_pages"] == 64


@pytest.mark.parametrize("size", [True, 0, 201, -1, "1"])
def test_no_bad_requests(size):
    get = SyntheticGet()
    for ident, limit in ((SITE, size), ("bad", 1), (key(0), 1)):
        with pytest.raises(Hold):
            read_site(get, site=ident, page_size=limit)
    assert get.calls == []


@pytest.mark.parametrize("patch,code", [
    (lambda r: replace(r, request=replace(r.request)), "SITE_CORRELATION"),
    (lambda r: replace(r, status=204), "SITE_STATUS"),
    (lambda r: replace(r, status=200.0), "SITE_STATUS"),
    (lambda r: replace(r, body=b'{"x":0,"x":1}'), "DUPLICATE_KEY"),
    (lambda r: replace(r, body=b'\xff'), "INVALID_SITE_RESPONSE"),
    (lambda r: replace(r, body=b'null'), "SITE_BODY"),
    (lambda r: replace(r, body=b' '*(site.MAX_RESPONSE+1)), "SITE_RESPONSE_SIZE"),
    (lambda r: replace(r, body=encode(dict(applicationVersion="11.1.68"))), "VERSION_MISMATCH"),
])
def test_stop_at_info(patch, code):
    get = SyntheticGet()
    with pytest.raises(Hold, match=code):
        read_site(lambda req: patch(get(req)), site=SITE)
    assert len(get.calls) == 1


@pytest.mark.parametrize("change", [dict(count=True), dict(limit=True), dict(offset=0), dict(limit=2),
                                   dict(totalCount=1025), dict(totalCount=5), dict(count=0, data=[])])
def test_page_contract(change):
    get = SyntheticGet()

    def changed(req):
        reply = get(req)
        if req.path == BASE + "firewall/zones" and dict(req.query)["offset"] == 1:
            return replace(reply, body=encode(dict(json.loads(reply.body), **change)))
        return reply

    with pytest.raises(Hold, match="INCOMPLETE_PAGE|PAGE_CONTEXT"):
        read_site(changed, site=SITE, page_size=1)


@pytest.mark.parametrize("case,code", [
    ("duplicate", "DUPLICATE_ID"), ("unknown_policy", "INVALID_FIELDS"),
    ("unknown_detail", "INVALID_FIELDS"), ("mismatch", "NETWORK_DETAIL_MISMATCH"),
    ("nonprivate", "PRIVATE_IPV4_REQUIRED"), ("overlap", "SUBNET_CONFLICT"),
    ("wrong_order", "INVALID_ORDER"), ("missing_ids", "REFERENCE_COVERAGE"),
])
def test_hold_without_filtering(case, code):
    get = SyntheticGet(scale=True)
    detail = get.by_path["networks/" + key(100)]
    if case == "duplicate":
        get.pages["firewall/policies"][-1]["id"] = key(1000)
    if case == "unknown_policy":
        get.pages["firewall/policies"][-1]["source"]["trafficFilter"] = {}
    if case == "unknown_detail":
        detail["ipv6Configuration"] = {}
    if case == "mismatch":
        detail["enabled"] = False
    if case == "nonprivate":
        detail["ipv4Configuration"].update(hostIpAddress=str(IPv4Address(bytes([172, 16, 1, 1]))), prefixLength=8)
    if case == "overlap":
        detail["ipv4Configuration"]["hostIpAddress"] = ip(101, 2)
    if case == "wrong_order":
        get.orders[key(10), key(10)]["orderedFirewallPolicyIds"]["beforeSystemDefined"].append(key(1300))
    if case == "missing_ids":
        get.by_path["networks/" + key(100) + "/references"]["referenceResources"][1]["references"].pop()
    with pytest.raises(Hold, match=code):
        read_site(get, site=SITE)


@pytest.mark.parametrize("case", ["flag", "logging", "reference", "group", "keys", "version", "late", "swap"])
def test_repeat_sampling(case):
    get = SyntheticGet(scale=True)

    def fetch(req):
        if case == "swap" and len(get.calls) == 199:
            return Reply(get.calls[-1], 200, b'{}')
        reply = get(req)
        if case == "late" and len(get.calls) == 400:
            raise Hold("private fixture error")
        if get.passes == 2:
            if case == "keys":
                return replace(reply, body=encode(dict(reversed(json.loads(reply.body).items()))))
            if req.path == "/v1/info":
                if case == "version":
                    return replace(reply, body=encode(dict(applicationVersion="other")))
                path = "networks/" + key(100)
                if case == "flag":
                    get.by_path[path]["mdnsForwardingEnabled"] = True
                if case == "logging":
                    # The projected policy omits this flag. The sample digest still binds it.
                    rule = get.pages["firewall/policies"][-1]
                    rule["loggingEnabled"] = not rule["loggingEnabled"]
                if case == "reference":
                    refs = get.by_path[path + "/references"]["referenceResources"][1]["references"]
                    refs[0]["referenceId"] = key(8888)
                if case == "group":
                    groups = get.orders[key(10), key(10)]["orderedFirewallPolicyIds"]
                    groups["afterSystemDefined"].insert(0, groups["beforeSystemDefined"].pop())
        return reply

    if case == "keys":
        assert read_site(fetch, site=SITE)["status"] == "HOLD"
    else:
        code = dict(version="VERSION_MISMATCH", late="SITE_TRANSPORT", swap="SITE_CORRELATION")
        with pytest.raises(Hold) as err:
            read_site(fetch, site=SITE)
        assert str(err.value) == code.get(case, "SITE_DRIFT")


@pytest.mark.parametrize("limit", ["bytes", "calls"])
def test_pass_budget(monkeypatch, limit):
    get = SyntheticGet()
    if limit == "bytes":
        monkeypatch.setattr(site, "MAX_BYTES", 120)
    else:
        monkeypatch.setattr(site, "MAX_REQUESTS", 2)
    with pytest.raises(Hold, match="SITE_READ_LIMIT"):
        read_site(get, site=SITE)
    assert len(get.calls) == 2

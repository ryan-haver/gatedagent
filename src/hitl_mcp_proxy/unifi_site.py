"""Injected, synthetic site reads only. No HTTP implementation or worker entry point."""
from collections.abc import Callable
from dataclasses import dataclass
from itertools import product
from typing import ClassVar, Literal, TypedDict

from hitl_core.canonical import canonical_bytes
from . import unifi_network as network
from .unifi_plan import BOUNDARIES, Hold, digest, fields, private, require
from .unifi_replay import DIAGNOSTIC, MAX_BYTES, Diagnostic, _decode, diagnose, uid

MAX_RESPONSE = 1024 * 1024
# Worst case per pass with one row per page, including all directed pairs.
MAX_REQUESTS = 1 + 256 + 32 + 1024 + 2 * 256 + 32**2


@dataclass(frozen=True, slots=True)
class Request:
    method: ClassVar[Literal["GET"]] = "GET"
    path: str
    query: tuple[tuple[str, int | str], ...] = ()


@dataclass(frozen=True, slots=True)
class Reply:
    request: Request
    status: int
    body: bytes


Get = Callable[[Request], Reply]


class Review(TypedDict):
    mode: Literal["diagnostic_only"]
    grantable: Literal[False]
    status: Literal["HOLD"]
    holds: list[str]
    version: str
    sample_digest: str
    coverage: dict[str, int]
    networks: dict[str, dict]
    zones: dict[str, dict]
    diagnostic: Diagnostic


class _Sample:
    def __init__(self, get: Get, site: str, page_size: int):
        self.get = get
        self.site = site
        self.base = f"/v1/sites/{site}/"
        self.limit = page_size
        self.remaining = MAX_BYTES
        self.records = []

    def _read(self, path: str, **query: int | str) -> dict:
        require(len(self.records) < MAX_REQUESTS and self.remaining > 0, "SITE_READ_LIMIT")
        request = Request(path, tuple(query.items()))
        try:
            reply = self.get(request)
        except Exception:
            # Provider errors can contain private data, even if raised as Hold.
            raise Hold("SITE_TRANSPORT") from None
        require(type(reply) is Reply and reply.request is request, "SITE_CORRELATION")
        require(type(reply.status) is int and reply.status == 200, "SITE_STATUS")
        require(type(reply.body) is bytes and 0 < len(reply.body) <= MAX_RESPONSE, "SITE_RESPONSE_SIZE")
        self.remaining -= len(reply.body)
        require(self.remaining >= 0, "SITE_READ_LIMIT")
        body = _decode(reply.body)
        require(type(body) is dict, "SITE_BODY")
        self.records.append(digest(dict(method=request.method, path=path, query=query,
                                        status=reply.status, body=body)))
        return body

    def _frame(self, body: dict, **context: str) -> dict:
        # A local grouping label, never a controller revision or concurrency fence.
        return dict(siteId=self.site, revision="sample", body=body, **context)

    def _pages(self, path: str, maximum: int, *, empty=False) -> tuple[list[dict], dict]:
        pages, items = [], {}
        offset, total = 0, None
        while total is None or offset < total:
            body = self._read(self.base + path, offset=offset, limit=self.limit)
            fields(body, "offset count limit totalCount data")
            require(all(type(body[k]) is int for k in ("offset", "count", "limit", "totalCount"))
                    and body["offset"] == offset and body["limit"] == self.limit, "PAGE_CONTEXT")
            if total is None:
                total = body["totalCount"]
            batch = body["data"]
            require((0 if empty else 1) <= total <= maximum and body["totalCount"] == total
                    and type(batch) is list and len(batch) == body["count"] == min(self.limit, total-offset),
                    "INCOMPLETE_PAGE")
            for row in batch:
                key = uid(row["id"])
                require(key not in items, "DUPLICATE_ID")
                items[key] = row
            pages.append(self._frame(body))
            offset += len(batch)
        return pages, items

    def collect(self) -> Review:
        info = self._read("/v1/info")
        require(info == {"applicationVersion": network.VERSION}, "VERSION_MISMATCH")
        net_pages, overviews = self._pages("networks", 256)
        zone_pages, zones = self._pages("firewall/zones", 32)
        policy_pages, policies = self._pages("firewall/policies", 1024, empty=True)
        networks, prefixes, references = {}, [], []
        for key, summary in overviews.items():
            path = self.base + "networks/" + key
            detail = self._read(path)
            projected = network.gateway_detail(summary, detail)
            prefix = private(projected["subnet"], True)
            require(all(not prefix.overlaps(other) for other in prefixes), "SUBNET_CONFLICT")
            prefixes.append(prefix)
            networks[key] = dict(projected, gateway=detail["ipv4Configuration"]["hostIpAddress"],
                                 flags={k: detail[k] for k in network.FLAGS.split()})
            references.append(self._frame(self._read(path + "/references"), networkId=key))

        ordering = []
        for source, destination in product(zones, repeat=2):
            pair = dict(sourceFirewallZoneId=source, destinationFirewallZoneId=destination)
            body = self._read(self.base + "firewall/policies/ordering", **pair)
            ordering.append(self._frame(body, **pair))

        capture = dict(contract=DIAGNOSTIC, revision="sample", info=self._frame(info),
                       networks=net_pages, zones=zone_pages, policies=policy_pages,
                       networkReferences=references, ordering=ordering)
        diagnostic = diagnose(canonical_bytes(capture), site=self.site)
        holds = ["UNQUALIFIED_SITE", "EFFECTIVE_POLICY_UNVERIFIED"]
        if diagnostic["unresolved_members"]:
            holds.append("UNRESOLVED_MEMBERS")
        if any(diagnostic["references"].values()):
            holds.append("ACTIVE_DEPENDENCIES")
        if len(zones) != len(BOUNDARIES):
            holds.append("ZONE_ROLE_COUNT")
        coverage = dict(networks=len(overviews), details=len(networks), reference_reports=len(references),
                        zones=len(zones), policies=len(policies), directed_pairs=len(ordering),
                        network_pages=len(net_pages), zone_pages=len(zone_pages), policy_pages=len(policy_pages),
                        requests_per_pass=len(self.records))
        return Review(mode="diagnostic_only", grantable=False, status="HOLD", holds=holds,
                      version=network.VERSION, sample_digest=digest(self.records), coverage=coverage,
                      networks=networks, zones=zones, diagnostic=diagnostic)


def read_site(get: Get, *, site: str, page_size: int = 50) -> Review:
    """Compare two unfiltered samples. A match permits inspection only."""
    try:
        uid(site)
        require(callable(get) and type(page_size) is int and 1 <= page_size <= 200, "INVALID_SITE_READ")
        first = _Sample(get, site, page_size).collect()
        second = _Sample(get, site, page_size).collect()
        require(first["sample_digest"] == second["sample_digest"], "SITE_DRIFT")
        return second
    except Hold:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError, IndexError):
        raise Hold("INVALID_SITE_RESPONSE") from None

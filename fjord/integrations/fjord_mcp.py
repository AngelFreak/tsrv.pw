# /// script
# requires-python = ">=3.11"
# dependencies = ["mcp==1.30.0"]
# ///
"""Read-only local Fjord tools. No externally supplied URLs or request logs."""
from http.client import HTTPConnection
from typing import Any, Literal
from urllib.parse import urlencode
import json

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

server = FastMCP("Fjord")
readonly = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
Site = Literal["all", "importtal.dk", "danmarkistatestik.dk", "ølverden.dk", "tsrv.pw"]
Period = Literal["1h", "24h", "7d", "30d", "all"]
sites = {"importtal.dk": "importtal.dk", "danmarkistatestik.dk": "danmarkistatestik.dk",
         "xn--lverden-p1a.dk": "ølverden.dk", "tsrv.pw":"tsrv.pw"}
minutes = {"1h": 60, "24h": 1440, "7d": 10080, "30d": 43200, "all": -1}


def report(site, period):
    host = "" if site == "all" else site.encode("idna").decode()
    if host and host not in sites:
        raise ValueError("Unknown site")
    conn = HTTPConnection("127.0.0.1", 8471, timeout=10)
    try:
        conn.request("GET", "/api?" + urlencode({"site": host, "span": minutes[period]}))
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError("Fjord is unavailable")
        return json.load(response)
    finally:
        conn.close()


def metrics(values):
    return {key: values[key] for key in ("requests", "visits", "humanViews", "bots",
            "views", "bytes", "client", "server", "p95")}


@server.tool(annotations=readonly)
def traffic_summary(site: Site = "all", period: Period = "24h") -> dict[str, Any]:
    """Compare sites. Visits are estimated sessions. Client/server count 4xx/5xx. P95 is a latency bucket in ms. Times are UTC epoch minutes."""
    data = report(site, period)
    return {"period": period, "connected": data["connected"], "at": data["at"],
            "trackingSince": data["tracking"], "dropped": data["dropped"],
            "sites": {sites[h]: metrics(values) for h, values in data["sites"]
                      if h in sites and site in ("all", sites[h])}}


@server.tool(annotations=readonly)
def site_suggestions(site: Site = "all", period: Period = "24h") -> dict[str, Any]:
    """Review engagement signals, missing files and server errors. Checks can include bots. No changes are made."""
    data = report(site, period)
    return {"period": period, "connected": data["connected"],
            "suggestions": [dict(row, site=sites[row["site"]]) for row in data["suggestions"]
                            if row["site"] in sites and site in ("all", sites[row["site"]])
                            and row["path"] in ("", "/favicon.ico", "/robots.txt", "/sitemap.xml",
                                                "/apple-touch-icon.png", "/manifest.json")]}


@server.tool(annotations=readonly)
def traffic_trend(site: Site = "all", period: Period = "24h") -> dict[str, Any]:
    """Aggregated time series. Start and trackingSince are UTC epoch minutes. Ignore visit buckets before trackingSince."""
    data = report(site, period)
    return {"start": data["start"], "stepMinutes": data["step"], "trackingSince": data["tracking"],
            "connected": data["connected"], "series": [metrics(bucket) for bucket in data["series"]]}


@server.tool(annotations=readonly)
def engagement_summary(site: Site = "all", period: Period = "24h") -> dict[str, Any]:
    """Opted-in actions, same-page transitions, return visits, active tabs and errors. Tab counts cover 45 seconds. No identities or free text."""
    data = report(site, period)
    results = {}
    for host, name in sites.items():
        if site not in ("all", name):
            continue
        events = data["engagement"].get(host, {})
        def count(key):
            return events.get(key, 0)
        reserved = {"session", "page", "return", "interaction", "active5", "error", "rejection"}
        results[name] = {
            "activeTabs": data["liveTabs"].get(host, 0), "pageLoads": count("page"),
            "loadsWithActions": count("interaction"), "activeSeconds": 5 * count("active5"),
            "visits": count("session"), "returnVisits": count("return"),
            "browserErrors": count("error") + count("rejection"),
            "interactionPercent": round(100 * count("interaction") / count("page"), 1) if count("page") else None,
            "scrollMilestones": {k:v for k,v in events.items() if k.startswith("scroll")},
            "transitions": {k:v for k,v in events.items() if ">" in k},
            "styles": {k[6:]:v for k,v in events.items() if k.startswith("style:")},
            "actions": {k:v for k,v in events.items() if k not in reserved
                        and ">" not in k and not k.startswith(("style:", "scroll"))}
        }
    return {"period": period, "connected": data["connected"], "optInOnly": True, "sites": results}


if __name__ == "__main__":
    server.run(transport="stdio")

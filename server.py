## What it does: You give it a CVE number and it asks the government's vulnerability database (NVD) for the details and the CVSS score.
# git add . && git commit -m "First tool: lookup_cve" && git push -u origin main


## Days 4–5: Add three more tools

#**The simple version:**
#- **CVSS** = how bad the vulnerability *could* be (0–10).
#- **EPSS** = the chance attackers *will* use it in the next 30 days (0–1).
#- **KEV** = the government's list of vulnerabilities attackers are *already* using.
#- **Prioritize** = combine the three to decide what to fix first.

from mcp.server.fastmcp import FastMCP
import httpx

mcp = FastMCP("vuln-triage")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@mcp.tool()
def get_epss(cve_id: str) -> dict:
    """Probability (0-1) this CVE is exploited in the next 30 days."""
    r = httpx.get("https://api.first.org/data/v1/epss", params={"cve": cve_id}, timeout=20)
    data = r.json().get("data", [])
    return {"cve_id": cve_id, "epss": float(data[0]["epss"]) if data else None}

@mcp.tool()
def check_kev(cve_id: str) -> dict:
    """Is this CVE on CISA's Known Exploited Vulnerabilities list?"""
    kev = httpx.get(KEV_URL, timeout=30).json()
    ids = {v["cveID"] for v in kev["vulnerabilities"]}
    return {"cve_id": cve_id, "in_kev": cve_id in ids}


@mcp.tool()
def prioritize(cve_ids: list[str]) -> list[dict]:
    """Rank CVEs: KEV first, then EPSS, then CVSS."""
    results = []
    for c in cve_ids:
        cvss = lookup_cve(c).get("cvss") or 0
        epss = get_epss(c).get("epss") or 0
        kev = check_kev(c)["in_kev"]
        priority = "P1" if kev else "P2" if epss >= 0.1 else "P3" if cvss >= 7 else "P4"
        results.append({"cve_id": c, "priority": priority, "kev": kev, "epss": epss, "cvss": cvss})
    return sorted(results, key=lambda x: x["priority"])



@mcp.tool()
def lookup_cve(cve_id: str) -> dict:
    """Look up a CVE in NVD. Returns description and CVSS score."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    r = httpx.get(url, params={"cveId": cve_id}, timeout=20)
    r.raise_for_status()
    vulns = r.json().get("vulnerabilities", [])
    if not vulns:
        return {"cve_id": cve_id, "error": "not found"}
    cve = vulns[0]["cve"]
    desc = cve["descriptions"][0]["value"]
    metrics = cve.get("metrics", {})
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if key in metrics:
            score = metrics[key][0]["cvssData"]["baseScore"]
            break
    return {"cve_id": cve_id, "cvss": score, "description": desc[:500]}




if __name__ == "__main__":
    mcp.run()


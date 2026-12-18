## What it does: You give it a CVE number and it asks the government's vulnerability database (NVD) for the details and the CVSS score.
# git add . && git commit -m "First tool: lookup_cve" && git push -u origin main


from mcp.server.fastmcp import FastMCP
import httpx

mcp = FastMCP("vuln-triage")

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


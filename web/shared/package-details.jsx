/* Shared diagnostic content; independent of console authentication and policy state. */
const PACKAGE_REASONS = {
  __proto__: null,
  scan_failed: "The artifact did not pass its recorded checks.",
  cve_found: "Known vulnerabilities exceeded the configured policy.",
  malware_found: "A malware signature was detected.",
  scan_incomplete: "The malware scanner could not check the complete artifact.",
  package_younger_than_min_age: "The package was held by the minimum-age policy.",
  denylisted: "The package is on the denylist.",
  cve_scan_error: "The vulnerability scanner could not complete its check.",
  av_scan_error: "The malware scanner could not complete its check.",
  upstream_unavailable: "The upstream registry could not be reached.",
  upstream_metadata_unavailable: "Package metadata could not be fetched from the upstream registry.",
  upstream_throttled: "The upstream registry was temporarily throttling requests.",
  cache_error: "The proxy could not store the checked artifact.",
  cache_read_error: "The cached artifact could not be read.",
  artifact_too_large: "The artifact exceeded the configured size limit.",
  service_stopping: "The service was stopping while processing the request.",
};

function packageOutcome(event) {
  if (event.verdict === "PASS" || event.verdict === "CACHE") return {
    label: "Allowed", kind: "pass", message: event.verdict === "CACHE"
      ? "The last observed request was served from cache."
      : "The last observed request was allowed.",
  };
  if (event.verdict === "BLOCK") return { label: "Blocked", kind: "block", message: PACKAGE_REASONS[event.reason] || event.reason || "The recorded policy rejected this request." };
  if (event.verdict === "ERROR") return { label: "Error", kind: "error", message: PACKAGE_REASONS[event.reason] || event.reason || "Processing did not complete successfully." };
  return { label: "Unknown result", kind: "error", message: "No completed verdict was recorded for this observation." };
}

function formatPackageTime(value) {
  return new Date(value).toISOString().replace("T", " ").replace("Z", " UTC");
}

function PackageDetails({ event, cveThreshold }) {
  const supply = event.supply;
  return (
    <>
      {event.cves && event.cves.length > 0 && <>
        <div className="label-h">Vulnerabilities{cveThreshold ? ` · blocking ≥ ${cveThreshold}` : ""}</div>
        <div className="col" style={{ gap: 10 }}>
          {event.cves.map((c) => <div className="cve-card" key={c.id}>
            <div className="cve-top">
              <span className={`sev ${c.severity}`}>{c.severity}</span>
              <span className="cve-id">{c.id}</span>
              <span className="right mono muted" style={{ fontSize: 11.5 }}>{Number.isFinite(c.cvss) ? <>CVSS {c.cvss.toFixed(1)}</> : "CVSS unavailable"}</span>
            </div>
            <div className="cve-sum">{c.summary}</div>
            <a className="cve-link" href={`https://osv.dev/vulnerability/${encodeURIComponent(c.id)}`} target="_blank" rel="noreferrer">osv.dev/vulnerability/{c.id} ↗</a>
          </div>)}
        </div>
      </>}
      {event.malware && <>
        <div className="label-h">Malware detection</div>
        <div className="cve-card">
          <div className="cve-top"><span className="sev CRITICAL">SIGNATURE</span><span className="cve-id">{event.malware.signature}</span></div>
          <dl className="kv" style={{ gridTemplateColumns: "100px 1fr", marginTop: 4 }}>
            <dt>engine</dt><dd>{event.malware.engine}</dd>
            <dt>action</dt><dd style={{ color: "var(--vermilion-l)" }}>{event.malware.action || "REJECT"}</dd>
          </dl>
          {event.note && <div className="cve-sum" style={{ color: "var(--gold-l)" }}>⚠ {event.note}</div>}
        </div>
      </>}
      {supply && <>
        <div className="label-h">{supply.block_until ? "Supply-chain hold" : "Publication"}</div>
        <div className="cve-card"><dl className="kv">
          <dt>Published</dt><dd>{formatPackageTime(supply.published_at)}</dd>
          {supply.block_until && <><dt>Hold deadline</dt><dd>{formatPackageTime(supply.block_until)}</dd></>}
        </dl></div>
      </>}
    </>
  );
}

Object.assign(window, { PackageDetails, packageOutcome });

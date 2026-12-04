/* Standalone public lookup: no console session, background refresh, or policy API. */
function createPackageLookup(onChange) {
  let generation = 0;
  let controller = null;
  return {
    async submit(fields) {
      const current = ++generation;
      if (controller) controller.abort();
      controller = new AbortController();
      onChange({ loading: true });
      try {
        const response = await fetch("api/result?" + new URLSearchParams(fields), { signal: controller.signal, credentials: "omit", cache: "no-store" });
        if (!response.ok) throw new Error(response.status === 400
          ? "Enter an ecosystem, package name, and exact version."
          : "Lookup is temporarily unavailable. Please try again.");
        const data = await response.json();
        if (typeof data.found !== "boolean" || (data.found && !data.result)) throw new Error("The result could not be read. Please try again.");
        if (current === generation) onChange({ loading: false, found: data.found, result: data.result });
      } catch (error) {
        if (current === generation && error.name !== "AbortError") onChange({ loading: false, error: error.message || "The result could not be read. Please try again." });
      }
    },
    cancel() { generation++; if (controller) controller.abort(); },
  };
}

function LookupResult({ view }) {
  if (!view) return <p className="lookup-hint">Enter package details to see the last recorded result.</p>;
  if (view.loading) return <div className="lookup-notice" role="status">Looking up the last recorded result…</div>;
  if (view.error) return <div className="lookup-notice error" role="alert"><h2>Lookup unavailable</h2><p>{view.error}</p></div>;
  if (!view.found) return <div className="lookup-notice" role="status"><h2>No data</h2><p>No recorded result for these coordinates. Not-found (404) downloads leave no result here; older observations may also have expired.</p></div>;
  const event = view.result;
  const outcome = packageOutcome(event);
  return <article className={`lookup-result ${outcome.kind}`} aria-label="Last recorded package result">
    <div className="lookup-result-head">
      <span className={`badge ${outcome.kind}`}>{outcome.label}{event.http ? ` · HTTP ${event.http}` : ""}</span>
      <span className="mono muted">{event.eco}</span>
    </div>
    <h2 className="lookup-package mono">{event.pkg}<span className="muted">@{event.ver}</span></h2>
    <p className="lookup-explanation">{outcome.message}</p>
    <dl className="kv lookup-facts">
      {event.requested_ver && <><dt>Requested reference</dt><dd className="mono">{event.requested_ver}</dd></>}
      <dt>Observed</dt><dd><time dateTime={event.ts}>{formatPackageTime(event.ts)}</time></dd>
      <dt>Stage</dt><dd>{event.gate || "Unknown"}</dd>
      <dt>Source</dt><dd>{event.source === "metadata" ? "Preliminary metadata filtering" : "Artifact request"}</dd>
      {event.reason && <><dt>Reason</dt><dd className="mono">{event.reason}</dd></>}
      <dt>Request ID</dt><dd className="mono">{event.request_id}</dd>
    </dl>
    {event.source === "metadata" && <p className="lookup-hint">This metadata observation did not download or scan the artifact.</p>}
    <PackageDetails event={event} />
    <p className="lookup-disclaimer">This is the last observed request, not a new scan. Individual files, enabled checks, and current policy may differ.</p>
  </article>;
}

function LookupApp() {
  const [fields, setFields] = React.useState({ ecosystem: "pypi", name: "", version: "" });
  const [view, setView] = React.useState(null);
  const client = React.useRef(null);
  if (!client.current) client.current = createPackageLookup(setView);
  React.useEffect(() => () => client.current.cancel(), []);
  const change = (key) => (event) => setFields((previous) => ({ ...previous, [key]: event.target.value }));
  const examples = { pypi: "requests", npm: "@scope/package", maven: "org.example:artifact", rubygems: "nokogiri", go: "github.com/Azure/azure-sdk-for-go", docker: "library/nginx" };
  return <main className="lookup-page">
    <header className="lookup-brand"><span className="lookup-mark" aria-hidden="true">浄衛</span><span>Jōei<span className="lookup-brand-sub">Package lookup</span></span></header>
    <section className="lookup-intro"><div className="eyebrow">Package diagnostics</div><h1>Why couldn't this package download?</h1><p>Find the last recorded outcome for a package from your build.</p></section>
    <form className="lookup-form" onSubmit={(event) => { event.preventDefault(); return client.current.submit(fields); }} aria-busy={!!(view && view.loading)}>
      <div className="lookup-fields">
        <label htmlFor="lookup-ecosystem">Ecosystem<select id="lookup-ecosystem" name="ecosystem" value={fields.ecosystem} onChange={change("ecosystem")}>
          {[ ["pypi", "PyPI"], ["npm", "npm / Yarn"], ["maven", "Maven"], ["rubygems", "RubyGems"], ["go", "Go"], ["docker", "Docker"] ].map(([value,label]) => <option value={value} key={value}>{label}</option>)}
        </select></label>
        <label htmlFor="lookup-name">Package name<input id="lookup-name" name="name" value={fields.name} onChange={change("name")} placeholder={examples[fields.ecosystem]} maxLength={1024} required autoComplete="off" spellCheck="false" /></label>
        <label htmlFor="lookup-version">Version / tag / digest<input id="lookup-version" name="version" value={fields.version} onChange={change("version")} placeholder={fields.ecosystem === "docker" ? "latest or sha256:…" : "1.2.3"} maxLength={512} required autoComplete="off" spellCheck="false" /></label>
      </div>
      <div className="lookup-form-foot"><span className="muted">Use the exact package coordinates from the build error.</span><button className="btn jade" type="submit">{view && view.loading ? "Looking up…" : "Look up result"}</button></div>
    </form>
    <section className="lookup-output" aria-live="polite"><LookupResult view={view} /></section>
    <footer className="lookup-footer">Jōei · Supply-chain security</footer>
  </main>;
}

Object.assign(window, { LookupApp, LookupResult, createPackageLookup });
ReactDOM.createRoot(document.getElementById("root")).render(<LookupApp />);

# Docker manifest HEAD

Docker 29 tag pulls fail when a successful manifest HEAD omits Content-Length.
HEAD must describe the exact GET representation without sending its body.

## Approach

Open the approved cached manifest and stat that open file before either HEAD or
GET succeeds. Set Content-Length from its size. Keep the existing streaming GET
and HEAD telemetry behavior. Missing or non-file cache contents must fail.
Reading the whole manifest solely to count bytes adds unnecessary allocation;
using only a pathname stat would not verify that the file can be opened.

## Acceptance

- OCI/Docker indexes and platform manifests have equal HEAD/GET lengths, correct
  digest and content type, and empty HEAD bodies, on first and cached requests.
- Policy blocks, unavailable manifests and cache-read errors remain failures.
- Real Docker 29 tag pulls succeed directly and through nginx, including repeat
  pulls and a platform-digest control, with clients unable to reach public registries.
- Run Go tests and race checks in Docker. Preserve existing services and data.

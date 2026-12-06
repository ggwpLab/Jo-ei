# Docker manifest HEAD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restore Docker tag pulls by returning accurate manifest HEAD lengths.

**Architecture:** Open and stat the approved cached manifest before successful
HEAD/GET headers. Preserve gate evaluation, streaming GET and telemetry.

**Tech Stack:** Go net/http, existing Docker-proxy fixtures, Docker 29, nginx.

**Spec:** `docs/superpowers/specs/2026-12-06-docker-manifest-head-design.md`

## Global Constraints

- Run Go tests and race checks in Docker.
- Preserve existing services and data; use isolated validation resources.
- Change only manifest response handling and its regression tests.

## Review Focus

- HEAD must not claim success for missing or non-file cache contents.
- HEAD must retain policy blocks and upstream failures.
- Explicit GET length must match bytes even beyond automatic HTTP buffering.
- Preserve passthrough versus PASS/CACHE telemetry and digest/content type.

### Task 1: Manifest response contract

**Files:** `internal/proxy/dockerproxy/handler.go`,
`internal/proxy/dockerproxy/handler_test.go`, `CHANGELOG.md`.

- [x] Add failing HEAD/GET regressions for all four manifest/index media types,
  cold/cached requests, both initial methods, blocked/unknown/error outcomes and
  missing/non-file cache contents. Assert body, length, digest and content type.
- [x] Run focused tests in Docker with `-race`; confirm the missing length and
  false successful HEAD failures before changing production code.
- [x] Open/stat the file before successful headers; set size for both methods,
  keep HEAD empty and preserve error envelopes and telemetry. Update changelog.
- [x] Run focused and full unit/integration race suites, build and lint.
- [x] Validate real Docker 29 direct/nginx tag pulls, repeat pulls and digest
  control from isolated clients. Archive evidence outside the checkout.
- [x] Review the diff, commit and prepare a PR; update Codex backlog status.

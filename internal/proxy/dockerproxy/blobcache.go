package dockerproxy

import (
	"time"

	"github.com/ggwpLab/Jo-ei/internal/cache"
	"github.com/ggwpLab/Jo-ei/internal/gate"
)

// verdictStore is a thin digest-keyed facade over the shared cache.Cache. Blob
// bodies, manifest bodies, and gate verdicts are all stored as cache entries
// under docker-shaped PackageRefs, reusing the cache's disk store, size
// accounting, and LRU eviction.
type verdictStore struct {
	c cache.Cache
}

func newVerdictStore(c cache.Cache) *verdictStore { return &verdictStore{c: c} }

func blobRef(digest string) *gate.PackageRef {
	return &gate.PackageRef{Ecosystem: "docker", Name: "blobs", Version: digest}
}

func imageRefKey(repo, digest string) *gate.PackageRef {
	return &gate.PackageRef{Ecosystem: "docker", Name: repo, Version: digest}
}

// Blobs downloaded without AV must be checked before use if AV is enabled.
const blobWithoutAV = "av_disabled"

// GetBlob returns a layer/config blob and its scan metadata.
func (v *verdictStore) GetBlob(digest string) (*cache.CacheEntry, bool) {
	return v.c.Get(blobRef(digest))
}

// PutBlob stores a blob body with its ClamAV clean verdict.
func (v *verdictStore) PutBlob(digest, tmpPath string, clean bool) error {
	return v.c.Put(blobRef(digest), tmpPath, clean, "")
}

// GetImageVerdict returns the cached gate verdict and manifest path, and
// when the gates last confirmed it (the older of the two per-gate timestamps —
// they move together for Docker, where one evaluation covers both gates). The
// block reason is stored in the entry's ScanJSON field.
func (v *verdictStore) GetImageVerdict(repo, digest string) (GateVerdict, time.Time, bool) {
	e, ok := v.c.Get(imageRefKey(repo, digest))
	if !ok {
		return GateVerdict{}, time.Time{}, false
	}
	checkedAt := e.LastCVECheck
	if e.LastMalwareCheck.Before(checkedAt) {
		checkedAt = e.LastMalwareCheck
	}
	verdict := GateVerdict{
		Allowed: e.ScanClean, Reason: e.ScanJSON, FromCache: true,
		Passthrough: isPassthroughReason(e.ScanJSON),
	}
	if e.ScanClean {
		verdict.ManifestPath = e.ArtifactPath
	} else {
		verdict.BlockedBy = blockedByForReason(e.ScanJSON)
	}
	return verdict, checkedAt, true
}

// PutImageVerdict caches the gate verdict together with the manifest body.
func (v *verdictStore) PutImageVerdict(repo, digest, manifestTmpPath string, clean bool, reason string) error {
	return v.c.Put(imageRefKey(repo, digest), manifestTmpPath, clean, reason)
}

// InvalidateBlob removes a cached blob entry (its bytes included).
func (v *verdictStore) InvalidateBlob(digest string) error {
	return v.c.Invalidate(blobRef(digest))
}

// GetManifestBody returns the cached manifest file path for an approved image.
func (v *verdictStore) GetManifestBody(repo, digest string) (string, bool) {
	e, ok := v.c.Get(imageRefKey(repo, digest))
	if !ok {
		return "", false
	}
	return e.ArtifactPath, true
}

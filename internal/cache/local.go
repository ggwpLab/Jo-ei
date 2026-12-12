package cache

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ggwpLab/Jo-ei/internal/gate"
	"github.com/ggwpLab/Jo-ei/internal/storage"
)

// LocalCacheConfig configures the local filesystem cache.
type LocalCacheConfig struct {
	RootPath  string
	MaxSizeGB int
	// StaleAfter is the idle threshold: entries not hit for this long count
	// as stale (reclaimable via PurgeStale / the console Clean up button).
	StaleAfter time.Duration
}

// LocalCache implements Cache using the local filesystem with a SQLite index.
type LocalCache struct {
	cfg       LocalCacheConfig
	index     *Index
	evictCh   chan struct{}
	evictions atomic.Int64 // entries evicted by evictToSize since process start
	workerWG  sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
	usage     *usageWriter
	// workerCtx is the eviction worker's context; stopWorker (called by
	// Close) cancels it so an eviction sweep in progress stops promptly.
	workerCtx  context.Context
	stopWorker context.CancelFunc
}

// NewLocalCache creates a LocalCache rooted at cfg.RootPath.
func NewLocalCache(cfg LocalCacheConfig) (*LocalCache, error) {
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = DefaultStaleAfterDays * 24 * time.Hour
	}
	if err := os.MkdirAll(cfg.RootPath, 0755); err != nil { // #nosec G301 -- cache of public package artifacts
		return nil, fmt.Errorf("creating cache dir %q: %w", cfg.RootPath, err)
	}

	dbPath := filepath.Join(cfg.RootPath, "index.db")
	idx, err := NewIndex(dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening cache index: %w", err)
	}

	lc := &LocalCache{cfg: cfg, index: idx, evictCh: make(chan struct{}, 1)}
	lc.usage = newUsageWriter(idx.ApplyUsageBatch, defaultUsageWriterOptions)
	lc.workerCtx, lc.stopWorker = context.WithCancel(context.Background())
	lc.workerWG.Add(1)
	go lc.evictWorker()
	return lc, nil
}

// artifactPath returns the deterministic on-disk path for a cached artifact.
// Uses SHA256(key) to avoid filesystem name collisions and long paths.
func (lc *LocalCache) artifactPath(ref *gate.PackageRef) string {
	hash := sha256.Sum256([]byte(ref.Key()))
	hex := fmt.Sprintf("%x", hash)
	return filepath.Join(lc.cfg.RootPath, "artifacts", hex[:2], hex)
}

// Get returns a cached entry, or (nil, false) on miss.
func (lc *LocalCache) Get(ref *gate.PackageRef) (*CacheEntry, bool) {
	return lc.lookup(ref, true)
}

// Peek verifies presence without extending the artifact's LRU lifetime.
func (lc *LocalCache) Peek(ref *gate.PackageRef) (*CacheEntry, bool) {
	return lc.lookup(ref, false)
}

func (lc *LocalCache) lookup(ref *gate.PackageRef, recordHit bool) (*CacheEntry, bool) {
	entry, rowID, found := lc.index.GetWithID(ref)
	if !found {
		return nil, false
	}

	// Verify the artifact file still exists on disk.
	if _, err := os.Stat(entry.ArtifactPath); err != nil {
		_, _ = lc.index.Delete(ref)
		return nil, false
	}

	if recordHit {
		lc.usage.record(rowID, time.Now())
	}
	return entry, true
}

// Put copies the artifact from tmpPath into the cache store and records scan results.
func (lc *LocalCache) Put(ref *gate.PackageRef, tmpPath string, scanClean bool, scanJSON string) error {
	destPath := lc.artifactPath(ref)
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil { // #nosec G301 -- cache of public package artifacts
		return fmt.Errorf("creating artifact dir: %w", err)
	}

	srcFile, err := os.Open(tmpPath) // #nosec G304 -- tmpPath is our own just-downloaded temp file, not user input
	if err != nil {
		return fmt.Errorf("opening temp file %q: %w", tmpPath, err)
	}
	defer srcFile.Close()

	// Write beside the destination and rename into place: a request still
	// streaming the previous file keeps its inode intact, and a crash never
	// leaves a half-written file under the final name.
	dstFile, err := os.CreateTemp(filepath.Dir(destPath), ".put-*")
	if err != nil {
		return fmt.Errorf("creating cache temp file: %w", err)
	}
	tmpDst := dstFile.Name()
	written, err := io.Copy(dstFile, srcFile)
	if err == nil {
		err = dstFile.Sync()
	}
	if cerr := dstFile.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmpDst)
		return fmt.Errorf("copying artifact to cache: %w", err)
	}
	if err := os.Rename(tmpDst, destPath); err != nil {
		_ = os.Remove(tmpDst)
		return fmt.Errorf("moving artifact into cache: %w", err)
	}

	entry := &CacheEntry{
		ArtifactPath: destPath,
		ScanClean:    scanClean,
		ScanJSON:     scanJSON,
		StoredAt:     time.Now().UTC(),
		SizeBytes:    written,
	}

	if err := lc.index.Insert(ref, entry); err != nil {
		_ = os.Remove(destPath)
		return fmt.Errorf("indexing cached artifact: %w", err)
	}

	// Signal the eviction worker (non-blocking; bursts coalesce).
	select {
	case lc.evictCh <- struct{}{}:
	default:
	}

	return nil
}

// Invalidate removes an entry from both the index and disk.
func (lc *LocalCache) Invalidate(ref *gate.PackageRef) error {
	_, err := lc.invalidate(ref)
	return err
}

// invalidate removes ref's entry, reporting whether a row was actually
// deleted — false when the entry was already gone (e.g. a concurrent
// eviction), so callers don't count no-op deletions.
func (lc *LocalCache) invalidate(ref *gate.PackageRef) (bool, error) {
	entry, found := lc.index.Get(ref)
	if found {
		_ = os.Remove(entry.ArtifactPath)
	}
	n, err := lc.index.Delete(ref)
	return n > 0, err
}

// staleCutoff is the last_hit unix timestamp below which an entry is stale.
func (lc *LocalCache) staleCutoff() int64 {
	return time.Now().Add(-lc.cfg.StaleAfter).Unix()
}

// Stats returns aggregate cache statistics.
func (lc *LocalCache) Stats() (CacheStats, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	size, err := lc.index.TotalSizeBytes(ctx)
	if err != nil {
		return CacheStats{}, err
	}
	count, err := lc.index.Count(ctx)
	if err != nil {
		return CacheStats{}, err
	}
	stale, err := lc.index.StaleSizeBytes(ctx, lc.staleCutoff())
	if err != nil {
		return CacheStats{}, err
	}
	return CacheStats{Entries: count, SizeBytes: size, Evictions: lc.evictions.Load(), StaleBytes: stale}, nil
}

// purgeBatch is how many stale candidates PurgeStale fetches per round.
const purgeBatch = 100

// PurgeStale removes every entry idle longer than cfg.StaleAfter and returns
// how many entries were removed and their total size. Individual failures are
// skipped (same policy as evictToSize); a round that makes no progress aborts
// instead of spinning on undeletable rows. A cancelled ctx stops the purge
// between rounds (what was removed so far stays removed).
func (lc *LocalCache) PurgeStale(ctx context.Context) (removed, freedBytes int64, err error) {
	cutoff := lc.staleCutoff()
	for {
		if err := ctx.Err(); err != nil {
			return removed, freedBytes, err
		}
		if err := lc.FlushUsage(ctx); err != nil {
			return removed, freedBytes, err
		}
		candidates, err := lc.index.StaleCandidates(ctx, cutoff, purgeBatch)
		if err != nil {
			return removed, freedBytes, err
		}
		if len(candidates) == 0 {
			return removed, freedBytes, nil
		}
		progress := false
		for _, cand := range candidates {
			c := cand
			ok, err := lc.invalidate(&c.Ref)
			if err != nil {
				continue
			}
			progress = true
			if ok {
				removed++
				freedBytes += c.SizeBytes
			}
		}
		if !progress {
			return removed, freedBytes, fmt.Errorf("cache purge: no progress on %d stale entries", len(candidates))
		}
	}
}

// evictWorker handles eviction triggers until maintenance is cancelled.
func (lc *LocalCache) evictWorker() {
	defer lc.workerWG.Done()
	for {
		select {
		case <-lc.workerCtx.Done():
			return
		case <-lc.evictCh:
			lc.evictIfNeeded(lc.workerCtx)
		}
	}
}

// evictIfNeeded evicts LRU entries until the cache is under MaxSizeGB.
func (lc *LocalCache) evictIfNeeded(ctx context.Context) {
	maxBytes := int64(lc.cfg.MaxSizeGB) * 1024 * 1024 * 1024
	if maxBytes == 0 {
		return
	}
	lc.evictToSize(ctx, maxBytes)
}

// evictToSize removes LRU entries until total size is at or below maxBytes,
// or ctx is cancelled (Close cancels the worker's context).
func (lc *LocalCache) evictToSize(ctx context.Context, maxBytes int64) {
	total, err := lc.index.TotalSizeBytes(ctx)
	if err != nil || total <= maxBytes {
		return
	}
	for total > maxBytes && ctx.Err() == nil {
		if err := lc.FlushUsage(ctx); err != nil {
			return
		}
		candidates, err := lc.index.LRUCandidates(ctx, 10)
		if err != nil || len(candidates) == 0 {
			return
		}
		progress := false
		for _, ref := range candidates {
			r := ref
			if ok, err := lc.invalidate(&r); err == nil {
				progress = true
				if ok {
					lc.evictions.Add(1)
				}
			}
		}
		if !progress {
			return
		}
		total, _ = lc.index.TotalSizeBytes(ctx)
	}
}

// MarkCVEChecked records a passed CVE re-check for ref.
func (lc *LocalCache) MarkCVEChecked(ref *gate.PackageRef, ts time.Time) error {
	return lc.index.MarkCVEChecked(ref, ts.Unix())
}

// MarkMalwareChecked records a passed malware re-check for ref.
func (lc *LocalCache) MarkMalwareChecked(ref *gate.PackageRef, ts time.Time) error {
	return lc.index.MarkMalwareChecked(ref, ts.Unix())
}

// RequestUsageFlush wakes the usage writer without waiting for persistence.
func (lc *LocalCache) RequestUsageFlush() { lc.usage.requestFlush() }

// FlushUsage fences accepted hits, for maintenance only.
func (lc *LocalCache) FlushUsage(ctx context.Context) error { return lc.usage.flush(ctx) }

// UsageWriterStats reads only in-memory observational state.
func (lc *LocalCache) UsageWriterStats() storage.WriterStats { return lc.usage.stats() }

// Shutdown cancels maintenance and drains usage before joining maintenance:
// an already selected invalidation may be waiting on the writer's connection.
func (lc *LocalCache) Shutdown(ctx context.Context) error {
	lc.stopWorker()
	err := lc.usage.shutdown(ctx)
	lc.workerWG.Wait()
	return err
}

// Close stops the workers before closing the index. Safe to call twice.
func (lc *LocalCache) Close() error {
	lc.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		lc.closeErr = errors.Join(lc.Shutdown(ctx), lc.index.Close())
	})
	return lc.closeErr
}

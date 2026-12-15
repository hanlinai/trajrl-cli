package attest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

type diskEntry struct{ f *os.File }

type diskRecord struct {
	URL      string              `json:"url"`
	Header   map[string][]string `json:"header,omitempty"`
	Body     []byte              `json:"body,omitempty"`
	Fetched  time.Time           `json:"fetched,omitzero"`
	RetryAt  time.Time           `json:"retry_at,omitzero"`
	FailedAt time.Time           `json:"failed_at,omitzero"`
}

const maxDiskRecord = 1 << 20

func (c *CollateralCache) openDisk(ctx context.Context, url string) (*diskEntry, error) {
	sum := sha256.Sum256([]byte(url))
	path := filepath.Join(c.dir, hex.EncodeToString(sum[:16])+".json")
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		if os.MkdirAll(c.dir, 0o700) != nil {
			return nil, nil
		}
		if names, err := os.ReadDir(c.dir); err != nil || len(names) >= maxEntries {
			return nil, nil
		}
		f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	}
	if err != nil {
		return nil, nil
	}
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, 100*time.Millisecond) {
		ok, err := tryLockFile(f)
		if err != nil {
			f.Close()
			return nil, nil
		}
		if ok {
			return &diskEntry{f}, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (d *diskEntry) close() {
	unlockFile(d.f)
	d.f.Close()
}

func (d *diskEntry) load(url string, e *cacheEntry, now time.Time) (failedAt time.Time) {
	b, err := io.ReadAll(io.NewSectionReader(d.f, 0, maxDiskRecord))
	if err != nil || len(b) == 0 {
		return time.Time{}
	}
	var r diskRecord
	if json.Unmarshal(b, &r) != nil || r.URL != url {
		return time.Time{}
	}
	next, ok := nextUpdate(r.Body)
	if !ok || !now.Before(next) || r.Fetched.After(now) {
		return r.FailedAt
	}
	if !e.valid || r.Fetched.After(e.fetched) || r.RetryAt.After(e.retryAt) {
		e.header, e.body, e.fetched, e.nextUpdate, e.retryAt, e.valid = r.Header, r.Body, r.Fetched, next, r.RetryAt, true
	}
	return r.FailedAt
}

func (d *diskEntry) store(url string, e *cacheEntry, failed bool) {
	r := diskRecord{URL: url}
	if e.valid {
		r.Header, r.Body, r.Fetched, r.RetryAt = e.header, e.body, e.fetched, e.retryAt
	}
	if failed {
		r.FailedAt = time.Now()
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > maxDiskRecord {
		return
	}
	if d.f.Truncate(0) == nil {
		d.f.WriteAt(b, 0)
	}
}

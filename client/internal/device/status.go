package device

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// StatusDoc is the content of status.json, written by the service after
// every report and read by "sentinel-device status". It contains no
// secrets.
type StatusDoc struct {
	Updated time.Time `json:"updated"`
	Started time.Time `json:"started"`
	Version string    `json:"version"`
	PID     int       `json:"pid"`
	Name    string    `json:"name"`
	Entries []Result  `json:"entries"`
}

// StatusFile keeps the latest result per server and family on disk.
type StatusFile struct {
	path string
	mu   sync.Mutex
	doc  StatusDoc
}

// NewStatusFile prepares a status file; call Write to create it.
func NewStatusFile(path, name string) *StatusFile {
	now := time.Now()
	return &StatusFile{path: path, doc: StatusDoc{
		Started: now, Updated: now, Version: Version, PID: os.Getpid(), Name: name, Entries: []Result{},
	}}
}

// Path is the file location.
func (s *StatusFile) Path() string { return s.path }

// Update replaces the entry of res.Server/res.Family and writes the file.
func (s *StatusFile) Update(res Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.doc.Entries, func(e Result) bool {
		return e.Server == res.Server && e.Family == res.Family
	})
	if i < 0 {
		s.doc.Entries = append(s.doc.Entries, res)
	} else {
		s.doc.Entries[i] = res
	}
	slices.SortStableFunc(s.doc.Entries, func(a, b Result) int {
		if a.Server != b.Server {
			if a.Server < b.Server {
				return -1
			}
			return 1
		}
		if a.Family == b.Family {
			return 0
		}
		if a.Family == IPv4 {
			return -1
		}
		return 1
	})
	s.doc.Updated = time.Now()
	return s.writeLocked()
}

// Write writes the current state (e.g. right after start).
func (s *StatusFile) Write() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeLocked()
}

func (s *StatusFile) writeLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(&s.doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	return WriteFileAtomic(s.path, append(data, '\n'), 0o644)
}

// ReadStatus loads a status file.
func ReadStatus(path string) (*StatusDoc, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize))
	if err != nil {
		return nil, err
	}
	var d StatusDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, errors.New(path + ": " + err.Error())
	}
	return &d, nil
}

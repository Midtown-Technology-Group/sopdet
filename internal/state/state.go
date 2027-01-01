// Package state persists per-device fingerprints for delta scans.
package state

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"

	"github.com/Midtown-Technology-Group/sopdet/internal/schema"
)

// State is the last-known fingerprint set for a device.
type State struct {
	SchemaVersion   int    `json:"schema_version"`
	ScanID          string `json:"scan_id"`
	ObservedAt      string `json:"observed_at"`
	Agent           string `json:"agent,omitempty"`
	FingerprintAlgo string `json:"fingerprint_algo"`
	// Target identifies where this baseline was delivered: LocalTarget, or
	// the ingest spool scope of the endpoint and credential. A baseline only
	// describes what that target holds, so a delta is built from it only when
	// the run delivers to the same target.
	Target   string                       `json:"target,omitempty"`
	Entities map[string]map[string]string `json:"entities"`
}

// LocalTarget is the target of a run that delivers nowhere: dry runs and
// file or stdout output.
const LocalTarget = "local"

// BaselineFor returns the fingerprint maps to diff against when delivering to
// target, or nil when the state was recorded for a different target, including
// state written before targets were recorded.
func (s *State) BaselineFor(target string) map[string]map[string]string {
	if s == nil || s.Target != target || len(s.Entities) == 0 {
		return nil
	}
	return s.Entities
}

// Load reads state, returning nil (no error) when the file is absent or empty.
func Load(path string) (*State, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Remove deletes the state file; an absent file is not an error.
func Remove(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Save writes state atomically.
func Save(path string, s *State) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// AsMaps extracts the key->fingerprint maps from state.
func (s *State) AsMaps() map[string]map[string]string {
	if s == nil || s.Entities == nil {
		return map[string]map[string]string{}
	}
	return s.Entities
}

// BuildDelta diffs current collections against the previous fingerprint maps.
func BuildDelta(entities map[string]*schema.EntityCollection, prev map[string]map[string]string) map[string]*schema.EntityDelta {
	out := make(map[string]*schema.EntityDelta, len(entities))
	for name, coll := range entities {
		out[name] = collectionDelta(coll, prev[name])
	}
	return out
}

func collectionDelta(coll *schema.EntityCollection, old map[string]string) *schema.EntityDelta {
	byKey := make(map[string]schema.Record, len(coll.Records))
	for _, rec := range coll.Records {
		key, _ := rec["key"].(string)
		byKey[key] = rec
	}
	d := &schema.EntityDelta{
		Count:      coll.Count,
		Summarized: coll.Summarized,
		Omitted:    coll.Omitted,
		Added:      []schema.Record{},
		Changed:    []schema.Record{},
		Removed:    []schema.RemovedStub{},
	}
	for key, rec := range byKey {
		fp, _ := rec["fingerprint"].(string)
		if previous, ok := old[key]; !ok {
			d.Added = append(d.Added, rec)
		} else if previous != fp {
			d.Changed = append(d.Changed, rec)
		} else {
			d.Unchanged++
		}
	}
	// Only a complete collection can prove a previous key disappeared.
	if coll.Summarized {
		return d
	}
	for key, fp := range old {
		if _, ok := byKey[key]; !ok {
			d.Removed = append(d.Removed, schema.RemovedStub{Key: key, PreviousFingerprint: fp})
		}
	}
	return d
}

// RetainOmitted completes the checkpoint for a confirmed delta. The receiver
// keeps unreported entities and unseen keys within summarized collections.
func (s *State) RetainOmitted(prev *State, entities map[string]*schema.EntityCollection) {
	for name, old := range prev.BaselineFor(s.Target) {
		if coll := entities[name]; coll != nil && !coll.Summarized {
			continue
		}
		merged := make(map[string]string, len(old))
		maps.Copy(merged, old)
		maps.Copy(merged, s.Entities[name])
		s.Entities[name] = merged
	}
}

// Snapshot produces a State from built collections.
func Snapshot(scanID, observedAt, agent, algo, target string, entities map[string]*schema.EntityCollection) *State {
	maps := make(map[string]map[string]string, len(entities))
	for name, coll := range entities {
		m := make(map[string]string, len(coll.Records))
		for _, rec := range coll.Records {
			key, _ := rec["key"].(string)
			fp, _ := rec["fingerprint"].(string)
			m[key] = fp
		}
		maps[name] = m
	}
	return &State{
		SchemaVersion:   2,
		ScanID:          scanID,
		ObservedAt:      observedAt,
		Agent:           agent,
		FingerprintAlgo: algo,
		Target:          target,
		Entities:        maps,
	}
}

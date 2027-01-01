package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Midtown-Technology-Group/sopdet/internal/config"
	"github.com/Midtown-Technology-Group/sopdet/internal/schema"
	"github.com/Midtown-Technology-Group/sopdet/internal/state"
)

func syntheticEnvelope(id int) *schema.Envelope {
	return &schema.Envelope{
		SchemaVersion:  2,
		ScanID:         fmt.Sprintf("00000000-0000-4000-8000-%012d", id),
		CalendarTime:   "2026-01-01T00:00:00Z",
		UnixTime:       1767225600,
		Agent:          schema.Agent{Name: "sopdet", Version: "test", OS: "linux", Profile: "full"},
		HostIdentifier: schema.HostIdentifier{DeviceID: "synthetic", DeviceIDSource: "instance"},
		EntityErrors:   map[string]schema.EntityError{},
		Decorators:     map[string]any{},
	}
}

// A -> B (spooled) -> A is not an unchanged scan: draining the spool puts B
// on the receiver, even though the last locally confirmed baseline is A.
func TestSameTargetReplayRepairsRevertedChange(t *testing.T) {
	for _, failRepair := range []bool{false, true} {
		t.Run(fmt.Sprintf("failRepair=%t", failRepair), func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("XDG_CONFIG_HOME", dir)
			t.Setenv("HOME", dir)
			t.Setenv("ProgramData", dir)
			var mu sync.Mutex
			var actions []string
			var version string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct{ Payload string }
				var env struct {
					Action   string
					Entities struct {
						Software struct{ Records, Changed []schema.Record }
					}
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				if err := json.Unmarshal([]byte(body.Payload), &env); err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				actions = append(actions, env.Action)
				if len(actions) == 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if len(actions) == 4 && failRepair {
					_, _ = io.WriteString(w, `{"status":"Failed"}`)
					return
				}
				sw := env.Entities.Software
				for _, rec := range append(sw.Records, sw.Changed...) {
					version, _ = rec["version"].(string)
				}
				_, _ = io.WriteString(w, `{"status":"Success"}`)
			}))
			t.Cleanup(srv.Close)

			cfg := config.Defaults()
			cfg.Endpoint, cfg.Delta, cfg.MaxRetries = srv.URL, true, 1
			cfg.StatePath = filepath.Join(dir, "state.json")
			scan := func(id int, v string) Result {
				t.Helper()
				env := syntheticEnvelope(id)
				entities := map[string]*schema.EntityCollection{
					"software": schema.BuildEntity([]schema.Record{{"key": "example", "version": v}}, env.CalendarTime),
				}
				res, err := deliver(cfg, nil, env, entities)
				if err != nil {
					t.Fatal(err)
				}
				return res
			}

			first := scan(1, "A")
			if !first.Delivered || first.Envelope.Action != schema.ActionSnapshot {
				t.Fatal("initial snapshot not delivered")
			}
			if res := scan(2, "B"); res.Delivered || res.Spooled != 1 || res.Envelope.Action != schema.ActionDelta {
				t.Fatalf("outage did not spool one delta: %+v", res)
			}
			// A full run must also be able to retire the old baseline before
			// replay. A directory in place of the file gives a portable read error.
			blocked := cfg
			blocked.Delta, blocked.StatePath = false, dir
			if _, err := deliver(blocked, nil, &schema.Envelope{}, nil); err == nil {
				t.Fatal("replayed with unreadable state")
			}
			mu.Lock()
			if len(actions) != 2 {
				t.Errorf("posted before reading the old state: %v", actions)
			}
			mu.Unlock()
			repair := scan(3, "A")
			if repair.Delivered == failRepair || repair.Spooled != 0 || (failRepair && len(repair.Unconfirmed) != 1) {
				t.Fatalf("unexpected replay result: %+v", repair)
			}
			mu.Lock()
			t.Logf("posts %v, receiver %q", actions, version)
			if len(actions) != 4 || actions[2] != "delta" || actions[3] != "snapshot" || repair.Envelope.BaseScanID != nil {
				t.Errorf("expected replay followed by a fresh snapshot, got %v", actions)
			}
			if failRepair && version != "B" {
				t.Errorf("replay did not apply B, got %q", version)
			}
			mu.Unlock()
			if failRepair {
				if st, err := state.Load(cfg.StatePath); err != nil || st != nil {
					t.Fatalf("failed repair left a reusable baseline: %+v, %v", st, err)
				}
				repair = scan(4, "A")
				if !repair.Delivered || repair.Envelope.Action != schema.ActionSnapshot {
					t.Fatal("did not retry repair with a snapshot")
				}
			}
			next := scan(5, "A")
			if !next.Delivered || next.Envelope.Action != schema.ActionDelta || next.Envelope.BaseScanID == nil || *next.Envelope.BaseScanID != repair.Envelope.ScanID {
				t.Fatal("clean run did not diff against the confirmed repair")
			}
			mu.Lock()
			defer mu.Unlock()
			if version != "A" {
				t.Errorf("reported success but receiver holds %q, want A", version)
			}
		})
	}
}

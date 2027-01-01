package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Midtown-Technology-Group/sopdet/internal/config"
	"github.com/Midtown-Technology-Group/sopdet/internal/schema"
)

func TestBudgetedDeltaConverges(t *testing.T) {
	receiver := newBudgetReceiver(t)
	a := schema.Record{"key": "visible", "version": "A"}
	b := schema.Record{"key": "visible", "version": "B"}
	hidden := schema.Record{"key": "hidden"}
	added := schema.Record{"key": "added"}
	unseen := schema.Record{"key": "unseen"}
	services := []schema.Record{{"key": "service"}}
	limited := []schema.Record{b, added, {"key": "hidden", "version": "omitted"}, unseen}
	receiver.scan(t, 0, true, limited, nil)
	first := receiver.scan(t, 1, false, []schema.Record{a, hidden, {"key": "gone"}}, services)
	if first.Action != schema.ActionSnapshot || first.BaseScanID != nil {
		t.Fatal("a trimmed initial snapshot established a baseline")
	}
	partial := receiver.scan(t, 2, true, limited, nil)
	requireDeltaFrom(t, partial, first)
	sw := partial.Entities["software"].(*schema.EntityDelta)
	if !sw.Summarized || sw.Omitted != 2 || sw.Count != 4 || len(sw.Changed) != 1 || sw.Changed[0]["version"] != "B" ||
		len(sw.Added) != 1 || sw.Added[0]["key"] != "added" || len(sw.Removed) != 0 || sw.Unchanged != 0 {
		t.Errorf("budgeted software: %+v", sw)
	}
	svc := partial.Entities["services"].(*schema.EntityDelta)
	if svc.Summarized || len(svc.Removed) != 1 || svc.Removed[0].Key != "service" {
		t.Errorf("complete services: %+v", svc)
	}
	repeated := receiver.scan(t, 3, true, limited, nil)
	requireDeltaFrom(t, repeated, partial)
	sw = repeated.Entities["software"].(*schema.EntityDelta)
	if sw.Unchanged != 2 || len(sw.Added)+len(sw.Changed)+len(sw.Removed) != 0 {
		t.Errorf("repeated budgeted software: %+v", sw)
	}

	// The receiver still has B, both old unseen keys, and no service.
	restored := []schema.Record{a, added, hidden, unseen}
	receiver.reject.Store(true)
	receiver.scan(t, 4, true, restored, services)
	receiver.reject.Store(false)
	full := receiver.scan(t, 5, false, restored, services)
	requireDeltaFrom(t, full, repeated)
	sw = full.Entities["software"].(*schema.EntityDelta)
	if len(sw.Changed) != 1 || sw.Changed[0]["version"] != "A" || sw.Unchanged != 2 ||
		len(sw.Added) != 1 || sw.Added[0]["key"] != "unseen" ||
		len(sw.Removed) != 1 || sw.Removed[0].Key != "gone" {
		t.Errorf("complete software: %+v", sw)
	}
	svc = full.Entities["services"].(*schema.EntityDelta)
	if len(svc.Added) != 1 || svc.Added[0]["key"] != "service" {
		t.Errorf("restored services: %+v", svc)
	}
	if os := full.Entities["os"].(*schema.EntityDelta); os.Unchanged != 1 {
		t.Errorf("lost the baseline for an unreported entity: %+v", os)
	}
}

func requireDeltaFrom(t *testing.T, delta, previous *schema.Envelope) {
	t.Helper()
	if delta.Action != schema.ActionDelta || delta.BaseScanID == nil {
		t.Fatalf("scan %s: expected a delta with a base, got action %s", delta.ScanID, delta.Action)
	}
	if *delta.BaseScanID != previous.ScanID {
		t.Fatalf("scan %s: base %s, want %s", delta.ScanID, *delta.BaseScanID, previous.ScanID)
	}
}

type budgetReceiver struct {
	cfg    config.Config
	reject atomic.Bool
}

func newBudgetReceiver(t *testing.T) *budgetReceiver {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	t.Setenv("ProgramData", dir)
	contract, err := jsonschema.NewCompiler().Compile("../../schema/inventory.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	receiver := &budgetReceiver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Payload string }
		var wire any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		} else if err := json.Unmarshal([]byte(body.Payload), &wire); err != nil {
			t.Error(err)
		} else if err := contract.Validate(wire); err != nil {
			t.Error(err)
		}
		if receiver.reject.Load() {
			_, _ = io.WriteString(w, `{"status":"Failed"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":"Success"}`)
	}))
	t.Cleanup(srv.Close)
	receiver.cfg = config.Defaults()
	receiver.cfg.Endpoint, receiver.cfg.Delta = srv.URL, true
	receiver.cfg.StatePath = filepath.Join(dir, "state.json")
	return receiver
}

func (r *budgetReceiver) scan(t *testing.T, id int, trim bool, software, services []schema.Record) *schema.Envelope {
	t.Helper()
	cfg := r.cfg
	env := syntheticEnvelope(id)
	entities := map[string]*schema.EntityCollection{
		"software": schema.BuildEntity(software, env.CalendarTime),
		"services": schema.BuildEntity(services, env.CalendarTime),
	}
	cfg.MaxPayloadBytes = 0
	if trim {
		// Force one halving of the largest collection.
		b, err := json.Marshal(entities)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MaxPayloadBytes = int64(len(b) - 1)
	} else {
		entities["os"] = schema.BuildEntity([]schema.Record{{"key": "os"}}, env.CalendarTime)
	}
	res, err := deliver(cfg, nil, env, entities)
	if err != nil || res.Delivered == r.reject.Load() || res.Summarized != trim {
		t.Fatalf("scan %d: %+v, %v", id, res, err)
	}
	return res.Envelope
}

func TestBudgetedDeltaSurvivesUnreportedEntity(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Delta = true
	cfg.OutputPath = filepath.Join(dir, "out.json")
	cfg.StatePath = filepath.Join(dir, "state.json")
	scan := func(id int, budget int64, name string, rows ...schema.Record) *schema.Envelope {
		t.Helper()
		cfg.MaxPayloadBytes = budget
		env := syntheticEnvelope(id)
		res, err := deliver(cfg, nil, env, map[string]*schema.EntityCollection{
			name: schema.BuildEntity(rows, env.CalendarTime),
		})
		if err != nil || !res.Delivered {
			t.Fatalf("scan %d: %+v, %v", id, res, err)
		}
		return res.Envelope
	}

	keep := schema.Record{"key": "keep"}
	gone := schema.Record{"key": "gone"}
	scan(1, 0, "software", keep, gone)
	trimmed := scan(2, 1, "software", keep, gone)
	if !trimmed.Entities["software"].(*schema.EntityDelta).Summarized {
		t.Fatal("expected a trimmed software delta")
	}
	// An untrimmed scan without software says nothing about its membership.
	scan(3, 0, "os", schema.Record{"key": "os"})
	full := scan(4, 0, "software", keep)
	sw := full.Entities["software"].(*schema.EntityDelta)
	if sw.Unchanged != 1 || len(sw.Removed) != 1 || sw.Removed[0].Key != "gone" {
		t.Fatalf("complete software after gap: %+v", sw)
	}
}

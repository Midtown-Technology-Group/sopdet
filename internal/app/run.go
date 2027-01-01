// Package app wires collection, delta state, size budgeting, and delivery.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Midtown-Technology-Group/sopdet/internal/collect"
	"github.com/Midtown-Technology-Group/sopdet/internal/config"
	"github.com/Midtown-Technology-Group/sopdet/internal/ingest"
	"github.com/Midtown-Technology-Group/sopdet/internal/progress"
	"github.com/Midtown-Technology-Group/sopdet/internal/schema"
	"github.com/Midtown-Technology-Group/sopdet/internal/state"
)

// Result summarises a run.
type Result struct {
	Envelope   *schema.Envelope
	Delivered  bool
	Chunks     int
	Spooled    int
	Summarized bool
	// Unconfirmed lists chunks the endpoint answered without confirming a
	// successful workflow run; the delta baseline is not advanced for them.
	Unconfirmed []string
}

// Run executes one inventory scan. rep may be nil.
func Run(ctx context.Context, cfg config.Config, agentVersion string, rep *progress.Reporter) (Result, error) {
	identity, elevated, err := buildIdentity()
	if err != nil {
		return Result{}, err
	}

	sess := &collect.Session{
		Identity:         identity,
		Elevated:         elevated,
		OS:               collect.OSName(),
		MaxListItems:     cfg.MaxListItems,
		IncludeAppx:      cfg.IncludeAppx,
		IncludeProcesses: cfg.IncludeProcesses,
		Events:           rep,
	}

	rep.Emit(progress.Event{
		Kind:    progress.KindStart,
		Stage:   "collect",
		Message: fmt.Sprintf("scanning %s (%s profile)", identity.Hostname, cfg.Profile),
		Data: map[string]any{
			"hostname":  identity.Hostname,
			"device_id": identity.DeviceID,
			"source":    identity.DeviceIDSource,
			"profile":   cfg.Profile,
			"os":        collect.OSName(),
			"elevated":  elevated,
			"user":      currentUser(),
			"version":   agentVersion,
		},
	})

	entities, entityErrs := collect.Run(ctx, config.Level(cfg.Profile), sess)

	now := time.Now().UTC()
	env := &schema.Envelope{
		SchemaVersion:  2,
		ScanID:         uuid.NewString(),
		Partial:        cfg.Profile != "full",
		HostIdentifier: identity,
		CalendarTime:   now.Format("2006-01-02T15:04:05.0000000Z"),
		UnixTime:       now.Unix(),
		ReceivedAt:     nil,
		Decorators:     decorators(sess, elevated),
		Agent: schema.Agent{
			Name:     "sopdet",
			Version:  agentVersion,
			OS:       collect.OSName(),
			Arch:     runtime.GOARCH,
			Elevated: elevated,
			Runtime:  "go" + strings.TrimPrefix(runtime.Version(), "go"),
			Profile:  cfg.Profile,
			User:     currentUser(),
		},
		EntityErrors: entityErrs,
	}
	return deliver(cfg, rep, env, entities)
}

// deliver budgets and sends a collected scan, then checkpoints confirmed inventory.
func deliver(cfg config.Config, rep *progress.Reporter, env *schema.Envelope, entities map[string]*schema.EntityCollection) (Result, error) {
	truncated := []string{}
	summarized := enforceBudget(entities, cfg.MaxPayloadBytes, &truncated)
	if summarized || len(truncated) > 0 {
		rep.Emit(progress.Event{Kind: progress.KindBudget, Stage: "budget", Data: map[string]any{"truncated": truncated}})
	}

	env.Truncated = truncated
	env.Action = schema.ActionSnapshot
	env.BaseScanID = nil
	env.Entities = toAny(entities)
	statePath := cfg.StatePath
	if statePath == "" {
		statePath = filepath.Join(defaultStateDir(), "state.json")
	}
	posting := cfg.Endpoint != "" && !cfg.DryRun
	target := state.LocalTarget
	spoolDir := filepath.Join(defaultStateDir(), "spool")
	var pending bool
	if posting {
		target = ingest.Scope(cfg.Endpoint, cfg.APIKey)
		var err error
		pending, err = ingest.HasPending(spoolDir, cfg.Endpoint, cfg.APIKey)
		if err != nil {
			return Result{}, fmt.Errorf("inspect inventory spool: %w", err)
		}
	}
	var st *state.State
	if cfg.Delta || posting {
		loaded, err := state.Load(statePath)
		if err != nil && (cfg.Delta || pending) {
			return Result{}, err
		}
		st = loaded
	}
	// Even on the same target, replay can change a record that has since
	// reverted to its baseline value. A delta would omit the correction.
	// Retire the baseline before replay in case the snapshot fails afterward.
	staleBaseline := posting && st != nil && (st.Target != target || pending)
	if cfg.Delta && !staleBaseline {
		if prev := st.BaselineFor(target); prev != nil {
			if st.ScanID != "" {
				env.BaseScanID = &st.ScanID
			}
			env.Action = schema.ActionDelta
			env.Entities = deltaToAny(state.BuildDelta(entities, prev))
		}
	}

	if cfg.OutputPath != "" {
		pretty, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			return Result{}, err
		}
		if err := os.WriteFile(cfg.OutputPath, pretty, 0o600); err != nil {
			return Result{}, err
		}
	}

	res := Result{Envelope: env, Summarized: summarized}

	if posting {
		if staleBaseline {
			if err := state.Remove(statePath); err != nil {
				return res, fmt.Errorf("clear stale delta baseline: %w", err)
			}
		}
		ir, err := ingest.Send(env, ingest.Options{
			Endpoint:      cfg.Endpoint,
			APIKey:        cfg.APIKey,
			Compress:      cfg.Compress,
			ChunkBytes:    cfg.ChunkBytes,
			MaxRetries:    cfg.MaxRetries,
			Proxy:         cfg.Proxy,
			SpoolDir:      spoolDir,
			ScanID:        env.ScanID,
			ReplayPending: pending,
		})
		if err != nil {
			rep.Emit(progress.Event{Kind: progress.KindError, Stage: "deliver", Message: err.Error()})
			return res, err
		}
		res.Delivered = ir.Delivered
		res.Chunks = ir.Chunks
		res.Spooled = ir.Spooled
		res.Unconfirmed = ir.Unconfirmed
	} else {
		res.Delivered = true
		if cfg.OutputPath == "" {
			compact, err := json.Marshal(env)
			if err != nil {
				return res, err
			}
			fmt.Println(string(compact))
		}
	}
	deliverMsg := ""
	if len(res.Unconfirmed) > 0 {
		deliverMsg = fmt.Sprintf(
			"endpoint did not confirm %d chunk(s); delta baseline not advanced, next scan resends: %s",
			len(res.Unconfirmed), strings.Join(res.Unconfirmed, "; "),
		)
	}
	rep.Emit(progress.Event{
		Kind:    progress.KindDeliver,
		Stage:   "deliver",
		OK:      progress.Bool(res.Delivered),
		Message: deliverMsg,
		Data: map[string]any{
			"delivered":   res.Delivered,
			"chunks":      res.Chunks,
			"spooled":     res.Spooled,
			"unconfirmed": len(res.Unconfirmed),
			"dry_run":     cfg.Endpoint == "" || cfg.DryRun,
		},
	})

	if res.Delivered && (!summarized || env.Action == schema.ActionDelta) {
		snap := state.Snapshot(env.ScanID, env.CalendarTime, env.Agent.Version, schema.FingerprintAlgo, target, entities)
		if env.Action == schema.ActionDelta {
			snap.RetainOmitted(st, entities)
		}
		if err := state.Save(statePath, snap); err != nil {
			return res, err
		}
	}

	rep.Emit(progress.Event{
		Kind:  progress.KindDone,
		Stage: "done",
		Count: len(entities),
		Index: len(entities),
		Total: len(entities),
		Data: map[string]any{
			"scan_id":       env.ScanID,
			"action":        env.Action,
			"entities":      len(entities),
			"entity_errors": len(env.EntityErrors),
			"delivered":     res.Delivered,
			"chunks":        res.Chunks,
			"spooled":       res.Spooled,
			"truncated":     truncated,
			"partial":       cfg.Profile != "full",
		},
	})
	return res, nil
}

func toAny(entities map[string]*schema.EntityCollection) map[string]any {
	out := make(map[string]any, len(entities))
	for k, v := range entities {
		out[k] = v
	}
	return out
}

func deltaToAny(d map[string]*schema.EntityDelta) map[string]any {
	out := make(map[string]any, len(d))
	for k, v := range d {
		out[k] = v
	}
	return out
}

// enforceBudget trims the largest collections until the compact JSON fits.
func enforceBudget(entities map[string]*schema.EntityCollection, max int64, truncated *[]string) bool {
	if max <= 0 {
		return false
	}
	summarized := false
	for guard := 0; guard < 40; guard++ {
		b, err := json.Marshal(entities)
		if err != nil || int64(len(b)) <= max {
			break
		}
		name, best := "", 0
		for n, c := range entities {
			if len(c.Records) > best {
				name, best = n, len(c.Records)
			}
		}
		if name == "" || best <= 1 {
			break
		}
		c := entities[name]
		keep := best / 2
		if keep < 1 {
			keep = 1
		}
		c.Records = c.Records[:keep]
		c.Summarized = true
		c.Omitted += best - keep
		*truncated = append(*truncated, fmt.Sprintf("%s.records summarized (-%d)", name, best-keep))
		summarized = true
	}
	return summarized
}

func buildIdentity() (schema.HostIdentifier, bool, error) {
	hostname, _ := os.Hostname()
	guid, hw, elevated := collect.PlatformIdentity()
	instance, err := instanceID()
	if err != nil {
		return schema.HostIdentifier{}, elevated, err
	}

	deviceID, source := "", ""
	switch {
	case guid != nil && *guid != "":
		deviceID, source = *guid, "machine_guid"
	case hw != nil && *hw != "":
		deviceID, source = *hw, "smbios_uuid"
	default:
		deviceID, source = instance, "instance"
	}
	fqdn := hostname
	return schema.HostIdentifier{
		DeviceID:       deviceID,
		DeviceIDSource: source,
		HardwareUUID:   hw,
		MachineGUID:    guid,
		InstanceID:     instance,
		Hostname:       hostname,
		FQDN:           &fqdn,
	}, elevated, nil
}

func defaultStateDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "sopdet")
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "sopdet")
	}
	return ".sopdet"
}

func instanceID() (string, error) {
	dir := defaultStateDir()
	path := filepath.Join(dir, "instance-id")
	if data, err := os.ReadFile(path); err == nil {
		if v := strings.TrimSpace(string(data)); v != "" {
			return v, nil
		}
	}
	id := uuid.NewString()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return id, err
	}
	if err := os.WriteFile(path, []byte(id), 0o600); err != nil {
		return id, err
	}
	return id, nil
}

func currentUser() string {
	name := os.Getenv("USER")
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	if runtime.GOOS == "windows" {
		if domain := os.Getenv("USERDOMAIN"); domain != "" {
			return domain + `\` + name
		}
	}
	return name
}

func decorators(s *collect.Session, elevated bool) map[string]any {
	d := map[string]any{
		"username":    currentUser(),
		"os_platform": collect.OSName(),
		"is_elevated": elevated,
	}
	if s.Identity.Hostname != "" {
		d["hostname"] = s.Identity.Hostname
	}
	return d
}

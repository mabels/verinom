package dns

import (
	"context"
	"fmt"
	"sync"

	"github.com/libdns/cloudflare"
	"github.com/libdns/libdns"
	"github.com/mabels/verinom/internal/config"
)

// Provider is the full libdns interface required for both record reconciliation and CertMagic DNS-01.
type Provider interface {
	libdns.RecordGetter
	libdns.RecordAppender
	libdns.RecordSetter
	libdns.RecordDeleter
}

// NewProvider instantiates a libdns Provider from config.
func NewProvider(cfg config.ProviderConfig) (Provider, error) {
	switch cfg.Type {
	case "cloudflare":
		if cfg.APIToken == "" {
			return nil, fmt.Errorf("cloudflare provider requires api_token")
		}
		return &cloudflare.Provider{
			APIToken: cfg.APIToken,
		}, nil
	case "memory":
		return NewMemoryProvider(), nil
	default:
		return nil, fmt.Errorf("unsupported dns provider type %q", cfg.Type)
	}
}

// MemoryProvider is an in-memory libdns Provider useful for tests and local dry-runs.
type MemoryProvider struct {
	mu      sync.Mutex
	records map[string][]libdns.Record
}

func NewMemoryProvider() *MemoryProvider {
	return &MemoryProvider{
		records: make(map[string][]libdns.Record),
	}
}

func (m *MemoryProvider) GetRecords(_ context.Context, zone string) ([]libdns.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	src := m.records[zone]
	out := make([]libdns.Record, len(src))
	copy(out, src)
	return out, nil
}

func (m *MemoryProvider) AppendRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[zone] = append(m.records[zone], recs...)
	return recs, nil
}

func (m *MemoryProvider) SetRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing := m.records[zone]
	for _, rec := range recs {
		rr := rec.RR()
		replaced := false
		for i, cur := range existing {
			crr := cur.RR()
			if crr.Name == rr.Name && crr.Type == rr.Type {
				existing[i] = rec
				replaced = true
				break
			}
		}
		if !replaced {
			existing = append(existing, rec)
		}
	}
	m.records[zone] = existing
	return recs, nil
}

func (m *MemoryProvider) DeleteRecords(_ context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing := m.records[zone]
	var kept []libdns.Record
	var deleted []libdns.Record
	for _, cur := range existing {
		crr := cur.RR()
		shouldDelete := false
		for _, target := range recs {
			trr := target.RR()
			if crr.Name == trr.Name && crr.Type == trr.Type && (trr.Data == "" || crr.Data == trr.Data) {
				shouldDelete = true
				break
			}
		}
		if shouldDelete {
			deleted = append(deleted, cur)
		} else {
			kept = append(kept, cur)
		}
	}
	m.records[zone] = kept
	return deleted, nil
}

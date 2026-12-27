package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/mabels/verinom/internal/config"
)

func TestReconcileZone_CreateUpdateDeleteAndPreserveUnowned(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryProvider()
	zone := "example.com."

	// Seed an unmanaged record that verinom must never touch.
	_, err := mem.AppendRecords(ctx, zone, []libdns.Record{
		libdns.Address{Name: "manual", TTL: time.Minute, IP: netip.MustParseAddr("192.0.2.99")},
	})
	if err != nil {
		t.Fatalf("seed manual record: %v", err)
	}

	rec := &Reconciler{OwnerID: "test-owner"}

	// 1. Create initial managed record.
	err = rec.ReconcileZone(ctx, mem, zone, []config.RecordConfig{
		{Name: "app", Type: "A", Value: "10.0.0.10", TTL: 5 * time.Minute},
	})
	if err != nil {
		t.Fatalf("reconcile create: %v", err)
	}

	got, _ := mem.GetRecords(ctx, zone)
	if len(got) != 3 { // manual + app + _verinom.app
		t.Fatalf("expected 3 records after create, got %d: %+v", len(got), got)
	}

	// 2. Update managed record IP.
	err = rec.ReconcileZone(ctx, mem, zone, []config.RecordConfig{
		{Name: "app", Type: "A", Value: "10.0.0.20", TTL: 5 * time.Minute},
	})
	if err != nil {
		t.Fatalf("reconcile update: %v", err)
	}
	got, _ = mem.GetRecords(ctx, zone)
	foundUpdated := false
	for _, r := range got {
		rr := r.RR()
		if rr.Name == "app" && rr.Type == "A" && rr.Data == "10.0.0.20" {
			foundUpdated = true
		}
	}
	if !foundUpdated {
		t.Fatalf("expected app A record updated to 10.0.0.20, got %+v", got)
	}

	// 3. Remove managed record -> both app and _verinom.app deleted, manual preserved.
	err = rec.ReconcileZone(ctx, mem, zone, nil)
	if err != nil {
		t.Fatalf("reconcile delete: %v", err)
	}
	got, _ = mem.GetRecords(ctx, zone)
	if len(got) != 1 || got[0].RR().Name != "manual" {
		t.Fatalf("expected only manual record preserved, got %+v", got)
	}
}

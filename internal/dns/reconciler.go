package dns

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/libdns/libdns"
	"github.com/mabels/verinom/internal/config"
)

const ownershipPrefix = "_verinom."

// Reconciler syncs desired DNS records to a libdns Provider using TXT ownership markers.
type Reconciler struct {
	OwnerID string
	Logger  *slog.Logger
}

func (r *Reconciler) ownerMarkerValue() string {
	return fmt.Sprintf("heritage=verinom,owner=%s", r.OwnerID)
}

func ownershipRecordName(name string) string {
	if name == "@" {
		return "_verinom"
	}
	return ownershipPrefix + name
}

type recordKey struct {
	Name string
	Type string
}

// ReconcileZone ensures the zone matches desired records for records owned by this Reconciler.
// Unowned records are never modified or deleted.
func (r *Reconciler) ReconcileZone(ctx context.Context, provider Provider, zone string, desired []config.RecordConfig) error {
	current, err := provider.GetRecords(ctx, zone)
	if err != nil {
		return fmt.Errorf("get records for zone %q: %w", zone, err)
	}

	// Index current records and identify which names are owned by us.
	currentByKey := make(map[recordKey]libdns.RR, len(current))
	ownedNames := make(map[string]bool)
	markerVal := r.ownerMarkerValue()

	for _, rec := range current {
		rr := rec.RR()
		currentByKey[recordKey{Name: rr.Name, Type: rr.Type}] = rr
		if rr.Type == "TXT" && rr.Data == markerVal {
			ownedNames[rr.Name] = true
		}
	}

	desiredKeys := make(map[recordKey]bool, len(desired))
	var toSet []libdns.Record

	for _, d := range desired {
		key := recordKey{Name: d.Name, Type: d.Type}
		desiredKeys[key] = true

		ownerName := ownershipRecordName(d.Name)
		desiredKeys[recordKey{Name: ownerName, Type: "TXT"}] = true

		cur, exists := currentByKey[key]
		if !exists || cur.Data != d.Value || cur.TTL != d.TTL {
			parsed, err := (libdns.RR{
				Name: d.Name,
				Type: d.Type,
				Data: d.Value,
				TTL:  d.TTL,
			}).Parse()
			if err != nil {
				return fmt.Errorf("parse desired record %s %s %s: %w", d.Name, d.Type, d.Value, err)
			}
			toSet = append(toSet, parsed)
		}

		if !ownedNames[ownerName] {
			toSet = append(toSet, libdns.TXT{
				Name: ownerName,
				TTL:  5 * time.Minute,
				Text: markerVal,
			})
		}
	}

	// Delete stale records that we own (have our TXT marker) and are no longer desired.
	var toDelete []libdns.Record
	for _, rec := range current {
		rr := rec.RR()
		if rr.Type == "TXT" && rr.Data == markerVal {
			if !desiredKeys[recordKey{Name: rr.Name, Type: "TXT"}] {
				toDelete = append(toDelete, rec)
			}
			continue
		}
		ownerName := ownershipRecordName(rr.Name)
		if ownedNames[ownerName] && !desiredKeys[recordKey{Name: rr.Name, Type: rr.Type}] {
			toDelete = append(toDelete, rec)
		}
	}

	if len(toSet) > 0 {
		if _, err := provider.SetRecords(ctx, zone, toSet); err != nil {
			return fmt.Errorf("set records in zone %q: %w", zone, err)
		}
		if r.Logger != nil {
			r.Logger.Info("updated dns records", "zone", zone, "count", len(toSet))
		}
	}

	if len(toDelete) > 0 {
		if _, err := provider.DeleteRecords(ctx, zone, toDelete); err != nil {
			return fmt.Errorf("delete stale records in zone %q: %w", zone, err)
		}
		if r.Logger != nil {
			r.Logger.Info("deleted stale dns records", "zone", zone, "count", len(toDelete))
		}
	}

	return nil
}

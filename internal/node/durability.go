package node

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"slices"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
)

const maxDurabilityAge = 24 * time.Hour

// saveDurabilityLocked atomically persists pendingDurability watches. The caller holds c.mu.
func (c *Node) saveDurabilityLocked() {
	if c.durabilityFile == "" {
		return
	}
	data, err := json.Marshal(c.pendingDurability)
	if err == nil {
		err = durable.Replace(c.durabilityFile, data, 0o600)
	}
	if err != nil {
		log.Printf("rhizod host=%s: durability watches not saved: %v", c.cfg.Host, err)
	}
}

// restoreDurability reloads persisted durability watches on startup, enforcing a post-restart
// observation grace window so hosts returning from downtime do not instantly promote to verified.
func (c *Node) restoreDurability() {
	if c.durabilityFile == "" {
		return
	}
	data, err := os.ReadFile(c.durabilityFile)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var loaded map[string]*durabilityWatch
	if err == nil {
		err = json.Unmarshal(data, &loaded)
	}
	if err != nil {
		log.Printf("rhizod host=%s: durability watches from before restart are lost: %v", c.cfg.Host, err)
		return
	}
	now := time.Now().UTC()
	grace := min(time.Duration(c.cfg.DurabilityVerifySec)*time.Second, trialTime)
	c.mu.Lock()
	defer c.mu.Unlock()
	for unit, w := range loaded {
		if w == nil || w.AntibodyID == "" {
			continue
		}
		known := slices.ContainsFunc(c.cfg.Units, func(u UnitConfig) bool { return u.Name == unit })
		if !known || now.Sub(w.StartedAt) > maxDurabilityAge {
			continue
		}
		if floor := now.Add(grace); w.VerifyAt.Before(floor) {
			w.VerifyAt = floor
		}
		c.pendingDurability[unit] = w
		log.Printf("rhizod host=%s event=durability_restored unit=%s antibody=%s verify_at=%s",
			c.cfg.Host, unit, w.AntibodyID, w.VerifyAt.Format(time.RFC3339))
	}
}

// Package journal records every change on the disk of the host, before it starts and after it has ended, and sends the
// records to the mesh. What cannot be recorded is not done. That includes a mesh that has not taken the records for long.
package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/BluestemIS/rhizod/internal/durable"
)

// Results. Every action has one Started and later one of the others.
const (
	Started    = "started"
	OK         = "ok"
	Failed     = "failed"
	NotStarted = "not_started" // refused at the last moment, nothing was changed
	Unknown    = "unknown"     // broken off, a Settled follows
	Settled    = "settled"     // the end is unknown, Detail has the state that was found afterwards
)

// HostRestarted is the state in which a restart of the host settles if all went well. The program that carries it out is
// always broken off by it, so this is its good end.
const HostRestarted = "the host has restarted"

// Record is one line of the journal.
type Record struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"ts"`
	ID       string    `json:"id"` // of the action
	Result   string    `json:"result"`
	Resource string    `json:"resource"`
	Epoch    uint64    `json:"epoch"`
	Op       string    `json:"op"`
	Target   string    `json:"target"`
	Purpose  string    `json:"purpose,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// line is a record, or the note that the mesh has all records up to Sent.
type line struct {
	Record
	Sent uint64 `json:"sent,omitempty"`
}

const (
	maxUnsent = 500           // records
	maxWait   = 6 * time.Hour // age of the oldest record that was not sent
	maxDetail = 2000
)

var (
	maxFile int64 = 1 << 20 // bytes, then old records go. The mesh has them
	keep          = 1000    // records that stay
)

// Journal is safe for parallel use, also by several programs of a host. A nil Journal refuses everything.
type Journal struct {
	path  string
	now   func() time.Time
	write func(f *os.File, data []byte) error
	wake  chan struct{}

	mu   sync.Mutex
	fail error
}

// Open does not read the file yet, so that a damaged file stops the changes and not the program.
func Open(path string) *Journal {
	return &Journal{path: path, now: time.Now, wake: make(chan struct{}, 1), write: func(f *os.File, data []byte) error {
		_, err := f.Write(data)
		return err
	}}
}

type content struct {
	recs []Record
	sent uint64
	last uint64
	good int64 // length without a line that was cut off
	size int64
}

func (c content) unsent() []Record {
	for i, r := range c.recs {
		if r.Seq > c.sent {
			return c.recs[i:]
		}
	}
	return nil
}

// load reads the file. A crash can cut off the last line. It was never confirmed, so it does not count.
func (j *Journal) load() (c content, err error) {
	data, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	c.size, c.good = int64(len(data)), int64(bytes.LastIndexByte(data, '\n')+1)
	for n, raw := range bytes.Split(data[:c.good], []byte{'\n'}) {
		if len(raw) == 0 {
			continue
		}
		var l line
		if err := json.Unmarshal(raw, &l); err != nil || (l.Seq == 0) == (l.Sent == 0) || l.Seq > 0 && l.Seq <= c.last {
			return c, fmt.Errorf("%s is damaged at line %d", j.path, n+1)
		}
		if l.Sent > 0 {
			c.sent = max(c.sent, l.Sent)
			c.last = max(c.last, l.Sent) // the records before it can be gone
			continue
		}
		c.last = l.Seq
		c.recs = append(c.recs, l.Record)
	}
	return c, nil
}

// append adds lines that are on disk when it returns nil. The caller holds the lock of the file.
func (j *Journal) append(c content, lines ...line) error {
	var buf bytes.Buffer
	for _, l := range lines {
		data, err := json.Marshal(l)
		if err != nil {
			return err
		}
		buf.Write(append(data, '\n'))
	}
	if c.size == 0 {
		// Creates the file so that it is still there after a crash.
		return durable.Replace(j.path, buf.Bytes(), 0o600)
	}
	f, err := os.OpenFile(j.path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if c.good != c.size {
		if err := f.Truncate(c.good); err != nil {
			return err
		}
	}
	if _, err := f.Seek(c.good, io.SeekStart); err != nil {
		return err
	}
	if err = j.write(f, buf.Bytes()); err == nil {
		err = f.Sync()
	}
	if err != nil {
		// A line that was refused must not appear later. If this fails too, it is cut off or a complete true record.
		_ = f.Truncate(c.good)
		_ = f.Sync()
	}
	return err
}

// locked runs fn with the content of the file while no other program changes it.
func (j *Journal) locked(fn func(content) error) error {
	if j == nil {
		return errors.New("there is no journal")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	free, err := durable.Lock(j.path)
	if err != nil {
		j.fail = err
		return fmt.Errorf("journal: %w", err)
	}
	defer free()
	c, err := j.load()
	if err == nil {
		err = fn(c)
	}
	var full errBacklog
	if !errors.As(err, &full) { // reported on its own
		if err != nil && j.fail == nil {
			log.Printf("rhizod: the journal is not usable, nothing is changed on this host: %v", err)
		}
		j.fail = err
	}
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	return nil
}

type errBacklog string

func (e errBacklog) Error() string { return string(e) }

func (j *Journal) room(c content) error {
	un := c.unsent()
	if len(un) >= maxUnsent {
		return errBacklog(fmt.Sprintf("the mesh has not taken the last %d records", len(un)))
	}
	if len(un) > 0 && j.now().Sub(un[0].Time) > maxWait {
		return errBacklog(fmt.Sprintf("the mesh has taken no records since %s", un[0].Time.Format(time.RFC3339)))
	}
	return nil
}

// Ready tells whether a new action could be recorded. It writes nothing.
func (j *Journal) Ready() error { return j.locked(j.room) }

// Add records r. A Started needs room. The end of an action is always taken.
func (j *Journal) Add(r Record) error {
	err := j.locked(func(c content) error {
		if r.Result == Started {
			if err := j.room(c); err != nil {
				return err
			}
		}
		if c.size > maxFile {
			var err error
			if c, err = j.shorten(c); err != nil {
				return err
			}
		}
		r.Seq, r.Time = c.last+1, j.now().UTC()
		if len(r.Detail) > maxDetail {
			r.Detail = r.Detail[:maxDetail]
		}
		return j.append(c, line{Record: r})
	})
	if err == nil && j != nil {
		select {
		case j.wake <- struct{}{}:
		default:
		}
	}
	return err
}

// shorten drops old records that the mesh has.
func (j *Journal) shorten(c content) (content, error) {
	drop := min(len(c.recs)-keep, len(c.recs)-len(c.unsent()))
	if drop <= 0 {
		return c, nil
	}
	var buf bytes.Buffer
	// First the note: it also keeps the numbers rising.
	lines := []line{{Sent: c.recs[drop-1].Seq}}
	for _, r := range c.recs[drop:] {
		lines = append(lines, line{Record: r})
	}
	lines = append(lines, line{Sent: c.sent})
	for _, l := range lines {
		data, err := json.Marshal(l)
		if err != nil {
			return c, err
		}
		buf.Write(append(data, '\n'))
	}
	if err := durable.Replace(j.path, buf.Bytes(), 0o600); err != nil {
		return c, err
	}
	return j.load()
}

// Ended tells whether the end of action id is recorded and known.
func (j *Journal) Ended(id string) (bool, error) {
	_, ended, err := j.Status(id)
	return ended, err
}

// Status reports whether action id was ever recorded in the journal and whether its final outcome is known.
func (j *Journal) Status(id string) (started, ended bool, err error) {
	err = j.locked(func(c content) error {
		for _, r := range c.recs {
			if r.ID == id {
				started = true
				if r.Result != Started && r.Result != Unknown {
					ended = true
				}
			}
		}
		if !started && len(c.recs) > 0 && c.recs[0].Seq > 1 {
			started = true // shortened journal: treat unknown old ID conservatively as started
		}
		return nil
	})
	return started, ended, err
}

// Send gives all records to publish that the mesh does not have, oldest first. publish returns nil when the mesh has
// stored the record. After a crash a record can be sent twice: ID and Result together name it.
func (j *Journal) Send(publish func(Record) error) error {
	if j == nil {
		return errors.New("there is no journal")
	}
	if _, err := os.Stat(j.path); errors.Is(err, os.ErrNotExist) {
		return nil // nothing was ever changed here
	}
	var todo []Record
	if err := j.locked(func(c content) error { todo = c.unsent(); return nil }); err != nil || len(todo) == 0 {
		return err
	}
	var perr error
	done := uint64(0)
	for _, r := range todo {
		if perr = publish(r); perr != nil {
			break
		}
		done = r.Seq
	}
	if done == 0 {
		return perr
	}
	return errors.Join(perr, j.locked(func(c content) error {
		if done <= c.sent {
			return nil // another program was faster
		}
		return j.append(c, line{Sent: done})
	}))
}

// Run sends until ctx ends.
func (j *Journal) Run(done <-chan struct{}, publish func(Record) error) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	failing := false
	for {
		err := j.Send(publish)
		if err != nil && !failing {
			log.Printf("rhizod: records of changes not sent, trying again: %v", err)
		}
		failing = err != nil
		select {
		case <-done:
			return
		case <-t.C:
		case <-j.wake:
		}
	}
}

// Metrics reads the file, so that they are right also when another program has written it. role is the one that reports:
// an executor and a Warden on one host have a journal each.
func (j *Journal) Metrics(role string) string {
	unsent, age, broken := 0, 0.0, 0
	usable := 0
	if j != nil {
		j.mu.Lock()
		failed := j.fail != nil
		j.mu.Unlock()
		c, err := j.load()
		if !failed && err == nil {
			usable = 1
		}
		for _, r := range c.recs {
			if r.Result == Settled && r.Detail != HostRestarted && j.now().Sub(r.Time) < 24*time.Hour {
				broken++
			}
		}
		if un := c.unsent(); len(un) > 0 {
			unsent, age = len(un), max(0, j.now().Sub(un[0].Time).Seconds())
		}
	}
	return fmt.Sprintf(`# HELP rhizod_journal_usable 0 if changes cannot be recorded, which stops them.
# TYPE rhizod_journal_usable gauge
rhizod_journal_usable{role=%[1]q} %[2]d
# HELP rhizod_journal_unsent Records of changes that the mesh has not taken yet.
# TYPE rhizod_journal_unsent gauge
rhizod_journal_unsent{role=%[1]q} %[3]d
# HELP rhizod_journal_unsent_age_seconds Age of the oldest record that the mesh has not taken.
# TYPE rhizod_journal_unsent_age_seconds gauge
rhizod_journal_unsent_age_seconds{role=%[1]q} %.0[4]f
# HELP rhizod_actions_broken_off Changes of the last 24 hours that broke off, so that nobody knows whether they are complete.
# TYPE rhizod_actions_broken_off gauge
rhizod_actions_broken_off{role=%[1]q} %[5]d
`, role, usable, unsent, age, broken)
}

// File is the name of the journal in dir.
func File(dir string) string { return filepath.Join(dir, "journal.jsonl") }

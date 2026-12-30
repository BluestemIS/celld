// Package envelope proves who sent a message, for which subject and when.
//
// The envelope travels in a NATS header and signs the exact bytes of the body, so the body
// keeps its JSON form and programs that only display messages need no change.
// Every message that can lead to a change must have one. There is no setting to accept others.
package envelope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/BluestemIS/rhizod/internal/protocol"
	"github.com/BluestemIS/rhizod/internal/redact"
	"github.com/nats-io/nats.go"
)

const (
	Header  = "Rhizod-Envelope"
	Version = 1

	// TTL is the longest life of a message. A receiver refuses a longer one.
	TTL = 2 * time.Minute
	// Skew is how far ahead the clock of a sender may be. Hosts need NTP.
	Skew = 10 * time.Second

	maxHeader = 2048
)

// Roles, as in the identities of the mesh.
const (
	Node     = "node"
	Warden   = "warden"
	Steward  = "steward"
	Reviewer = "reviewer"
)

// Message types.
const (
	SnapshotRequest = "snapshot_request"
	SnapshotGrant   = "snapshot_grant"
	BootVerified    = "boot_verified"
	Proposal        = "proposal"
	Review          = "review"
	Verdict         = "verdict"
	Result          = "result"
	Pull            = "pull"
	State           = "state"
	Undo            = "undo"
)

type kind struct {
	role     string
	max      int      // bytes in the body
	ordered  bool     // refuse a message older than the last one from the same sender
	subjects []string // {from} is the sender, * is one token
	secrets  secrets
}

// secrets says what Seal does with a secret in a message.
type secrets int

const (
	mask   secrets = iota // send it without the secret
	refuse                // do not send it: a mask would break a signature inside, or end up in a file
	exact                 // send it: these are the files of the host that gets them
)

var kinds = map[string]kind{
	SnapshotRequest: {role: Node, max: 8 << 10, subjects: []string{"mesh.host.{from}.warden.snapshot_req"}},
	SnapshotGrant:   {role: Warden, max: 8 << 10, subjects: []string{"mesh.host.{from}.warden.grant.*"}},
	BootVerified:    {role: Node, max: 8 << 10, subjects: []string{"mesh.host.{from}.warden.boot_verified"}},
	Proposal:        {role: Node, max: 256 << 10, subjects: []string{"mesh.proposals.{from}.submit"}, secrets: refuse},
	Undo:            {role: Node, max: 4 << 10, subjects: []string{"mesh.proposals.{from}.submit"}}, // the brokers allow it already
	Review:          {role: Steward, max: 264 << 10, subjects: []string{"mesh.proposals.review.*"}, secrets: refuse},
	Verdict:         {role: Reviewer, max: 64 << 10, subjects: []string{"mesh.proposals.{from}.verdict"}, secrets: refuse},
	Result:          {role: Steward, max: 64 << 10, subjects: []string{"mesh.proposals.result.*"}},
	Pull:            {role: Node, max: 4 << 10, subjects: []string{"mesh.proposals.{from}.pull"}},
	State:           {role: Steward, max: 900 << 10, ordered: true, subjects: []string{"mesh.proposals.state.*", "mesh.pull.*.*"}, secrets: exact},
}

func (k kind) allows(from, subject string) bool {
	got := strings.Split(subject, ".")
	for _, s := range k.subjects {
		want := strings.Split(s, ".")
		if len(want) != len(got) {
			continue
		}
		ok := true
		for i, w := range want {
			if w == "{from}" {
				w = from
			}
			if got[i] == "" || w != "*" && w != got[i] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Envelope is the content of the header. Times are Unix milliseconds.
type Envelope struct {
	V       int    `json:"v"`
	Type    string `json:"type"`
	ID      string `json:"id"`
	From    string `json:"from"`
	Role    string `json:"role"`
	Subject string `json:"subject"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
	Sig     string `json:"sig"`
}

// Canonical joins a purpose and fields to the bytes that are signed. Each part has its length
// in front, so no field can run into the next, and a signature for one purpose is useless for another.
func Canonical(purpose string, fields ...string) []byte {
	var b []byte
	for _, f := range append([]string{purpose}, fields...) {
		b = binary.BigEndian.AppendUint64(b, uint64(len(f)))
		b = append(b, f...)
	}
	return b
}

func (e Envelope) signed(body []byte) []byte {
	return Canonical("rhizod/envelope", strconv.Itoa(e.V), e.Type, e.ID, e.From, e.Role, e.Subject,
		strconv.FormatInt(e.Issued, 10), strconv.FormatInt(e.Expires, 10), string(body))
}

// Signer seals the messages of one host in one role.
type Signer struct {
	host, role string
	key        ed25519.PrivateKey
	now        func() time.Time
}

func NewSigner(host, role string, key ed25519.PrivateKey) *Signer {
	return &Signer{host: host, role: role, key: key, now: time.Now}
}

// Seal makes the message for body. It refuses what every receiver would refuse.
func (s *Signer) Seal(typ, subject string, body any) (*nats.Msg, error) {
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return nil, errors.New("no signing key")
	}
	k, ok := kinds[typ]
	if !ok {
		return nil, fmt.Errorf("unknown message type %q", typ)
	}
	marshal := json.Marshal
	switch k.secrets {
	case mask:
		marshal = func(v any) ([]byte, error) { return redact.Default.Marshal("mesh", v) }
	case refuse:
		if err := redact.Default.Check("review", body); err != nil {
			return nil, fmt.Errorf("%s: %w", typ, err)
		}
	}
	data, err := marshal(body)
	if err != nil {
		return nil, err
	}
	switch {
	case k.role != s.role:
		return nil, fmt.Errorf("a %s may not send a %s", s.role, typ)
	case !k.allows(s.host, subject):
		return nil, fmt.Errorf("%s from %s does not belong on %q", typ, s.host, subject)
	case len(data) > k.max:
		return nil, fmt.Errorf("%s has %d bytes, the limit is %d", typ, len(data), k.max)
	}
	now := s.now()
	e := Envelope{V: Version, Type: typ, ID: protocol.NewIncidentID(), From: s.host, Role: s.role, Subject: subject,
		Issued: now.UnixMilli(), Expires: now.Add(TTL).UnixMilli()}
	e.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, e.signed(data)))
	h, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(h) > maxHeader {
		return nil, errors.New("envelope too long")
	}
	return &nats.Msg{Subject: subject, Data: data, Header: nats.Header{Header: []string{string(h)}}}, nil
}

// Publish seals body and sends it.
func (s *Signer) Publish(nc *nats.Conn, typ, subject string, body any) error {
	m, err := s.Seal(typ, subject, body)
	if err != nil {
		return err
	}
	if err := nc.PublishMsg(m); err != nil {
		return err
	}
	return nc.FlushTimeout(2 * time.Second)
}

func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("data after the message")
	}
	return nil
}

// Claims tells whether m says that it is of this type. Only Receive proves it.
func Claims(typ string, m *nats.Msg) bool {
	var e Envelope
	return json.Unmarshal([]byte(m.Header.Get(Header)), &e) == nil && e.Type == typ
}

// Receive checks m with g and decodes its body. The message is used up afterwards:
// g refuses a second copy, also after a restart.
func Receive[T any](g *Guard, typ string, m *nats.Msg) (body T, from string, err error) {
	e, err := g.open(typ, m)
	if err != nil {
		return body, "", err
	}
	if err := strict(m.Data, &body); err != nil {
		return body, "", g.refuse("body", "%s from %s: %v", typ, e.From, err)
	}
	return body, e.From, nil
}

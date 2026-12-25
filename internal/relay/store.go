package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"chaski-relay/internal/proto"

	_ "modernc.org/sqlite"
)

type ServerInfo struct {
	ID          string
	Name        string
	Fingerprint string
	PrivKey     ed25519.PrivateKey
}

type Store struct {
	db   *sql.DB
	info ServerInfo
}

func OpenStore(dataDir, defaultName string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, "relay.db")
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite single-writer simplicity
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	info, err := ensureMeta(db, defaultName)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, info: info}, nil
}

func (s *Store) Close() error      { return s.db.Close() }
func (s *Store) Info() ServerInfo  { return s.info }

func migrate(db *sql.DB) error {
	const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invites (
	code TEXT PRIMARY KEY,
	max_uses INTEGER NOT NULL DEFAULT 0,
	uses INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS members (
	id TEXT PRIMARY KEY,
	pub_key TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'member',
	joined_at TEXT NOT NULL,
	banned_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS channels (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	dm_pair TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_channels_dm_pair ON channels(dm_pair) WHERE dm_pair != '';
CREATE TABLE IF NOT EXISTS messages (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
	sender_id TEXT NOT NULL,
	sender_name TEXT NOT NULL,
	sender_type TEXT NOT NULL,
	body TEXT NOT NULL,
	reply_to INTEGER NOT NULL DEFAULT 0,
	hop_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_channel_seq ON messages(channel_id, seq);
`
	_, err := db.Exec(schema)
	return err
}

func ensureMeta(db *sql.DB, defaultName string) (ServerInfo, error) {
	if strings.TrimSpace(defaultName) == "" {
		defaultName = "Chaski Group"
	}
	get := func(k string) (string, error) {
		var v string
		err := db.QueryRow(`SELECT value FROM meta WHERE key = ?`, k).Scan(&v)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return v, err
	}
	set := func(k, v string) error {
		_, err := db.Exec(`INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)`, k, v)
		return err
	}
	id, err := get("server_id")
	if err != nil {
		return ServerInfo{}, err
	}
	if id == "" {
		id = randomToken(12)
		if err := set("server_id", id); err != nil {
			return ServerInfo{}, err
		}
	}
	name, err := get("server_name")
	if err != nil {
		return ServerInfo{}, err
	}
	if name == "" {
		name = defaultName
		if err := set("server_name", name); err != nil {
			return ServerInfo{}, err
		}
	}
	rawKey, err := get("server_privkey")
	if err != nil {
		return ServerInfo{}, err
	}
	var priv ed25519.PrivateKey
	if rawKey == "" {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return ServerInfo{}, err
		}
		if err := set("server_privkey", proto.EncodeKey(priv)); err != nil {
			return ServerInfo{}, err
		}
	} else {
		b, err := proto.DecodeKey(rawKey)
		if err != nil || len(b) != ed25519.PrivateKeySize {
			return ServerInfo{}, errors.New("corrupt server_privkey")
		}
		priv = ed25519.PrivateKey(b)
	}
	// Ensure default #general channel exists.
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM channels WHERE kind = 'channel'`).Scan(&count); err != nil {
		return ServerInfo{}, err
	}
	if count == 0 {
		_, err = db.Exec(`INSERT INTO channels(id, kind, name, created_at) VALUES('general', 'channel', 'general', ?)`,
			time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			return ServerInfo{}, err
		}
	}
	fp := proto.PeerID(priv.Public().(ed25519.PublicKey))
	return ServerInfo{ID: id, Name: name, Fingerprint: fp, PrivKey: priv}, nil
}

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Store) CreateInvite(maxUses int, expiresIn time.Duration) (string, error) {
	code := randomToken(18)
	var exp string
	if expiresIn > 0 {
		exp = time.Now().UTC().Add(expiresIn).Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`INSERT INTO invites(code, max_uses, uses, expires_at, created_at) VALUES(?, ?, 0, ?, ?)`,
		code, maxUses, exp, time.Now().UTC().Format(time.RFC3339Nano))
	return code, err
}

func (s *Store) CountMembers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM members`).Scan(&n)
	return n, err
}

// UpsertMember authenticates an existing member or admits a new one with a valid invite code.
func (s *Store) UpsertMember(pub ed25519.PublicKey, displayName, inviteCode string) (proto.Member, bool, error) {
	id := proto.PeerID(pub)
	pubStr := proto.EncodeKey(pub)
	tx, err := s.db.Begin()
	if err != nil {
		return proto.Member{}, false, err
	}
	defer tx.Rollback()

	var existing proto.Member
	var banned string
	err = tx.QueryRow(`SELECT id, display_name, role, banned_at FROM members WHERE id = ?`, id).
		Scan(&existing.ID, &existing.DisplayName, &existing.Role, &banned)
	if err == nil {
		if banned != "" {
			return proto.Member{}, false, errors.New("member is banned")
		}
		if displayName != "" && displayName != existing.DisplayName {
			if _, err := tx.Exec(`UPDATE members SET display_name = ? WHERE id = ?`, displayName, id); err != nil {
				return proto.Member{}, false, err
			}
			existing.DisplayName = displayName
		}
		return existing, false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return proto.Member{}, false, err
	}

	if strings.TrimSpace(inviteCode) == "" {
		return proto.Member{}, false, errors.New("invite code required to join")
	}
	var maxUses, uses int
	var expiresAt string
	err = tx.QueryRow(`SELECT max_uses, uses, expires_at FROM invites WHERE code = ?`, inviteCode).
		Scan(&maxUses, &uses, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return proto.Member{}, false, errors.New("invalid invite code")
	}
	if err != nil {
		return proto.Member{}, false, err
	}
	if maxUses > 0 && uses >= maxUses {
		return proto.Member{}, false, errors.New("invite code has reached its limit")
	}
	if expiresAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, expiresAt); err == nil && time.Now().UTC().After(t) {
			return proto.Member{}, false, errors.New("invite code has expired")
		}
	}
	if _, err := tx.Exec(`UPDATE invites SET uses = uses + 1 WHERE code = ?`, inviteCode); err != nil {
		return proto.Member{}, false, err
	}

	var memberCount int
	_ = tx.QueryRow(`SELECT COUNT(*) FROM members`).Scan(&memberCount)
	role := "member"
	if memberCount == 0 {
		role = "admin"
	}
	m := proto.Member{ID: id, DisplayName: displayName, Role: role}
	_, err = tx.Exec(`INSERT INTO members(id, pub_key, display_name, role, joined_at) VALUES(?, ?, ?, ?, ?)`,
		m.ID, pubStr, m.DisplayName, m.Role, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return proto.Member{}, false, err
	}
	return m, true, tx.Commit()
}

func (s *Store) ListMembers() ([]proto.Member, error) {
	rows, err := s.db.Query(`SELECT id, display_name, role FROM members WHERE banned_at = '' ORDER BY display_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []proto.Member
	for rows.Next() {
		var m proto.Member
		if err := rows.Scan(&m.ID, &m.DisplayName, &m.Role); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) ListChannelsFor(memberID string) ([]proto.Channel, error) {
	members, err := s.ListMembers()
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(members))
	for _, m := range members {
		names[m.ID] = m.DisplayName
	}
	rows, err := s.db.Query(`SELECT id, kind, name, dm_pair FROM channels ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []proto.Channel
	for rows.Next() {
		var c proto.Channel
		var dmPair string
		if err := rows.Scan(&c.ID, &c.Kind, &c.Name, &dmPair); err != nil {
			return nil, err
		}
		if c.Kind == "dm" {
			parts := strings.Split(dmPair, ":")
			if len(parts) != 2 || (parts[0] != memberID && parts[1] != memberID) {
				continue
			}
			peerID := parts[0]
			if peerID == memberID {
				peerID = parts[1]
			}
			c.PeerID = peerID
			c.PeerName = names[peerID]
			if c.PeerName == "" {
				c.PeerName = peerID
			}
			c.Name = c.PeerName
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CreateChannel(name string) (proto.Channel, error) {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = strings.TrimPrefix(slug, "#")
	if slug == "" || len(slug) > 48 || strings.ContainsAny(slug, " /\\:") {
		return proto.Channel{}, errors.New("channel name must be 1-48 chars with no spaces or slashes")
	}
	id := slug
	_, err := s.db.Exec(`INSERT INTO channels(id, kind, name, created_at) VALUES(?, 'channel', ?, ?)`,
		id, slug, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return proto.Channel{}, fmt.Errorf("create channel %q: %w", slug, err)
	}
	return proto.Channel{ID: id, Kind: "channel", Name: slug}, nil
}

func (s *Store) OpenDM(memberA, memberB string) (proto.Channel, bool, error) {
	if memberA == memberB {
		return proto.Channel{}, false, errors.New("cannot open DM with yourself")
	}
	var peerName string
	if err := s.db.QueryRow(`SELECT display_name FROM members WHERE id = ? AND banned_at = ''`, memberB).Scan(&peerName); err != nil {
		return proto.Channel{}, false, errors.New("peer not found")
	}
	pair := []string{memberA, memberB}
	sort.Strings(pair)
	dmPair := pair[0] + ":" + pair[1]

	var id string
	err := s.db.QueryRow(`SELECT id FROM channels WHERE dm_pair = ?`, dmPair).Scan(&id)
	if err == nil {
		return proto.Channel{ID: id, Kind: "dm", Name: peerName, PeerID: memberB, PeerName: peerName}, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return proto.Channel{}, false, err
	}
	id = "dm_" + randomToken(9)
	_, err = s.db.Exec(`INSERT INTO channels(id, kind, name, dm_pair, created_at) VALUES(?, 'dm', ?, ?, ?)`,
		id, dmPair, dmPair, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return proto.Channel{}, false, err
	}
	return proto.Channel{ID: id, Kind: "dm", Name: peerName, PeerID: memberB, PeerName: peerName}, true, nil
}

func (s *Store) CanAccessChannel(channelID, memberID string) (bool, string, error) {
	var kind, dmPair string
	err := s.db.QueryRow(`SELECT kind, dm_pair FROM channels WHERE id = ?`, channelID).Scan(&kind, &dmPair)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	if kind == "channel" {
		return true, "", nil
	}
	parts := strings.Split(dmPair, ":")
	if len(parts) == 2 && (parts[0] == memberID || parts[1] == memberID) {
		return true, dmPair, nil
	}
	return false, "", nil
}

func (s *Store) AppendMessage(m proto.Message) (proto.Message, error) {
	now := time.Now().UTC()
	res, err := s.db.Exec(
		`INSERT INTO messages(channel_id, sender_id, sender_name, sender_type, body, reply_to, hop_count, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ChannelID, m.SenderID, m.SenderName, m.SenderType, m.Body, m.ReplyTo, m.HopCount, now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return proto.Message{}, err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return proto.Message{}, err
	}
	m.Seq = seq
	m.CreatedAt = now
	return m, nil
}

func (s *Store) ListMessages(channelID string, afterSeq int64, limit int) ([]proto.Message, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT seq, channel_id, sender_id, sender_name, sender_type, body, reply_to, hop_count, created_at
		 FROM messages WHERE channel_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
		channelID, afterSeq, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []proto.Message
	for rows.Next() {
		var m proto.Message
		var ts string
		if err := rows.Scan(&m.Seq, &m.ChannelID, &m.SenderID, &m.SenderName, &m.SenderType, &m.Body, &m.ReplyTo, &m.HopCount, &ts); err != nil {
			return nil, err
		}
		m.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, m)
	}
	return out, rows.Err()
}

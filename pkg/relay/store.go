package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hnasheralneam/chaski-relay/proto"

	_ "modernc.org/sqlite"
)

type ServerInfo struct {
	ID          string
	Name        string
	Fingerprint string
	PrivKey     ed25519.PrivateKey
}

type InviteOpts struct {
	MaxUses      int
	ExpiresIn    time.Duration
	ExternalUser string
	DisplayName  string
	Roles        []string
}

type Store struct {
	db           *sql.DB
	dataDir      string
	mu           sync.RWMutex
	info         ServerInfo
	adminManaged bool
}

func OpenStore(dataDir, defaultName string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "blobs"), 0o700); err != nil {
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
	return &Store{db: db, dataDir: dataDir, info: info}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Info() ServerInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.info
}
func (s *Store) DataDir() string { return s.dataDir }

// SetAdminManaged disables automatic admin promotion for the first unverified joiner.
func (s *Store) SetAdminManaged(managed bool) {
	s.mu.Lock()
	s.adminManaged = managed
	s.mu.Unlock()
}

func (s *Store) isAdminManaged() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.adminManaged
}

// SetServerName updates the server display name in memory and SQLite.
func (s *Store) SetServerName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if _, err := s.db.Exec(`INSERT OR REPLACE INTO meta(key, value) VALUES('server_name', ?)`, name); err != nil {
		return err
	}
	s.mu.Lock()
	s.info.Name = name
	s.mu.Unlock()
	return nil
}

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
	created_at TEXT NOT NULL,
	external_user TEXT NOT NULL DEFAULT '',
	display_name TEXT NOT NULL DEFAULT '',
	roles_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS members (
	id TEXT PRIMARY KEY,
	pub_key TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'member',
	joined_at TEXT NOT NULL,
	banned_at TEXT NOT NULL DEFAULT '',
	external_user TEXT NOT NULL DEFAULT '',
	roles_json TEXT NOT NULL DEFAULT '[]',
	verified INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS channels (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	dm_pair TEXT NOT NULL DEFAULT '',
	role_scope TEXT NOT NULL DEFAULT '',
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
	attachments_json TEXT NOT NULL DEFAULT '[]',
	reply_to INTEGER NOT NULL DEFAULT 0,
	hop_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_channel_seq ON messages(channel_id, seq);
CREATE TABLE IF NOT EXISTS channel_reads (
	member_id TEXT NOT NULL,
	channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
	last_read_seq INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (member_id, channel_id)
);
-- Clamp legacy receipts once, before new messages can catch up to them.
UPDATE channel_reads AS r
SET last_read_seq = COALESCE((SELECT MAX(seq) FROM messages WHERE channel_id = r.channel_id), 0)
WHERE NOT EXISTS (SELECT 1 FROM meta WHERE key = 'read_seq_repaired')
AND last_read_seq > COALESCE((SELECT MAX(seq) FROM messages WHERE channel_id = r.channel_id), 0);
INSERT OR IGNORE INTO meta(key, value) VALUES('read_seq_repaired', '1');
CREATE TABLE IF NOT EXISTS attachments (
	id TEXT PRIMARY KEY,
	uploader_id TEXT NOT NULL,
	channel_id TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL,
	content_type TEXT NOT NULL,
	size INTEGER NOT NULL,
	created_at TEXT NOT NULL
);
`
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	if err := ensureColumn(db, "attachments", "channel_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	return nil
}

func ensureColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	_, err = db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, definition))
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

func normalizeRoles(roles []string) []string {
	seen := make(map[string]struct{}, len(roles))
	var out []string
	for _, r := range roles {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func marshalStringSlice(xs []string) string {
	if len(xs) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(xs)
	return string(b)
}

func unmarshalStringSlice(raw string) []string {
	if raw == "" || raw == "[]" {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (s *Store) CreateInvite(maxUses int, expiresIn time.Duration) (string, error) {
	return s.CreateInviteWithOpts(InviteOpts{MaxUses: maxUses, ExpiresIn: expiresIn})
}

const maxInviteExpiresHours = 87600 // 10 years

func (s *Store) CreateInviteWithOpts(opts InviteOpts) (string, error) {
	if opts.ExpiresIn > maxInviteExpiresHours*time.Hour {
		return "", errors.New("invite expiry exceeds maximum allowed duration (87600 hours)")
	}
	code := randomToken(18)
	var exp string
	if opts.ExpiresIn > 0 {
		exp = time.Now().UTC().Add(opts.ExpiresIn).Format(time.RFC3339Nano)
	}
	rolesJSON := marshalStringSlice(normalizeRoles(opts.Roles))
	_, err := s.db.Exec(
		`INSERT INTO invites(code, max_uses, uses, expires_at, created_at, external_user, display_name, roles_json) VALUES(?, ?, 0, ?, ?, ?, ?, ?)`,
		code, opts.MaxUses, exp, time.Now().UTC().Format(time.RFC3339Nano),
		strings.TrimSpace(opts.ExternalUser), strings.TrimSpace(opts.DisplayName), rolesJSON,
	)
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
	var banned, rolesJSON string
	var verified int
	err = tx.QueryRow(`SELECT id, display_name, role, banned_at, external_user, roles_json, verified FROM members WHERE id = ?`, id).
		Scan(&existing.ID, &existing.DisplayName, &existing.Role, &banned, &existing.ExternalUser, &rolesJSON, &verified)
	if err == nil {
		if banned != "" {
			return proto.Member{}, false, errors.New("member is banned")
		}
		existing.Roles = unmarshalStringSlice(rolesJSON)
		existing.Verified = verified != 0
		existing.PubKey = pubStr
		// Only allow self-chosen display_name updates if the member is not org-verified.
		if !existing.Verified && displayName != "" && displayName != existing.DisplayName {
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
	var expiresAt, extUser, invDisplay, invRolesJSON string
	err = tx.QueryRow(`SELECT max_uses, uses, expires_at, external_user, display_name, roles_json FROM invites WHERE code = ?`, inviteCode).
		Scan(&maxUses, &uses, &expiresAt, &extUser, &invDisplay, &invRolesJSON)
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
	if err := tx.QueryRow(`SELECT COUNT(*) FROM members`).Scan(&memberCount); err != nil {
		return proto.Member{}, false, err
	}
	role := "member"
	if memberCount == 0 && extUser == "" && !s.isAdminManaged() {
		role = "admin"
	}
	verified = 0
	if extUser != "" {
		verified = 1
		if invDisplay != "" {
			displayName = invDisplay
		}
	}
	m := proto.Member{
		ID:           id,
		DisplayName:  displayName,
		Role:         role,
		PubKey:       pubStr,
		Verified:     verified != 0,
		ExternalUser: extUser,
		Roles:        unmarshalStringSlice(invRolesJSON),
	}
	_, err = tx.Exec(
		`INSERT INTO members(id, pub_key, display_name, role, joined_at, external_user, roles_json, verified) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, pubStr, m.DisplayName, m.Role, time.Now().UTC().Format(time.RFC3339Nano),
		m.ExternalUser, marshalStringSlice(m.Roles), verified,
	)
	if err != nil {
		return proto.Member{}, false, err
	}
	return m, true, tx.Commit()
}

// SyncMember updates a managed member's verified display name and roles by external_user.
// Returns the affected member IDs (if the user has already joined).
func (s *Store) SyncMember(externalUser, displayName string, roles []string) ([]string, error) {
	externalUser = strings.TrimSpace(externalUser)
	if externalUser == "" {
		return nil, errors.New("external_user is required")
	}
	norm := normalizeRoles(roles)
	rolesJSON := marshalStringSlice(norm)
	if displayName = strings.TrimSpace(displayName); displayName != "" {
		_, err := s.db.Exec(`UPDATE members SET display_name = ?, roles_json = ?, verified = 1 WHERE external_user = ? AND banned_at = ''`,
			displayName, rolesJSON, externalUser)
		if err != nil {
			return nil, err
		}
	} else {
		_, err := s.db.Exec(`UPDATE members SET roles_json = ?, verified = 1 WHERE external_user = ? AND banned_at = ''`,
			rolesJSON, externalUser)
		if err != nil {
			return nil, err
		}
	}
	rows, err := s.db.Query(`SELECT id FROM members WHERE external_user = ? AND banned_at = ''`, externalUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// RevokeMember bans a member by member ID or external_user, invalidates unused invites for that
// external_user, and returns all newly revoked member IDs.
func (s *Store) RevokeMember(idOrExternal string) ([]string, error) {
	idOrExternal = strings.TrimSpace(idOrExternal)
	if idOrExternal == "" {
		return nil, errors.New("member id required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id, external_user FROM members WHERE (id = ? OR external_user = ?) AND banned_at = ''`, idOrExternal, idOrExternal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	extUsers := map[string]struct{}{idOrExternal: {}}
	for rows.Next() {
		var id, extUser string
		if err := rows.Scan(&id, &extUser); err != nil {
			return nil, err
		}
		ids = append(ids, id)
		if extUser != "" {
			extUsers[extUser] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	if len(ids) > 0 {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := tx.Exec(`UPDATE members SET banned_at = ? WHERE (id = ? OR external_user = ?) AND banned_at = ''`, now, idOrExternal, idOrExternal); err != nil {
			return nil, err
		}
	}
	for extUser := range extUsers {
		if _, err := tx.Exec(`DELETE FROM invites WHERE external_user = ?`, extUser); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// IsMemberBanned reports whether memberID is banned or does not exist.
func (s *Store) IsMemberBanned(memberID string) (bool, error) {
	var bannedAt string
	err := s.db.QueryRow(`SELECT banned_at FROM members WHERE id = ?`, memberID).Scan(&bannedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return bannedAt != "", nil
}

func (s *Store) ListMembers() ([]proto.Member, error) {
	rows, err := s.db.Query(`SELECT id, pub_key, display_name, role, external_user, roles_json, verified FROM members WHERE banned_at = '' ORDER BY display_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []proto.Member
	for rows.Next() {
		var m proto.Member
		var rolesJSON string
		var verified int
		if err := rows.Scan(&m.ID, &m.PubKey, &m.DisplayName, &m.Role, &m.ExternalUser, &rolesJSON, &verified); err != nil {
			return nil, err
		}
		m.Roles = unmarshalStringSlice(rolesJSON)
		m.Verified = verified != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) memberRoles(memberID string) (string, []string, error) {
	var role, rolesJSON string
	err := s.db.QueryRow(`SELECT role, roles_json FROM members WHERE id = ? AND banned_at = ''`, memberID).Scan(&role, &rolesJSON)
	if err != nil {
		return "", nil, err
	}
	return role, unmarshalStringSlice(rolesJSON), nil
}

func canAccessRoleScope(roleScope, memberRole string, memberRoles []string) bool {
	if roleScope == "" {
		return true
	}
	if memberRole == "admin" {
		return true
	}
	return slices.Contains(memberRoles, strings.ToLower(roleScope))
}

func (s *Store) ListChannelsFor(memberID string) ([]proto.Channel, error) {
	byMember, err := s.ListChannelsForMembers([]string{memberID})
	if err != nil {
		return nil, err
	}
	return byMember[memberID], nil
}

// ListChannelsForMembers computes channel lists for multiple members using a bounded number of queries.
func (s *Store) ListChannelsForMembers(memberIDs []string) (map[string][]proto.Channel, error) {
	out := make(map[string][]proto.Channel, len(memberIDs))
	if len(memberIDs) == 0 {
		return out, nil
	}
	seen := make(map[string]struct{}, len(memberIDs))
	uniq := make([]string, 0, len(memberIDs))
	for _, id := range memberIDs {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		uniq = append(uniq, id)
	}

	members, err := s.ListMembers()
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(members))
	memberByID := make(map[string]proto.Member, len(members))
	for _, m := range members {
		names[m.ID] = m.DisplayName
		memberByID[m.ID] = m
	}

	type rawChannel struct {
		id, kind, name, dmPair, roleScope string
	}
	chRows, err := s.db.Query(`SELECT id, kind, name, dm_pair, role_scope FROM channels ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	defer chRows.Close()
	var allChannels []rawChannel
	for chRows.Next() {
		var rc rawChannel
		if err := chRows.Scan(&rc.id, &rc.kind, &rc.name, &rc.dmPair, &rc.roleScope); err != nil {
			return nil, err
		}
		allChannels = append(allChannels, rc)
	}
	if err := chRows.Err(); err != nil {
		return nil, err
	}
	if err := chRows.Close(); err != nil {
		return nil, err
	}

	lastSeqs := make(map[string]int64, len(allChannels))
	// One look into the index for each channel, however many messages there are.
	seqRows, err := s.db.Query(`SELECT id, seq FROM (SELECT c.id, (SELECT MAX(m.seq) FROM messages m WHERE m.channel_id = c.id) AS seq FROM channels c) WHERE seq IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer seqRows.Close()
	for seqRows.Next() {
		var cid string
		var seq int64
		if err := seqRows.Scan(&cid, &seq); err != nil {
			return nil, err
		}
		lastSeqs[cid] = seq
	}
	if err := seqRows.Err(); err != nil {
		return nil, err
	}
	if err := seqRows.Close(); err != nil {
		return nil, err
	}

	reads := make(map[string]map[string]int64, len(uniq))
	const readChunk = 400
	for i := 0; i < len(uniq); i += readChunk {
		chunk := uniq[i:min(i+readChunk, len(uniq))]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for j, id := range chunk {
			args[j] = id
		}
		rRows, err := s.db.Query(`SELECT member_id, channel_id, last_read_seq FROM channel_reads WHERE member_id IN (`+placeholders+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rRows.Next() {
			var mid, cid string
			var lrs int64
			if err := rRows.Scan(&mid, &cid, &lrs); err != nil {
				_ = rRows.Close()
				return nil, err
			}
			if reads[mid] == nil {
				reads[mid] = make(map[string]int64)
			}
			reads[mid][cid] = lrs
		}
		if err := rRows.Err(); err != nil {
			_ = rRows.Close()
			return nil, err
		}
		if err := rRows.Close(); err != nil {
			return nil, err
		}
	}

	type unreadKey struct {
		memberID  string
		channelID string
	}
	type unreadQuery struct {
		memberID  string
		channelID string
		lastRead  int64
	}
	var unreadQueries []unreadQuery
	for _, mid := range uniq {
		m := memberByID[mid]
		mReads := reads[mid]
		var list []proto.Channel
		for _, rc := range allChannels {
			c := proto.Channel{
				ID:          rc.id,
				Kind:        rc.kind,
				Name:        rc.name,
				RoleScope:   rc.roleScope,
				LastSeq:     lastSeqs[rc.id],
				LastReadSeq: mReads[rc.id],
			}
			if c.Kind == "dm" {
				parts := strings.Split(rc.dmPair, ":")
				if len(parts) != 2 || (parts[0] != mid && parts[1] != mid) {
					continue
				}
				peerID := parts[0]
				if peerID == mid {
					peerID = parts[1]
				}
				c.PeerID = peerID
				c.PeerName = names[peerID]
				if c.PeerName == "" {
					c.PeerName = peerID
				}
				c.Name = c.PeerName
			} else if !canAccessRoleScope(c.RoleScope, m.Role, m.Roles) {
				continue
			}
			if c.LastSeq > c.LastReadSeq {
				unreadQueries = append(unreadQueries, unreadQuery{
					memberID:  mid,
					channelID: c.ID,
					lastRead:  c.LastReadSeq,
				})
			}
			list = append(list, c)
		}
		out[mid] = list
	}

	if len(unreadQueries) > 0 {
		counts := make(map[unreadKey]int, len(unreadQueries))
		const pairChunk = 200
		for i := 0; i < len(unreadQueries); i += pairChunk {
			chunk := unreadQueries[i:min(i+pairChunk, len(unreadQueries))]
			var b strings.Builder
			args := make([]any, 0, len(chunk)*3)
			b.WriteString(`WITH unread_q(member_id, channel_id, last_read) AS (VALUES `)
			for j, q := range chunk {
				if j > 0 {
					b.WriteByte(',')
				}
				b.WriteString(`(?,?,?)`)
				args = append(args, q.memberID, q.channelID, q.lastRead)
			}
			b.WriteString(`) SELECT u.member_id, u.channel_id, COUNT(m.seq) FROM unread_q u `)
			b.WriteString(`LEFT JOIN messages m ON m.channel_id = u.channel_id AND m.seq > u.last_read AND m.sender_id != u.member_id `)
			b.WriteString(`GROUP BY u.member_id, u.channel_id`)
			uRows, err := s.db.Query(b.String(), args...)
			if err != nil {
				return nil, err
			}
			for uRows.Next() {
				var mid, cid string
				var cnt int
				if err := uRows.Scan(&mid, &cid, &cnt); err != nil {
					_ = uRows.Close()
					return nil, err
				}
				counts[unreadKey{memberID: mid, channelID: cid}] = cnt
			}
			if err := uRows.Err(); err != nil {
				_ = uRows.Close()
				return nil, err
			}
			if err := uRows.Close(); err != nil {
				return nil, err
			}
		}
		for _, mid := range uniq {
			list := out[mid]
			for i := range list {
				if list[i].LastSeq > list[i].LastReadSeq {
					list[i].UnreadCount = counts[unreadKey{memberID: mid, channelID: list[i].ID}]
				}
			}
		}
	}

	return out, nil
}

func channelSlug(name string) string {
	raw := strings.ToLower(strings.TrimSpace(name))
	raw = strings.TrimPrefix(raw, "#")
	slug := strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			return c
		}
		if c == ' ' {
			return '-'
		}
		return -1
	}, raw)
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	return strings.Trim(slug, "-_")
}

func (s *Store) CreateChannel(name string) (proto.Channel, error) {
	return s.CreateScopedChannel(name, "")
}

func (s *Store) CreateScopedChannel(name, roleScope string) (proto.Channel, error) {
	slug := channelSlug(name)
	if slug == "" || len(slug) > 48 {
		return proto.Channel{}, errors.New("channel name must be 1-48 letters, numbers, dashes, or underscores")
	}
	roleScope = strings.ToLower(strings.TrimSpace(roleScope))
	id := slug
	_, err := s.db.Exec(`INSERT INTO channels(id, kind, name, role_scope, created_at) VALUES(?, 'channel', ?, ?, ?)`,
		id, slug, roleScope, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return proto.Channel{}, fmt.Errorf("channel #%s already exists", slug)
		}
		return proto.Channel{}, fmt.Errorf("create channel %q: %w", slug, err)
	}
	return proto.Channel{ID: id, Kind: "channel", Name: slug, RoleScope: roleScope}, nil
}

// ErrDuplicateChannel is returned when renaming a channel to a name already used by another group channel.
var ErrDuplicateChannel = errors.New("a channel with that name already exists")

// ErrBadAttachment wraps attachment validation failures returned by AppendMessageWithAttachments.
var ErrBadAttachment = errors.New("bad attachment")

// RenameChannel updates a non-DM channel's display name while keeping its ID stable.
func (s *Store) RenameChannel(channelID, newName string) (proto.Channel, error) {
	slug := channelSlug(newName)
	if slug == "" || len(slug) > 48 {
		return proto.Channel{}, errors.New("channel name must be 1-48 letters, numbers, dashes, or underscores")
	}
	var ch proto.Channel
	err := s.db.QueryRow(`SELECT id, kind, name, role_scope FROM channels WHERE id = ?`, channelID).
		Scan(&ch.ID, &ch.Kind, &ch.Name, &ch.RoleScope)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return proto.Channel{}, errors.New("channel not found")
		}
		return proto.Channel{}, err
	}
	if ch.Kind != "channel" {
		return proto.Channel{}, errors.New("only group channels can be renamed")
	}
	var dup int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM channels WHERE kind = 'channel' AND id != ? AND LOWER(name) = LOWER(?)`,
		channelID, slug,
	).Scan(&dup); err != nil {
		return proto.Channel{}, err
	}
	if dup > 0 {
		return proto.Channel{}, ErrDuplicateChannel
	}
	if _, err := s.db.Exec(`UPDATE channels SET name = ? WHERE id = ?`, slug, channelID); err != nil {
		return proto.Channel{}, fmt.Errorf("rename channel %q: %w", channelID, err)
	}
	ch.Name = slug
	return ch, nil
}

// DeleteChannel deletes a non-DM channel (except #general). Messages, read markers, and attachments are removed.
func (s *Store) DeleteChannel(channelID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var kind string
	err = tx.QueryRow(`SELECT kind FROM channels WHERE id = ?`, channelID).Scan(&kind)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("channel not found")
		}
		return err
	}
	if kind != "channel" {
		return errors.New("only group channels can be deleted")
	}
	if channelID == "general" {
		return errors.New("cannot delete #general")
	}
	rows, err := tx.Query(`SELECT id FROM attachments WHERE channel_id = ?`, channelID)
	if err != nil {
		return err
	}
	var attIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		attIDs = append(attIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	if _, err := tx.Exec(`DELETE FROM attachments WHERE channel_id = ?`, channelID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM channels WHERE id = ?`, channelID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, id := range attIDs {
		if id != "" && !strings.ContainsAny(id, "/\\.") {
			_ = os.Remove(filepath.Join(s.dataDir, "blobs", id))
		}
	}
	return nil
}

// SyncRoleChannels idempotently ensures a role-scoped channel exists for each role name.
func (s *Store) SyncRoleChannels(roles []string) ([]proto.Channel, error) {
	created, _, err := s.syncRoleChannels(roles)
	return created, err
}

func (s *Store) syncRoleChannels(roles []string) (created, rescoped []proto.Channel, err error) {
	for _, r := range normalizeRoles(roles) {
		slug := channelSlug(r)
		if slug == "" || slug == "general" || len(slug) > 48 {
			continue
		}
		var exists int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM channels WHERE id = ?`, slug).Scan(&exists); err != nil {
			return created, rescoped, err
		}
		if exists > 0 {
			var kind, prevScope string
			if err := s.db.QueryRow(`SELECT kind, role_scope FROM channels WHERE id = ?`, slug).Scan(&kind, &prevScope); err != nil {
				return created, rescoped, err
			}
			if kind == "channel" && prevScope != r {
				if _, err := s.db.Exec(`UPDATE channels SET role_scope = ? WHERE id = ? AND kind = 'channel'`, r, slug); err != nil {
					return created, rescoped, err
				}
				var ch proto.Channel
				if err := s.db.QueryRow(`SELECT id, kind, name, role_scope FROM channels WHERE id = ?`, slug).Scan(&ch.ID, &ch.Kind, &ch.Name, &ch.RoleScope); err != nil {
					return created, rescoped, err
				}
				rescoped = append(rescoped, ch)
			}
			continue
		}
		ch, err := s.CreateScopedChannel(slug, r)
		if err == nil {
			created = append(created, ch)
		}
	}
	return created, rescoped, nil
}

func (s *Store) OpenDM(memberA, memberB string) (proto.Channel, bool, error) {
	if memberA == memberB {
		return proto.Channel{}, false, errors.New("cannot open DM with yourself")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return proto.Channel{}, false, err
	}
	defer tx.Rollback()

	var peerName string
	if err := tx.QueryRow(`SELECT display_name FROM members WHERE id = ? AND banned_at = ''`, memberB).Scan(&peerName); err != nil {
		return proto.Channel{}, false, errors.New("peer not found")
	}
	pair := []string{memberA, memberB}
	sort.Strings(pair)
	dmPair := pair[0] + ":" + pair[1]

	newID := "dm_" + randomToken(9)
	res, err := tx.Exec(`INSERT OR IGNORE INTO channels(id, kind, name, dm_pair, created_at) VALUES(?, 'dm', ?, ?, ?)`,
		newID, dmPair, dmPair, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return proto.Channel{}, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return proto.Channel{}, false, err
	}
	created := affected > 0
	id := newID
	if !created {
		if err := tx.QueryRow(`SELECT id FROM channels WHERE dm_pair = ?`, dmPair).Scan(&id); err != nil {
			return proto.Channel{}, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return proto.Channel{}, false, err
	}
	return proto.Channel{ID: id, Kind: "dm", Name: peerName, PeerID: memberB, PeerName: peerName}, created, nil
}

// CanAccessChannel checks whether memberID can read/post in channelID.
// Returns (allowed, dmPair, roleScope, error).
func (s *Store) CanAccessChannel(channelID, memberID string) (bool, string, string, error) {
	mRole, mRoles, err := s.memberRoles(memberID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, "", "", nil
		}
		return false, "", "", err
	}
	var kind, dmPair, roleScope string
	err = s.db.QueryRow(`SELECT kind, dm_pair, role_scope FROM channels WHERE id = ?`, channelID).Scan(&kind, &dmPair, &roleScope)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", "", nil
	}
	if err != nil {
		return false, "", "", err
	}
	if kind == "channel" {
		if roleScope == "" {
			return true, "", "", nil
		}
		return canAccessRoleScope(roleScope, mRole, mRoles), "", roleScope, nil
	}
	parts := strings.Split(dmPair, ":")
	if len(parts) == 2 && (parts[0] == memberID || parts[1] == memberID) {
		return true, dmPair, "", nil
	}
	return false, "", "", nil
}

func (s *Store) MarkRead(memberID, channelID string, seq int64) error {
	if seq <= 0 {
		return nil
	}
	_, err := s.db.Exec(`
		INSERT INTO channel_reads(member_id, channel_id, last_read_seq) SELECT ?, ?, ? WHERE ? <= (SELECT MAX(seq) FROM messages WHERE channel_id = ?)
		ON CONFLICT(member_id, channel_id) DO UPDATE SET last_read_seq = MAX(last_read_seq, excluded.last_read_seq)`,
		memberID, channelID, seq, seq, channelID)
	return err
}

func (s *Store) SaveAttachment(uploaderID, name, contentType string, data []byte) (proto.Attachment, error) {
	if len(data) == 0 || len(data) > proto.MaxAttachmentBytes {
		return proto.Attachment{}, fmt.Errorf("attachment must be 1..%d bytes", proto.MaxAttachmentBytes)
	}
	name = cleanAttachmentName(name)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	id := randomToken(16)
	if err := os.WriteFile(filepath.Join(s.dataDir, "blobs", id), data, 0o600); err != nil {
		return proto.Attachment{}, err
	}
	att := proto.Attachment{ID: id, Name: name, ContentType: contentType, Size: int64(len(data))}
	_, err := s.db.Exec(`INSERT INTO attachments(id, uploader_id, name, content_type, size, created_at) VALUES(?, ?, ?, ?, ?, ?)`,
		att.ID, uploaderID, att.Name, att.ContentType, att.Size, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		_ = os.Remove(filepath.Join(s.dataDir, "blobs", id))
		return proto.Attachment{}, err
	}
	return att, nil
}

// cleanAttachmentName keeps a name from becoming a path or a response header. The name is shown and sent back in
// Content-Disposition, so control characters, path separators, and leading dots are removed.
func cleanAttachmentName(raw string) string {
	name := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	name = strings.TrimLeft(name, ".")
	if name == "" {
		return "file"
	}
	return name
}

func (s *Store) GetAttachmentMeta(id string) (proto.Attachment, string, string, error) {
	if id == "" || strings.ContainsAny(id, "/\\.") {
		return proto.Attachment{}, "", "", sql.ErrNoRows
	}
	var att proto.Attachment
	var uploaderID, channelID string
	err := s.db.QueryRow(`SELECT id, uploader_id, channel_id, name, content_type, size FROM attachments WHERE id = ?`, id).
		Scan(&att.ID, &uploaderID, &channelID, &att.Name, &att.ContentType, &att.Size)
	if err != nil {
		return proto.Attachment{}, "", "", err
	}
	return att, uploaderID, channelID, nil
}

func (s *Store) OpenAttachmentBlob(id string) (*os.File, error) {
	if id == "" || strings.ContainsAny(id, "/\\.") {
		return nil, sql.ErrNoRows
	}
	return os.Open(filepath.Join(s.dataDir, "blobs", id))
}

func (s *Store) GetAttachmentWithAccess(id string) (proto.Attachment, string, string, []byte, error) {
	att, uploaderID, channelID, err := s.GetAttachmentMeta(id)
	if err != nil {
		return proto.Attachment{}, "", "", nil, err
	}
	data, err := os.ReadFile(filepath.Join(s.dataDir, "blobs", id))
	return att, uploaderID, channelID, data, err
}

// PurgeUnlinkedAttachments removes unlinked attachment rows (channel_id = ”) older than olderThan
// and deletes their corresponding blob files.
func (s *Store) PurgeUnlinkedAttachments(olderThan time.Duration) (int, error) {
	cutoff := time.Now().UTC().Add(-olderThan).Format(time.RFC3339Nano)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id FROM attachments WHERE channel_id = '' AND created_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var candidates []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		candidates = append(candidates, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}

	var deleted []string
	for _, id := range candidates {
		res, err := tx.Exec(`DELETE FROM attachments WHERE id = ? AND channel_id = ''`, id)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			deleted = append(deleted, id)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	for _, id := range deleted {
		if id != "" && !strings.ContainsAny(id, "/\\.") {
			_ = os.Remove(filepath.Join(s.dataDir, "blobs", id))
		}
	}
	return len(deleted), nil
}

// ValidateAndLinkAttachments verifies that every referenced attachment exists, belongs to senderID (or is already
// attached to channelID), and binds unlinked attachments to channelID so downloads follow channel access control.
func (s *Store) ValidateAndLinkAttachments(channelID, senderID string, atts []proto.Attachment) ([]proto.Attachment, error) {
	if len(atts) == 0 {
		return nil, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	out, err := validateAndLinkAttachmentsTx(tx, channelID, senderID, atts)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func validateAndLinkAttachmentsTx(tx *sql.Tx, channelID, senderID string, atts []proto.Attachment) ([]proto.Attachment, error) {
	if len(atts) == 0 {
		return nil, nil
	}
	if len(atts) > proto.MaxAttachmentsMsg {
		atts = atts[:proto.MaxAttachmentsMsg]
	}
	out := make([]proto.Attachment, 0, len(atts))
	for _, ref := range atts {
		if ref.ID == "" || strings.ContainsAny(ref.ID, "/\\.") {
			return nil, errors.New("invalid attachment id")
		}
		var att proto.Attachment
		var uploaderID, linkedCh string
		err := tx.QueryRow(`SELECT id, uploader_id, channel_id, name, content_type, size FROM attachments WHERE id = ?`, ref.ID).
			Scan(&att.ID, &uploaderID, &linkedCh, &att.Name, &att.ContentType, &att.Size)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("attachment not found")
		}
		if err != nil {
			return nil, err
		}
		if linkedCh == "" {
			if uploaderID != senderID {
				return nil, errors.New("attachment does not belong to sender")
			}
			if _, err := tx.Exec(`UPDATE attachments SET channel_id = ? WHERE id = ?`, channelID, att.ID); err != nil {
				return nil, err
			}
		} else if linkedCh != channelID {
			return nil, errors.New("attachment belongs to another channel")
		}
		out = append(out, att)
	}
	return out, nil
}

// AppendMessageWithAttachments validates/links any attachments and inserts the message in a single DB transaction
// so a failed message insert cannot leave orphaned linked attachments.
func (s *Store) AppendMessageWithAttachments(m proto.Message) (proto.Message, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return proto.Message{}, err
	}
	defer tx.Rollback()
	if len(m.Attachments) > 0 {
		linked, err := validateAndLinkAttachmentsTx(tx, m.ChannelID, m.SenderID, m.Attachments)
		if err != nil {
			return proto.Message{}, fmt.Errorf("%w: %w", ErrBadAttachment, err)
		}
		m.Attachments = linked
	}
	msg, err := appendMessageTx(tx, m)
	if err != nil {
		return proto.Message{}, err
	}
	if err := tx.Commit(); err != nil {
		return proto.Message{}, err
	}
	_ = s.MarkRead(msg.SenderID, msg.ChannelID, msg.Seq)
	return msg, nil
}

func appendMessageTx(tx *sql.Tx, m proto.Message) (proto.Message, error) {
	now := time.Now().UTC()
	attJSON := "[]"
	if len(m.Attachments) > 0 {
		if len(m.Attachments) > proto.MaxAttachmentsMsg {
			m.Attachments = m.Attachments[:proto.MaxAttachmentsMsg]
		}
		b, _ := json.Marshal(m.Attachments)
		attJSON = string(b)
	}
	res, err := tx.Exec(
		`INSERT INTO messages(channel_id, sender_id, sender_name, sender_type, body, attachments_json, reply_to, hop_count, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ChannelID, m.SenderID, m.SenderName, m.SenderType, m.Body, attJSON, m.ReplyTo, m.HopCount, now.Format(time.RFC3339Nano),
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

func (s *Store) AppendMessage(m proto.Message) (proto.Message, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return proto.Message{}, err
	}
	defer tx.Rollback()
	msg, err := appendMessageTx(tx, m)
	if err != nil {
		return proto.Message{}, err
	}
	if err := tx.Commit(); err != nil {
		return proto.Message{}, err
	}
	_ = s.MarkRead(msg.SenderID, msg.ChannelID, msg.Seq)
	return msg, nil
}

func (s *Store) ListMessages(channelID string, afterSeq int64, limit int) ([]proto.Message, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.db.Query(
		`SELECT seq, channel_id, sender_id, sender_name, sender_type, body, attachments_json, reply_to, hop_count, created_at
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
		var attJSON, ts string
		if err := rows.Scan(&m.Seq, &m.ChannelID, &m.SenderID, &m.SenderName, &m.SenderType, &m.Body, &attJSON, &m.ReplyTo, &m.HopCount, &ts); err != nil {
			return nil, err
		}
		if attJSON != "" && attJSON != "[]" {
			_ = json.Unmarshal([]byte(attJSON), &m.Attachments)
		}
		m.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, m)
	}
	return out, rows.Err()
}

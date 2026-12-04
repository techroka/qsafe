// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Techroka Authors

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"qsafe/job"
)

var (
	ErrAgentRevoked   = errors.New("agent is revoked")
	ErrAgentHasJobs   = errors.New("agent has submitted jobs; revoke it instead")
	ErrAmbiguousAgent = errors.New("more than one agent has that name; use the agent id")
)

// AgentView is one row of GET /v1/agents and 'qsafe ingest list-agents'.
type AgentView struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	PublicKey   string     `json:"publicKey"`
	EnrolledVia string     `json:"enrolledVia"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastSeenAt  *time.Time `json:"lastSeenAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	Jobs        int        `json:"jobs"`
}

const agentViewSQL = `SELECT a.id, a.name, a.public_key, a.enrolled_via, a.created_at, a.last_seen_at, a.revoked_at,
	(SELECT count(*) FROM scan_jobs j WHERE j.agent_id = a.id) FROM agents a`

func scanAgentView(row pgx.Row) (AgentView, error) {
	var v AgentView
	var pub []byte
	err := row.Scan(&v.ID, &v.Name, &pub, &v.EnrolledVia, &v.CreatedAt, &v.LastSeenAt, &v.RevokedAt, &v.Jobs)
	v.PublicKey = job.EncodePublicKey(pub)
	return v, err
}

// ListAgents returns every agent, newest first.
func (s *Store) ListAgents(ctx context.Context) ([]AgentView, error) {
	rows, err := s.Pool.Query(ctx, agentViewSQL+` ORDER BY a.created_at DESC, a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentView{}
	for rows.Next() {
		v, err := scanAgentView(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetAgentView returns ErrNotFound for unknown agents.
func (s *Store) GetAgentView(ctx context.Context, id string) (AgentView, error) {
	v, err := scanAgentView(s.Pool.QueryRow(ctx, agentViewSQL+` WHERE a.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentView{}, ErrNotFound
	}
	return v, err
}

// ResolveAgent maps an agent id or an exact agent name to its id.
func (s *Store) ResolveAgent(ctx context.Context, ref string) (string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id FROM agents WHERE id = $1 OR name = $1 ORDER BY (id = $1) DESC LIMIT 2`, ref)
	if err != nil {
		return "", err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", err
	}
	switch {
	case len(ids) == 0:
		return "", ErrNotFound
	case ids[0] == ref || len(ids) == 1:
		return ids[0], nil
	}
	return "", ErrAmbiguousAgent
}

// SetAgentRevoked revokes an agent (ingest then rejects its jobs) or restores
// it. Revoking an already revoked agent keeps the original revocation time.
func (s *Store) SetAgentRevoked(ctx context.Context, id string, revoked bool) (AgentView, error) {
	q := `UPDATE agents SET revoked_at = NULL WHERE id = $1`
	if revoked {
		q = `UPDATE agents SET revoked_at = coalesce(revoked_at, now()) WHERE id = $1`
	}
	tag, err := s.Pool.Exec(ctx, q, id)
	if err != nil {
		return AgentView{}, err
	}
	if tag.RowsAffected() == 0 {
		return AgentView{}, ErrNotFound
	}
	return s.GetAgentView(ctx, id)
}

// DeleteAgent removes an agent that never submitted a job. Agents with jobs
// return ErrAgentHasJobs: their history references them, so revoke instead.
func (s *Store) DeleteAgent(ctx context.Context, id string) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM agents a WHERE a.id = $1
		AND NOT EXISTS (SELECT 1 FROM scan_jobs j WHERE j.agent_id = a.id)`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	if _, err := s.GetAgent(ctx, id); err != nil {
		return err
	}
	return ErrAgentHasJobs
}

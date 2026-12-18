package meta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGDocs is the Postgres DocStore.
//
// Tenant isolation is enforced twice: every query carries an explicit
// tenant_id predicate, and — for tenant-scoped transactions — the session
// switches to the NOLOGIN role `logged_tenant`, which is subject to a
// FORCE'd Row-Level Security policy:
//
//	tenant_id = ANY (string_to_array(current_setting('logged.tenants', true), ','))
//
// The policy has no OR arm, so Postgres can still use tenant_id indexes.
// Provider-wide (All) transactions stay on the owner role, which is exempt
// because the policy is scoped TO logged_tenant only.
type PGDocs struct {
	pool *pgxpool.Pool
	rls  bool
}

// NewPGDocs connects and migrates.
func NewPGDocs(ctx context.Context, dsn string) (*PGDocs, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if cfg.MaxConns < 10 {
		cfg.MaxConns = 20
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("postgres: %w", err)
	}
	p := &PGDocs{pool: pool}
	if err := p.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return p, nil
}

// RLSEnabled reports whether the tenant role + policies are active.
func (p *PGDocs) RLSEnabled() bool { return p.rls }

func (p *PGDocs) migrate(ctx context.Context) error {
	for _, k := range AllKinds {
		var cols []string
		for _, c := range k.Cols {
			cols = append(cols, fmt.Sprintf("%s %s", c.Name, c.Type))
		}
		extra := ""
		if len(cols) > 0 {
			extra = ", " + strings.Join(cols, ", ")
		}
		stmts := []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id text PRIMARY KEY, tenant_id text NOT NULL DEFAULT ''%s, data jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`, k.Name, extra),
			fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s_tenant_idx ON %s (tenant_id, updated_at DESC)`, k.Name, k.Name),
		}
		for _, c := range k.Cols {
			stmts = append(stmts, fmt.Sprintf(`ALTER TABLE %s ADD COLUMN IF NOT EXISTS %s %s`, k.Name, c.Name, c.Type))
			stmts = append(stmts, fmt.Sprintf(`CREATE INDEX IF NOT EXISTS %s_%s_idx ON %s (tenant_id, %s)`, k.Name, c.Name, k.Name, c.Name))
		}
		for _, s := range stmts {
			if _, err := p.pool.Exec(ctx, s); err != nil {
				return fmt.Errorf("postgres migrate %s: %w", k.Name, err)
			}
		}
	}
	// Row-Level Security via a tenant role. Requires CREATEROLE (or a pre-created role).
	if err := p.setupRLS(ctx); err != nil {
		slog.Warn("postgres: row-level security not enabled; isolation is application-enforced only", "err", err)
		p.rls = false
	} else {
		p.rls = true
	}
	return nil
}

func (p *PGDocs) setupRLS(ctx context.Context) error {
	if _, err := p.pool.Exec(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'logged_tenant') THEN
			CREATE ROLE logged_tenant NOLOGIN NOBYPASSRLS;
		END IF;
	END $$`); err != nil {
		return err
	}
	var me string
	if err := p.pool.QueryRow(ctx, `SELECT current_user`).Scan(&me); err != nil {
		return err
	}
	// The app role must be able to SET ROLE logged_tenant.
	if _, err := p.pool.Exec(ctx, fmt.Sprintf(`GRANT logged_tenant TO %s`, pgx.Identifier{me}.Sanitize())); err != nil {
		return err
	}
	for _, k := range AllKinds {
		stmts := []string{
			fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON %s TO logged_tenant`, k.Name),
			fmt.Sprintf(`ALTER TABLE %s ENABLE ROW LEVEL SECURITY`, k.Name),
			fmt.Sprintf(`ALTER TABLE %s FORCE ROW LEVEL SECURITY`, k.Name),
			fmt.Sprintf(`DROP POLICY IF EXISTS tenant_isolation ON %s`, k.Name),
			fmt.Sprintf(`CREATE POLICY tenant_isolation ON %s FOR ALL TO logged_tenant USING (tenant_id = ANY (string_to_array(current_setting('logged.tenants', true), ','))) WITH CHECK (tenant_id = ANY (string_to_array(current_setting('logged.tenants', true), ',')))`, k.Name),
			// The owner/app role keeps provider-wide access (policy below); FORCE makes it explicit.
			fmt.Sprintf(`DROP POLICY IF EXISTS provider_access ON %s`, k.Name),
			fmt.Sprintf(`CREATE POLICY provider_access ON %s FOR ALL TO %s USING (true) WITH CHECK (true)`, k.Name, pgx.Identifier{me}.Sanitize()),
		}
		for _, s := range stmts {
			if _, err := p.pool.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", k.Name, err)
			}
		}
	}
	return nil
}

// tx runs fn in a transaction bound to the scope.
func (p *PGDocs) tx(ctx context.Context, sc Scope, fn func(pgx.Tx) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout = '30s'`); err != nil {
		return err
	}
	if !sc.All && p.rls {
		if _, err := tx.Exec(ctx, `SELECT set_config('logged.tenants', $1, true)`, sc.rlsTenants()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE logged_tenant`); err != nil {
			return err
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// scopeSQL is the explicit (application-level) tenant predicate.
func scopeSQL(sc Scope, args *[]any) string {
	if sc.All {
		return "TRUE"
	}
	ts := append([]string(nil), sc.Tenants...)
	if sc.IncludeGlobal {
		ts = append(ts, "")
	}
	*args = append(*args, ts)
	return "tenant_id = ANY($" + strconv.Itoa(len(*args)) + ")"
}

func (p *PGDocs) Put(ctx context.Context, sc Scope, k *Kind, id, tenant string, doc any) error {
	if !sc.Allows(tenant) {
		return fmt.Errorf("meta: tenant %q not in scope", tenant)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	ix := k.index(doc)
	cols := []string{"id", "tenant_id", "data", "updated_at"}
	args := []any{id, tenant, b, time.Now().UTC()}
	sets := []string{"tenant_id = EXCLUDED.tenant_id", "data = EXCLUDED.data", "updated_at = EXCLUDED.updated_at"}
	for _, c := range k.Cols {
		cols = append(cols, c.Name)
		v := ix[c.Name]
		if t, ok := v.(time.Time); ok && t.IsZero() {
			v = nil
		}
		args = append(args, v)
		sets = append(sets, c.Name+" = EXCLUDED."+c.Name)
	}
	ph := make([]string, len(args))
	for i := range ph {
		ph[i] = "$" + strconv.Itoa(i+1)
	}
	// The conflict update only applies to rows already visible in scope.
	where := ""
	if !sc.All {
		var a2 []any
		_ = scopeSQL(sc, &a2)
		args = append(args, a2[0])
		where = " WHERE " + k.Name + ".tenant_id = ANY($" + strconv.Itoa(len(args)) + ")"
	}
	sql := fmt.Sprintf(`INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (id) DO UPDATE SET %s%s`,
		k.Name, strings.Join(cols, ", "), strings.Join(ph, ", "), strings.Join(sets, ", "), where)
	return p.tx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("meta: row %q not in scope", id)
		}
		return nil
	})
}

func (p *PGDocs) Get(ctx context.Context, sc Scope, k *Kind, id string, out any) error {
	args := []any{id}
	sql := fmt.Sprintf(`SELECT data FROM %s WHERE id = $1 AND %s`, k.Name, scopeSQL(sc, &args))
	return p.tx(ctx, sc, func(tx pgx.Tx) error {
		var b []byte
		if err := tx.QueryRow(ctx, sql, args...).Scan(&b); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return json.Unmarshal(b, out)
	})
}

func (p *PGDocs) where(sc Scope, k *Kind, q ListQuery, args *[]any) (string, error) {
	if err := k.validate(q); err != nil {
		return "", err
	}
	parts := []string{scopeSQL(sc, args)}
	for c, v := range q.Eq {
		*args = append(*args, v)
		parts = append(parts, c+" = $"+strconv.Itoa(len(*args)))
	}
	for c, vs := range q.In {
		*args = append(*args, vs)
		parts = append(parts, c+" = ANY($"+strconv.Itoa(len(*args))+")")
	}
	if q.TimeCol != "" {
		if !q.From.IsZero() {
			*args = append(*args, q.From)
			parts = append(parts, q.TimeCol+" >= $"+strconv.Itoa(len(*args)))
		}
		if !q.To.IsZero() {
			*args = append(*args, q.To)
			parts = append(parts, q.TimeCol+" < $"+strconv.Itoa(len(*args)))
		}
	}
	return strings.Join(parts, " AND "), nil
}

func (p *PGDocs) List(ctx context.Context, sc Scope, k *Kind, q ListQuery, out any) error {
	var args []any
	w, err := p.where(sc, k, q, &args)
	if err != nil {
		return err
	}
	ob := q.OrderBy
	if ob == "" {
		ob = "updated_at"
	}
	dir := " ASC"
	if q.Desc {
		dir = " DESC"
	}
	sql := fmt.Sprintf(`SELECT data FROM %s WHERE %s ORDER BY %s%s NULLS LAST, id`, k.Name, w, ob, dir)
	if q.Limit > 0 {
		sql += " LIMIT " + strconv.Itoa(q.Limit)
	}
	if q.Offset > 0 {
		sql += " OFFSET " + strconv.Itoa(q.Offset)
	}
	var docs [][]byte
	err = p.tx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			docs = append(docs, b)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	return decodeInto(out, len(docs), func(i int) []byte { return docs[i] })
}

func (p *PGDocs) Count(ctx context.Context, sc Scope, k *Kind, q ListQuery) (int, error) {
	var args []any
	w, err := p.where(sc, k, q, &args)
	if err != nil {
		return 0, err
	}
	var n int
	err = p.tx(ctx, sc, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s`, k.Name, w), args...).Scan(&n)
	})
	return n, err
}

func (p *PGDocs) Delete(ctx context.Context, sc Scope, k *Kind, id string) error {
	args := []any{id}
	sql := fmt.Sprintf(`DELETE FROM %s WHERE id = $1 AND %s`, k.Name, scopeSQL(sc, &args))
	return p.tx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (p *PGDocs) Close() { p.pool.Close() }

// Ping checks connectivity.
func (p *PGDocs) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

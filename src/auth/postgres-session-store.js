/**
 * PostgreSQL adapter for createSessionManager().
 *
 * Pass an already-configured pg Pool. This module does not create connections,
 * read environment variables, or manage database credentials.
 */
function mapSession(row) {
  if (!row) return null;
  return {
    tokenHash: row.token_hash,
    principalId: row.principal_id,
    metadata: row.metadata ?? {},
    issuedAt: Number(row.issued_at),
    expiresAt: Number(row.expires_at),
    revokedAt: row.revoked_at === null ? null : Number(row.revoked_at)
  };
}

export function createPostgresSessionStore(pool) {
  if (!pool || typeof pool.query !== "function" || typeof pool.connect !== "function") {
    throw new TypeError("A configured PostgreSQL Pool is required");
  }

  return Object.freeze({
    async createSession(record) {
      await pool.query(
        `INSERT INTO kjos_sessions
          (token_hash, principal_id, metadata, issued_at, expires_at, revoked_at)
         VALUES ($1, $2, $3::jsonb, $4, $5, NULL)`,
        [record.tokenHash, record.principalId, JSON.stringify(record.metadata ?? {}), record.issuedAt, record.expiresAt]
      );
    },

    async findSessionByTokenHash(hash) {
      const result = await pool.query(
        `SELECT token_hash, principal_id, metadata, issued_at, expires_at, revoked_at
         FROM kjos_sessions WHERE token_hash = $1 LIMIT 1`,
        [hash]
      );
      return mapSession(result.rows[0]);
    },

    async revokeSessionByTokenHash(hash, at) {
      const result = await pool.query(
        `UPDATE kjos_sessions SET revoked_at = $2
         WHERE token_hash = $1 AND revoked_at IS NULL`,
        [hash, at]
      );
      return result.rowCount === 1;
    },

    async createRefreshToken(record) {
      await pool.query(
        `INSERT INTO kjos_refresh_tokens
          (token_hash, principal_id, family_id, issued_at, expires_at, consumed_at, revoked_at)
         VALUES ($1, $2, $3, $4, $5, NULL, NULL)`,
        [record.tokenHash, record.principalId, record.familyId, record.issuedAt, record.expiresAt]
      );
    },

    async rotateRefreshTokenAtomic({ oldTokenHash, replacement, now }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const selected = await client.query(
          `SELECT token_hash, principal_id, family_id, expires_at, consumed_at, revoked_at
           FROM kjos_refresh_tokens WHERE token_hash = $1 FOR UPDATE`,
          [oldTokenHash]
        );
        const current = selected.rows[0];
        if (!current) {
          await client.query("COMMIT");
          return { status: "invalid" };
        }

        if (current.consumed_at !== null || current.revoked_at !== null) {
          await client.query(
            `UPDATE kjos_refresh_tokens
             SET revoked_at = COALESCE(revoked_at, $2)
             WHERE family_id = $1`,
            [current.family_id, now]
          );
          await client.query("COMMIT");
          return { status: "replay" };
        }

        if (Number(current.expires_at) <= now) {
          await client.query("COMMIT");
          return { status: "invalid" };
        }

        const consumed = await client.query(
          `UPDATE kjos_refresh_tokens SET consumed_at = $2
           WHERE token_hash = $1 AND consumed_at IS NULL AND revoked_at IS NULL`,
          [oldTokenHash, now]
        );
        if (consumed.rowCount !== 1) {
          await client.query(
            `UPDATE kjos_refresh_tokens
             SET revoked_at = COALESCE(revoked_at, $2)
             WHERE family_id = $1`,
            [current.family_id, now]
          );
          await client.query("COMMIT");
          return { status: "replay" };
        }

        await client.query(
          `INSERT INTO kjos_refresh_tokens
            (token_hash, principal_id, family_id, issued_at, expires_at, consumed_at, revoked_at)
           VALUES ($1, $2, $3, $4, $5, NULL, NULL)`,
          [replacement.tokenHash, current.principal_id, current.family_id, replacement.issuedAt, replacement.expiresAt]
        );
        await client.query("COMMIT");
        return { status: "rotated" };
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    }
  });
}

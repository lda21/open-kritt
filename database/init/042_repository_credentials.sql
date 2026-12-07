-- 042_repository_credentials.sql
-- Stored credentials for remote repository sources (Azure DevOps Personal
-- Access Token), scoped by an explicit repository allowlist. The token is
-- encrypted at rest with AES-256-GCM: this table holds only the key id, the
-- per-value nonce, the ciphertext and the authentication tag. The key lives in
-- an owner-only key file outside the database, so a database dump alone does
-- not reveal the token. Additive + idempotent.

CREATE TABLE IF NOT EXISTS workflows.repository_credentials (
    provider    text PRIMARY KEY,
    algorithm   text NOT NULL DEFAULT 'aes-256-gcm',
    key_id      text NOT NULL,
    nonce       text NOT NULL,
    ciphertext  text NOT NULL,
    auth_tag    text NOT NULL,
    allowlist   jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at  timestamptz(6) NOT NULL DEFAULT now(),
    updated_at  timestamptz(6) NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'repository_credentials_provider_check'
          AND conrelid = 'workflows.repository_credentials'::regclass
    ) THEN
        ALTER TABLE workflows.repository_credentials
            ADD CONSTRAINT repository_credentials_provider_check CHECK (provider IN ('azure-devops'));
    END IF;
END $$;

-- webshell delivery secret (local custom): the per-shell key the exec endpoint
-- appends; not a credential (it only guards the shell URL), kept out of notes.
ALTER TABLE shells ADD COLUMN IF NOT EXISTS secret TEXT NOT NULL DEFAULT '';

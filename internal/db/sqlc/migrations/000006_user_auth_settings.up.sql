ALTER TABLE public."user"
    ADD COLUMN require_password BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN forwarding_password_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE public.ssh_key (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES public."user"(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT now(),
    UNIQUE(user_id, fingerprint)
);

CREATE INDEX ssh_key_user_id_idx ON public.ssh_key(user_id);

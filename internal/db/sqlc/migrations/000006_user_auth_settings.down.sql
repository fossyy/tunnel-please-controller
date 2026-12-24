DROP TABLE IF EXISTS public.ssh_key;

ALTER TABLE public."user"
    DROP COLUMN IF EXISTS forwarding_password_hash,
    DROP COLUMN IF EXISTS require_password;

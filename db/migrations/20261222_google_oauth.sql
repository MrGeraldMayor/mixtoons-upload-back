ALTER TABLE public.upload_user
  ADD COLUMN IF NOT EXISTS google_sub text,
  ADD COLUMN IF NOT EXISTS full_name text;

ALTER TABLE public.upload_user
  ALTER COLUMN password_hash DROP NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS upload_user_google_sub_key
  ON public.upload_user (google_sub)
  WHERE google_sub IS NOT NULL;

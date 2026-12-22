ALTER TABLE public.business_profiles
  ADD COLUMN IF NOT EXISTS work_email text,
  ADD COLUMN IF NOT EXISTS portfolio_link text;

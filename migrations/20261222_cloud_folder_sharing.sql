-- Ethan Cloud shared-folder foundation
-- Apply to staging first. Additive migration; does not alter existing files or ownership.
CREATE TABLE IF NOT EXISTS public.cloud_folder_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  folder_id uuid NOT NULL REFERENCES public.cloud_folders(id) ON DELETE CASCADE,
  owner_id uuid NOT NULL,
  member_id uuid NOT NULL REFERENCES neon_auth."user"(id) ON DELETE CASCADE,
  member_email text,
  role text NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer','editor')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (folder_id, member_id),
  CHECK (owner_id <> member_id)
);
ALTER TABLE public.cloud_folder_members ADD COLUMN IF NOT EXISTS member_email text;
CREATE INDEX IF NOT EXISTS cloud_folder_members_member_idx ON public.cloud_folder_members(member_id);
CREATE INDEX IF NOT EXISTS cloud_folder_members_folder_idx ON public.cloud_folder_members(folder_id);
ALTER TABLE public.cloud_folder_members ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cloud_folder_members_select_access ON public.cloud_folder_members;
CREATE POLICY cloud_folder_members_select_access ON public.cloud_folder_members FOR SELECT USING (member_id = auth.uid() OR owner_id = auth.uid());
DROP POLICY IF EXISTS cloud_folder_members_owner_insert ON public.cloud_folder_members;
CREATE POLICY cloud_folder_members_owner_insert ON public.cloud_folder_members FOR INSERT WITH CHECK (owner_id = auth.uid() AND EXISTS (SELECT 1 FROM public.cloud_folders f WHERE f.id = folder_id AND f.owner_id = auth.uid()));
DROP POLICY IF EXISTS cloud_folder_members_owner_update ON public.cloud_folder_members;
CREATE POLICY cloud_folder_members_owner_update ON public.cloud_folder_members FOR UPDATE USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());
DROP POLICY IF EXISTS cloud_folder_members_owner_delete ON public.cloud_folder_members;
CREATE POLICY cloud_folder_members_owner_delete ON public.cloud_folder_members FOR DELETE USING (owner_id = auth.uid());
GRANT SELECT, INSERT, UPDATE, DELETE ON public.cloud_folder_members TO authenticated;

CREATE OR REPLACE FUNCTION public.share_cloud_folder(p_folder_id uuid, p_email text, p_role text DEFAULT 'viewer')
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_owner uuid; v_member uuid; v_id uuid;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sign in is required'; END IF;
  IF lower(coalesce(p_role,'')) NOT IN ('viewer','editor') THEN RAISE EXCEPTION 'Role must be viewer or editor'; END IF;
  IF length(trim(coalesce(p_email,''))) < 5 OR length(trim(p_email)) > 254 THEN RAISE EXCEPTION 'Enter a valid email address'; END IF;
  SELECT owner_id INTO v_owner FROM public.cloud_folders WHERE id = p_folder_id;
  IF v_owner IS NULL OR v_owner <> auth.uid() THEN RAISE EXCEPTION 'Only the folder owner can share this folder'; END IF;
  SELECT id INTO v_member FROM neon_auth."user" WHERE lower(email) = lower(trim(p_email)) AND "emailVerified" = true LIMIT 1;
  IF v_member IS NULL THEN RAISE EXCEPTION 'No verified Ethan Cloud account was found for that email'; END IF;
  IF v_member = auth.uid() THEN RAISE EXCEPTION 'You already own this folder'; END IF;
  INSERT INTO public.cloud_folder_members(folder_id, owner_id, member_id, member_email, role)
  VALUES (p_folder_id, auth.uid(), v_member, lower(trim(p_email)), lower(p_role))
  ON CONFLICT (folder_id, member_id) DO UPDATE SET role = EXCLUDED.role, owner_id = EXCLUDED.owner_id, member_email = EXCLUDED.member_email
  RETURNING id INTO v_id;
  RETURN v_id;
END; $$;
GRANT EXECUTE ON FUNCTION public.share_cloud_folder(uuid,text,text) TO authenticated;

CREATE OR REPLACE FUNCTION public.unshare_cloud_folder(p_folder_id uuid, p_member_id uuid)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_owner uuid;
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sign in is required'; END IF;
  SELECT owner_id INTO v_owner FROM public.cloud_folders WHERE id = p_folder_id;
  IF v_owner IS NULL OR v_owner <> auth.uid() THEN RAISE EXCEPTION 'Only the folder owner can change sharing'; END IF;
  DELETE FROM public.cloud_folder_members WHERE folder_id = p_folder_id AND member_id = p_member_id AND owner_id = auth.uid();
  RETURN FOUND;
END; $$;
GRANT EXECUTE ON FUNCTION public.unshare_cloud_folder(uuid,uuid) TO authenticated;

DROP POLICY IF EXISTS cloud_folders_select_shared ON public.cloud_folders;
CREATE POLICY cloud_folders_select_shared ON public.cloud_folders FOR SELECT USING (EXISTS (SELECT 1 FROM public.cloud_folder_members m WHERE m.folder_id = cloud_folders.id AND m.member_id = auth.uid()));
DROP POLICY IF EXISTS cloud_files_select_shared ON public.cloud_files;
CREATE POLICY cloud_files_select_shared ON public.cloud_files FOR SELECT USING (
  folder_id IS NOT NULL AND (
    EXISTS (SELECT 1 FROM public.cloud_folders f WHERE f.id = folder_id AND f.owner_id = auth.uid())
    OR EXISTS (SELECT 1 FROM public.cloud_folder_members m WHERE m.folder_id = cloud_files.folder_id AND m.member_id = auth.uid())
  )
);
DROP POLICY IF EXISTS cloud_files_update_shared_editors ON public.cloud_files;
CREATE POLICY cloud_files_update_shared_editors ON public.cloud_files FOR UPDATE USING (
  folder_id IS NOT NULL AND (
    EXISTS (SELECT 1 FROM public.cloud_folders f WHERE f.id = folder_id AND f.owner_id = auth.uid())
    OR EXISTS (SELECT 1 FROM public.cloud_folder_members m WHERE m.folder_id = cloud_files.folder_id AND m.member_id = auth.uid() AND m.role = 'editor')
  )
) WITH CHECK (
  folder_id IS NOT NULL AND (
    EXISTS (SELECT 1 FROM public.cloud_folders f WHERE f.id = folder_id AND f.owner_id = auth.uid())
    OR EXISTS (SELECT 1 FROM public.cloud_folder_members m WHERE m.folder_id = folder_id AND m.member_id = auth.uid() AND m.role = 'editor')
  )
);

-- Editors may add their own uploads to a shared folder, but viewers cannot.
DROP POLICY IF EXISTS cloud_files_insert_own ON public.cloud_files;
CREATE POLICY cloud_files_insert_own ON public.cloud_files FOR INSERT WITH CHECK (
  owner_id = auth.uid() AND (
    folder_id IS NULL OR EXISTS (
      SELECT 1 FROM public.cloud_folders f
      WHERE f.id = folder_id AND (
        f.owner_id = auth.uid() OR EXISTS (
          SELECT 1 FROM public.cloud_folder_members m
          WHERE m.folder_id = f.id AND m.member_id = auth.uid() AND m.role = 'editor'
        )
      )
    )
  )
);

-- Prevent editors from changing the original owner's storage key or ownership.
CREATE OR REPLACE FUNCTION public.prevent_shared_file_reownership()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER SET search_path = public AS $$
BEGIN
  IF OLD.owner_id <> auth.uid() AND (
    NEW.owner_id IS DISTINCT FROM OLD.owner_id OR
    NEW.storage_path IS DISTINCT FROM OLD.storage_path
  ) THEN
    RAISE EXCEPTION 'Shared collaborators cannot change file ownership or storage location';
  END IF;
  RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS cloud_files_prevent_shared_reownership ON public.cloud_files;
CREATE TRIGGER cloud_files_prevent_shared_reownership
BEFORE UPDATE ON public.cloud_files
FOR EACH ROW EXECUTE FUNCTION public.prevent_shared_file_reownership();

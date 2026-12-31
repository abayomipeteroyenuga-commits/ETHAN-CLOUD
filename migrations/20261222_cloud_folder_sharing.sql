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


-- Workspace activity feed. Additive and safe for existing files and folders.
CREATE TABLE IF NOT EXISTS public.cloud_activity (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL,
  actor_id uuid,
  folder_id uuid,
  action text NOT NULL,
  item_name text NOT NULL DEFAULT '',
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cloud_activity_owner_created_idx ON public.cloud_activity(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS cloud_activity_folder_created_idx ON public.cloud_activity(folder_id, created_at DESC);
ALTER TABLE public.cloud_activity ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cloud_activity_select_workspace ON public.cloud_activity;
CREATE POLICY cloud_activity_select_workspace ON public.cloud_activity FOR SELECT USING (
  owner_id = auth.uid()
  OR (folder_id IS NOT NULL AND EXISTS (
    SELECT 1 FROM public.cloud_folder_members m
    WHERE m.folder_id = cloud_activity.folder_id AND m.member_id = auth.uid()
  ))
);
REVOKE INSERT, UPDATE, DELETE ON public.cloud_activity FROM authenticated;
GRANT SELECT ON public.cloud_activity TO authenticated;

CREATE OR REPLACE FUNCTION public.log_cloud_file_activity()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_folder uuid; v_owner uuid; v_actor uuid; v_name text; v_action text;
BEGIN
  v_actor := auth.uid();
  IF TG_OP = 'DELETE' THEN v_folder := OLD.folder_id; v_name := OLD.name; v_owner := OLD.owner_id; v_action := 'delete_file';
  ELSE
    v_folder := NEW.folder_id; v_name := NEW.name; v_owner := NEW.owner_id;
    v_action := CASE WHEN TG_OP = 'INSERT' THEN 'upload_file' ELSE 'update_file' END;
    IF TG_OP = 'UPDATE' THEN
      IF NEW.name IS DISTINCT FROM OLD.name THEN v_action := 'rename_file'; END IF;
      IF NEW.folder_id IS DISTINCT FROM OLD.folder_id THEN v_action := 'move_file'; END IF;
      IF NEW.is_trashed IS DISTINCT FROM OLD.is_trashed THEN v_action := CASE WHEN NEW.is_trashed THEN 'trash_file' ELSE 'restore_file' END; END IF;
      IF NEW.is_starred IS DISTINCT FROM OLD.is_starred AND NEW.name IS NOT DISTINCT FROM OLD.name AND NEW.folder_id IS NOT DISTINCT FROM OLD.folder_id THEN v_action := 'star_file'; END IF;
    END IF;
  END IF;
  IF v_folder IS NOT NULL THEN SELECT f.owner_id INTO v_owner FROM public.cloud_folders f WHERE f.id = v_folder; END IF;
  IF v_owner IS NOT NULL THEN
    INSERT INTO public.cloud_activity(owner_id,actor_id,folder_id,action,item_name)
    VALUES(v_owner,v_actor,v_folder,v_action,coalesce(v_name,''));
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END; $$;
DROP TRIGGER IF EXISTS cloud_files_activity_log ON public.cloud_files;
CREATE TRIGGER cloud_files_activity_log AFTER INSERT OR UPDATE OR DELETE ON public.cloud_files
FOR EACH ROW EXECUTE FUNCTION public.log_cloud_file_activity();

CREATE OR REPLACE FUNCTION public.log_cloud_folder_activity()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_actor uuid; v_action text; v_folder uuid; v_owner uuid; v_name text;
BEGIN
  v_actor := auth.uid();
  IF TG_OP = 'DELETE' THEN v_folder := OLD.id; v_owner := OLD.owner_id; v_name := OLD.name; v_action := 'delete_folder';
  ELSIF TG_OP = 'INSERT' THEN v_folder := NEW.id; v_owner := NEW.owner_id; v_name := NEW.name; v_action := 'create_folder';
  ELSE v_folder := NEW.id; v_owner := NEW.owner_id; v_name := NEW.name; v_action := CASE WHEN NEW.name IS DISTINCT FROM OLD.name THEN 'rename_folder' ELSE 'update_folder' END;
  END IF;
  INSERT INTO public.cloud_activity(owner_id,actor_id,folder_id,action,item_name)
  VALUES(v_owner,v_actor,v_folder,v_action,coalesce(v_name,''));
  IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END; $$;
DROP TRIGGER IF EXISTS cloud_folders_activity_log ON public.cloud_folders;
CREATE TRIGGER cloud_folders_activity_log AFTER INSERT OR UPDATE OR DELETE ON public.cloud_folders
FOR EACH ROW EXECUTE FUNCTION public.log_cloud_folder_activity();

CREATE OR REPLACE FUNCTION public.log_cloud_share_activity()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_actor uuid; v_action text; v_owner uuid; v_folder uuid; v_name text;
BEGIN
  v_actor := auth.uid();
  IF TG_OP = 'DELETE' THEN v_owner := OLD.owner_id; v_folder := OLD.folder_id; v_name := coalesce(OLD.member_email,''); v_action := 'unshare_folder';
  ELSIF TG_OP = 'INSERT' THEN v_owner := NEW.owner_id; v_folder := NEW.folder_id; v_name := coalesce(NEW.member_email,''); v_action := 'share_folder';
  ELSE v_owner := NEW.owner_id; v_folder := NEW.folder_id; v_name := coalesce(NEW.member_email,''); v_action := 'change_access';
  END IF;
  INSERT INTO public.cloud_activity(owner_id,actor_id,folder_id,action,item_name)
  VALUES(v_owner,v_actor,v_folder,v_action,v_name);
  IF TG_OP = 'DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END; $$;
DROP TRIGGER IF EXISTS cloud_folder_members_activity_log ON public.cloud_folder_members;
CREATE TRIGGER cloud_folder_members_activity_log AFTER INSERT OR UPDATE OR DELETE ON public.cloud_folder_members
FOR EACH ROW EXECUTE FUNCTION public.log_cloud_share_activity();


-- In-app collaboration notifications. Recipients can only read/update their own notifications.
CREATE TABLE IF NOT EXISTS public.cloud_notifications (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 recipient_id uuid NOT NULL,
 actor_id uuid,
 folder_id uuid,
 type text NOT NULL,
 title text NOT NULL,
 message text NOT NULL,
 is_read boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cloud_notifications_recipient_created_idx ON public.cloud_notifications(recipient_id, created_at DESC);
ALTER TABLE public.cloud_notifications ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cloud_notifications_read_own ON public.cloud_notifications;
CREATE POLICY cloud_notifications_read_own ON public.cloud_notifications FOR SELECT USING (recipient_id = auth.uid());
DROP POLICY IF EXISTS cloud_notifications_update_own ON public.cloud_notifications;
CREATE POLICY cloud_notifications_update_own ON public.cloud_notifications FOR UPDATE USING (recipient_id = auth.uid()) WITH CHECK (recipient_id = auth.uid());
REVOKE INSERT, DELETE ON public.cloud_notifications FROM authenticated;
GRANT SELECT, UPDATE ON public.cloud_notifications TO authenticated;

CREATE OR REPLACE FUNCTION public.notify_folder_membership_change()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_folder_name text; v_actor_email text;
BEGIN
 SELECT name INTO v_folder_name FROM public.cloud_folders WHERE id = COALESCE(NEW.folder_id, OLD.folder_id);
 SELECT email INTO v_actor_email FROM neon_auth."user" WHERE id = auth.uid();
 IF TG_OP = 'INSERT' THEN
  INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
  VALUES(NEW.member_id,auth.uid(),NEW.folder_id,'folder_shared','A folder was shared with you','You now have '||NEW.role||' access to "'||coalesce(v_folder_name,'a folder')||'" from '||coalesce(v_actor_email,'a collaborator')||'.');
  RETURN NEW;
 ELSIF TG_OP = 'UPDATE' THEN
  IF NEW.role IS DISTINCT FROM OLD.role THEN
   INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
   VALUES(NEW.member_id,auth.uid(),NEW.folder_id,'access_changed','Your folder access changed','Your access to "'||coalesce(v_folder_name,'a folder')||'" is now '||NEW.role||'.');
  END IF;
  RETURN NEW;
 ELSE
  INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
  VALUES(OLD.member_id,auth.uid(),OLD.folder_id,'access_removed','Folder access removed','Your access to "'||coalesce(v_folder_name,'a folder')||'" has been removed.');
  RETURN OLD;
 END IF;
END; $$;
DROP TRIGGER IF EXISTS cloud_folder_membership_notify ON public.cloud_folder_members;
CREATE TRIGGER cloud_folder_membership_notify AFTER INSERT OR UPDATE OR DELETE ON public.cloud_folder_members
FOR EACH ROW EXECUTE FUNCTION public.notify_folder_membership_change();

CREATE OR REPLACE FUNCTION public.notify_shared_folder_file_added()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_folder_name text; v_owner uuid;
BEGIN
 IF NEW.folder_id IS NULL THEN RETURN NEW; END IF;
 SELECT f.name,f.owner_id INTO v_folder_name,v_owner FROM public.cloud_folders f WHERE f.id=NEW.folder_id;
 INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
 SELECT recipients.user_id,auth.uid(),NEW.folder_id,'shared_file_added','A new file was added','"'||NEW.name||'" was added to the shared folder "'||coalesce(v_folder_name,'workspace')||'".'
 FROM (SELECT v_owner AS user_id UNION SELECT m.member_id FROM public.cloud_folder_members m WHERE m.folder_id=NEW.folder_id) recipients
 WHERE recipients.user_id IS NOT NULL AND recipients.user_id<>auth.uid();
 RETURN NEW;
END; $$;
DROP TRIGGER IF EXISTS cloud_shared_file_notify ON public.cloud_files;
CREATE TRIGGER cloud_shared_file_notify AFTER INSERT ON public.cloud_files
FOR EACH ROW EXECUTE FUNCTION public.notify_shared_folder_file_added();


-- Tighten notification permissions: users can only mark their own notifications read.
REVOKE UPDATE ON public.cloud_notifications FROM authenticated;
GRANT UPDATE (is_read) ON public.cloud_notifications TO authenticated;

-- Handle INSERT/UPDATE/DELETE without relying on an unassigned trigger record.
CREATE OR REPLACE FUNCTION public.notify_folder_membership_change()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, neon_auth AS $$
DECLARE v_folder_id uuid; v_member_id uuid; v_folder_name text; v_actor_email text;
BEGIN
 IF TG_OP='DELETE' THEN v_folder_id:=OLD.folder_id; v_member_id:=OLD.member_id;
 ELSE v_folder_id:=NEW.folder_id; v_member_id:=NEW.member_id; END IF;
 SELECT name INTO v_folder_name FROM public.cloud_folders WHERE id=v_folder_id;
 SELECT email INTO v_actor_email FROM neon_auth."user" WHERE id=auth.uid();
 IF TG_OP='INSERT' THEN
  INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
  VALUES(v_member_id,auth.uid(),v_folder_id,'folder_shared','A folder was shared with you','You now have '||NEW.role||' access to "'||coalesce(v_folder_name,'a folder')||'" from '||coalesce(v_actor_email,'a collaborator')||'.');
  RETURN NEW;
 ELSIF TG_OP='UPDATE' THEN
  IF NEW.role IS DISTINCT FROM OLD.role THEN
   INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
   VALUES(v_member_id,auth.uid(),v_folder_id,'access_changed','Your folder access changed','Your access to "'||coalesce(v_folder_name,'a folder')||'" is now '||NEW.role||'.');
  END IF;
  RETURN NEW;
 ELSE
  INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
  VALUES(v_member_id,auth.uid(),v_folder_id,'access_removed','Folder access removed','Your access to "'||coalesce(v_folder_name,'a folder')||'" has been removed.');
  RETURN OLD;
 END IF;
END; $$;

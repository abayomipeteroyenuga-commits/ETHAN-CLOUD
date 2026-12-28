-- Ethan Cloud: secure folder invitations (additive migration)
-- Invitation tokens are stored only as SHA-256 hashes. Raw tokens are returned once by the API.
CREATE TABLE IF NOT EXISTS public.cloud_folder_invitations (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 folder_id uuid NOT NULL REFERENCES public.cloud_folders(id) ON DELETE CASCADE,
 owner_id uuid NOT NULL,
 invited_email text NOT NULL,
 invited_user_id uuid REFERENCES neon_auth."user"(id) ON DELETE SET NULL,
 role text NOT NULL CHECK (role IN ('viewer','editor')),
 token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
 status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','declined','revoked','expired')),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 days'),
 responded_at timestamptz
);
CREATE INDEX IF NOT EXISTS cloud_folder_invitations_owner_created_idx ON public.cloud_folder_invitations(owner_id,created_at DESC);
CREATE INDEX IF NOT EXISTS cloud_folder_invitations_email_status_idx ON public.cloud_folder_invitations(lower(invited_email),status,expires_at);
ALTER TABLE public.cloud_folder_invitations ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cloud_folder_invitations_select_participants ON public.cloud_folder_invitations;
CREATE POLICY cloud_folder_invitations_select_participants ON public.cloud_folder_invitations FOR SELECT USING (
 owner_id=auth.uid() OR EXISTS (
  SELECT 1 FROM neon_auth."user" u WHERE u.id=auth.uid() AND u."emailVerified" IS TRUE
  AND lower(u.email)=lower(cloud_folder_invitations.invited_email)
 )
);
REVOKE ALL ON public.cloud_folder_invitations FROM authenticated;
GRANT SELECT (id,folder_id,owner_id,invited_email,invited_user_id,role,status,created_at,expires_at,responded_at)
 ON public.cloud_folder_invitations TO authenticated;

CREATE OR REPLACE FUNCTION public.create_cloud_folder_invitation(p_folder_id uuid,p_email text,p_role text,p_token_hash text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,neon_auth AS $$
DECLARE v_owner uuid; v_folder_name text; v_email text; v_user_id uuid; v_invitation public.cloud_folder_invitations;
BEGIN
 IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sign in to invite someone.'; END IF;
 v_email:=lower(trim(coalesce(p_email,'')));
 IF v_email !~* '^[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}$' THEN RAISE EXCEPTION 'Enter a valid email address.'; END IF;
 IF p_role NOT IN ('viewer','editor') THEN RAISE EXCEPTION 'Choose viewer or editor access.'; END IF;
 IF p_token_hash !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'Invitation token is invalid.'; END IF;
 SELECT owner_id,name INTO v_owner,v_folder_name FROM public.cloud_folders WHERE id=p_folder_id AND NOT coalesce(is_trashed,false);
 IF v_owner IS NULL OR v_owner<>auth.uid() THEN RAISE EXCEPTION 'Only the folder owner can invite people.'; END IF;
 SELECT id INTO v_user_id FROM neon_auth."user" WHERE lower(email)=v_email AND "emailVerified" IS TRUE LIMIT 1;
 IF v_user_id=auth.uid() THEN RAISE EXCEPTION 'You cannot invite yourself.'; END IF;
 IF v_user_id IS NOT NULL AND EXISTS(SELECT 1 FROM public.cloud_folder_members WHERE folder_id=p_folder_id AND member_id=v_user_id) THEN
  RAISE EXCEPTION 'This person already has access to the folder.';
 END IF;
 UPDATE public.cloud_folder_invitations SET status='revoked',responded_at=now()
 WHERE folder_id=p_folder_id AND lower(invited_email)=v_email AND status='pending';
 INSERT INTO public.cloud_folder_invitations(folder_id,owner_id,invited_email,invited_user_id,role,token_hash)
 VALUES(p_folder_id,v_owner,v_email,v_user_id,p_role,p_token_hash) RETURNING * INTO v_invitation;
 IF v_user_id IS NOT NULL THEN
  INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
  VALUES(v_user_id,auth.uid(),p_folder_id,'folder_invitation','You have a folder invitation',
   'You have been invited as a '||p_role||' to "'||coalesce(v_folder_name,'a shared folder')||'". Open the invitation link to respond.');
 END IF;
 RETURN jsonb_build_object('id',v_invitation.id,'folder_id',v_invitation.folder_id,'invited_email',v_invitation.invited_email,'role',v_invitation.role,'status',v_invitation.status,'expires_at',v_invitation.expires_at);
END; $$;

CREATE OR REPLACE FUNCTION public.accept_cloud_folder_invitation(p_token_hash text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,neon_auth AS $$
DECLARE v_inv public.cloud_folder_invitations; v_email text; v_verified boolean; v_folder_name text;
BEGIN
 IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sign in before accepting an invitation.'; END IF;
 SELECT email,"emailVerified" INTO v_email,v_verified FROM neon_auth."user" WHERE id=auth.uid();
 IF coalesce(v_verified,false) IS NOT TRUE THEN RAISE EXCEPTION 'Verify your email before accepting this invitation.'; END IF;
 SELECT * INTO v_inv FROM public.cloud_folder_invitations WHERE token_hash=p_token_hash FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'This invitation link is invalid.'; END IF;
 IF v_inv.status<>'pending' THEN RAISE EXCEPTION 'This invitation has already been used or revoked.'; END IF;
 IF v_inv.expires_at<=now() THEN
  UPDATE public.cloud_folder_invitations SET status='expired',responded_at=now() WHERE id=v_inv.id;
  RAISE EXCEPTION 'This invitation has expired.';
 END IF;
 IF lower(v_email)<>lower(v_inv.invited_email) THEN RAISE EXCEPTION 'Sign in with the verified email address this invitation was sent to.'; END IF;
 SELECT name INTO v_folder_name FROM public.cloud_folders WHERE id=v_inv.folder_id;
 INSERT INTO public.cloud_folder_members(folder_id,owner_id,member_id,member_email,role)
 VALUES(v_inv.folder_id,v_inv.owner_id,auth.uid(),lower(v_email),v_inv.role)
 ON CONFLICT(folder_id,member_id) DO UPDATE SET role=EXCLUDED.role,member_email=EXCLUDED.member_email;
 UPDATE public.cloud_folder_invitations SET status='accepted',invited_user_id=auth.uid(),responded_at=now() WHERE id=v_inv.id;
 INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
 VALUES(v_inv.owner_id,auth.uid(),v_inv.folder_id,'invitation_accepted','Folder invitation accepted',
  lower(v_email)||' accepted your invitation to "'||coalesce(v_folder_name,'a folder')||'".');
 RETURN jsonb_build_object('status','accepted','folder_id',v_inv.folder_id,'folder_name',v_folder_name);
END; $$;

CREATE OR REPLACE FUNCTION public.decline_cloud_folder_invitation(p_token_hash text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,neon_auth AS $$
DECLARE v_inv public.cloud_folder_invitations; v_email text;
BEGIN
 IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Sign in before responding to an invitation.'; END IF;
 SELECT email INTO v_email FROM neon_auth."user" WHERE id=auth.uid() AND "emailVerified" IS TRUE;
 IF v_email IS NULL THEN RAISE EXCEPTION 'Verify your email before responding.'; END IF;
 SELECT * INTO v_inv FROM public.cloud_folder_invitations WHERE token_hash=p_token_hash FOR UPDATE;
 IF NOT FOUND OR v_inv.status<>'pending' THEN RAISE EXCEPTION 'This invitation is invalid or no longer pending.'; END IF;
 IF v_inv.expires_at<=now() THEN
  UPDATE public.cloud_folder_invitations SET status='expired',responded_at=now() WHERE id=v_inv.id;
  RAISE EXCEPTION 'This invitation has expired.';
 END IF;
 IF lower(v_email)<>lower(v_inv.invited_email) THEN RAISE EXCEPTION 'Sign in with the verified email address this invitation was sent to.'; END IF;
 UPDATE public.cloud_folder_invitations SET status='declined',invited_user_id=auth.uid(),responded_at=now() WHERE id=v_inv.id;
 INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
 VALUES(v_inv.owner_id,auth.uid(),v_inv.folder_id,'invitation_declined','Folder invitation declined',lower(v_email)||' declined your folder invitation.');
 RETURN jsonb_build_object('status','declined');
END; $$;

CREATE OR REPLACE FUNCTION public.revoke_cloud_folder_invitation(p_invitation_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,neon_auth AS $$
DECLARE v_inv public.cloud_folder_invitations;
BEGIN
 SELECT * INTO v_inv FROM public.cloud_folder_invitations WHERE id=p_invitation_id FOR UPDATE;
 IF NOT FOUND OR v_inv.owner_id<>auth.uid() THEN RAISE EXCEPTION 'Only the folder owner can revoke this invitation.'; END IF;
 IF v_inv.status<>'pending' THEN RAISE EXCEPTION 'Only pending invitations can be revoked.'; END IF;
 UPDATE public.cloud_folder_invitations SET status='revoked',responded_at=now() WHERE id=v_inv.id;
 IF v_inv.invited_user_id IS NOT NULL THEN
  INSERT INTO public.cloud_notifications(recipient_id,actor_id,folder_id,type,title,message)
  VALUES(v_inv.invited_user_id,auth.uid(),v_inv.folder_id,'invitation_revoked','Folder invitation revoked','The invitation to your folder has been revoked.');
 END IF;
 RETURN jsonb_build_object('status','revoked');
END; $$;

REVOKE ALL ON FUNCTION public.create_cloud_folder_invitation(uuid,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.accept_cloud_folder_invitation(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.decline_cloud_folder_invitation(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.revoke_cloud_folder_invitation(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.create_cloud_folder_invitation(uuid,text,text,text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.accept_cloud_folder_invitation(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.decline_cloud_folder_invitation(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.revoke_cloud_folder_invitation(uuid) TO authenticated;

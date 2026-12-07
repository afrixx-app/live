-- BIGULA: one public, privacy-preserving source for video view counts.
-- Run this once in Supabase SQL Editor.
-- The function returns only an aggregate count; it does not expose view rows,
-- viewer IDs, viewer keys, or watch details to anonymous visitors.

create or replace function public.get_public_video_view_count(p_video_id uuid)
returns bigint
language sql
stable
security definer
set search_path = public
as $$
  select count(*)::bigint
  from public.views as v
  join public.videos as video
    on video.id = v.video_id
  where v.video_id = p_video_id
    and coalesce(nullif(lower(trim(video.visibility)), ''), 'public') in ('public', 'everyone')
    and coalesce(nullif(lower(trim(video.status)), ''), 'published') in ('published', 'public', 'approved');
$$;

revoke all on function public.get_public_video_view_count(uuid) from public;
grant execute on function public.get_public_video_view_count(uuid) to anon, authenticated;

comment on function public.get_public_video_view_count(uuid) is
  'Returns only the aggregate views-table count for a public, published BIGULA video.';

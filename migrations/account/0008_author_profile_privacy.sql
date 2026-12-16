ALTER TABLE profile_privacy ADD COLUMN blog_profile_visibility TEXT DEFAULT 'public';
ALTER TABLE profile_privacy ADD COLUMN blog_show_email INTEGER DEFAULT 0;
ALTER TABLE profile_privacy ADD COLUMN blog_show_posts INTEGER DEFAULT 1;
ALTER TABLE profile_privacy ADD COLUMN blog_show_location INTEGER DEFAULT 0;

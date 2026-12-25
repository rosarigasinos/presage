-- Only admins may send in this group (groups v2 announcementsOnly).
ALTER TABLE groups ADD COLUMN announcements_only BOOLEAN NOT NULL DEFAULT FALSE;

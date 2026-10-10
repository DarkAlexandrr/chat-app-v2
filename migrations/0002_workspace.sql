ALTER TABLE conversations ADD COLUMN title text NOT NULL DEFAULT 'Private conversation' CHECK (char_length(title) BETWEEN 1 AND 80);
ALTER TABLE conversations ADD COLUMN owner_id uuid REFERENCES users(id);
CREATE INDEX conversations_created ON conversations(created_at DESC, id);
-- Titles and membership are operational metadata, not encrypted message content.

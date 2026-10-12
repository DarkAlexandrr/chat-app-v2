-- One row per unordered account pair. requester_id records who sent the request.
CREATE TABLE friendships (
    user_low uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_high uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requester_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('pending', 'accepted')),
    created_at timestamptz NOT NULL DEFAULT now(),
    accepted_at timestamptz,
    PRIMARY KEY (user_low, user_high),
    CHECK (user_low < user_high),
    CHECK (requester_id IN (user_low, user_high))
);
CREATE INDEX friendships_high ON friendships(user_high);
-- Directional: blocker_id blocked blocked_id. Either direction stops chatting.
CREATE TABLE blocks (
    blocker_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (blocker_id, blocked_id),
    CHECK (blocker_id <> blocked_id)
);
CREATE INDEX blocks_blocked ON blocks(blocked_id);
-- Direct (1:1) conversations record their fixed participant pair; groups leave both NULL.
ALTER TABLE conversations ADD COLUMN direct_low uuid REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE conversations ADD COLUMN direct_high uuid REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE conversations ADD CONSTRAINT conversations_direct_pair CHECK ((direct_low IS NULL AND direct_high IS NULL) OR (direct_low IS NOT NULL AND direct_high IS NOT NULL AND direct_low < direct_high));
CREATE UNIQUE INDEX conversations_direct ON conversations(direct_low, direct_high);

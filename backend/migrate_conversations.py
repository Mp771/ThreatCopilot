"""Explicit, non-destructive migration for durable conversations."""
import argparse
from app.db.postgres import get_connection

DDL = (
    """CREATE TABLE conversations (
        id BIGSERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
        title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 100),
        context JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(context)='object'),
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE conversation_messages (
        id BIGSERIAL PRIMARY KEY,
        conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        request_id UUID NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('user','assistant')),
        content TEXT NOT NULL,
        result JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        UNIQUE(conversation_id, request_id, role),
        CHECK ((role='user' AND result IS NULL) OR
               (role='assistant' AND result IS NOT NULL AND jsonb_typeof(result)='object'))
    )""",
    "CREATE INDEX conversations_owner_updated_idx ON conversations(user_id, updated_at DESC, id DESC)",
    "CREATE INDEX conversation_messages_order_idx ON conversation_messages(conversation_id,id)",
)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--apply",action="store_true")
    args=parser.parse_args()
    conn=get_connection()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute("SELECT to_regclass('public.conversations'), to_regclass('public.conversation_messages')")
                present=cur.fetchone()
                if any(present):
                    raise RuntimeError("Conversation tables already exist; stop and inspect instead of altering them.")
                cur.execute("SELECT COUNT(*) FROM investigations")
                before=cur.fetchone()[0]
                print("Existing investigation records:",before)
                if args.apply:
                    for statement in DDL:
                        cur.execute(statement)
                    cur.execute("SELECT COUNT(*) FROM investigations")
                    if cur.fetchone()[0]!=before:
                        raise RuntimeError("Legacy history count changed during migration; rolling back.")
        if args.apply:
            print("Migration committed: conversations and conversation_messages created.")
        else:
            print("CHECK ONLY: tables do not exist. No schema changes made.")
    finally:
        conn.close()

if __name__=="__main__":
    main()

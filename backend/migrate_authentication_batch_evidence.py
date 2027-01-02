"""Create the private submitted-candidate evidence table; no existing data modified."""
from app.db.postgres import get_connection

def main():
    conn=get_connection()
    try:
        with conn,conn.cursor() as cur:
            cur.execute("""CREATE TABLE IF NOT EXISTS submitted_authentication_evidence (
                user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                candidate_id TEXT NOT NULL,
                evidence JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id,candidate_id)
            )""")
        print("Private submitted authentication evidence table ready.")
    finally:
        conn.close()

if __name__=="__main__":
    main()

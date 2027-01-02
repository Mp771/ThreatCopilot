from psycopg2.extras import Json
from app.db.postgres import get_connection
from app.services.nlp_service import parse_query, FIELDS
from app.routes.nlp import run_investigation
from fastapi import HTTPException

class ConversationNotFound(Exception):
    pass

def conversation_dict(row):
    return dict(zip(("id","title","created_at","updated_at"),row))

def message_dict(row):
    return dict(zip(("id","role","content","result","created_at"),row))

def create_conversation(owner,title):
    conn=get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO conversations(user_id,title) VALUES (%s,%s)
                RETURNING id,title,created_at,updated_at""",(owner,title))
            return conversation_dict(cur.fetchone())
    finally:
        conn.close()

def list_conversations(owner,limit=100):
    conn=get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""SELECT id,title,created_at,updated_at FROM conversations
                WHERE user_id=%s ORDER BY updated_at DESC,id DESC LIMIT %s""",(owner,limit))
            return [conversation_dict(row) for row in cur.fetchall()]
    finally:
        conn.close()

def get_conversation(owner,conversation_id):
    conn=get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""SELECT id,title,created_at,updated_at FROM conversations
                WHERE id=%s AND user_id=%s""",(conversation_id,owner))
            row=cur.fetchone()
            if row is None:
                raise ConversationNotFound()
            conversation=conversation_dict(row)
            cur.execute("""SELECT m.id,m.role,m.content,m.result,m.created_at
                FROM conversation_messages m JOIN conversations c ON c.id=m.conversation_id
                WHERE c.id=%s AND c.user_id=%s ORDER BY m.id""",(conversation_id,owner))
            return {**conversation,"messages":[message_dict(row) for row in cur.fetchall()]}
    finally:
        conn.close()

def rename_conversation(owner,conversation_id,title):
    conn=get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""UPDATE conversations SET title=%s,updated_at=CURRENT_TIMESTAMP
                WHERE id=%s AND user_id=%s RETURNING id,title,created_at,updated_at""",
                (title,conversation_id,owner))
            row=cur.fetchone()
            if row is None:
                raise ConversationNotFound()
            return conversation_dict(row)
    finally:
        conn.close()

def send_turn(owner,conversation_id,request_id,query):
    """Lock owner-scoped conversation, execute and atomically persist both messages."""
    conn=get_connection()
    request_id=str(request_id)
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""SELECT context FROM conversations
                WHERE id=%s AND user_id=%s FOR UPDATE""",(conversation_id,owner))
            row=cur.fetchone()
            if row is None:
                raise ConversationNotFound()
            previous=row[0] or {}
            cur.execute("""SELECT id,role,content,result,created_at FROM conversation_messages
                WHERE conversation_id=%s AND request_id=%s ORDER BY id""",(conversation_id,request_id))
            existing=cur.fetchall()
            if existing:
                if len(existing)!=2 or existing[0][1]!="user" or existing[1][1]!="assistant":
                    raise RuntimeError("Incomplete stored turn")
                if existing[0][2]!=query:
                    raise HTTPException(409,"Request ID already used for different content")
                return {"messages":[message_dict(m) for m in existing],"replayed":True}
            from app.services.unified_chat import clean, dispatch, context_for, restore, retain_report_context
            restored=restore(cur,previous,owner,conversation_id)
            result=dispatch(query,restored,owner=owner)
            workspace=result is not None
            if not workspace:
                parsed=parse_query(clean(query),previous={} if "workspace" in previous else previous)
                try:
                    result=run_investigation(parsed)
                except HTTPException as exc:
                    if exc.status_code!=503:
                        raise
                    result={"intent":"investigation","retrieval_status":"failed",
                            "summary":"Event retrieval failed. No investigation conclusion can be established."}
            try:
                result=attach_report(result, "saved at query time")
            except Exception:
                import logging
                logging.getLogger(__name__).warning("Event report unavailable for saved turn")
            keep_report=retain_report_context(query,result,restored)
            if keep_report:
                target=restored["workspace"]["targets"][0]
                result=dict(result, summary=result["summary"]+"\nActive investigation retained: "+target+". Type report to return to its saved evidence.")
            messages=[]
            for role,content,stored in (("user",query,None),("assistant",result["summary"],Json(result))):
                cur.execute("""INSERT INTO conversation_messages(conversation_id,request_id,role,content,result)
                    VALUES (%s,%s,%s,%s,%s) RETURNING id,role,content,result,created_at""",
                    (conversation_id,request_id,role,content,stored))
                messages.append(message_dict(cur.fetchone()))
            if keep_report:
                cur.execute("""UPDATE conversations SET updated_at=CURRENT_TIMESTAMP
                    WHERE id=%s AND user_id=%s""",(conversation_id,owner))
            elif workspace or result.get("retrieval_status")=="success" or "workspace" in previous:
                if workspace:
                    context=context_for(result,messages[-1]["id"])
                elif result.get("retrieval_status")=="success":
                    context={key:parsed.get(key) for key in FIELDS}
                else:
                    context={}
                cur.execute("""UPDATE conversations SET context=%s,updated_at=CURRENT_TIMESTAMP
                    WHERE id=%s AND user_id=%s""",(Json(context),conversation_id,owner))
            else:
                cur.execute("""UPDATE conversations SET updated_at=CURRENT_TIMESTAMP
                    WHERE id=%s AND user_id=%s""",(conversation_id,owner))
            return {"messages":messages,"replayed":False}
    finally:
        conn.close()


def attach_report(result, origin):
    from app.services.report_generator import generate_report
    if (result.get("retrieval_status") != "success" or
        not isinstance(result.get("events"), list) or
        result.get("saved_event_report") or result.get("buckets") or
        result.get("intent") in ("threshold", "top_attackers") or
        "source bucket" in result.get("summary", "").lower()):
        return result
    text = generate_report(result["events"])
    if isinstance(text, str) and text.strip():
        return dict(result, saved_event_report=text, report_origin=origin)
    return result


def rebuild_report(owner, conversation_id, message_id):
    conn = get_connection()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""SELECT m.result FROM conversation_messages m
                JOIN conversations c ON c.id=m.conversation_id
                WHERE c.user_id=%s AND c.id=%s AND m.id=%s
                AND m.role='assistant' FOR UPDATE OF m""", (owner,conversation_id,message_id))
            row = cur.fetchone()
            if row is None:
                raise ConversationNotFound()
            original = row[0] or {}
            result = attach_report(original, "rebuilt from saved events")
            if not result.get("saved_event_report"):
                raise HTTPException(422, "No event report available")
            if result is not original:
                cur.execute("UPDATE conversation_messages SET result=%s WHERE id=%s AND conversation_id=%s",
                            (Json(result),message_id,conversation_id))
            return {"report":result["saved_event_report"]}
    finally:
        conn.close()

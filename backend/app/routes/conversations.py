from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, ConfigDict, field_validator
from psycopg2 import Error as DatabaseError
from app.auth.dependencies import get_current_user
from app.services import conversation_service as service

router=APIRouter(prefix="/conversations",tags=["Conversations"])

class TitleRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    title:str=Field(min_length=1,max_length=100)
    @field_validator("title")
    @classmethod
    def nonblank(cls,value):
        value=value.strip()
        if not value:
            raise ValueError("Title cannot be blank")
        return value

class MessageRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    query:str=Field(min_length=1,max_length=500)
    request_id:UUID
    @field_validator("query")
    @classmethod
    def nonblank(cls,value):
        value=value.strip()
        if not value:
            raise ValueError("Query cannot be blank")
        return value

def call(fn,*args):
    try:
        return fn(*args)
    except service.ConversationNotFound as exc:
        raise HTTPException(404,"Conversation not found") from exc
    except DatabaseError as exc:
        raise HTTPException(503,"Conversation storage unavailable") from exc

@router.get("")
def list_all(limit:int=Query(100,ge=1,le=100),user=Depends(get_current_user)):
    return {"conversations":call(service.list_conversations,user["user_id"],limit)}

@router.post("",status_code=201)
def create(payload:TitleRequest,user=Depends(get_current_user)):
    return call(service.create_conversation,user["user_id"],payload.title)

@router.get("/{conversation_id}")
def detail(conversation_id:int,user=Depends(get_current_user)):
    return call(service.get_conversation,user["user_id"],conversation_id)

@router.patch("/{conversation_id}")
def rename(conversation_id:int,payload:TitleRequest,user=Depends(get_current_user)):
    return call(service.rename_conversation,user["user_id"],conversation_id,payload.title)

@router.post("/{conversation_id}/messages")
def message(conversation_id:int,payload:MessageRequest,user=Depends(get_current_user)):
    return call(service.send_turn,user["user_id"],conversation_id,payload.request_id,payload.query)


@router.post("/{conversation_id}/messages/{message_id}/summary")
def rebuild(conversation_id:int,message_id:int,user=Depends(get_current_user)):
    return call(service.rebuild_report,user["user_id"],conversation_id,message_id)

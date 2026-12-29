from app.routes import ml
from fastapi import Depends, FastAPI
from app.auth.dependencies import get_current_user
from app.routes import logs, nlp
from fastapi.middleware.cors import CORSMiddleware
from app.routes import report
from app.routes import history
from app.routes import auth
from app.routes import network
from app.routes import grounded_investigation
from app.routes import conversations

app = FastAPI(title="ThreatCopilot API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# Include route modules
app.include_router(logs.router, dependencies=[Depends(get_current_user)])
app.include_router(nlp.router)
app.include_router(report.router, dependencies=[Depends(get_current_user)])
app.include_router(history.router)
app.include_router(auth.router)
app.include_router(network.router, dependencies=[Depends(get_current_user)])
app.include_router(ml.router, dependencies=[Depends(get_current_user)])
app.include_router(grounded_investigation.router)
app.include_router(conversations.router)


@app.get("/")
def root():
    return {"message": "ThreatCopilot API Running"}
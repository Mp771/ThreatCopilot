import unittest
from unittest.mock import MagicMock, patch
from fastapi import HTTPException, FastAPI
from fastapi.testclient import TestClient

from app.services import batch_evidence as be
from app.services import authentication_batch as batch
from app.services import unified_chat as chat
from app.schemas.ml_inference import AuthenticationScoreResponse
from app.routes.ml import router
from app.auth.dependencies import get_current_user


def event(i,t,**kw):
    return dict(event_id=str(i),timestamp=t,source_user="u",destination_user="u",
                source_computer="a",destination_computer="b",authentication_type="NTLM",
                logon_type="Network",orientation="LogOn",result="Success") | kw


def fixture():
    b=be.AuthenticationBatchRequest(dataset="synthetic",time_basis="dataset_relative_seconds",
                events=[event(1,0,result="Fail"),event(2,3300,result="Failure"),event(3,3600),event(4,3600)])
    def score(model,vectors):
        return [AuthenticationScoreResponse(model=model,model_version="sha256:"+"a"*64,feature_count=9,
                 risk_score=.7,decision_threshold=.5,flagged=True) for _ in vectors]
    with patch.object(batch,"score_batch",side_effect=score):
        r=batch.score_submitted_batch(b)
    request=be.SaveBatchCandidateRequest(batch=b,candidate_id=r.candidates[0].candidate_id,
                                         expected_model_version=r.candidates[0].assessment.model_version)
    p=be.build_package(7,b,r,r.candidates[0])
    return request,r,p


class TestPrivateBatchEvidence(unittest.TestCase):
    def test_evidence_hash_and_strict_prior(self):
        request,r,p=fixture()
        self.assertEqual(p.canonical_hash(),p.evidence_package_hash)
        self.assertEqual(len(p.evidence_facts),24)
        self.assertEqual({x["event_id"] for x in p.provenance["relevant_prior_observations"]},{"1","2"})
        values={f.field:f.value for f in p.evidence_facts}
        self.assertEqual(values["user_failure_count_1h"],2)
        self.assertEqual(values["user_auth_count_5m"],1)
        self.assertEqual(values["flagged_status"],True)
        self.assertNotEqual(p.investigation_id,be.build_package(8,request.batch,r,r.candidates[0]).investigation_id)

    def test_reject_mismatched_features(self):
        request,r,p=fixture()
        r.candidates[0].features.user_auth_count_1h=999
        with self.assertRaises(RuntimeError): be.build_package(7,request.batch,r,r.candidates[0])

    def test_save_and_owner_scope(self):
        request,r,p=fixture()
        conn=MagicMock()
        cur=conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value=(p.model_dump(mode="json"),)
        with patch.object(be,"score_submitted_batch",return_value=r),patch.object(be,"get_connection",return_value=conn):
            self.assertEqual(be.save_candidate(7,request)["evidence_package_hash"],p.evidence_package_hash)
        self.assertIn("ON CONFLICT (user_id,candidate_id) DO NOTHING",cur.execute.call_args_list[0].args[0])
        self.assertEqual(cur.execute.call_args_list[0].args[1][:2],(7,p.candidate_id))
        self.assertEqual(cur.execute.call_args_list[1].args[1],(7,p.candidate_id))
        self.assertTrue(conn.close.called)

    def test_save_rejects_wrong_model_version(self):
        request,r,p=fixture()
        request.expected_model_version="sha256:"+"b"*64
        with patch.object(be,"score_submitted_batch",return_value=r),patch.object(be,"get_connection") as db:
            with self.assertRaises(HTTPException) as ctx: be.save_candidate(7,request)
            self.assertEqual(ctx.exception.status_code,409)
            db.assert_not_called()

    def test_load_not_found_for_other_owner(self):
        _,_,p=fixture()
        conn=MagicMock();cur=conn.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value=None
        with patch.object(be,"get_connection",return_value=conn):
            with self.assertRaises(HTTPException) as ctx: be.load_package(8,p.candidate_id)
        self.assertEqual(ctx.exception.status_code,404)
        self.assertEqual(cur.execute.call_args.args[1],(8,p.candidate_id))

    def test_load_tampering_detected(self):
        _,_,p=fixture()
        d=p.model_dump(mode="json");d["evidence_facts"][0]["value"]="changed"
        conn=MagicMock();cur=conn.cursor.return_value.__enter__.return_value;cur.fetchone.return_value=(d,)
        with patch.object(be,"get_connection",return_value=conn):
            with self.assertRaises(HTTPException) as ctx: be.load_package(7,p.candidate_id)
        self.assertEqual(ctx.exception.status_code,409)

    def test_chat_context_and_owner(self):
        _,_,p=fixture()
        report=dict(generation_status="deterministic",evidence_package=p.model_dump(mode="json"),
                    supported_claims=24,total_claims=24,verified_observations=["experimental_risk_score is 0.7"])
        with patch.object(be,"investigate_saved_batch",return_value=report) as investigate:
            result=chat.dispatch("investigate "+p.candidate_id,{},owner=7)
            self.assertEqual(result["targets"],[p.candidate_id])
            self.assertIn("Submitted authentication",result["source"])
            investigate.assert_called_once_with(7,p.candidate_id)
            follow=chat.dispatch("report",{"workspace":{"targets":[p.candidate_id],"saved_report":report}},owner=7)
            self.assertEqual(follow["investigation"],report)
            investigate.assert_called_once()
        with patch.object(be,"investigate_saved_batch") as investigate:
            missing=chat.dispatch("investigate "+p.candidate_id,{})
            self.assertEqual(missing["retrieval_status"],"failed")
            investigate.assert_not_called()

    def test_endpoint_owner_only(self):
        request,_,p=fixture()
        app=FastAPI();app.include_router(router)
        app.dependency_overrides[get_current_user]=lambda: {"user_id":7}
        with patch("app.routes.ml.save_candidate",return_value={"candidate_id":p.candidate_id,"evidence_package_hash":p.evidence_package_hash}) as save:
            res=TestClient(app).post("/ml/save-batch-candidate",json=request.model_dump(mode="json"))
        self.assertEqual(res.status_code,200)
        self.assertEqual(save.call_args.args[0],7)
        app.dependency_overrides.clear()
        res=TestClient(app).post("/ml/save-batch-candidate",json=request.model_dump(mode="json"))
        self.assertIn(res.status_code,(401,403))

    def test_real_deterministic_investigator(self):
        _,_,p=fixture()
        from app.services.grounded_investigator import _investigate
        report=_investigate(p,"deterministic")
        data=report.model_dump(mode="json") if hasattr(report,"model_dump") else report
        self.assertEqual(data["generation_status"],"deterministic")
        self.assertGreater(data["supported_claims"],0)
        self.assertEqual(data["supported_claims"],data["total_claims"])
        self.assertEqual(data["evidence_package"]["candidate_id"],p.candidate_id)


if __name__=="__main__": unittest.main()

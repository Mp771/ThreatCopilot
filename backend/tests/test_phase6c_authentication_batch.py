import unittest
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.schemas.authentication_batch import AuthenticationBatchRequest
from app.schemas.ml_inference import AuthenticationScoreResponse
from app.services import authentication_batch as batch
from app.routes.ml import router
from app.services.ml_inference import ModelUnavailableError


def event(i, t, **overrides):
    return dict(event_id=str(i), timestamp=t, source_user="u", destination_user="u",
                source_computer="a", destination_computer="b", authentication_type="NTLM",
                logon_type="Network", orientation="LogOn", result="Success", **{}) | overrides


def payload(events, model="xgboost"):
    return AuthenticationBatchRequest(dataset="synthetic", time_basis="dataset_relative_seconds",
                                      events=events, model=model)


def fake_score(model, vectors):
    return [AuthenticationScoreResponse(model=model, model_version="sha256:"+"a"*64, feature_count=9,
            risk_score=min(.99, f["user_auth_count_1h"]/10), decision_threshold=.5,
            flagged=f["user_auth_count_1h"]>=5) for f in vectors]


class TestSubmittedAuthenticationBatch(unittest.TestCase):
    def score(self, events, model="xgboost"):
        with patch.object(batch,"score_batch",side_effect=fake_score):
            return batch.score_submitted_batch(payload(events,model))

    def test_strict_prior_same_timestamp_and_windows(self):
        r = self.score([event(1,0,result="Fail"),
                        event(2,3299,result="Failure"),
                        event(3,3300,destination_computer="c",authentication_type="Kerberos"),
                        event(4,3600),event(5,3600),
                        event(6,3601)])
        got = {c.event.event_id:c.features.model_dump() for c in r.candidates}
        self.assertEqual(got["4"], got["5"])
        self.assertEqual(got["4"], dict(user_auth_count_5m=1,user_auth_count_1h=3,
           user_failure_count_1h=2,user_unique_destinations_1h=2,source_auth_count_5m=1,
           source_auth_count_1h=3,source_failure_count_1h=2,destination_auth_count_1h=2,
           destination_unique_source_users_1h=1))
        self.assertEqual(got["6"]["user_auth_count_1h"],4)
        self.assertEqual(got["6"]["user_auth_count_5m"],2)
        self.assertEqual(got["6"]["user_failure_count_1h"],1)
        self.assertEqual(r.skipped_profile,3)
        self.assertEqual(r.events_scored,3)

    def test_other_entity_history(self):
        r=self.score([event(1,0,source_user="u2"),event(2,2001,source_computer="other"),
                      event(3,3600)])
        f=r.candidates[0].features
        self.assertEqual(f.user_auth_count_1h,1)
        self.assertEqual(f.source_auth_count_1h,1)
        self.assertEqual(f.destination_auth_count_1h,2)
        self.assertEqual(f.destination_unique_source_users_1h,2)
        self.assertEqual(r.skipped_warmup,2)

    def test_warmup_and_profile_no_inference(self):
        with patch.object(batch,"score_batch",side_effect=AssertionError("unexpected inference")):
            r=batch.score_submitted_batch(payload([event(1,0),event(2,3599),event(3,3600,result="Fail")]))
        self.assertEqual((r.events_scored,r.skipped_warmup,r.skipped_profile),(0,2,1))

    def test_repeatability_and_no_shared_history(self):
        e=[event(1,0),event(2,3600)]
        self.assertEqual(self.score(e),self.score(e))
        r=self.score([event(1,0),event(2,3600,source_user="other")])
        self.assertEqual(r.candidates[0].features.user_auth_count_1h,0)
        self.assertNotEqual(r.batch_sha256,self.score(e).batch_sha256)

    def test_model_hash_and_rank(self):
        r=self.score([event(1,0),event(2,3600),event(3,3600),event(4,3601)],"random_forest")
        self.assertEqual([c.event.event_id for c in r.candidates],["4","2","3"])
        self.assertEqual(r.candidates[0].assessment.model,"random_forest")
        self.assertFalse(r.independent_evaluation)
        self.assertIn("batch:",r.candidates[0].candidate_id)

    def test_reject_out_of_order_or_duplicates(self):
        for events in ([event(1,1),event(2,0)],[event(1,0),event(1,3600)]):
            with self.assertRaises(ValidationError): payload(events)

    def test_reject_extra_labels_missing_fields_and_float_timestamps(self):
        for bad in (event(1,0,ground_truth_label=1),event(1,1.0),event(1,0,source_user=" ")):
            with self.assertRaises(ValidationError): payload([bad])
        bad=event(1,0); del bad["source_user"]
        with self.assertRaises(ValidationError): payload([bad])

    def test_reject_batch_over_limit(self):
        with self.assertRaises(ValidationError): payload([event(i,i) for i in range(2001)])

    def test_api_batch_success_422_503(self):
        app=FastAPI()
        app.include_router(router)
        client=TestClient(app)
        body=payload([event(1,0),event(2,3600)]).model_dump()
        with patch.object(batch,"score_batch",side_effect=fake_score):
            res=client.post("/ml/score-batch",json=body)
        self.assertEqual(res.status_code,200)
        self.assertEqual(res.json()["events_scored"],1)
        res=client.post("/ml/score-batch",json={**body,"events":[]})
        self.assertEqual(res.status_code,422)
        with patch.object(batch,"score_batch",side_effect=ModelUnavailableError("private path")):
            res=client.post("/ml/score-batch",json=body)
        self.assertEqual(res.status_code,503)
        self.assertNotIn("private path",res.text)


if __name__=="__main__": unittest.main()

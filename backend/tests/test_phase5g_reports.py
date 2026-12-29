from unittest import TestCase
from unittest.mock import patch
from app.services import unified_chat as chat


def fixture(target="17"):
    pk = {"alert_id":int(target),"evidence_modality":"network"} if target.isdigit() else {"candidate_id":target,"evidence_modality":"authentication"}
    return dict(generation_status="deterministic",evidence_package=dict(pk, retrieval_status="complete_bounded_retrieval",alert_type="High Connection Volume"),
        verified_observations=["Stored detection count is 120 socket observations","retrieved_network_record_count is 120","experimental_risk_score is 0.9","decision_threshold is 0.5"],
        evidence_limitations=["Observations may repeat"], recommended_analyst_actions=["Review evidence"], supported_claims=4,total_claims=4)


class TestReportRegression(TestCase):
    def test_aliases_reuse_saved_report(self):
        data=fixture()
        ctx={"workspace":{"targets":["17"],"ranking":["17","18"],"saved_report":data}}
        with patch.object(chat,"investigate",side_effect=AssertionError("Unexpected retrieval")):
            for query in ("generate report","Generate a report","Hello, generate report","download report","export report","create a report","summary"):
                r=chat.route(query,ctx)
                self.assertEqual(r["retrieval_status"],"success")
                self.assertEqual(r["investigation"],data)
                self.assertEqual(r["ranking"],["17","18"])
                self.assertEqual(chat.context_for(r,77)["workspace"]["report_message"],77)
                self.assertIn("report ready",r["summary"])
    def test_no_report_without_context(self):
        for q in ("generate report","download report"):
            self.assertEqual(chat.route(q,{})["retrieval_status"],"failed")
    def test_concise_attack_question(self):
        d=fixture()
        r=chat.report("17","is this an attack",d)
        self.assertIn("does not establish malicious intent",r["summary"])
        self.assertNotIn("retrieved_network_record_count",r["summary"])
        self.assertEqual(r["investigation"],d)
    def test_wrong_saved_target_rejected(self):
        r=chat.dispatch("generate report",{"workspace":{"targets":["18"],"saved_report":fixture()}})
        self.assertEqual(r["retrieval_status"],"failed")
    def test_ml_score_followup(self):
        target="xgboost:lanl-auth:10"
        d=fixture(target)
        r=chat.report(target,"why was this flagged",d)
        self.assertIn("decision_threshold is 0.5",r["summary"])
        self.assertIn("Feature contributions are unavailable",r["summary"])
        self.assertEqual(r["investigation"],d)
    def test_comparison_fields(self):
        def ranked(name,n,flagged):
            return {"retrieval_status":"success","replay":{"model":name,"events_scored":434,"events_flagged":205}}
        with patch.object(chat,"ranked",side_effect=ranked):
            r=chat.route("compare the three models",{})
            self.assertEqual(len(r["comparison"]),3)
            self.assertIn("47.24%",r["summary"])
            self.assertNotIn("shown",r["summary"])

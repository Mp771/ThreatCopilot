from unittest import TestCase
from unittest.mock import patch
from app.services import unified_chat as chat


def sample(model,n,flagged):
    return dict(model=model,mode="offline_precomputed_feature_replay",cohort="lanl_primary_tier1_test",
        independent_evaluation=False,events_scored=434,events_flagged=30,matching_candidates=30 if flagged else 434,
        returned_candidates=n,candidates=[dict(candidate_id=f"{model}:lanl-auth:{i}",
            event=dict(event_id=f"lanl-auth:{i}",source_user="u",source_computer="A",destination_computer="B"),
            assessment=dict(model=model,flagged=True,decision_threshold=.5,risk_score=.97-i*.01))
            for i in range(1,n+1)])


class TestChat(TestCase):
    def test_soc_fallback(self):
        for q in ["Show failed VPN logins","17th February 2026","Show malware detected events","Show brute force attempts more than 2","hello"]:
            self.assertIsNone(chat.route(q,{}))
        self.assertEqual(chat.clean("hello , show malware events"),"Show malware detected events")

    @patch.object(chat,"replay",side_effect=sample)
    def test_ranking(self,run):
        for q,model in [("Show top 10 XGBoost candidates","xgboost"),("top 10 high-risk authentication events","xgboost"),
                        ("list random forest candidates","random_forest"),("Show events flagged by Logistic Regression","logistic_regression")]:
            d=chat.route(q,{})
            self.assertEqual(d["targets"][0],model+":lanl-auth:1")
            run.assert_called_with(model,10,"flagged" in q)

    @patch.object(chat,"replay",side_effect=sample)
    def test_compare(self,run):
        self.assertIn("Flag counts",chat.route("Compare the three models",{})["summary"])
        self.assertEqual(run.call_count,3)

    def test_no_context(self):
        for q in ("Investigate the first event","Show supporting evidence","Investigate rank 0","Generate a report"):
            self.assertEqual(chat.route(q,{})["targets"],[])

    @patch.object(chat,"report")
    def test_rank_resolution(self,report):
        ctx={"workspace":{"targets":["xgboost:lanl-auth:51","xgboost:lanl-auth:90"]}}
        report.return_value={}
        chat.route("Investigate rank 2",ctx)
        report.assert_called_once_with("xgboost:lanl-auth:90")
        self.assertEqual(chat.route("Investigate the first alert",ctx)["targets"],[])

    @patch.object(chat,"investigate")
    def test_alert_and_followup(self,get):
        get.return_value=dict(generation_status="deterministic",evidence_package=dict(evidence_modality="network",
            alert_id=17,retrieval_status="missing_detection_window"),verified_observations=[],evidence_limitations=["limited"],
            recommended_analyst_actions=[],supported_claims=1,total_claims=1)
        d=chat.route("Investigate alert #17",{})
        self.assertIn("missing_detection_window",d["summary"])
        self.assertEqual(d["targets"],["17"])
        self.assertIn("rule",chat.route("Why was this flagged?",{"workspace":d})["summary"])
        self.assertEqual(chat.dispatch("Investigate alert 18",{})["retrieval_status"],"failed")

    @patch.object(chat,"search")
    def test_time_and_port(self,get):
        get.return_value={"hits":{"total":{"value":800,"relation":"eq"},"hits":[
            {"_source":{"@timestamp":"t","remote_port":53,"remote_ip":"example","status":"TIME_WAIT"}}]}}
        d=chat.route("Show observations involving port 53",{})
        self.assertIn("1 matched",d["summary"])
        self.assertTrue(d["partial"])
        self.assertIn("0 matched",chat.route("Show established connections",{})["summary"])
        self.assertIn("example",chat.route("Which remote IP has the most observations?",{})["summary"])
        chat.route("Show my network activity in the last five minutes",{})
        self.assertEqual(get.call_args.kwargs["size"],500)

    @patch.object(chat,"search",return_value={"timed_out":True})
    def test_incomplete(self,get):
        self.assertEqual(chat.route("Show live connections",{})["retrieval_status"],"failed")

    @patch.object(chat,"search",return_value={"hits":{"total":0,"hits":[]}})
    def test_empty(self,get):
        self.assertIn("cannot establish safety",chat.route("Show connections from the last 5 minutes",{})["summary"])

    @patch.object(chat,"replay",side_effect=OSError("private detail"))
    def test_unavailable(self,run):
        r=chat.dispatch("Show XGBoost candidates",{})
        self.assertEqual(r["retrieval_status"],"failed")
        self.assertNotIn("private",r["summary"])

    def test_invalid_bounds(self):
        for q in ["Show top 999 XGBoost candidates","Show connections on port 70000","Start monitoring"]:
            self.assertEqual(chat.route(q,{})["retrieval_status"],"failed")

    def test_mismatched_candidate(self):
        r=sample("xgboost",1,False)
        r["candidates"][0]["candidate_id"]="random_forest:lanl-auth:1"
        with patch.object(chat,"replay",return_value=r):
            self.assertEqual(chat.dispatch("top 1 xgboost candidates",{})["retrieval_status"],"failed")

    @patch.object(chat,"investigate")
    def test_restore_saved_evidence(self,get):
        from unittest.mock import MagicMock
        cursor=MagicMock()
        data=dict(generation_status="deterministic",evidence_package=dict(evidence_modality="network",
            alert_id=17,retrieval_status="complete_bounded_retrieval"),verified_observations=[],evidence_limitations=[],
            recommended_analyst_actions=[],supported_claims=1,total_claims=1)
        get.return_value=data
        ctx={"workspace":{"targets":["17","18"]}}
        result=chat.route("investigate the first alert",ctx)
        cursor.fetchone.return_value=(result,)
        state=chat.restore(cursor,chat.context_for(result,80),7,4)
        cursor.execute.assert_called_once()
        self.assertEqual(cursor.execute.call_args.args[1],(7,4,80))
        follow=chat.route("show supporting evidence",state)
        self.assertEqual(follow["investigation"],data)
        get.assert_called_once_with("17")
        get.return_value=dict(data,evidence_package=dict(data["evidence_package"],alert_id=18))
        self.assertEqual(chat.route("investigate rank 2",chat.context_for(follow,81))["targets"],["18"])

    def test_no_stale_context_after_failure(self):
        self.assertEqual(chat.context_for(chat.issue("failed"),10),{})

    def test_missing_saved_message(self):
        from unittest.mock import MagicMock
        cur=MagicMock()
        cur.fetchone.return_value=None
        self.assertEqual(chat.restore(cur,{"workspace":{"report_message":17}},1,2),{})

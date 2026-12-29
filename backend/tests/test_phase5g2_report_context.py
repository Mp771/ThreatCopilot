from unittest import TestCase
from unittest.mock import patch, MagicMock
from app.services import unified_chat as chat
from app.services import conversation_service as cs


def package(target=17):
    return dict(generation_status="deterministic",evidence_package=dict(evidence_modality="network",
        alert_id=target,retrieval_status="complete_bounded_retrieval"),verified_observations=[],
        evidence_limitations=[],recommended_analyst_actions=[],supported_claims=1,total_claims=1)


class TestReportContext(TestCase):
    def setUp(self):
        self.data=package()
        self.saved={"workspace":{"targets":["17"],"ranking":["17","18"],"report_message":80,"saved_report":self.data}}
        self.unknown={"intent":"unsupported","retrieval_status":"unsupported","summary":"Unsupported or ambiguous security query. Try again."}

    def test_short_report(self):
        with patch.object(chat,"investigate",side_effect=AssertionError("Unexpected retrieval")):
            for q in ("report","Report!","please report","show report"):
                r=chat.route(q,self.saved)
                self.assertEqual(r["investigation"],self.data)
                self.assertEqual(r["ranking"],["17","18"])

    def test_unknown_buffer_retained(self):
        self.assertTrue(chat.retain_report_context("geenrate report",self.unknown,self.saved))

    def test_status_retained(self):
        self.assertTrue(chat.retain_report_context("monitoring status",{"source":"Live monitoring","retrieval_status":"success"},self.saved))

    def test_greeting_retained(self):
        self.assertTrue(chat.retain_report_context("hello",{"intent":"greeting","summary":"Hello"},self.saved))

    def test_failed_new_target_not_retained(self):
        for q in ("investigate alert 999","investigate rank 2","show VPN failures"):
            self.assertFalse(chat.retain_report_context(q,self.unknown,self.saved))

    def test_no_context_no_report(self):
        self.assertFalse(chat.retain_report_context("geenrate report",self.unknown,{}))
        self.assertEqual(chat.route("report",{})["retrieval_status"],"failed")

    def test_explicit_report_target(self):
        with patch.object(chat,"investigate",return_value=package(18)) as get:
            self.assertEqual(chat.route("report alert 18",self.saved)["targets"],["18"])
            get.assert_called_once_with("18")

    def test_send_turn_persists_buffer_without_context_overwrite(self):
        conn=MagicMock()
        cur=conn.cursor.return_value.__enter__.return_value
        previous={"workspace":{"targets":["17"],"ranking":["17"],"report_message":80}}
        q="geenrate report"
        cur.fetchall.return_value=[]
        cur.fetchone.side_effect=[(previous,),({"investigation":self.data},),(81,"user",q,None,None),(82,"assistant","retry",self.unknown,None)]
        with patch.object(cs,"get_connection",return_value=conn), patch.object(cs,"parse_query",return_value={}), patch.object(cs,"run_investigation",return_value=self.unknown):
            cs.send_turn(7,4,"test",q)
        updates=[call.args for call in cur.execute.call_args_list if call.args[0].strip().startswith("UPDATE conversations")]
        self.assertEqual(len(updates),1)
        self.assertNotIn("context=",updates[0][0])
        self.assertEqual(updates[0][1],(4,7))
        insert=[call.args[1] for call in cur.execute.call_args_list if "INSERT INTO conversation_messages" in call.args[0]]
        self.assertIn("Active investigation retained: 17",insert[1][3])

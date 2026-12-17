import unittest
import s8class as c
class Classes(unittest.TestCase):
    def test_every_known_error_has_a_class(self):
        for text,cls in [('AssertionError: TQ1','non_evaluable'),('ValueError: join incomplete','non_evaluable'),
            ('ValueError: hold before deletion: D-final.json','non_evaluable'),('AssertionError: early revision execution or invalid stage order','anomaly'),
            ('ValueError: local offset','non_evaluable'),('ValueError: syscall count','non_evaluable')]:
            self.assertEqual(c.classify_error(text)[0],cls,text)
    def test_truncated_agent_log_is_a_witness_failure_not_a_hold(self):
        # S8-R1-20261217-A held at S8-054 on a bare StopIteration when kubelet log rotation had dropped the provisional record.
        self.assertEqual(c.classify_error('ValueError: agent log lacks the startup provisional record of the leaf'),('non_evaluable','agent_log_incomplete'))
        self.assertIn('agent_log_incomplete',c.REASONS)
    def test_unknown_error_holds(self):
        self.assertEqual(c.classify_error('KeyError: surprise')[0],'unclassified')
    def test_unstarted_application_is_suspended_not_non_evaluable(self):
        self.assertEqual(c.classify_error('StartError',started=False),('suspended','start_failed_closed'))
    def test_report_classes(self):
        self.assertEqual(c.classify_report(dict(classification='effect')),('evaluable','effect'))
        self.assertEqual(c.classify_report(dict(classification='no_observed_effect')),('evaluable','no_observed_effect'))
        self.assertEqual(c.classify_report(dict(classification='inconclusive'))[0],'unclassified')
    def test_tally_and_series_verdict(self):
        items=[dict(**{'class':'evaluable','reason':'no_observed_effect'})]*8+[dict(**{'class':'non_evaluable','reason':'clock_bound'})]*2
        t=c.tally(items)
        self.assertEqual((t['planned'],t['evaluable'],t['non_evaluable'],t['realized']),(10,8,2,10))
        self.assertEqual(c.series_verdict(t),'usable')
        more=items+[dict(**{'class':'non_evaluable','reason':'trace_incomplete'})]
        self.assertEqual(c.series_verdict(c.tally(more)),'inconclusive')
        self.assertEqual(c.series_verdict(c.tally(items+[dict(**{'class':'anomaly','reason':'x'})])),'held')
        self.assertEqual(c.series_verdict(c.tally(items+[dict(**{'class':'unclassified','reason':'x'})])),'held')
    def test_suspended_counts_against_the_limit(self):
        items=[dict(**{'class':'evaluable','reason':'x'})]*7+[dict(**{'class':'suspended','reason':'x'})]*3
        self.assertEqual(c.series_verdict(c.tally(items)),'inconclusive')
if __name__=='__main__':unittest.main()

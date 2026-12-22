import tempfile
import unittest
from pathlib import Path
from score_review import TASKS, RATINGS, tasks, ratings


class Scoring(unittest.TestCase):
    def make(self, fields, body):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        p = Path(folder) / 'sample.csv'
        p.write_text(','.join(fields) + '\n' + body, encoding='utf8')
        return p

    def test_empty_is_not_success(self):
        self.assertIsNone(tasks(self.make(TASKS, ''))['median_seconds_saved'])
        self.assertEqual(0, ratings(self.make(RATINGS, ''))['paired'])

    def test_paired_success_only_timing(self):
        data = tasks(self.make(TASKS, 'p1,A,plain,30,1,0\np1,B,sitelens,40,1,0\n'
                              'p2,A,sitelens,1,1,1\np2,B,plain,60,1,0\np3,A,plain,15,1,0'))
        self.assertEqual((-10, 1, 1), (data['median_seconds_saved'], data['incomplete'],
                                      data['sitelens']['independent']))

    def test_reject_invalid_or_duplicate(self):
        for body in ['r,A,plain,nan,1,0', 'r,A,plain,5,1,0\nr,B,plain,3,1,0',
                     'r,B,plain,5,1,0\nr,B,sitelens,3,1,0', 'r,A,sitelens,3,,1']:
            with self.assertRaises(ValueError):
                tasks(self.make(TASKS, body))
        with self.assertRaises(ValueError):
            ratings(self.make(RATINGS, 'r,x,explain,1,1,1,0\n' * 2))

    def test_divided_opinion_not_a_pass(self):
        summary = ratings(self.make(RATINGS, 'r1,c,retest,1,1,1,0\nr2,c,retest,1,1,1,1\nr1,c,explain,1,1,1,0'))
        self.assertEqual([1,1,1,0], [summary[k] for k in
                          ('missing_second_review','disagreement','overclaim_flags','unanimous_pass')])

import tempfile
import unittest
from pathlib import Path
from arc_cli.procurement import ProcurementStore

NOW='2026-12-09T18:00:00+00:00'
LATER='2026-12-10T18:00:00+00:00'
URL='https://example.invalid/portal'


def record(id='1', **overrides):
    return dict(dict(external_id=id,title='Synthetic workshop',source_url=URL+'/'+id,deadline='2027-01-07T15:00:00-07:00',requirements_complete=True,requirements=[dict(id='r1',key='experience_years',operator='gte',expected=3,evidence='synthetic section 1',stage='initial',mandatory=True),dict(id='r2',key='insurance',operator='eq',expected=True,evidence='synthetic section 2',stage='onboarding',mandatory=True)],fields=[dict(id='f1',key='company_name',evidence='synthetic field 1',founder_only=False),dict(id='f2',key='signature',evidence='synthetic field 2',founder_only=True)]),**overrides)


class ProcurementTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'test.db'; self.s=ProcurementStore(self.path); self.addCleanup(lambda:self.s.close())
    def ingest(self,*records,**kw): self.s.ingest('fixture',URL,list(records),kw.pop('at',NOW),**kw)
    def claim(self,k,v,**kw): self.s.claim(kw.pop('tenant','a'),k,value=v,evidence='synthetic proof',verified=kw.pop('verified',True),**kw)
    def report(self,tenant='a',at=NOW): return self.s.run(tenant,as_of=at)
    def test_grouped_blockers(self):
        self.ingest(record('1'),record('2')); r=self.report(); self.assertEqual(len(r['founder_queue']),3); self.assertTrue(all(len(x['opportunities'])==2 for x in r['founder_queue']))
    def test_reuse(self):
        self.ingest(record('1'),record('2')); self.claim('experience_years',4); self.claim('company_name','Synthetic LLC'); r=self.report(); self.assertEqual([x['key'] for x in r['founder_queue']],['signature']); self.assertTrue(all(x['fields']['f1']['value']=='Synthetic LLC' for x in r['applications']))
    def test_tenant_isolation(self):
        self.ingest(record()); self.claim('company_name','Synthetic LLC'); self.assertEqual(self.report('b')['applications'][0]['fields'],{})
    def test_verified_negative(self):
        self.ingest(record()); self.claim('experience_years',1); r=self.report(); self.assertEqual(r['applications'][0]['state'],'ineligible'); self.assertEqual(r['founder_queue'],[])
    def test_unverified(self):
        self.ingest(record()); self.claim('experience_years',4,verified=False); self.assertEqual(self.report()['applications'][0]['assessments'][0]['verdict'],'unknown')
    def test_expiry(self):
        self.ingest(record()); self.claim('experience_years',4,expires=NOW); self.assertEqual(self.report()['applications'][0]['assessments'][0]['verdict'],'unknown')
    def test_onboarding_is_not_initial(self):
        self.ingest(record(fields=[])); self.claim('experience_years',4); self.assertEqual(self.report()['applications'][0]['state'],'prepared')
    def test_signature_never_autofilled(self):
        self.ingest(record()); self.claim('signature','synthetic'); self.assertNotIn('f2',self.report()['applications'][0]['fields'])
    def test_incomplete_requirements(self):
        self.ingest(record(requirements_complete=False,requirements=[],fields=[])); self.assertEqual(self.report()['applications'][0]['state'],'needs_review')
    def test_closed(self):
        self.ingest(record(deadline=NOW)); self.assertEqual(self.report()['applications'][0]['state'],'closed')
    def test_addendum_changes_fingerprint(self):
        self.ingest(record()); a=self.report()['applications'][0]; self.ingest(record(title='amended'),at=LATER); b=self.report(at=LATER)['applications'][0]; self.assertNotEqual(a['fingerprint'],b['fingerprint'])
    def test_stale_ingestion_rejected(self):
        self.ingest(record(),at=LATER); self.assertRaises(ValueError,self.ingest,record()); self.assertEqual(self.report(at=LATER)['applications'][0]['title'],'Synthetic workshop')
    def test_partial_preserves_other_records(self):
        self.ingest(record('1'),record('2')); self.ingest(record('1'),at=LATER); self.assertEqual(len(self.report(at=LATER)['applications']),2)
    def test_failure_disclosed(self):
        self.ingest(record()); self.ingest(at=LATER,coverage='failed'); r=self.report(at=LATER); self.assertEqual(r['coverage'][0]['coverage'],'failed'); self.assertIn('source_unavailable',[b['key'] for b in r['applications'][0]['blockers']])
    def test_idempotent_draft_and_restart(self):
        self.ingest(record()); a=self.report(); self.s.close(); self.s=ProcurementStore(self.path); self.assertEqual(a,self.report()); self.assertEqual(self.s.db.execute('SELECT count(*) FROM procurement_drafts').fetchone()[0],1)
    def test_no_external_execution(self):
        self.ingest(record()); self.assertIs(self.report()['external_execution_enabled'],False)
    def test_numeric_bool_not_number(self):
        self.ingest(record()); self.claim('experience_years',True); self.assertEqual(self.report()['applications'][0]['assessments'][0]['verdict'],'fail')

if __name__=='__main__': unittest.main()

import csv, json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from prepare_case02 import prepare, utc, canonical_path
from prepare_case02_plaso import prepare as quality_gate
from src.pipeline import run_pipeline
from src import ui_data
from src.ui_manual_review import load_manual_candidates, manual_findings_for_export
from src.report_generator import ReportGenerator
from src.evidence_enrichment import find_enrichment
from streamlit.testing.v1 import AppTest
from src import app as app_config


def write_csv(path, row):
    with path.open('w', newline='', encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(row));writer.writeheader();writer.writerow(row)


def make_manifest(root, sources, mappings=None):
    cfg={'case_id':'CASE02','acquisition_reference':'CASE02-SYNTHETIC-ACQUISITION',
         'device_mappings':mappings or [],'sources':sources}
    path=root/'cfg.json';path.write_text(json.dumps(cfg),encoding='utf-8');return path

class Case02IngestionTests(unittest.TestCase):
    def test_offset(self):
        self.assertEqual(utc('2020-09-18 12:00:00',-360),'2020-09-18T18:00:00+00:00')
        self.assertEqual(utc('2020-09-18T18:00:00Z',None),'2020-09-18T18:00:00+00:00')
        with self.assertRaises(ValueError):utc('2020-09-18 12:00:00',None)
    def test_mapping_boundary(self):
        maps=[{'device':r'\DEVICE\HARDDISKVOLUME2','drive':'C:','evidence_reference':'synthetic fixture'}]
        self.assertEqual(canonical_path(r'\DEVICE\HARDDISKVOLUME2\foo',maps),r'C:\foo')
        self.assertEqual(canonical_path(r'\DEVICE\HARDDISKVOLUME20\foo',maps),r'\DEVICE\HARDDISKVOLUME20\foo')
    def test_canonical_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            source=root/'pf.csv'
            row={'SourceFilename':r'X:\Windows\Prefetch\DEMO.pf','FullPath':r'\DEVICE\HARDDISKVOLUME9\DEMO.EXE','ExecutableName':'DEMO.EXE','LastRun':'2020-09-18 12:00:00','FilesLoaded':r'\DEVICE\HARDDISKVOLUME9\test.txt','PreviousRun0':'0000-01-01 00:00:00','RunCount':'1'}
            with source.open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=row);w.writeheader();w.writerow(row)
            cfg={'case_id':'CASE02','acquisition_reference':'SYNTHETIC FIXTURE ONLY','sources':[{'parser':'pecmd','csv':'pf.csv','parser_version':'fixture','source_scope':'synthetic','naive_offset_minutes':0}]}
            (root/'cfg.json').write_text(json.dumps(cfg))
            s=prepare(root/'cfg.json',root/'out');self.assertEqual(s['events'],1);self.assertEqual(s['rejected'],1)
            with (root/'out/case02_events.csv').open() as f:e=next(csv.DictReader(f))
            self.assertEqual(e['case_id'],'CASE02');self.assertEqual(e['username'],'');self.assertEqual(e['user_sid'],'');self.assertEqual(e['target_path'],row['FullPath']);self.assertIn('pf.csv:record=1',e['evidence_reference'])
            with self.assertRaises(FileExistsError):prepare(root/'cfg.json',root/'out')
    def test_quality_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'desktop_full.csv'
            row={'datetime':'2020-09-18T18:00:00+00:00','timestamp_desc':'Last Time Executed','source':'LOG','source_long':'Windows','message':'fixture','parser':'prefetch','data_type':'windows:prefetch:execution','display_name':'fixture.pf','tag':''}
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=row);w.writeheader();w.writerow(row);w.writerow({**row,'datetime':'0000-01-01T00:00:00+00:00'})
            s=quality_gate(p,root/'out');self.assertEqual(s['valid_records'],1);self.assertEqual(s['quarantined_records'],1)
            with (root/'out/CASE02_plaso_valid.csv').open() as f:e=next(csv.DictReader(f))
            self.assertEqual(e['source_csv'],'desktop_full.csv');self.assertEqual(e['source_record'],'1')
    def test_recycle_sid_not_actor(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'rb.csv'
            row={'SourceName':r'X:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$I123.txt','FileName':r'C:\demo.txt','DeletedOn':'2020-09-18T18:00:00Z'}
            with p.open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=row);w.writeheader();w.writerow(row)
            cfg={'case_id':'CASE02','acquisition_reference':'SYNTHETIC FIXTURE ONLY','sources':[{'parser':'rbcmd','csv':'rb.csv','parser_version':'fixture','source_scope':'synthetic','naive_offset_minutes':None}]}
            (root/'cfg.json').write_text(json.dumps(cfg));prepare(root/'cfg.json',root/'out')
            with (root/'out/case02_events.csv').open() as f:e=next(csv.DictReader(f))
            self.assertEqual(e['timestamp_type'],'RecycleBin_DeletionTime');self.assertEqual(e['username'],'');self.assertEqual(e['user_sid'],'S-1-5-21-1-2-3-1001')
            self.assertEqual(json.loads(e['extra_attributes'])['actor_basis'],'recycle_bin_sid_context')

    def test_all_canonical_artifact_adapters_and_case_isolation(self):
        """Synthetic parser rows cover all six CASE02 canonical adapters."""
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); stamp='2020-09-18T18:00:00+00:00'
            fixtures={
                'pecmd': {'SourceFilename':r'X:\Windows\Prefetch\DEMO.pf','FullPath':r'\DEVICE\HARDDISKVOLUME9\Users\CASE01_Informant\DEMO.EXE','ExecutableName':'DEMO.EXE','LastRun':stamp,'FilesLoaded':r'\DEVICE\HARDDISKVOLUME9\Users\CASE01_Informant\note.txt','RunCount':'1'},
                'lecmd': {'SourceFile':r'X:\Users\CASE01_Informant\Recent\demo.lnk','LocalPath':r'C:\Users\CASE01_Informant\Desktop\demo.docx','NetworkPath':'','CommonPath':'','TargetIDAbsolutePath':'','SourceModified':stamp,'TargetModified':stamp},
                'jlecmd': {'SourceFile':r'X:\Users\CASE01_Informant\AutomaticDestinations\demo.automaticDestinations-ms','Path':r'C:\Users\CASE01_Informant\Desktop\demo.docx','LastModified':stamp,'EntryNumber':'1'},
                'sbecmd': {'SourceFile':r'X:\Users\CASE01_Informant\UsrClass.dat','AbsolutePath':r'C:\Users\CASE01_Informant\Desktop','BagPath':'1','FirstInteracted':stamp,'LastInteracted':stamp,'LastWriteTime':stamp},
                'registry': {'source_hive':'SYSTEM','key_path':r'ControlSet001\Services\USBSTOR','timestamp_utc':stamp,'timestamp_meaning':'key_last_write','item':'USB device','detail':'synthetic fixture'},
                'rbcmd': {'SourceName':r'X:\$Recycle.Bin\S-1-5-21-99-88-77-1001\$IABC','FileName':r'C:\Users\CASE01_Informant\Desktop\deleted.docx','DeletedOn':stamp},
            }
            sources=[]
            for parser,row in fixtures.items():
                name=f'{parser}.csv';write_csv(root/name,row)
                sources.append({'parser':parser,'csv':name,'parser_version':'synthetic-fixture',
                                'source_scope':'synthetic only','naive_offset_minutes':None})
            mapping={'device':r'\DEVICE\HARDDISKVOLUME9','drive':'D:',
                     'evidence_reference':'CASE02 synthetic volume map'}
            manifest=make_manifest(root,sources,[mapping])
            prepare(manifest,root/'prepared')
            events_path=root/'prepared'/'case02_events.csv'
            with events_path.open(encoding='utf-8',newline='') as f: rows=list(csv.DictReader(f))
            self.assertEqual({r['artifact_source'] for r in rows},
                             {'Prefetch','LNK','JumpLists','ShellBags','Registry','RecycleBin'})
            self.assertTrue(all(r['case_id']=='CASE02' for r in rows))
            self.assertTrue(all('CASE01_plaso' not in r['evidence_reference'] for r in rows))
            self.assertTrue(all(r['username']=='' for r in rows))
            self.assertTrue(all('CASE01_Informant' not in (r['username'] or '') for r in rows))
            self.assertTrue(all('CASE01-SB' not in r['evidence_reference'] for r in rows))
            pref=next(r for r in rows if r['artifact_source']=='Prefetch')
            self.assertTrue(pref['target_path'].startswith('D:'))
            self.assertIn('CASE02 synthetic volume map',pref['extra_attributes'])
            self.assertTrue(all(':record=' in r['evidence_reference'] for r in rows))
            self.assertFalse(any('CASE01_plaso_full.csv' in r['evidence_reference'] or
                                 'case01_supporting_events.csv' in r['evidence_reference'] or
                                 'case01_shellbags_events.csv' in r['evidence_reference'] for r in rows))

    def test_case02_pipeline_sqlite_ui_manual_review_reporting_and_enrichment(self):
        """Synthetic events flow through canonical DB, UI data, manual review and report."""
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);row={'SourceFilename':r'X:\Windows\Prefetch\DEMO.pf',
                'FullPath':r'C:\Users\CASE01_Informant\DEMO.EXE','ExecutableName':'DEMO.EXE',
                'LastRun':'2020-09-18T18:00:00+00:00','FilesLoaded':'','RunCount':'1'}
            write_csv(root/'pf.csv',row)
            cfg=make_manifest(root,[{'parser':'pecmd','csv':'pf.csv','parser_version':'fixture',
                'source_scope':'synthetic','naive_offset_minutes':None}])
            prepare(cfg,root/'prepared')
            db=root/'CASE02'/'timeline.db'
            run_pipeline(str(root/'prepared'/'case02_events.csv'),str(root/'normalized.json'),
                database_file=str(db),case_id='CASE02',source_label='case02-synthetic')
            summary=ui_data.load_summary(str(db))
            self.assertEqual(summary.total,1);self.assertEqual(summary.case_ids,['CASE02'])
            event=ui_data.load_matching(str(db),{'case_id':'CASE02'})[0]
            self.assertIsNone(event.username);self.assertIsNone(event.user_sid)
            self.assertTrue(event.evidence_reference.startswith('pf.csv:record=1'))
            self.assertEqual(load_manual_candidates('CASE02'),[])
            self.assertEqual(manual_findings_for_export([event]),[])
            html=ReportGenerator.generate_html_report([event],[],case_id='CASE02')
            self.assertIn('CASE02',html);self.assertNotIn('CASE01-C1',html)
            self.assertEqual(find_enrichment(str(db),'CASE02',[event]),[])
            findings=root/'findings.json';findings.write_text('[]',encoding='utf-8')
            app=AppTest.from_file(str(Path(__file__).resolve().parents[1]/'src'/'app.py'),
                                  default_timeout=60)
            app.session_state['database']=str(db);app.session_state['findings']=str(findings)
            app.run()
            self.assertFalse(app.exception)
            self.assertTrue(any('No manual candidates for this case.' in item.value for item in app.info))
            self.assertEqual(app.selectbox(key='filter_case').value,'CASE02')
            self.assertEqual(app_config.DEFAULT_DATABASE,'results/CASE01/timeline.db')
            self.assertEqual(app_config.DEFAULT_FINDINGS,'results/CASE01/findings.json')

    def test_case02_plaso_provenance_is_source_specific(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);p=root/'desktop.csv'
            row={'datetime':'2020-09-18T18:00:00+00:00','timestamp_desc':'Last Time Executed',
                'source':'LOG','source_long':'Windows','message':'fixture','parser':'prefetch',
                'data_type':'windows:prefetch:execution','display_name':'prefetch.pf','tag':''}
            write_csv(p,row);quality_gate(p,root/'quality')
            with (root/'quality'/'CASE02_plaso_valid.csv').open(encoding='utf-8',newline='') as f:
                good=next(csv.DictReader(f))
            from src.plaso_adapter import normalize_plaso_export_record
            with self.assertRaisesRegex(ValueError,'explicit source_csv'):
                normalize_plaso_export_record({'source_record':'1',**row},case_id='CASE02')
            good['source_record']=int(good['source_record'])
            event=normalize_plaso_export_record(good,case_id='CASE02')
            self.assertEqual(event.case_id,'CASE02')
            self.assertIn('desktop.csv:record=1',event.evidence_reference)
            self.assertNotIn('CASE01_plaso_full.csv',event.evidence_reference)
            self.assertEqual(event.username,None);self.assertEqual(event.user_sid,None)
if __name__=='__main__':unittest.main()

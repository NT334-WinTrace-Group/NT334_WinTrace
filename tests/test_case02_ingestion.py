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
from src.normalizer import PlasoNormalizer
from src.plaso_adapter import normalize_plaso_export_record
from src.correlation import _is_interaction_timestamp
from src.cross_validation import _is_user_interaction
from src.storage import TimelineStore


def write_csv(path, row):
    with path.open('w', newline='', encoding='utf-8') as f:
        writer=csv.DictWriter(f,fieldnames=list(row));writer.writeheader();writer.writerow(row)


def make_manifest(root, sources, mappings=None):
    cfg={'case_id':'CASE02','acquisition_reference':'CASE02-SYNTHETIC-ACQUISITION',
         'device_mappings':mappings or [],'sources':sources}
    path=root/'cfg.json';path.write_text(json.dumps(cfg),encoding='utf-8');return path

class Case02IngestionTests(unittest.TestCase):
    def test_sqlite_keeps_case02_separate_from_unscoped_events(self):
        row = {'timestamp': '2020-09-18T18:00:00Z', 'event_id': 'unscoped-fixture'}
        legacy = PlasoNormalizer.normalize_record(row, 1)
        scoped = PlasoNormalizer.normalize_record(row, 1, case_id='CASE02')
        with tempfile.TemporaryDirectory() as directory:
            with TimelineStore(str(Path(directory) / 'timeline.db')) as store:
                self.assertEqual(store.insert_events([legacy]), 1)
                self.assertEqual(store.insert_events([scoped]), 1)
                self.assertEqual(store.insert_events([scoped]), 0)
                self.assertEqual(store.count(), 2)
                scoped.extra_attributes['case_id'] = 'CASE01'
                with self.assertRaisesRegex(ValueError, 'Conflicting case IDs'):
                    store.insert_events([scoped])

    def test_case_identity_and_metadata_guards(self):
        row = {
            'timestamp': '2020-09-18T18:00:00Z',
            'source_file': r'X:\Users\profile\Recent\demo.lnk',
            'message': r'C:\Users\target\demo.docx',
            'artifact_source': 'LNK',
            'timestamp_type': 'LNK_TargetAccessed',
        }
        for args in (
            ({**row, 'case_id': 'CASE01'}, 'CASE02'),
            ({**row, 'event_id': 'CASE01-test'}, 'CASE02'),
            ({**row, 'extra_attributes': '{"case_id":"CASE01"}'}, 'CASE02'),
            ({**row, 'evidence_reference': 'CASE01_plaso_full.csv:record=1'}, 'CASE02'),
        ):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, 'Conflicting'):
                PlasoNormalizer.normalize_record(args[0], 1, case_id=args[1])
        event = PlasoNormalizer.normalize_record(row, 1, case_id='CASE02')
        self.assertIsNone(event.username)
        self.assertIsNone(event.user_sid)
        self.assertFalse(_is_interaction_timestamp(event))
        self.assertFalse(_is_user_interaction(event))

    def test_offset(self):
        self.assertEqual(utc('2020-09-18 12:00:00',-360),'2020-09-18T18:00:00+00:00')
        self.assertEqual(utc('2020-09-18T18:00:00Z',None),'2020-09-18T18:00:00+00:00')
        with self.assertRaises(ValueError):utc('2020-09-18 12:00:00',None)
        for value in ('2020-09-18', '2020-09-18T18:00Z', '1601-01-01T00:00:00Z'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                utc(value, 0)
        self.assertEqual(utc('2020-11-01T01:30:00-06:00', None), '2020-11-01T07:30:00+00:00')
        self.assertEqual(utc('2020-11-01T01:30:00-07:00', None), '2020-11-01T08:30:00+00:00')

    def test_csv_source_order_duplicate_content_and_previous_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            row = {
                'SourceFilename': r'X:\Windows\Prefetch\DEMO.pf',
                'FullPath': r'C:\DEMO.EXE', 'ExecutableName': 'DEMO.EXE',
                'FilesLoaded': r'C:\demo.txt', 'LastRun': '2020-09-18T18:00:00Z',
                'PreviousRun0': '2020-09-17T18:00:00Z',
            }
            sources = []
            for name in ('a', 'b'):
                (root / name).mkdir()
                write_csv(root / name / 'prefetch.csv', {**row, 'SourceFilename': row['SourceFilename'] + name})
                sources.append({'parser': 'pecmd', 'csv': f'{name}/prefetch.csv',
                                'parser_version': 'fixture', 'source_scope': 'fixture'})
            for index, order in enumerate((sources, sources[::-1])):
                output = root / f'out-{index}'
                prepare(make_manifest(root, order), output)
                with (output / 'case02_events.csv').open(encoding='utf-8', newline='') as handle:
                    rows = list(csv.DictReader(handle))
                ids = {event['event_id'] for event in rows}
                self.assertEqual(len(ids), 4)
                if index:
                    self.assertEqual(ids, first_ids)
                first_ids = ids
                previous = next(event for event in rows if event['timestamp_type'] == 'Prefetch_PreviousRun')
                self.assertNotIn('referenced_files', json.loads(previous['extra_attributes']))
            (root / 'b/prefetch.csv').write_bytes((root / 'a/prefetch.csv').read_bytes())
            with self.assertRaisesRegex(ValueError, 'Duplicate CSV content'):
                prepare(make_manifest(root, sources), root / 'duplicates')

    def test_plaso_identity_includes_export_hash(self):
        row = {'source_csv': 'desktop.csv', 'source_record': '7', 'case_id': 'CASE02',
               'datetime': '2020-09-18T18:00:00Z', 'timestamp_desc': 'Last Time Executed',
               'parser': 'prefetch', 'data_type': 'windows:prefetch:execution',
               'display_name': 'demo.pf'}
        first = normalize_plaso_export_record({**row, 'source_csv_sha256': 'a' * 64})
        second = normalize_plaso_export_record({**row, 'source_csv_sha256': 'b' * 64})
        self.assertNotEqual(first.event_id, second.event_id)
        self.assertIn('a' * 64, first.evidence_reference)
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            normalize_plaso_export_record(row, case_id='CASE01')
    def test_mapping_boundary(self):
        maps=[{'device':r'\DEVICE\HARDDISKVOLUME2','drive':'C:','evidence_reference':'synthetic fixture'}]
        self.assertEqual(canonical_path(r'\DEVICE\HARDDISKVOLUME2\foo',maps),r'C:\foo')
        self.assertEqual(canonical_path(r'\DEVICE\HARDDISKVOLUME20\foo',maps),r'\DEVICE\HARDDISKVOLUME20\foo')

    def test_duplicate_device_mapping_is_rejected(self):
        mapping = {'device': r'\VOLUME{0000000000000001-00000002}', 'drive': 'C:',
                   'evidence_reference': 'synthetic fixture'}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = make_manifest(root, [], [mapping, {**mapping, 'drive': 'D:'}])
            with self.assertRaisesRegex(ValueError, 'Duplicate or conflicting volume'):
                prepare(cfg, root / 'out')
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
            self.assertEqual(e['timestamp_type'],'RecycleBin_DeletionTime');self.assertEqual(e['username'],'');self.assertEqual(e['user_sid'],'')
            self.assertEqual(json.loads(e['extra_attributes'])['recycle_bin_sid'],'S-1-5-21-1-2-3-1001')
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

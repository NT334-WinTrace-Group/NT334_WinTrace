"""CASE02 psort quality gate. Explicit source CSV identity and logical record IDs."""
import argparse,csv,json,hashlib,sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.schema import parse_evidence_timestamp
FIELDS={'datetime','timestamp_desc','source','source_long','message','parser','data_type','display_name','tag'}

def prepare(source, output, *, raw_inventory=None, plaso_version=None):
    source=Path(source).resolve(strict=True);output=Path(output).resolve()
    if output.exists(): raise FileExistsError('Use new output directory')
    csv.field_size_limit(2**31-1)
    h=hashlib.sha256()
    with source.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    sha=h.hexdigest();good=bad=0
    artifacts = None
    if raw_inventory is not None:
        inventory = json.loads(Path(raw_inventory).read_text(encoding='utf-8-sig'))
        artifacts = {entry['image_path']: entry['sha256'] for entry in inventory['artifacts']}
    by_type = Counter()
    rejection_reasons = Counter()
    with source.open(encoding='utf-8-sig',newline='') as f:
        r=csv.DictReader(f);header=r.fieldnames or []
        provenance_fields = ['source_record','source_csv','source_csv_path','source_csv_sha256','case_id']
        if artifacts is not None:
            provenance_fields.extend(['raw_artifact_path', 'raw_artifact_sha256'])
        if plaso_version:
            provenance_fields.append('plaso_version')
        if not FIELDS.issubset(header) or len(set(header))!=len(header) or (set(provenance_fields)|{'rejection_reason'})&set(header):raise ValueError('Unexpected psort header')
        output.mkdir(parents=True,exist_ok=False)
        fields=header+provenance_fields
        try:
            with (output/'CASE02_plaso_valid.csv').open('x',encoding='utf-8',newline='') as g,(output/'CASE02_plaso_quarantine.csv').open('x',encoding='utf-8',newline='') as b:
                gw=csv.DictWriter(g,fieldnames=fields);bw=csv.DictWriter(b,fieldnames=fields+['rejection_reason']);gw.writeheader();bw.writeheader()
                for i,row in enumerate(r,1):
                    row.update(source_record=i,source_csv=source.name,source_csv_path=str(source),
                               source_csv_sha256=sha,case_id='CASE02')
                    if plaso_version:
                        row['plaso_version'] = plaso_version
                    try:
                        if None in row or any(v is None for v in row.values()):
                            row.pop(None, None)
                            raise ValueError('Malformed logical record')
                        if not row['display_name'].strip():
                            raise ValueError('Missing artifact display_name')
                        if artifacts is not None:
                            display_name = row['display_name']
                            prefix = 'OS:/evidence'
                            raw_path = display_name[len(prefix):] if display_name.startswith(prefix + '/') else ''
                            if raw_path not in artifacts:
                                raise ValueError('Artifact display_name not present in acquisition inventory')
                            row.update(raw_artifact_path=raw_path, raw_artifact_sha256=artifacts[raw_path])
                        parse_evidence_timestamp(row['datetime'])
                    except (ValueError,OverflowError) as exc:
                        bw.writerow({**row,'rejection_reason':str(exc)});bad+=1
                        rejection_reasons[str(exc)] += 1
                    else:
                        gw.writerow(row)
                        good += 1
                        by_type[row['data_type']] += 1
        except BaseException:
            for name in ('CASE02_plaso_valid.csv','CASE02_plaso_quarantine.csv'):(output/name).unlink(missing_ok=True)
            output.rmdir();raise
    summary={'source':str(source),'sha256':sha,'total_input':good+bad,'valid_records':good,
             'quarantined_records':bad,'valid_by_data_type':dict(by_type),
             'quarantine_by_reason':dict(rejection_reasons),'plaso_version':plaso_version}
    (output/'quality_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8');return summary
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--raw-inventory', type=Path)
    parser.add_argument('--plaso-version')
    args=parser.parse_args()
    print(json.dumps(prepare(args.source, args.output, raw_inventory=args.raw_inventory,
                             plaso_version=args.plaso_version), indent=2))

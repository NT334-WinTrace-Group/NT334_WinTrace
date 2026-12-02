"""CASE02 psort quality gate. Explicit source CSV identity and logical record IDs."""
import argparse,csv,json,hashlib
from datetime import datetime, timezone
from pathlib import Path
FIELDS={'datetime','timestamp_desc','source','source_long','message','parser','data_type','display_name','tag'}

def prepare(source,output):
    source=Path(source).resolve(strict=True);output=Path(output).resolve()
    if output.exists(): raise FileExistsError('Use new output directory')
    csv.field_size_limit(2**31-1)
    h=hashlib.sha256()
    with source.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    sha=h.hexdigest();good=bad=0
    with source.open(encoding='utf-8-sig',newline='') as f:
        r=csv.DictReader(f);header=r.fieldnames or []
        if not FIELDS.issubset(header) or len(set(header))!=len(header) or {'source_record','source_csv','source_csv_sha256','rejection_reason'}&set(header):raise ValueError('Unexpected psort header')
        output.mkdir(parents=True,exist_ok=False)
        fields=header+['source_record','source_csv','source_csv_sha256']
        try:
            with (output/'CASE02_plaso_valid.csv').open('x',encoding='utf-8',newline='') as g,(output/'CASE02_plaso_quarantine.csv').open('x',encoding='utf-8',newline='') as b:
                gw=csv.DictWriter(g,fieldnames=fields);bw=csv.DictWriter(b,fieldnames=fields+['rejection_reason']);gw.writeheader();bw.writeheader()
                for i,row in enumerate(r,1):
                    if None in row or any(v is None for v in row.values()):raise ValueError(f'Malformed record {i}')
                    row.update(source_record=i,source_csv=source.name,source_csv_sha256=sha)
                    try:
                        dt=datetime.fromisoformat(row['datetime'].replace('Z','+00:00'))
                        if dt.tzinfo is None:raise ValueError('Missing timezone: export explicit UTC offset')
                        dt.astimezone(timezone.utc)
                    except (ValueError,OverflowError) as exc:
                        bw.writerow({**row,'rejection_reason':str(exc)});bad+=1
                    else:gw.writerow(row);good+=1
        except BaseException:
            for name in ('CASE02_plaso_valid.csv','CASE02_plaso_quarantine.csv'):(output/name).unlink(missing_ok=True)
            output.rmdir();raise
    summary={'source':str(source),'sha256':sha,'total_input':good+bad,'valid_records':good,'quarantined_records':bad}
    (output/'quality_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8');return summary
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('source');p.add_argument('output');a=p.parse_args();print(json.dumps(prepare(a.source,a.output),indent=2))

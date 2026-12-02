"""Conservative CASE02 ingestion from explicitly inventoried EZ Tools CSVs.
No CASE01 user, SID, volume or action labels are inherited. Standard library only.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, ntpath, re
from datetime import datetime, timezone, timedelta
from pathlib import Path

FIELDS = 'event_id timestamp timestamp_desc timestamp_type artifact_source source_file target_path evidence_reference message data_type parser user_sid username confidence_level validation_status case_id extra_attributes'.split()
HEADERS = {
    'pecmd': {'SourceFilename','FullPath','ExecutableName','LastRun','FilesLoaded'},
    'lecmd': {'SourceFile','LocalPath','NetworkPath','CommonPath','TargetIDAbsolutePath','SourceModified'},
    'jlecmd': {'SourceFile','Path','LastModified','EntryNumber'},
    'sbecmd': {'SourceFile','AbsolutePath','BagPath','FirstInteracted','LastInteracted','LastWriteTime'},
    'rbcmd': {'SourceName','FileName','DeletedOn'},
    'registry': {'source_hive','key_path','timestamp_utc','timestamp_meaning','item','detail'},
}
ART = {'pecmd':'Prefetch','lecmd':'LNK','jlecmd':'JumpLists','sbecmd':'ShellBags','rbcmd':'RecycleBin','registry':'Registry'}
DTYPE = {'pecmd':'windows:prefetch:execution','lecmd':'windows:lnk:link','jlecmd':'windows:jumplist:destlist','sbecmd':'windows:registry:bagmru','rbcmd':'windows:recycle_bin:deletion','registry':'windows:registry:key'}

def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024), b''): h.update(chunk)
    return h.hexdigest()

def utc(value, offset):
    d=datetime.fromisoformat(value.strip().replace('Z','+00:00'))
    if d.tzinfo is None:
        if offset is None: raise ValueError('Naive timestamp: explicitly document parser output offset')
        d=d.replace(tzinfo=timezone(timedelta(minutes=offset)))
    return d.astimezone(timezone.utc).isoformat()

def canonical_path(path, mappings):
    # Only explicitly evidenced device prefixes, never the analyst mount drive.
    for item in mappings:
        prefix=item['device'].rstrip('\\')
        if path.casefold().startswith(prefix.casefold()+'\\'):
            return item['drive']+path[len(prefix):]
    return path

def lnk_target(row):
    if row.get('LocalPath'): return row['LocalPath']
    if row.get('NetworkPath'):
        root=row['NetworkPath'].rstrip('\\'); rest=row.get('CommonPath','').lstrip('\\')
        return root+'\\'+rest if rest else root
    return row.get('TargetIDAbsolutePath','')

def prepare(manifest_path, output_dir):
    manifest_path=Path(manifest_path).resolve(); cfg=json.loads(manifest_path.read_text(encoding='utf-8-sig'))
    if cfg.get('case_id')!='CASE02': raise ValueError('Only CASE02 is accepted by this experimental importer')
    if not cfg.get('acquisition_reference'): raise ValueError('Record verified acquisition reference first')
    maps=cfg.get('device_mappings',[])
    for m in maps:
        if not m.get('evidence_reference') or not re.fullmatch(r'[A-Za-z]:',m.get('drive','')) or not m.get('device','').upper().startswith('\\DEVICE\\HARDDISKVOLUME'):
            raise ValueError('Device mapping requires explicit evidence, device prefix and drive letter')
    sources=cfg.get('sources',[])
    if not sources: raise ValueError('No inventoried CSV sources; do not invent evidence')
    out=Path(output_dir).resolve()
    if out.exists(): raise FileExistsError(f'Use a new output directory: {out}')
    events=[]; rejects=[]; inventory=[]; seen=set(); counters={}
    csv.field_size_limit(2**31-1)
    for s in sources:
        kind=s['parser'].lower(); path=(manifest_path.parent/s['csv']).resolve(strict=True)
        if kind not in HEADERS: raise ValueError(f'Unsupported parser: {kind}')
        if path in seen: raise ValueError(f'Duplicate CSV input: {path}')
        seen.add(path)
        if not s.get('parser_version') or 'TBD' in s['parser_version'].upper() or not s.get('source_scope'):
            raise ValueError('Record tool version and source scope for each CSV')
        offset=s.get('naive_offset_minutes')
        if offset is not None and (not isinstance(offset,int) or not -1439<=offset<=1439): raise ValueError('Invalid UTC offset')
        sha=digest(path); count_before=len(events); reject_before=len(rejects)
        with path.open(encoding='utf-8-sig',newline='') as f:
            reader=csv.DictReader(f); header=reader.fieldnames or []
            if not HEADERS[kind].issubset(header) or len(set(header))!=len(header):
                raise ValueError(f'{path}: missing columns {sorted(HEADERS[kind]-set(header))}; actual={header}')
            for i,row in enumerate(reader,1):
                if None in row or any(v is None for v in row.values()): raise ValueError(f'Malformed logical record {i}: {path}')
                src=row.get('SourceFilename') or row.get('SourceFile') or row.get('SourceName') or row.get('source_hive','')
                if not src: raise ValueError(f'Missing source artifact: {path} record {i}')
                raw_target=''; extra={}; specs=[]; sid=''
                if kind=='pecmd':
                    raw_target=row['FullPath']; refs=[x.strip() for x in row['FilesLoaded'].split(', ') if x.strip()]
                    extra={'executable':row['ExecutableName'],'run_count':row.get('RunCount',''),'prefetch_hash':row.get('Hash',''),'volume_serial':row.get('Volume0Serial',''),'referenced_files':[canonical_path(x,maps) for x in refs],'files_loaded_user':[canonical_path(x,maps) for x in refs],'raw_file_references':refs,'path_mapping_scope':'documented acquisition mapping only'}
                    specs=[('LastRun','Prefetch_LastRun','program_execution')]+[(k,'Prefetch_PreviousRun','program_execution') for k in sorted(row) if re.fullmatch(r'PreviousRun\d+',k)]
                    if s.get('source_fs_timestamps_trusted') is True: specs.append(('SourceCreated','Prefetch_FileCreated','source_metadata'))
                    if row.get('ParsingError','').strip().casefold() not in ('','false','0','none'):
                        rejects.append({'csv':s['csv'],'record':i,'reason':'parser reports error'}); continue
                elif kind=='lecmd':
                    raw_target=lnk_target(row);extra={'volume_serial':row.get('VolumeSerialNumber',''),'volume_label':row.get('VolumeLabel',''),'network_path':row['NetworkPath'],'target_mft_entry':row.get('TargetMFTEntryNumber',''),'target_mft_sequence':row.get('TargetMFTSequenceNumber','')}
                    specs=[('TargetCreated','LNK_TargetCreated','target_metadata'),('TargetModified','LNK_TargetModified','target_metadata'),('TargetAccessed','LNK_TargetAccessed','target_metadata')]
                    if s.get('source_fs_timestamps_trusted') is True: specs += [('SourceCreated','LNK_FileCreated','source_metadata'),('SourceModified','LNK_FileModified','source_metadata')]
                elif kind=='jlecmd':
                    raw_target=row['Path'];extra={'app_id':row.get('AppId',''),'entry_number':row['EntryNumber'],'app_description':row.get('AppIdDescription',''),'destlist_version':row.get('DestListVersion',''),'volume_serial':row.get('VolumeSerialNumber','')}
                    specs=[('LastModified','JumpList_TargetModified','user_interaction')]
                elif kind=='sbecmd':
                    raw_target=row['AbsolutePath'];extra={'bag_path':row['BagPath'],'shell_type':row.get('ShellType',''),'mru_position':row.get('MRUPosition',''),'raw_path':raw_target}
                    specs=[('FirstInteracted','ShellBag_FirstInteracted','user_interaction'),('LastInteracted','ShellBag_LastInteracted','user_interaction'),('LastWriteTime','ShellBag_KeyLastWrite','registry_write_context'),('CreatedOn','ShellItem_FolderCreated','target_metadata'),('ModifiedOn','ShellItem_FolderModified','target_metadata'),('AccessedOn','ShellItem_FolderAccessed','target_metadata')]
                elif kind=='rbcmd':
                    raw_target=row['FileName'];specs=[('DeletedOn','RecycleBin_DeletionTime','deletion')];extra={'original_size':row.get('FileSize',''),'recycle_metadata_file':src}
                    if not ntpath.basename(src).upper().startswith('$I') or not ntpath.isabs(raw_target):
                        rejects.append({'csv':s['csv'],'record':i,'reason':'not a $I record with absolute original path'});continue
                    match=re.search(r'(?i)\\\$Recycle\.Bin\\(S-1-[\d-]+)\\',src.replace('/','\\'));sid=match.group(1) if match else ''
                else:
                    raw_target=row['item'];specs=[('timestamp_utc','Generic','registry_write_context')];extra={'key_path':row['key_path'],'registry_timestamp_meaning':row['timestamp_meaning'],'detail':row['detail']}
                target=canonical_path(raw_target,maps) if kind in ('pecmd','lecmd','jlecmd') else raw_target
                for col,tt,sem in specs:
                    value=row.get(col,'').strip()
                    if not value: continue
                    try:
                        stamp=utc(value,offset)
                        if stamp.startswith('0001-'): raise ValueError('sentinel year 1')
                    except (ValueError,OverflowError) as exc:
                        rejects.append({'csv':s['csv'],'record':i,'field':col,'value':value,'reason':str(exc)});continue
                    counters[kind]=counters.get(kind,0)+1
                    attrs={**extra,'raw_path':raw_target,'raw_timestamp':value,'raw_timestamp_column':col,'semantic_class':sem,'is_user_activity':sem=='user_interaction','source_record':i,'source_csv':s['csv'],'source_csv_sha256':sha,'source_scope':s['source_scope'],'acquisition_reference':cfg['acquisition_reference'],'device_mapping_evidence':maps if target!=raw_target or kind=='pecmd' else [],'actor_basis':'recycle_bin_sid_context' if sid else 'unattributed'}
                    # Source timestamps and path references are not proof of opening.
                    if kind=='jlecmd': attrs['timestamp_semantics']='DestList entry modification; not target content modification or proven file-open time'
                    if kind=='sbecmd': attrs['timestamp_semantics']='Parser-derived ShellBag time; not proven file open'
                    events.append(dict(event_id=f'CASE02-{kind.upper()}-{counters[kind]:06d}',timestamp=stamp,timestamp_desc=col,timestamp_type=tt,artifact_source=ART[kind],source_file=src,target_path=target,evidence_reference=f"{s['csv']}:record={i} | field={col} | parser={kind} {s['parser_version']} | source={src} | sha256={sha}",message=f'{col}: {target or src}',data_type=DTYPE[kind],parser=kind,user_sid=sid,username='',confidence_level='MEDIUM',validation_status='unverified',case_id='CASE02',extra_attributes=json.dumps(attrs,ensure_ascii=False,sort_keys=True)))
        inventory.append({'parser':kind,'path':s['csv'],'sha256':sha,'events':len(events)-count_before,'rejected':len(rejects)-reject_before})
    if not events: raise ValueError('No valid events; inspect source formats and offsets')
    out.mkdir(parents=True,exist_ok=False)
    with (out/'case02_events.csv').open('x',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader();writer.writerows(events)
    summary={'case_id':'CASE02','status':'unverified','events':len(events),'by_parser':counters,'inventory':inventory,'rejected':len(rejects),'manifest_sha256':digest(manifest_path)}
    (out/'quarantine.json').write_text(json.dumps(rejects,indent=2,ensure_ascii=False),encoding='utf-8')
    (out/'ingestion_summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding='utf-8')
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest',type=Path);p.add_argument('output_dir',type=Path);a=p.parse_args();print(json.dumps(prepare(a.manifest,a.output_dir),indent=2))

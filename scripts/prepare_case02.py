"""Conservative CASE02 ingestion from explicitly inventoried EZ Tools CSVs.
No CASE01 user, SID, volume or action labels are inherited. Standard library only.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, ntpath, re, sys
from collections import Counter
from datetime import timezone, timedelta
from itertools import chain
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.schema import parse_evidence_timestamp

FIELDS = 'event_id timestamp timestamp_desc timestamp_type artifact_source source_file target_path evidence_reference message data_type parser user_sid username confidence_level validation_status case_id extra_attributes'.split()
HEADERS = {
    'pecmd': {'SourceFilename','FullPath','ExecutableName','LastRun','FilesLoaded'},
    'lecmd': {'SourceFile','LocalPath','NetworkPath','CommonPath','TargetIDAbsolutePath','SourceModified'},
    'jlecmd': {'SourceFile','Path','LastModified','EntryNumber'},
    'jlecmd_custom': {'SourceFile','EntryName','TargetCreated','TargetModified','TargetAccessed'},
    'sbecmd': {'AbsolutePath','BagPath','FirstInteracted','LastInteracted','LastWriteTime'},
    'rbcmd': {'SourceName','FileName','DeletedOn'},
    'registry': {'source_hive','key_path','timestamp_utc','timestamp_meaning','item','detail'},
}
ART = {'pecmd':'Prefetch','lecmd':'LNK','jlecmd':'JumpLists','sbecmd':'ShellBags','rbcmd':'RecycleBin','registry':'Registry'}
DTYPE = {'pecmd':'windows:prefetch:execution','lecmd':'windows:lnk:link','jlecmd':'windows:jumplist:destlist','sbecmd':'windows:registry:bagmru','rbcmd':'windows:recycle_bin:deletion','registry':'windows:registry:key'}
ART['jlecmd_custom'] = 'JumpLists'
DTYPE['jlecmd_custom'] = 'windows:jumplist:embedded_lnk'
VOLUME_PREFIX = re.compile(r'\\(?:DEVICE\\HARDDISKVOLUME\d+|VOLUME\{[0-9A-F]{16}-[0-9A-F]{8}\})', re.IGNORECASE)

def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024), b''): h.update(chunk)
    return h.hexdigest()

def utc(value, offset):
    parser_timezone = timezone(timedelta(minutes=offset)) if offset is not None else None
    return parse_evidence_timestamp(value, parser_timezone).isoformat()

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


def recycle_original_path(path):
    """Read the original path in the selected $I record."""
    with path.open('rb') as handle:
        data = handle.read(256 * 1024)
    version = int.from_bytes(data[:8], 'little')
    if version == 1 and len(data) >= 544:
        encoded = data[24:544]
    elif version == 2 and len(data) >= 28:
        end = 28 + 2 * int.from_bytes(data[24:28], 'little')
        if end > len(data):
            raise ValueError('Truncated $I original path')
        encoded = data[28:end]
    else:
        raise ValueError('Unsupported or truncated $I record')
    return encoded.decode('utf-16-le').split('\x00', 1)[0]

def prepare(manifest_path, output_dir):
    manifest_path=Path(manifest_path).resolve(); cfg=json.loads(manifest_path.read_text(encoding='utf-8-sig'))
    if cfg.get('case_id')!='CASE02': raise ValueError('Only CASE02 is accepted by this experimental importer')
    if not cfg.get('acquisition_reference'): raise ValueError('Record verified acquisition reference first')
    maps=cfg.get('device_mappings',[])
    raw_root = cfg.get('raw_root')
    artifact_index = {}
    if raw_root:
        raw_root = (manifest_path.parent / raw_root).resolve(strict=True)
        raw_inventory = (manifest_path.parent / cfg['raw_inventory']).resolve(strict=True)
        acquisition = json.loads(raw_inventory.read_text(encoding='utf-8-sig'))
        artifact_index = {
            item['image_path'].lstrip('/').casefold(): item
            for item in acquisition['artifacts']
        }
    checked_artifacts = {}
    devices, drives = set(), set()
    for m in maps:
        device = m.get('device', '').rstrip('\\').upper()
        drive = m.get('drive', '').upper()
        if not m.get('evidence_reference') or not re.fullmatch(r'[A-Z]:', drive) or not VOLUME_PREFIX.fullmatch(device):
            raise ValueError('Device mapping requires explicit evidence, device prefix and drive letter')
        if device in devices or drive in drives:
            raise ValueError('Duplicate or conflicting volume mapping')
        devices.add(device)
        drives.add(drive)
    sources=cfg.get('sources',[])
    if not sources: raise ValueError('No inventoried CSV sources; do not invent evidence')
    out=Path(output_dir).resolve()
    if out.exists(): raise FileExistsError(f'Use a new output directory: {out}')
    events=[]; rejects=[]; inventory=[]; seen=set(); counters=Counter()
    csv.field_size_limit(2**31-1)
    for s in sources:
        kind=s['parser'].lower(); path=(manifest_path.parent/s['csv']).resolve(strict=True)
        if kind not in HEADERS: raise ValueError(f'Unsupported parser: {kind}')
        if s.get('case_id', 'CASE02') != 'CASE02':
            raise ValueError(f'Conflicting case ID in CSV source {path}')
        if not s.get('parser_version') or 'TBD' in s['parser_version'].upper() or not s.get('source_scope'):
            raise ValueError('Record tool version and source scope for each CSV')
        offset=s.get('naive_offset_minutes')
        if offset is not None and (not isinstance(offset,int) or not -1439<=offset<=1439): raise ValueError('Invalid UTC offset')
        sha=digest(path); count_before=len(events); reject_before=len(rejects)
        input_records = accepted_records = 0
        seen_rows = set()
        with path.open(encoding='utf-8-sig',newline='') as f:
            reader=csv.DictReader(f); header=reader.fieldnames or []
            if not HEADERS[kind].issubset(header) or len(set(header))!=len(header):
                raise ValueError(f'{path}: missing columns {sorted(HEADERS[kind]-set(header))}; actual={header}')
            if kind == 'sbecmd' and 'SourceFile' not in header and not s.get('raw_artifact_path'):
                raise ValueError(f'{path}: specify the source hive for this SBECmd export')
            first_row = next(reader, None)
            if first_row is not None:
                if sha in seen:
                    raise ValueError(f'Duplicate CSV content in this acquisition: {path}')
                seen.add(sha)
            rows = () if first_row is None else chain((first_row,), reader)
            for i,row in enumerate(rows,1):
                input_records += 1
                record = {'csv': s['csv'], 'record': i}
                if None in row or any(v is None for v in row.values()):
                    rejects.append({**record, 'reason': 'malformed logical record'})
                    continue
                if row.get('case_id') and row['case_id'].strip() != 'CASE02':
                    raise ValueError(f'Conflicting case ID in {path}, record {i}')
                row_identity = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
                if row_identity in seen_rows:
                    rejects.append({**record, 'reason': 'duplicate parser record'})
                    continue
                seen_rows.add(row_identity)
                src=(row.get('SourceFilename') or row.get('SourceFile') or row.get('SourceName')
                     or row.get('source_hive') or s.get('raw_artifact_path', ''))
                if not src:
                    rejects.append({**record, 'reason': 'missing source artifact'})
                    continue
                events_before_row = len(events)
                rejects_before_row = len(rejects)
                evidence_path, artifact_sha = src, None
                if raw_root:
                    candidate = Path(src)
                    candidate = (raw_root / candidate).resolve()
                    if not candidate.is_relative_to(raw_root):
                        raise ValueError(f'Source artifact is outside acquisition root: {src}')
                    relative = candidate.relative_to(raw_root).as_posix()
                    artifact = artifact_index.get(relative.casefold())
                    if not artifact:
                        raise ValueError(f'Source artifact absent from acquisition inventory: {src}')
                    if candidate not in checked_artifacts:
                        checked_artifacts[candidate] = digest(candidate)
                    if checked_artifacts[candidate].casefold() != artifact['sha256'].casefold():
                        raise ValueError(f'Raw artifact hash mismatch: {src}')
                    evidence_path, artifact_sha = artifact['image_path'], artifact['sha256']
                profile_match = re.match(r'(?i)^[/\\]?Users[/\\]([^/\\]+)', evidence_path)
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
                    specs=[('LastModified','JumpList_TargetModified','destlist_entry_metadata')]
                elif kind == 'jlecmd_custom':
                    raw_target = lnk_target(row)
                    extra = {'app_id': row.get('AppId', ''), 'entry_name': row['EntryName']}
                    specs = [
                        ('TargetCreated', 'LNK_TargetCreated', 'target_metadata'),
                        ('TargetModified', 'LNK_TargetModified', 'target_metadata'),
                        ('TargetAccessed', 'LNK_TargetAccessed', 'target_metadata'),
                    ]
                elif kind=='sbecmd':
                    raw_target=row['AbsolutePath'];extra={'bag_path':row['BagPath'],'shell_type':row.get('ShellType',''),'mru_position':row.get('MRUPosition',''),'raw_path':raw_target}
                    specs=[('FirstInteracted','ShellBag_FirstInteracted','user_interaction'),('LastInteracted','ShellBag_LastInteracted','user_interaction'),('LastWriteTime','ShellBag_KeyLastWrite','registry_write_context'),('CreatedOn','ShellItem_FolderCreated','target_metadata'),('ModifiedOn','ShellItem_FolderModified','target_metadata'),('AccessedOn','ShellItem_FolderAccessed','target_metadata')]
                elif kind=='rbcmd':
                    raw_target=row['FileName'];specs=[('DeletedOn','RecycleBin_DeletionTime','deletion')];extra={'original_size':row.get('FileSize',''),'recycle_metadata_file':src}
                    if (not ntpath.basename(src).upper().startswith('$I')
                            or row.get('FileType', '$I') != '$I'
                            or not ntpath.splitdrive(raw_target)[0] or not ntpath.isabs(raw_target)):
                        rejects.append({'csv':s['csv'],'record':i,'reason':'not a $I record with absolute original path'});continue
                    if raw_root:
                        try:
                            original_path = recycle_original_path(candidate)
                            if ntpath.normcase(original_path) != ntpath.normcase(raw_target):
                                raise ValueError('RBCmd target is not the original path recorded by this $I file')
                        except ValueError as exc:
                            rejects.append({**record, 'reason': str(exc)})
                            continue
                    match=re.search(r'(?i)\\\$Recycle\.Bin\\(S-1-[\d-]+)\\',src.replace('/','\\'));sid=match.group(1) if match else ''
                else:
                    raw_target=row['item'];specs=[('timestamp_utc','Generic','registry_write_context')];extra={'key_path':row['key_path'],'registry_timestamp_meaning':row['timestamp_meaning'],'detail':row['detail']}
                target=canonical_path(raw_target,maps) if kind in ('pecmd','lecmd','jlecmd','jlecmd_custom') else raw_target
                for col,tt,sem in specs:
                    value=row.get(col,'').strip()
                    if not value: continue
                    try:
                        stamp=utc(value,offset)
                    except (ValueError,OverflowError) as exc:
                        rejects.append({'csv':s['csv'],'record':i,'field':col,'value':value,'reason':str(exc)});continue
                    counters[kind]=counters.get(kind,0)+1
                    attrs={**extra,'raw_path':raw_target,'raw_timestamp':value,'raw_timestamp_column':col,'semantic_class':sem,'is_user_activity':sem=='user_interaction','source_record':i,'source_csv':s['csv'],'source_csv_sha256':sha,'source_scope':s['source_scope'],'acquisition_reference':cfg['acquisition_reference'],'device_mapping_evidence':maps if target!=raw_target or kind=='pecmd' else [],'actor_basis':'recycle_bin_sid_context' if sid else 'unattributed'}
                    attrs.update(
                        source_csv_path=str(path), raw_artifact_path=evidence_path,
                        raw_artifact_sha256=artifact_sha, parser_version=s['parser_version'],
                        recycle_bin_sid=sid or None,
                        user_profile_context=profile_match.group(1) if profile_match else None,
                        volume_resolution=(
                            'evidence_mapping' if target != raw_target
                            else 'unresolved' if VOLUME_PREFIX.match(raw_target)
                            else 'as_recorded'
                        ),
                    )
                    if kind == 'pecmd':
                        attrs['file_reference_scope'] = 'prefetch_record'
                        if tt != 'Prefetch_LastRun':
                            attrs.pop('referenced_files', None)
                            attrs.pop('files_loaded_user', None)
                    identity = json.dumps([cfg['acquisition_reference'], kind, sha, i, col])
                    event_id = f'CASE02-{kind.upper()}-{hashlib.sha256(identity.encode()).hexdigest()}'
                    # Source timestamps and path references are not proof of opening.
                    if kind=='jlecmd': attrs['timestamp_semantics']='DestList entry modification; not target content modification or proven file-open time'
                    if kind=='sbecmd': attrs['timestamp_semantics']='Parser-derived ShellBag time; not proven file open'
                    events.append(dict(event_id=event_id,timestamp=stamp,timestamp_desc=col,timestamp_type=tt,artifact_source=ART[kind],source_file=evidence_path,target_path=target,evidence_reference=f"{s['csv']}:record={i} | field={col} | parser={kind} {s['parser_version']} | source={evidence_path} | sha256={sha}",message=f'{col}: {target or evidence_path}',data_type=DTYPE[kind],parser=kind,user_sid='',username='',confidence_level='MEDIUM',validation_status='unverified',case_id='CASE02',extra_attributes=json.dumps(attrs,ensure_ascii=False,sort_keys=True)))
                if len(events) > events_before_row:
                    accepted_records += 1
                elif len(rejects) == rejects_before_row:
                    rejects.append({**record, 'reason': 'no supported timestamp'})
        inventory.append({'parser':kind,'path':s['csv'],'sha256':sha,
                          'input_records':input_records,'accepted_records':accepted_records,
                          'rejected_records':input_records-accepted_records,
                          'events':len(events)-count_before,'rejected':len(rejects)-reject_before})
    out.mkdir(parents=True,exist_ok=False)
    if events:
        with (out/'case02_events.csv').open('x',encoding='utf-8',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader();writer.writerows(events)
    summary={'case_id':'CASE02','status':'unverified','events':len(events),'by_parser':counters,'inventory':inventory,'rejected':len(rejects),'manifest_sha256':digest(manifest_path)}
    (out/'quarantine.json').write_text(json.dumps(rejects,indent=2,ensure_ascii=False),encoding='utf-8')
    (out/'ingestion_summary.json').write_text(json.dumps(summary,indent=2,ensure_ascii=False),encoding='utf-8')
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest',type=Path);p.add_argument('output_dir',type=Path);a=p.parse_args();print(json.dumps(prepare(a.manifest,a.output_dir),indent=2))

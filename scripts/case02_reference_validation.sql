SELECT event_id, timestamp, timestamp_type, artifact_source, target_path, message, evidence_reference, extra_attributes
FROM events WHERE case_id='CASE02' AND (
 lower(message) LIKE '%coreupdate%' OR lower(target_path) LIKE '%coreupdate%'
 OR lower(message) LIKE '%loot.zip%' OR lower(target_path) LIKE '%loot.zip%'
 OR lower(message) LIKE '%productname%' OR lower(message) LIKE '%profileimagepath%'
 OR lower(message) LIKE '%timezonekeyname%'
) ORDER BY timestamp,event_id

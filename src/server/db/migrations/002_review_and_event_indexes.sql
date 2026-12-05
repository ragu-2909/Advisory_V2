-- Supports pending review pages ordered by newest request with an ID tie-breaker.
CREATE INDEX approval_requests_queue_idx
  ON aegis.approval_requests (stage, status, requested_at DESC, id DESC);

-- Supports investigation history using the event ID as a replay cursor.
CREATE INDEX live_events_investigation_cursor_idx
  ON aegis.live_events (investigation_id, id)
  WHERE investigation_id IS NOT NULL;

CREATE INDEX vulnerability_findings_vuln_asset_idx
  ON aegis.vulnerability_findings (vulnerability_id, asset_id);

-- Indexes for the search service (docs/search.md).
--
-- Newest-first walks over observations read this index in order and stop early instead of
-- sorting every observation.
CREATE INDEX ix_observations_time ON observations (captured_at, id);

-- The value indexes become (value, content_id, line_no): still a prefix lookup by value for
-- find_*, and now also "this value within these few contents" without scanning every row that
-- has the value (the search service's broad plan). They also cover the line lookup.
DROP INDEX ix_macs;
DROP INDEX ix_asns;
DROP INDEX ix_communities;
DROP INDEX ix_interfaces;
CREATE INDEX ix_macs ON macs (mac, content_id, line_no);
CREATE INDEX ix_asns ON asns (asn, content_id, line_no);
CREATE INDEX ix_communities ON communities (community, content_id, line_no);
CREATE INDEX ix_interfaces ON interfaces (norm_key, content_id, line_no);

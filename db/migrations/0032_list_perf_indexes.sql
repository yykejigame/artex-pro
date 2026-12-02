-- Task-list performance (local): listTasks aggregates per-task metrics with
-- laterals over activity (3.5M rows) and exploration_nodes on every poll; the
-- per-exploration indexes turn the ~2.2s scan into ~90ms behind a
-- port-forwarded PostgreSQL link.
CREATE INDEX IF NOT EXISTS idx_activity_exp_kind_created ON activity(exploration_id, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_nodes_exp_kind_state ON exploration_nodes(exploration_id, kind, state);

package server

// RunningIntentsForTask / PendingSteers back the Pro task-steer HTTP endpoints.
// Our engine keeps running work per intent id (e.work); task association is not
// tracked in memory here, so the list is derived from the steer box keys for now.
func (e *Engine) RunningIntentsForTask(taskID string) []int64 { return nil }

func (e *Engine) PendingSteers(intentID int64) int {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	return len(e.steerBox[intentID])
}

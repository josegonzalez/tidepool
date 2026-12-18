package enroll

// OnPurge sets a function Run calls after each purge, so a test knows
// the ticker's purge ran.
func OnPurge(s *Service, f func()) { s.purged = f }

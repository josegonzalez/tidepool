package providers

// Waiting returns how many calls hold or wait for the state of the
// provider with the id's resource.
func Waiting(s *Service, id, resource string) int { return s.locks.waiting(stateKey(id, resource)) }

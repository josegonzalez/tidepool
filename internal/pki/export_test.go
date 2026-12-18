package pki

import "time"

// SetWaiting tells fn each wait Run starts, after its timer is made.
func (p *PKI) SetWaiting(fn func(time.Duration)) { p.waiting = fn }

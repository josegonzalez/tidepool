package tunnel

import (
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/agentlimit"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// The hub's limits per agent, kept with agentlimit by the identity its
// certificate names (PRD §7.6.2).
const (
	// openBurst and openEvery bound the tunnels an agent opens: a burst
	// of 5, then one more each 10 seconds. The agent's backoff, even
	// when each tunnel closes at once, stays within it (§7.6.2).
	openBurst = 5
	openEvery = 10 * time.Second
	// auditBurst and auditEvery bound the audits an agent's tunnels
	// write (agent_tunnel.replace, agent_tunnel.address_change and
	// agent.upgrade_failed): a burst of 10, then one more each 6
	// minutes.
	auditBurst = 10
	auditEvery = 6 * time.Minute
	// maxLimited bounds each limit's agents.
	maxLimited = agentlimit.MaxAgents
	// maxHeldEach and maxHeld bound the audits held for a later tunnel,
	// per agent and in all.
	maxHeldEach = 32
	maxHeld     = 4096
)

// heldAudit is an audit an agent's tunnel couldn't record within the
// agent's budget, held for a later tunnel with the time it happened.
// key names it, so the same one is held once however often it is left
// out.
type heldAudit struct {
	key   [3]string
	entry audit.Entry
}

// heldAudits holds the audits left out, per agent, oldest first, at
// most maxHeldEach for an agent and maxHeld in all.
type heldAudits struct {
	mu   sync.Mutex
	m    map[pki.Identity][]heldAudit
	n    int
	each int
	all  int
}

func newHeldAudits(each, all int) *heldAudits {
	return &heldAudits{m: map[pki.Identity][]heldAudit{}, each: each, all: all}
}

// hold holds a for agent, and reports whether it is held: false when as
// many are held as may be.
func (p *heldAudits) hold(agent pki.Identity, a heldAudit) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.m[agent] {
		if h.key == a.key {
			return true
		}
	}
	if len(p.m[agent]) >= p.each || p.n >= p.all {
		return false
	}
	p.m[agent] = append(p.m[agent], a)
	p.n++
	return true
}

// next takes agent's oldest held audit when allow, asked only when there
// is one, lets it, and returns it with how many are still held.
func (p *heldAudits) next(agent pki.Identity, allow func() bool) (heldAudit, int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	held := p.m[agent]
	if len(held) == 0 || !allow() {
		return heldAudit{}, len(held), false
	}
	h := held[0]
	p.n--
	if len(held) == 1 {
		delete(p.m, agent)
	} else {
		p.m[agent] = held[1:]
	}
	return h, len(held) - 1, true
}

// count returns how many audits are held for agent.
func (p *heldAudits) count(agent pki.Identity) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.m[agent])
}

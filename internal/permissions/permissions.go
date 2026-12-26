// Package permissions is the document a permission set holds (PRD
// §7.26.4): what a developer may do beyond using their own servers. Admins
// define permission sets in the API or in the configuration file, and
// assign them to users and groups; owners grant them on servers. A
// developer's permissions are the union of every set that reaches them.
//
// Each feature checks its own part when it lands: the templates a user
// may use (§7.1.5, by template id in a set stored in the database and by
// name in one the configuration file declares), the server actions (§7.17.1), recordings (§7.30),
// host logins, approvals and enrollment (§7.35), break-glass, forwarding
// (§7.11.4) and host shells (§7.20.3). Nothing here grants an admin
// capability: admins can do everything, and developers can never manage
// users, groups, permission sets or the audit log.
package permissions

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Any matches every name or label value.
const Any = "*"

// Server actions, on servers shared with the user under the set, or on
// every server when the set is assigned to the user or a group.
const (
	ServerConnect      = "connect"
	ServerViewSessions = "view_sessions"
	ServerJoinRead     = "join_read"
	ServerJoinWrite    = "join_write"
	ServerPause        = "pause"
	ServerStop         = "stop"
	ServerTerminate    = "terminate"
	ServerShare        = "share"
	ServerPreviews     = "previews"
)

// ServerActions are every server action, in the order the API lists them.
var ServerActions = []string{ServerConnect, ServerViewSessions, ServerJoinRead, ServerJoinWrite, ServerPause,
	ServerStop, ServerTerminate, ServerShare, ServerPreviews}

// Recording access levels, beyond the user's own recordings, which they
// can always watch, search and export.
const (
	RecordingsNone   = ""
	RecordingsShared = "shared"
	RecordingsAll    = "all"
)

// Flags a route can require, besides the scoped lists.
const (
	FlagBreakGlass      = "break_glass"
	FlagPortForwarding  = "port_forwarding"
	FlagAgentForwarding = "agent_forwarding"
	FlagHostShell       = "host_shell"
	FlagEnrollHosts     = "enroll_hosts"
	FlagApproveAccess   = "approve_access"
)

// Flags are the names Has takes.
var Flags = []string{FlagBreakGlass, FlagPortForwarding, FlagAgentForwarding, FlagHostShell, FlagEnrollHosts, FlagApproveAccess}

// Limits on a document.
const (
	MaxEntries   = 100
	MaxNameLen   = 64
	maxLabelKey  = 63
	maxLabelVal  = 63
	maxLoginName = 32
)

// Labels match hosts: every key must be present with the value, or with
// any value for Any. No labels match every host.
type Labels map[string]string

// Recordings is which other users' recordings the user can watch, search
// and export: RecordingsNone, RecordingsShared (on servers shared with
// them) or RecordingsAll.
type Recordings struct {
	Watch  string `json:"watch,omitempty" yaml:"watch"`
	Search string `json:"search,omitempty" yaml:"search"`
	Export string `json:"export,omitempty" yaml:"export"`
}

// Self, among an entry's logins, is the user's own account on the host,
// which its agent makes (§7.35.3). It can't be a login's name.
const Self = "@self"

// HostLogin grants logins on registered hosts matching labels (§7.35.5):
// accounts the host has, by name, and with Self the user's own. Sudo is
// for the user's own account only: what an account the host has may do is
// the host's to say.
type HostLogin struct {
	Labels Labels   `json:"labels,omitempty" yaml:"labels"`
	Logins []string `json:"logins" yaml:"logins"`
	Sudo   bool     `json:"sudo,omitempty" yaml:"sudo"`
}

// ApproveAccess lets the user approve access requests for hosts matching
// labels (§7.35.6).
type ApproveAccess struct {
	Labels Labels `json:"labels,omitempty" yaml:"labels"`
}

// EnrollHosts lets the user enroll hosts with the profiles (Any for all),
// carrying labels within Labels (§7.35.1).
type EnrollHosts struct {
	Profiles []string `json:"profiles" yaml:"profiles"`
	Labels   Labels   `json:"labels,omitempty" yaml:"labels"`
}

// Permissions is a permission set's document, or the union of several.
type Permissions struct {
	// Templates are the templates the user may use, or Any: template ids
	// in a set stored in the database, so renaming a template doesn't
	// change who may use it, and template names in a set the
	// configuration file declares, which internal/auth resolves to ids.
	Templates []string `json:"templates,omitempty" yaml:"templates"`
	// Grantable are the permission sets an owner may grant when sharing
	// a server (§7.17.1), by name, or Any.
	Grantable []string `json:"grantable,omitempty" yaml:"grantable"`
	// Server are server actions (ServerActions).
	Server     []string    `json:"server,omitempty" yaml:"server"`
	Recordings Recordings  `json:"recordings,omitzero" yaml:"recordings"`
	HostLogins []HostLogin `json:"host_logins,omitempty" yaml:"host_logins"`
	// RequestAccess are logins the user may ask for, for a limited time
	// (§7.35.6), besides those of HostLogins on a host without standing
	// access.
	RequestAccess   []HostLogin     `json:"request_access,omitempty" yaml:"request_access"`
	ApproveAccess   []ApproveAccess `json:"approve_access,omitempty" yaml:"approve_access"`
	EnrollHosts     []EnrollHosts   `json:"enroll_hosts,omitempty" yaml:"enroll_hosts"`
	BreakGlass      bool            `json:"break_glass,omitempty" yaml:"break_glass"`
	PortForwarding  bool            `json:"port_forwarding,omitempty" yaml:"port_forwarding"`
	AgentForwarding bool            `json:"agent_forwarding,omitempty" yaml:"agent_forwarding"`
	HostShell       bool            `json:"host_shell,omitempty" yaml:"host_shell"`
}

var (
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// templateRE is a template name or id; the ids of templates the
	// configuration file declares start with "config:".
	templateRE = regexp.MustCompile(`^(config:)?[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	setNameRE  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-])?$`)
	labelKeyRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9._/-]{0,62})$`)
	labelValRE = regexp.MustCompile(`^[A-Za-z0-9._-]{0,63}$`)
	loginRE    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// ValidTemplateName reports whether s can name a template: 1-64
// letters, digits and . _ -, starting with a letter or digit.
func ValidTemplateName(s string) bool { return nameRE.MatchString(s) }

// ValidSetName reports whether s can name a permission set or a group:
// 1-64 letters, digits, spaces and . _ -, starting with a letter or
// digit and not ending with a space.
func ValidSetName(s string) bool { return setNameRE.MatchString(s) }

// CheckLabels checks a label selector as a permission document's labels
// are checked: at most MaxEntries keys of 1-63 lowercase letters, digits
// and . _ / -, each with a value of up to 63 letters, digits and . _ -
// or Any. field names the selector in the error.
func CheckLabels(field string, l map[string]string) error { return Labels(l).check(field) }

// ValidLabelKey reports whether s can be a label's key.
func ValidLabelKey(s string) bool { return labelKeyRE.MatchString(s) }

// Error is a document field that breaks a rule.
type Error struct {
	Field string
	Msg   string
}

func (e *Error) Error() string { return e.Field + " " + e.Msg }

func bad(field, format string, args ...any) error {
	return &Error{Field: field, Msg: fmt.Sprintf(format, args...)}
}

// names checks a list of names, each a name or Any, at most MaxEntries.
func names(field string, list []string, re *regexp.Regexp) error {
	if len(list) > MaxEntries {
		return bad(field, "must have at most %d entries", MaxEntries)
	}
	for i, n := range list {
		if n != Any && !re.MatchString(n) {
			return bad(fmt.Sprintf("%s[%d]", field, i), "must be %s or a name of 1-64 letters, digits and . _ -", Any)
		}
	}
	return nil
}

func (l Labels) check(field string) error {
	if len(l) > MaxEntries {
		return bad(field, "must have at most %d labels", MaxEntries)
	}
	for k, v := range l {
		if !labelKeyRE.MatchString(k) {
			return bad(field, "key %q must be 1-63 lowercase letters, digits and . _ / -, starting with a letter or digit", k)
		}
		if v != Any && !labelValRE.MatchString(v) {
			return bad(field+"."+k, "must be %s or up to 63 letters, digits and . _ -", Any)
		}
	}
	return nil
}

func recordingLevel(field, v string) error {
	if v != RecordingsNone && v != RecordingsShared && v != RecordingsAll {
		return bad(field, "must be shared or all, or left out")
	}
	return nil
}

// Validate checks the document.
func (p Permissions) Validate() error {
	if err := names("templates", p.Templates, templateRE); err != nil {
		return err
	}
	if err := names("grantable", p.Grantable, setNameRE); err != nil {
		return err
	}
	if len(p.Server) > MaxEntries {
		return bad("server", "must have at most %d entries", MaxEntries)
	}
	for i, a := range p.Server {
		if !slices.Contains(ServerActions, a) {
			return bad(fmt.Sprintf("server[%d]", i), "must be one of %s", strings.Join(ServerActions, ", "))
		}
	}
	for _, r := range []struct{ field, v string }{{"recordings.watch", p.Recordings.Watch},
		{"recordings.search", p.Recordings.Search}, {"recordings.export", p.Recordings.Export}} {
		if err := recordingLevel(r.field, r.v); err != nil {
			return err
		}
	}
	if len(p.HostLogins) > MaxEntries || len(p.RequestAccess) > MaxEntries || len(p.ApproveAccess) > MaxEntries || len(p.EnrollHosts) > MaxEntries {
		return bad("permissions", "lists must have at most %d entries", MaxEntries)
	}
	if err := checkLogins("host_logins", p.HostLogins); err != nil {
		return err
	}
	if err := checkLogins("request_access", p.RequestAccess); err != nil {
		return err
	}
	for i, a := range p.ApproveAccess {
		if err := a.Labels.check(fmt.Sprintf("approve_access[%d].labels", i)); err != nil {
			return err
		}
	}
	for i, e := range p.EnrollHosts {
		f := fmt.Sprintf("enroll_hosts[%d]", i)
		if len(e.Profiles) == 0 {
			return bad(f+".profiles", "must name at least one profile, or %s", Any)
		}
		if err := names(f+".profiles", e.Profiles, nameRE); err != nil {
			return err
		}
		if err := e.Labels.check(f + ".labels"); err != nil {
			return err
		}
	}
	return nil
}

func checkLogins(field string, list []HostLogin) error {
	for i, h := range list {
		f := fmt.Sprintf("%s[%d]", field, i)
		if err := h.Labels.check(f + ".labels"); err != nil {
			return err
		}
		if len(h.Logins) == 0 || len(h.Logins) > MaxEntries {
			return bad(f+".logins", "must name 1 to %d logins", MaxEntries)
		}
		for j, l := range h.Logins {
			if l != Self && !loginRE.MatchString(l) {
				return bad(fmt.Sprintf("%s.logins[%d]", f, j), "must be a login name such as deploy, up to 32 lowercase letters, digits, _ and -, or %s for the user's own account", Self)
			}
		}
	}
	return nil
}

// Normalize sorts and deduplicates the name lists, so equal documents
// compare and print the same.
func (p Permissions) Normalize() Permissions {
	p.Templates = sortedSet(p.Templates)
	p.Grantable = sortedSet(p.Grantable)
	var server []string
	for _, a := range ServerActions {
		if slices.Contains(p.Server, a) {
			server = append(server, a)
		}
	}
	p.Server = server
	// p shares its slices with the caller's document, which may be the
	// configuration in effect read by other goroutines: write to copies.
	p.HostLogins = cloneLogins(p.HostLogins)
	p.RequestAccess = cloneLogins(p.RequestAccess)
	p.EnrollHosts = cloneEnroll(p.EnrollHosts)
	for _, list := range [][]HostLogin{p.HostLogins, p.RequestAccess} {
		for i := range list {
			list[i].Logins = sortedSet(list[i].Logins)
		}
	}
	for i := range p.EnrollHosts {
		p.EnrollHosts[i].Profiles = sortedSet(p.EnrollHosts[i].Profiles)
	}
	return p
}

func sortedSet(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	if slices.Contains(list, Any) {
		return []string{Any}
	}
	out := slices.Clone(list)
	sort.Strings(out)
	return slices.Compact(out)
}

// recordingRank orders the recording levels.
func recordingRank(v string) int {
	switch v {
	case RecordingsAll:
		return 2
	case RecordingsShared:
		return 1
	}
	return 0
}

func widest(a, b string) string {
	if recordingRank(b) > recordingRank(a) {
		return b
	}
	return a
}

// Union returns what any of the documents allows.
func Union(docs ...Permissions) Permissions {
	var out Permissions
	for _, d := range docs {
		out.Templates = append(out.Templates, d.Templates...)
		out.Grantable = append(out.Grantable, d.Grantable...)
		out.Server = append(out.Server, d.Server...)
		out.Recordings.Watch = widest(out.Recordings.Watch, d.Recordings.Watch)
		out.Recordings.Search = widest(out.Recordings.Search, d.Recordings.Search)
		out.Recordings.Export = widest(out.Recordings.Export, d.Recordings.Export)
		out.HostLogins = append(out.HostLogins, cloneLogins(d.HostLogins)...)
		out.RequestAccess = append(out.RequestAccess, cloneLogins(d.RequestAccess)...)
		out.ApproveAccess = append(out.ApproveAccess, d.ApproveAccess...)
		out.EnrollHosts = append(out.EnrollHosts, cloneEnroll(d.EnrollHosts)...)
		out.BreakGlass = out.BreakGlass || d.BreakGlass
		out.PortForwarding = out.PortForwarding || d.PortForwarding
		out.AgentForwarding = out.AgentForwarding || d.AgentForwarding
		out.HostShell = out.HostShell || d.HostShell
	}
	return out.Normalize()
}

func cloneLogins(in []HostLogin) []HostLogin {
	if in == nil {
		return nil
	}
	out := make([]HostLogin, len(in))
	for i, h := range in {
		out[i] = HostLogin{Labels: maps.Clone(h.Labels), Logins: slices.Clone(h.Logins), Sudo: h.Sudo}
	}
	return out
}

func cloneEnroll(in []EnrollHosts) []EnrollHosts {
	if in == nil {
		return nil
	}
	out := make([]EnrollHosts, len(in))
	for i, e := range in {
		out[i] = EnrollHosts{Profiles: slices.Clone(e.Profiles), Labels: maps.Clone(e.Labels)}
	}
	return out
}

func allows(list []string, name string) bool {
	return slices.Contains(list, Any) || slices.Contains(list, name)
}

// CanUseTemplate reports whether the template with the id may be used.
// The document must hold template ids, as a stored set and a union of
// resolved sets do.
func (p Permissions) CanUseTemplate(id string) bool { return allows(p.Templates, id) }

// CanGrant reports whether the permission set called name may be granted
// when sharing a server. Names compare without regard to case.
func (p Permissions) CanGrant(name string) bool {
	return slices.ContainsFunc(p.Grantable, func(g string) bool { return g == Any || strings.EqualFold(g, name) })
}

// CanServer reports whether the server action is allowed.
func (p Permissions) CanServer(action string) bool { return slices.Contains(p.Server, action) }

// Matches reports whether a host with the labels matches l.
func (l Labels) Matches(host map[string]string) bool {
	for k, v := range l {
		hv, ok := host[k]
		if !ok || (v != Any && v != hv) {
			return false
		}
	}
	return true
}

// ValidLogin reports whether s can be a login on a registered host, which
// Self can't.
func ValidLogin(s string) bool { return loginRE.MatchString(s) }

// LoginsOn are the logins granted on a host with the labels, sorted:
// accounts the host has. self is set when the user's own account there is
// granted, and sudo when it is with sudo.
func (p Permissions) LoginsOn(host map[string]string) (logins []string, self, sudo bool) {
	return loginsOn(p.HostLogins, host)
}

// RequestsOn are the logins the user may ask for on a host with the
// labels, as LoginsOn returns them: without standing access there, also
// those HostLogins would give.
func (p Permissions) RequestsOn(host map[string]string, standing bool) (logins []string, self, sudo bool) {
	list := p.RequestAccess
	if !standing {
		list = slices.Concat(list, p.HostLogins)
	}
	return loginsOn(list, host)
}

func loginsOn(list []HostLogin, host map[string]string) (logins []string, self, sudo bool) {
	for _, h := range list {
		if !h.Labels.Matches(host) {
			continue
		}
		for _, l := range h.Logins {
			if l == Self {
				self, sudo = true, sudo || h.Sudo
				continue
			}
			logins = append(logins, l)
		}
	}
	return sortedSet(logins), self, sudo
}

// CanApprove reports whether access requests for a host with the labels
// may be approved.
func (p Permissions) CanApprove(host map[string]string) bool {
	return slices.ContainsFunc(p.ApproveAccess, func(a ApproveAccess) bool { return a.Labels.Matches(host) })
}

// CanEnroll reports whether a host may be enrolled with the profile and
// labels: some entry allows the profile, the labels hold every key the
// entry names with its value (or any value for Any), and they hold no
// key the entry doesn't name.
func (p Permissions) CanEnroll(profile string, labels map[string]string) bool {
	return slices.ContainsFunc(p.EnrollHosts, func(e EnrollHosts) bool {
		if !allows(e.Profiles, profile) || !e.Labels.Matches(labels) {
			return false
		}
		for k := range labels {
			if _, ok := e.Labels[k]; !ok {
				return false
			}
		}
		return true
	})
}

// EnrollCovers reports whether a host with the profile and labels is
// within an enroll_hosts entry: the entry allows the profile and the
// host's labels match the entry's. The host may have other labels, such
// as the ones its agent reports.
func (p Permissions) EnrollCovers(profile string, labels map[string]string) bool {
	return slices.ContainsFunc(p.EnrollHosts, func(e EnrollHosts) bool {
		return allows(e.Profiles, profile) && e.Labels.Matches(labels)
	})
}

// EnrollEdits reports whether an enroller may change a host's labels
// from before to after: one entry covers the host before and after, and
// names every key that is added, removed or given another value. A key
// with an empty value isn't a missing one.
func (p Permissions) EnrollEdits(profile string, before, after map[string]string) bool {
	return slices.ContainsFunc(p.EnrollHosts, func(e EnrollHosts) bool {
		if !allows(e.Profiles, profile) || !e.Labels.Matches(before) || !e.Labels.Matches(after) {
			return false
		}
		for _, m := range []map[string]string{before, after} {
			for k, v := range m {
				bv, had := before[k]
				av, has := after[k]
				if _, named := e.Labels[k]; !named && (had != has || bv != v || av != v) {
					return false
				}
			}
		}
		return true
	})
}

// SeesHost reports whether a host with the profile and labels is one the
// user can see: some host_logins, request_access, approve_access or
// enroll_hosts entry matches it.
func (p Permissions) SeesHost(profile string, labels map[string]string) bool {
	matches := func(h HostLogin) bool { return h.Labels.Matches(labels) }
	return slices.ContainsFunc(p.HostLogins, matches) || slices.ContainsFunc(p.RequestAccess, matches) ||
		p.CanApprove(labels) || p.EnrollCovers(profile, labels)
}

// Has reports whether a flag (Flags) is set: a boolean permission, or
// for FlagEnrollHosts and FlagApproveAccess, any entry.
func (p Permissions) Has(flag string) bool {
	switch flag {
	case FlagBreakGlass:
		return p.BreakGlass
	case FlagPortForwarding:
		return p.PortForwarding
	case FlagAgentForwarding:
		return p.AgentForwarding
	case FlagHostShell:
		return p.HostShell
	case FlagEnrollHosts:
		return len(p.EnrollHosts) > 0
	case FlagApproveAccess:
		return len(p.ApproveAccess) > 0
	}
	return false
}

// Parse decodes a stored document, refusing unknown fields.
func Parse(data []byte) (Permissions, error) {
	var p Permissions
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Permissions{}, err
	}
	return p, nil
}

// Encode returns the stored form of the normalized document.
func (p Permissions) Encode() string {
	b, _ := json.Marshal(p.Normalize())
	return string(b)
}

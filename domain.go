package portmux

import "github.com/djylb/portmux/hostmatch"

// Domain matches the requested name of any supported protocol. With no
// patterns it accepts any nonempty name. Patterns follow hostmatch.Set,
// including its multi-level wildcards. Invalid patterns panic.
func Domain(patterns ...string) Matcher {
	if len(patterns) == 0 {
		return domainMatcher{}
	}
	return domainMatcher{set: hostmatch.NewSet(patterns...)}
}

type domainMatcher struct {
	set *hostmatch.Set
}

func (d domainMatcher) Match(in *Input) Result {
	n, res := in.requestedName()
	if res != Match {
		return res
	}
	if d.set == nil {
		return matchIf(n.Valid() && n.String() != "")
	}
	return matchIf(d.set.MatchName(n))
}

func (d domainMatcher) String() string {
	if d.set == nil {
		return "Domain()"
	}
	return call("Domain", d.set.Patterns(), quote)
}

// RequestedName returns the host name the connection asks for, normalized
// as hostmatch.Normalize does: the name set with SetRequestedName, or else the
// SNI of a TLS ClientHello, the host of an HTTP/1.x or h2c request without
// its port, or the server name of a Minecraft handshake. A ClientHello or
// HTTP request can have an empty name. A nameless legacy ping has no
// usable address. Invalid names, nameless pings and other protocols
// return NoMatch. Incomplete inputs return NeedMore.
func (in *Input) RequestedName() (string, Result) {
	n, res := in.requestedName()
	switch {
	case res != Match:
		return "", res
	case !n.Valid():
		return "", NoMatch
	}
	return n.String(), Match
}

func (in *Input) requestedName() (hostmatch.Name, Result) {
	if in.named {
		return in.name, Match
	}
	head, r := in.protocolHead(true)
	if r != Match {
		return hostmatch.Name{}, r
	}
	p := parsed{head: head}
	return p.host(in)
}

// ResolveHosts returns a resolver that routes connections by the name they
// ask for, as Input.RequestedName returns it, through hosts: pick is called with
// the patterns that match the name, most specific first, and their values,
// and the first route it accepts takes the connection. A nil route sends the
// connection to the resolver route itself. A route that is closed is passed
// over as pick not accepting it, so that replacing a route, by adding the
// new one, pointing hosts to it and closing the old one, sends no
// connection to the closed one. When pick accepts no pattern, the
// connection is left to the next routes.
//
// pick sees the Input too, so that a value can hold several targets, for
// example one for TLS and one for HTTP. Like a resolver, it must not block.
// Changes to hosts apply to the next decisions.
func ResolveHosts[V any](hosts *hostmatch.Map[V], pick func(in *Input, pattern string, v V) (*Route, bool)) ResolveFunc {
	if hosts == nil || pick == nil {
		panic("portmux: ResolveHosts needs a hostmatch.Map and a pick function")
	}
	return func(in *Input) (*Route, Result) {
		n, res := in.requestedName()
		if res != Match {
			return nil, res
		}
		var target *Route
		_, _, found := hosts.LookupNameFunc(n, func(pattern string, v V) bool {
			var ok bool
			target, ok = pick(in, pattern, v)
			// A closed route, such as one replaced while hosts still names
			// it, passes the name on to the next pattern.
			return ok && (target == nil || !target.isClosed())
		})
		if !found {
			return nil, NoMatch
		}
		return target, Match
	}
}

// ResolveDomain returns a resolver that routes connections by the name they
// ask for to the route of the most specific pattern of hosts; see
// ResolveHosts. A pattern whose route is nil sends the connection to the
// resolver route itself.
func ResolveDomain(hosts *hostmatch.Map[*Route]) ResolveFunc {
	return ResolveHosts(hosts, func(_ *Input, _ string, r *Route) (*Route, bool) { return r, true })
}

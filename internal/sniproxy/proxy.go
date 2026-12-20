package sniproxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SessionUsage records forwarded application bytes, excluding TCP/IP framing.
// Upload is client-to-upstream; download is upstream-to-client.
type SessionUsage struct {
	StartedAt       time.Time
	EndedAt         time.Time
	ClientIP        string
	UploadedBytes   uint64
	DownloadedBytes uint64
}

// ActiveSession describes an established, individually terminable SNI stream.
// It does not claim a user or subscription identity.
type ActiveSession struct {
	origin                     string
	ID                         string
	ClientIP                   string
	Domain                     string
	ConnectedAt                time.Time
	LastActivityAt             time.Time
	UploadBytes, DownloadBytes int64
	meter                      *sessionMeter
}

type SessionStartObserver func(ActiveSession)
type SessionEndObserver func(string)

// UsageObserver receives completed session measurements. Callbacks must not block.
type UsageObserver func(SessionUsage)

// Proxy forwards TLS streams based on the client's SNI without decrypting TLS.
// Dynamic destinations require explicit gaming authorization and a configured resolver.
type Proxy struct {
	OnUsage            UsageObserver
	SharedForwarder    func(context.Context, string, string) (func(io.Writer, []byte, bool) (int, error), func())
	OnSessionStart     SessionStartObserver
	OnSessionEnd       SessionEndObserver
	PersistUsage       func(SessionUsage) error
	UsageInterval      time.Duration
	Access             *Authorizer
	BlockListTTL       time.Duration
	GamingResolve      func(context.Context, string) (string, error)
	GamingCandidates   func(context.Context, string) ([]string, error)
	DialTimeout        time.Duration
	MaxConnections     int
	ClientHelloTimeout time.Duration
	mu                 sync.RWMutex
	blocked            map[string]struct{}
	blockListExpires   time.Time
	gamingPolicies     map[string]string
	gamingWildcards    []string
	hijackAll          bool
	dynamicSessions    map[net.Conn]bool
	gamingSessions     map[net.Conn]bool
	targets            map[string]string
	sessions           map[string]map[net.Conn]struct{}
	active             map[net.Conn]struct{}
	sessionIDs         map[string]net.Conn
	sessionUpstreams   map[string]net.Conn
	sessionDetails     map[string]ActiveSession
}

// ReplaceBlockList atomically replaces the global suffix block list.
func (p *Proxy) ReplaceBlockList(domains []string) {
	p.ReplacePolicy(domains, nil, false)
}

func (p *Proxy) ReplacePolicy(domains []string, policies map[string]string, hijackAll bool) {
	next := make(map[string]struct{}, len(domains))
	for _, name := range domains {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if name != "" {
			next[name] = struct{}{}
		}
	}
	p.mu.Lock()
	p.gamingPolicies = policies
	p.hijackAll = policies != nil && hijackAll
	p.gamingWildcards = nil
	for pattern := range policies {
		if strings.Contains(pattern, "*") {
			p.gamingWildcards = append(p.gamingWildcards, pattern)
		}
	}
	p.blocked = next
	ttl := p.BlockListTTL
	if ttl <= 0 {
		ttl = 45 * time.Second
	}
	p.blockListExpires = time.Now().Add(ttl)
	var closeList []net.Conn
	for name, sessions := range p.sessions {
		blocked := p.blockedLocked(name)
		for conn := range sessions {
			deny := blocked
			if p.gamingSessions[conn] && p.gamingPolicies != nil {
				target, dynamic := p.destinationLocked(name, true)
				deny = target == "" && !dynamic
			}
			if deny || (p.dynamicSessions[conn] && !p.dynamicAllowedLocked(name)) {
				closeList = append(closeList, conn)
			}
		}
	}
	p.mu.Unlock()
	for _, conn := range closeList {
		_ = conn.Close()
	}
}

// blockedLocked requires the proxy mutex to be held.
func (p *Proxy) blockedLocked(name string) bool {
	// Dynamic Gaming forwarding requires a fresh authenticated policy snapshot.
	if (p.GamingResolve != nil || p.GamingCandidates != nil) && !time.Now().Before(p.blockListExpires) {
		return true
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for {
		if _, ok := p.blocked[name]; ok {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

// ActiveSessions returns a consistent snapshot of established SNI streams.
// Session identity is agent-local; no user attribution is implied.
func (p *Proxy) ActiveSessions() []ActiveSession {
	p.mu.RLock()
	defer p.mu.RUnlock()
	result := make([]ActiveSession, 0, len(p.sessionDetails))
	for _, session := range p.sessionDetails {
		if m := session.meter; m != nil {
			m.mu.Lock()
			session.LastActivityAt = m.lastWrite
			session.UploadBytes = int64(m.uploaded)
			session.DownloadBytes = int64(m.downloaded)
			m.mu.Unlock()
		}
		result = append(result, session)
	}
	return result
}

// DisconnectSession closes only the TCP connection associated with an opaque
// agent-local session ID. It does not revoke a user's broader entitlement.
func (p *Proxy) DisconnectSession(sessionID string) bool {
	p.mu.RLock()
	conn, ok := p.sessionIDs[sessionID]
	upstream := p.sessionUpstreams[sessionID]
	p.mu.RUnlock()
	if !ok {
		return false
	}
	_ = conn.Close()
	if upstream != nil {
		_ = upstream.Close()
	}
	return true
}

// ActiveSessionIDs returns a snapshot of individually terminable SNI sessions.
func (p *Proxy) ActiveSessionIDs() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ids := make([]string, 0, len(p.sessionIDs))
	for id := range p.sessionIDs {
		ids = append(ids, id)
	}
	return ids
}

func (p *Proxy) Register(domain, destination string) error {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || destination == "" {
		return fmt.Errorf("SNI domain and destination are required")
	}
	host, port, err := net.SplitHostPort(destination)
	if err != nil {
		return fmt.Errorf("invalid SNI destination: %w", err)
	}
	parsedIP := net.ParseIP(host)
	if parsedIP == nil {
		return fmt.Errorf("SNI destination must be an IP literal")
	}
	if parsedIP.IsUnspecified() || parsedIP.IsMulticast() || parsedIP.IsLoopback() || parsedIP.IsLinkLocalUnicast() || parsedIP.IsLinkLocalMulticast() {
		return fmt.Errorf("SNI destination cannot be a loopback, link-local, multicast or unspecified IP")
	}
	if port != "443" {
		return fmt.Errorf("SNI destination must use TLS port 443")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.targets == nil {
		p.targets = make(map[string]string)
	}
	previous := p.targets[domain]
	p.targets[domain] = destination
	if previous != "" && previous != destination {
		for conn := range p.sessions[domain] {
			_ = conn.Close()
		}
	}
	return nil
}

func (p *Proxy) Remove(domain string) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.targets, domain)
	for conn := range p.sessions[domain] {
		_ = conn.Close()
	}
}

func (p *Proxy) Serve(ctx context.Context, listeners ...net.Listener) error {
	if len(listeners) == 0 {
		return fmt.Errorf("at least one SNI listener is required")
	}
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	if ctx.Err() != nil {
		return nil
	}
	if p.Access == nil {
		return fmt.Errorf("SNI authorization is required")
	}

	acceptCtx, stopAccepting := context.WithCancel(ctx)
	var acceptors, handlers sync.WaitGroup
	type accepted struct {
		conn net.Conn
		err  error
	}
	results := make(chan accepted)
	for _, listener := range listeners {
		acceptors.Go(func() {
			for {
				conn, err := listener.Accept()
				select {
				case results <- accepted{conn, err}:
				case <-acceptCtx.Done():
					if conn != nil {
						_ = conn.Close()
					}
					return
				}
				if err != nil {
					return
				}
			}
		})
	}
	defer func() {
		stopAccepting()
		for _, listener := range listeners {
			_ = listener.Close()
		}
		acceptors.Wait()
		p.mu.Lock()
		connections := make([]net.Conn, 0, len(p.active))
		for conn := range p.active {
			connections = append(connections, conn)
		}
		p.mu.Unlock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		handlers.Wait()
	}()
	limit := p.MaxConnections
	if limit <= 0 {
		limit = 1024
	}
	slots := make(chan struct{}, limit)
	for {
		var conn net.Conn
		select {
		case <-ctx.Done():
			return nil
		case result := <-results:
			if result.err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return result.err
			}
			conn = result.conn
		}

		select {
		case slots <- struct{}{}:
			if ctx.Err() != nil {
				<-slots
				_ = conn.Close()
				continue
			}
			p.mu.Lock()
			if p.active == nil {
				p.active = make(map[net.Conn]struct{})
			}
			if ctx.Err() != nil {
				p.mu.Unlock()
				<-slots
				_ = conn.Close()
				continue
			}
			p.active[conn] = struct{}{}
			handlers.Add(1)
			p.mu.Unlock()
			go func() {
				defer handlers.Done()
				defer func() {
					p.mu.Lock()
					delete(p.active, conn)
					p.mu.Unlock()
					<-slots
				}()
				p.handle(ctx, conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (p *Proxy) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	host, _, err := net.SplitHostPort(raw.RemoteAddr().String())
	subscription, allowed := p.Access.authorize(host)
	if err != nil || !allowed || (p.SharedForwarder != nil && subscription == "") {
		log.Printf("SNI reject: stage=authorization")
		return
	}
	helloTimeout := p.ClientHelloTimeout
	if helloTimeout <= 0 {
		helloTimeout = 5 * time.Second
	}
	_ = raw.SetReadDeadline(time.Now().Add(helloTimeout))
	var hello []byte
	const maxHello = 65536
	var serverName string
	for len(hello) < maxHello {
		chunk := make([]byte, 4096)
		n, err := raw.Read(chunk)
		hello = append(hello, chunk[:n]...)
		name, complete := clientHelloName(hello)
		if complete {
			serverName = name
			break
		}
		if err != nil {
			log.Printf("SNI reject: stage=client_hello bytes=%d error=%v", len(hello), err)
			return
		}
	}
	if serverName == "" {
		log.Printf("SNI reject: stage=client_hello missing_name bytes=%d", len(hello))
		return
	}
	p.mu.RLock()
	gaming := p.Access.GamingAllowed(host)
	target, dynamic := p.destinationLocked(serverName, gaming)
	blocked := p.clientBlockedLocked(serverName, gaming) || (target == "" && !dynamic)
	p.mu.RUnlock()
	if blocked {
		log.Printf("SNI reject: stage=block_policy domain=%q", serverName)
		return
	}
	if p.contentDenied(host, serverName) {
		return
	}

	var candidates []string
	if dynamic {
		if (p.GamingResolve == nil && p.GamingCandidates == nil) || !p.Access.GamingAllowed(host) {
			log.Printf("SNI reject: stage=gaming_authorization domain=%q", serverName)
			return
		}
		resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if p.GamingCandidates != nil {
			candidates, err = p.GamingCandidates(resolveCtx, serverName)
			if len(candidates) > 0 {
				target = candidates[0]
			}
		} else {
			target, err = p.GamingResolve(resolveCtx, serverName)
		}
		cancel()
		if err != nil || target == "" {
			log.Printf("SNI reject: stage=origin_resolution domain=%q error=%v", serverName, err)
			return
		}
	}
	validTarget := func() bool {
		isGaming := p.Access.GamingAllowed(host)
		current, allowedDynamic := p.destinationLocked(serverName, isGaming)
		if p.contentDenied(host, serverName) {
			return false
		}
		if p.clientBlockedLocked(serverName, isGaming) {
			return false
		}
		if dynamic {
			return allowedDynamic
		}
		return current == target && p.Access.Allowed(host)
	}
	p.mu.Lock()
	if !validTarget() {
		p.mu.Unlock()
		return
	}
	if p.sessions == nil {
		p.sessions = make(map[string]map[net.Conn]struct{})
	}
	if p.sessions[serverName] == nil {
		p.sessions[serverName] = make(map[net.Conn]struct{})
	}
	p.sessions[serverName][raw] = struct{}{}
	if gaming {
		if p.gamingSessions == nil {
			p.gamingSessions = make(map[net.Conn]bool)
		}
		p.gamingSessions[raw] = true
	}
	if dynamic {
		if p.dynamicSessions == nil {
			p.dynamicSessions = make(map[net.Conn]bool)
		}
		p.dynamicSessions[raw] = true
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.gamingSessions, raw)
		delete(p.dynamicSessions, raw)
		delete(p.sessions[serverName], raw)
		if len(p.sessions[serverName]) == 0 {
			delete(p.sessions, serverName)
		}
		p.mu.Unlock()
	}()
	timeout := p.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if len(candidates) == 0 {
		candidates = []string{target}
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, timeout)
	defer cancelDial()
	var upstream net.Conn
	for i, candidate := range candidates {
		if p.blockedOrigin(host, candidate) {
			return
		}
		remaining := timeout
		if deadline, ok := dialCtx.Deadline(); ok {
			remaining = time.Until(deadline)
		}
		attempt := remaining / time.Duration(len(candidates)-i)
		upstream, err = (&net.Dialer{Timeout: attempt}).DialContext(dialCtx, "tcp", candidate)
		if err == nil {
			break
		}
		log.Printf("SNI upstream attempt failed: domain=%q error=%v", serverName, err)
	}
	if err != nil {
		log.Printf("SNI reject: stage=upstream_dial domain=%q error=%v", serverName, err)
		return
	}
	defer upstream.Close()
	p.mu.RLock()
	stillAllowed := validTarget()
	p.mu.RUnlock()
	if !stillAllowed {
		return
	}
	// Register only after the upstream connection succeeds. Random identifiers
	// are scoped to this process and cannot be selected by a remote client.
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return
	}
	sessionID := hex.EncodeToString(randomID[:])
	p.mu.Lock()
	if p.sessionIDs == nil {
		p.sessionIDs = make(map[string]net.Conn)
	}
	startedAt := time.Now().UTC()
	meter := &sessionMeter{lastWrite: startedAt}
	session := ActiveSession{origin: upstream.RemoteAddr().String(), meter: meter, ID: sessionID, ClientIP: host, Domain: serverName, ConnectedAt: startedAt}
	if p.sessionDetails == nil {
		p.sessionDetails = make(map[string]ActiveSession)
	}
	p.sessionIDs[sessionID] = raw
	if p.sessionUpstreams == nil {
		p.sessionUpstreams = make(map[string]net.Conn)
	}
	p.sessionUpstreams[sessionID] = upstream
	p.sessionDetails[sessionID] = session
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.sessionIDs, sessionID)
		delete(p.sessionUpstreams, sessionID)
		delete(p.sessionDetails, sessionID)
		p.mu.Unlock()
		if p.OnSessionEnd != nil {
			p.OnSessionEnd(sessionID)
		}
	}()
	_ = raw.SetReadDeadline(time.Time{})
	if p.OnSessionStart != nil {
		p.OnSessionStart(session)
	}
	var shared func(io.Writer, []byte, bool) (int, error)
	if p.SharedForwarder != nil {
		forward, finish := p.SharedForwarder(ctx, host, subscription)
		defer finish()
		shared = func(w io.Writer, b []byte, upload bool) (int, error) {
			if owner, allowed := p.Access.authorize(host); !allowed || owner != subscription {
				return 0, io.ErrClosedPipe
			}
			return forward(w, b, upload)
		}
	}

	// Serializes forwarding writes with periodic checkpoints. Both directions
	// share this gate so each checkpoint has a precise byte boundary.
	var usageGate sync.RWMutex
	// Once persistence fails, no forwarding write may proceed.
	var usageBlocked atomic.Bool
	var reporter *intervalReporter
	var checkpointStop chan struct{}
	var checkpointDone chan struct{}
	if p.PersistUsage != nil && shared == nil {
		reporter, err = newIntervalReporter(meter, host, startedAt, p.PersistUsage)
		if err != nil {
			return
		}
		interval := p.UsageInterval
		if interval <= 0 {
			interval = 5 * time.Second
		}
		checkpointStop = make(chan struct{})
		checkpointDone = make(chan struct{})
		go func() {
			defer close(checkpointDone)
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-checkpointStop:
					return
				case <-ticker.C:
					usageGate.Lock()
					err := reporter.flush(time.Now().UTC())
					if err != nil {
						usageBlocked.Store(true)
					}
					usageGate.Unlock()
					if err != nil {
						// Fail closed: never forward indefinitely when metering fails.
						_ = raw.Close()
						_ = upstream.Close()
						return
					}
				}
			}
		}()
	}
	defer func() {
		if reporter != nil {
			close(checkpointStop)
			<-checkpointDone
			usageGate.Lock()
			err := reporter.close(time.Now().UTC())
			usageGate.Unlock()
			if err != nil {
				// A failed final checkpoint remains unacknowledged. The
				// durable outbox cannot recover bytes only held in memory.
				log.Printf("CRITICAL: final SNI usage checkpoint failed: %v", err)
			}
		} else if p.OnUsage != nil && shared == nil {
			measurement := meter.snapshot(host)
			measurement.StartedAt = startedAt
			measurement.EndedAt = time.Now().UTC()
			p.OnUsage(measurement)
		}
	}()
	// Use the same gated, fail-closed writer for the initial ClientHello
	// and subsequent streaming traffic. This also counts partial writes.
	helloWriter := meteredWriter{destination: upstream, forward: shared, upload: true, record: meter.addUpload, gate: &usageGate, blocked: &usageBlocked}
	for len(hello) > 0 {
		n, err := helloWriter.Write(hello)
		if err != nil || n == 0 {
			return
		}
		hello = hello[n:]
	}
	// Recheck authorization during an established session so expiry and
	// disconnect snapshots terminate traffic without waiting for TCP close.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				_ = raw.Close()
				_ = upstream.Close()
				return
			case <-ticker.C:
				p.mu.RLock()
				allowed := validTarget()
				p.mu.RUnlock()
				if !allowed {
					_ = raw.Close()
					_ = upstream.Close()
					return
				}
			}
		}
	}()
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(meteredWriter{destination: upstream, forward: shared, upload: true, record: meter.addUpload, gate: &usageGate, blocked: &usageBlocked}, raw)
		_ = upstream.Close()
		done <- struct{}{}
	}()
	_, _ = io.Copy(meteredWriter{destination: raw, forward: shared, record: meter.addDownload, gate: &usageGate}, upstream)
	_ = raw.Close()
	<-done
}

// clientHelloName parses SNI using Go's TLS ClientHello parser without
// performing a TLS handshake or terminating the encrypted connection.
func clientHelloName(data []byte) (string, bool) {
	var name string
	conn := &helloReader{data: data}
	server := tls.Server(conn, &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			name = strings.ToLower(strings.TrimSuffix(info.ServerName, "."))
			return nil, fmt.Errorf("SNI inspection complete")
		},
	})
	_ = server.Handshake()
	return name, name != ""
}

type helloReader struct {
	data []byte
}

func (r *helloReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *helloReader) Write(p []byte) (int, error) {
	return len(p), nil
}

func (r *helloReader) Close() error {
	return nil
}

func (r *helloReader) LocalAddr() net.Addr {
	return &net.TCPAddr{}
}

func (r *helloReader) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

func (r *helloReader) SetDeadline(time.Time) error {
	return nil
}

func (r *helloReader) SetReadDeadline(time.Time) error {
	return nil
}

func (r *helloReader) SetWriteDeadline(time.Time) error {
	return nil
}

// Resolve the TLS name again after dialing and during session checks.
// Wildcards can only be non-allocation policies. All matching blocks win.
func (p *Proxy) destinationLocked(name string, gaming bool) (string, bool) {
	if !gaming || p.gamingPolicies == nil {
		return p.targets[name], false
	}
	nearest := ""
	for suffix := name; suffix != ""; {
		mode := p.gamingPolicies[suffix]
		if mode == "block" {
			return "", false
		}
		if mode != "" && nearest == "" {
			nearest = suffix
		}
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	for _, pattern := range p.gamingWildcards {
		if (nearest != name || p.gamingPolicies[pattern] == "block") && wildcardMatch(pattern, name) {
			return "", false
		}
	}
	if nearest != "" {
		if p.gamingPolicies[nearest] == "hijack" {
			return p.targets[nearest], false
		}
		return "", false
	}
	return "", p.hijackAll
}

func (p *Proxy) dynamicAllowedLocked(name string) bool {
	_, ok := p.destinationLocked(name, true)
	return ok
}

// Each star matches complete labels; each star consumes one or more labels.
// Dynamic programming bounds work even for patterns with multiple stars.
func wildcardMatch(pattern, name string) bool {
	p, n := strings.Split(pattern, "."), strings.Split(name, ".")
	prev := make([]bool, len(n)+1)
	prev[0] = true
	for _, label := range p {
		next := make([]bool, len(n)+1)
		for j := 1; j <= len(n); j++ {
			if label == "*" {
				next[j] = n[j-1] != "" && (prev[j-1] || next[j-1])
			} else {
				next[j] = prev[j-1] && label == n[j-1]
			}
		}
		prev = next
	}
	return prev[len(n)]
}

// The legacy list includes blocks scoped to other modes. For Gaming,
// destinationLocked checks the scoped snapshot, including managed blocks.
func (p *Proxy) clientBlockedLocked(name string, gaming bool) bool {
	if gaming && p.gamingPolicies != nil {
		return !time.Now().Before(p.blockListExpires)
	}
	return p.blockedLocked(name)
}

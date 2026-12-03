//go:build linux

// loadgen executes a frozen, open-loop M1--M4 workload. It never retries a
// transaction, substitutes failed samples, or chooses a rate from its results.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type Plan struct {
	SchemaVersion int     `json:"schema_version"`
	RunID         string  `json:"run_id"`
	Workload      string  `json:"workload"`
	Rate          float64 `json:"rate"`
	Seconds       float64 `json:"seconds"`
	Seed          int     `json:"seed"`
	TLSCA         string  `json:"tls_ca"`
	Target        string  `json:"target"`
	Origin        string  `json:"origin"`
	TimeoutMS     int     `json:"timeout_ms"`
	DropWaitMS    int     `json:"drop_wait_ms"`
	MaxInFlight   int     `json:"max_in_flight"`
	CancelEvery   int     `json:"cancel_every"`
	CancelAfterMS int     `json:"cancel_after_ms"`
}

type Fixture struct {
	Index          int    `json:"index"`
	Class          string `json:"class"`
	ClassIndex     int    `json:"class_index"`
	Marker         bool   `json:"marker"`
	Nonce          string `json:"nonce"`
	Source         string `json:"source"`
	SourcePort     int    `json:"source_port,omitempty"`
	Destination    string `json:"destination"`
	ScheduledNS    int64  `json:"scheduled_offset_ns"`
	BodyBytes      int    `json:"body_bytes"`
	BodySHA256     string `json:"body_sha256"`
	ExpectedStatus int    `json:"expected_status"`
	ExpectedOrigin int    `json:"expected_origin"`
	ExpectedSID    int    `json:"expected_sid,omitempty"`
	PlannedCancel  bool   `json:"planned_cancel"`
}

type Result struct {
	Fixture
	SentNS        int64  `json:"sent_monotonic_ns"`
	SentUTCNS     int64  `json:"sent_utc_ns"`
	FinishedNS    int64  `json:"finished_monotonic_ns"`
	LatenessNS    int64  `json:"scheduler_lateness_ns"`
	ConnectNS     int64  `json:"connect_ns,omitempty"`
	TLSNS         int64  `json:"tls_ns,omitempty"`
	WriteNS       int64  `json:"write_done_ns,omitempty"`
	FirstNS       int64  `json:"first_byte_ns,omitempty"`
	Status        int    `json:"status"`
	ResponseBytes int    `json:"response_bytes"`
	BodyOK        bool   `json:"body_ok"`
	VerifiedTLS   bool   `json:"verified_tls"`
	Reused        bool   `json:"reused"`
	Attempts      int    `json:"transport_attempts"`
	Local         string `json:"local,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Timeout       bool   `json:"timeout"`
	Cancelled     bool   `json:"cancelled"`
	NotStarted    bool   `json:"not_started"`
	Error         string `json:"error,omitempty"`
}

func mono() int64 {
	var stamp unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &stamp); err != nil {
		panic(err)
	}
	return stamp.Nano()
}

func vector(workload string) ([]string, error) {
	weights := map[string]int{"routed_tcp_ids": 20, "routed_tcp_ips": 10, "routed_udp_ips": 10, "m4_get": 30, "m4_json": 20, "m4_upload": 10}
	if workload != "FULL" && workload != "SCALE" {
		targets := map[string]string{"W1": "m4_get", "W2": "m4_json", "W3": "m4_upload"}
		target, ok := targets[workload]
		if !ok {
			return nil, fmt.Errorf("unknown workload %q", workload)
		}
		weights = map[string]int{"routed_tcp_ids": 10, "routed_tcp_ips": 5, "routed_udp_ips": 5, target: 80}
	}
	// Weighted fair order is deterministic, independent of completion latency.
	keys := make([]string, 0, len(weights))
	for k := range weights {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	current := map[string]int{}
	order := make([]string, 0, 100)
	for i := 0; i < 100; i++ {
		best := ""
		for _, k := range keys {
			current[k] += weights[k]
			if best == "" || current[k] > current[best] {
				best = k
			}
		}
		current[best] -= 100
		order = append(order, best)
	}
	return order, nil
}

func validate(p Plan) error {
	if p.SchemaVersion != 1 || p.RunID == "" || len(p.RunID) > 64 || strings.ContainsAny(p.RunID, "/\\?& \r\n") {
		return errors.New("invalid plan identity")
	}
	if _, err := vector(p.Workload); err != nil {
		return err
	}
	if math.IsNaN(p.Rate) || math.IsInf(p.Rate, 0) || math.IsNaN(p.Seconds) || math.IsInf(p.Seconds, 0) || p.Seed < 0 || p.Rate <= 0 || p.Seconds <= 0 || p.Seconds > 43200 || p.Rate*p.Seconds > 2_000_000 {
		return errors.New("invalid bounded arrival window")
	}
	if p.TimeoutMS != 2000 || p.DropWaitMS < 100 || p.DropWaitMS > 2000 || p.MaxInFlight < 32 || p.MaxInFlight > 2048 {
		return errors.New("invalid fixed deadline/concurrency")
	}
	if p.Target != "192.0.2.2:8443" || p.Origin != "10.20.0.10" {
		return errors.New("target outside owned synthetic topology")
	}
	if p.CancelEvery < 0 || (p.CancelEvery > 0 && (p.CancelAfterMS < 1 || p.CancelAfterMS >= p.TimeoutMS)) {
		return errors.New("invalid cancellation schedule")
	}
	return nil
}

func payload(f Fixture) []byte {
	b := bytes.Repeat([]byte("x"), f.BodyBytes)
	if f.Class == "m4_json" {
		copy(b, []byte("{\"data\":\""))
		copy(b[len(b)-2:], []byte("\"}"))
	}
	if f.Marker && len(b) > 0 {
		copy(b[len(b)/2:], []byte("UNION SELECT"))
	}
	return b
}

func fixture(p Plan, index, ordinal int, class string) (Fixture, error) {
	f := Fixture{Index: index, Class: class, ClassIndex: ordinal, Marker: (ordinal+p.Seed%20)%20 == 0,
		Nonce: fmt.Sprintf("/system/%s/%07d", p.RunID, index), ScheduledNS: int64(float64(index) * 1e9 / p.Rate),
		ExpectedStatus: 200, ExpectedOrigin: 1, Destination: p.Target}
	if strings.HasPrefix(class, "routed_") {
		base, port := 100, 18080
		if class == "routed_tcp_ips" {
			base, port = 110, 18081
		}
		if class == "routed_udp_ips" {
			base, port = 120, 18054
		}
		// 50,000 distinct source tuples per address, never wrapping during a run.
		if ordinal >= 200000 {
			return f, errors.New("per-class unique tuple budget exceeded")
		}
		f.Source = fmt.Sprintf("192.0.2.%d", base+ordinal/50000)
		f.SourcePort = 10000 + ordinal%50000
		if f.SourcePort >= 18000 {
			f.SourcePort += 1000
		} // WAN origin listeners reserve 18000..18999.
		f.Destination = net.JoinHostPort(p.Origin, strconv.Itoa(port))
		f.BodyBytes = 256
		if f.Marker {
			f.ExpectedSID = 9900100
			if class == "routed_udp_ips" {
				f.ExpectedSID = 9900154
			}
			if class != "routed_tcp_ids" {
				f.ExpectedStatus = 0
				f.ExpectedOrigin = 0
			}
		}
	} else {
		base, clients := 140, 1
		if class == "m4_json" {
			base, clients = 141, 4
			f.BodyBytes = 2048
		}
		if class == "m4_upload" {
			base, clients = 145, 16
			f.BodyBytes = 48 << 10
		}
		f.Source = fmt.Sprintf("192.0.2.%d", base+ordinal%clients)
		if f.Marker {
			f.ExpectedStatus = 403
			f.ExpectedOrigin = 0
			f.ExpectedSID = 9904003
			if class == "m4_get" {
				f.ExpectedSID = 9904001
			}
		}
		if p.CancelEvery > 0 {
			f.PlannedCancel = ordinal%p.CancelEvery == 0
		}
	}
	if strings.HasPrefix(class, "m4_") {
		sum := sha256.Sum256(payload(f))
		f.BodySHA256 = hex.EncodeToString(sum[:])
	}
	return f, nil
}

type HTTPClient struct {
	client    *http.Client
	transport *http.Transport
	slots     chan struct{}
}

func clients(p Plan) (map[string]*HTTPClient, error) {
	ca, err := os.ReadFile(p.TLSCA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid public CA")
	}
	result := map[string]*HTTPClient{}
	for host := 140; host <= 160; host++ {
		address := fmt.Sprintf("192.0.2.%d", host)
		dialer := &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(address)}}
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "published.example.test", MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, MaxIdleConns: 1, IdleConnTimeout: 120 * time.Second}
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, p.Target)
		}
		slots := 2
		if host == 140 {
			slots = 32
		} else if host < 145 {
			slots = 8
		}
		result[address] = &HTTPClient{client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, transport: transport, slots: make(chan struct{}, slots)}
	}
	return result, nil
}

func requestHTTP(ctx context.Context, p Plan, f Fixture, c *HTTPClient, r *Result) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		r.Error = ctx.Err().Error()
		r.Timeout = true
		return
	}
	body := payload(f)
	method := "GET"
	if f.BodyBytes > 0 {
		method = "POST"
	}
	path := f.Nonce
	if f.Marker && f.Class == "m4_get" {
		path += "?words=UNION-and-SELECT"
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://published.example.test:8443"+path, bytes.NewReader(body))
	if err != nil {
		r.Error = err.Error()
		return
	}
	// A body is intentionally non-rewindable. Trace still detects any automatic
	// transport replay (including an idempotent GET) and the oracle rejects it.
	req.GetBody = nil
	if f.Class == "m4_json" {
		req.Header.Set("Content-Type", "application/json")
	} else if f.BodyBytes > 0 {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	var mu sync.Mutex
	var traced Result
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		r.Local = traced.Local
		r.Reused = traced.Reused
		r.ConnectNS = traced.ConnectNS
		r.TLSNS = traced.TLSNS
		r.Attempts = traced.Attempts
		r.WriteNS = traced.WriteNS
		r.FirstNS = traced.FirstNS
	}()
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			traced.Local = info.Conn.LocalAddr().String()
			traced.Reused = info.Reused
		},
		ConnectDone:      func(_, _ string, _ error) { mu.Lock(); defer mu.Unlock(); traced.ConnectNS = mono() },
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) { mu.Lock(); defer mu.Unlock(); traced.TLSNS = mono() },
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			mu.Lock()
			defer mu.Unlock()
			traced.Attempts++
			traced.WriteNS = mono()
		},
		GotFirstResponseByte: func() {
			mu.Lock()
			defer mu.Unlock()
			if traced.FirstNS == 0 {
				traced.FirstNS = mono()
			}
		},
	}
	response, err := c.client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	if err != nil {
		r.Error = err.Error()
		r.Timeout = errors.Is(ctx.Err(), context.DeadlineExceeded)
		r.Cancelled = errors.Is(ctx.Err(), context.Canceled)
		return
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		r.Error = err.Error()
		return
	}
	r.Status = response.StatusCode
	r.Protocol = response.Proto
	r.ResponseBytes = len(data)
	r.VerifiedTLS = response.TLS != nil && len(response.TLS.VerifiedChains) > 0
	if r.Status == 200 {
		var origin struct {
			Path      string `json:"path"`
			BodyBytes int    `json:"body_bytes"`
			BodySHA   string `json:"body_sha256"`
		}
		if json.Unmarshal(data, &origin) == nil {
			r.BodyOK = origin.Path == f.Nonce && origin.BodyBytes == f.BodyBytes && origin.BodySHA == f.BodySHA256 && len(data) == 1024
		}
	} else {
		r.BodyOK = r.Status == 403
	}
}

func requestTCP(ctx context.Context, p Plan, f Fixture, r *Result) {
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(f.Source), Port: f.SourcePort}}
	conn, err := dialer.DialContext(ctx, "tcp", f.Destination)
	if err != nil {
		recordNetworkError(err, r)
		return
	}
	defer conn.Close()
	r.ConnectNS = mono()
	r.Local = conn.LocalAddr().String()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	marker := ""
	if f.Marker {
		marker = "X-Marker: NGFW_M3_TEST_" + strconv.Itoa(f.Index) + "\r\n"
	}
	base := "GET " + f.Nonce + " HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n" + marker + "X-Pad: "
	if len(base)+4 > 256 {
		r.Error = "fixture request exceeds 256-byte contract"
		return
	}
	wire := []byte(base + strings.Repeat("x", 256-len(base)-4) + "\r\n\r\n")
	if _, err = conn.Write(wire); err != nil {
		r.Error = err.Error()
		return
	}
	r.Attempts = 1
	r.WriteNS = mono()
	reader := bufio.NewReader(conn)
	if _, err = reader.Peek(1); err != nil {
		recordNetworkError(err, r)
		return
	}
	r.FirstNS = mono()
	reply, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil {
		r.Error = err.Error()
		return
	}
	defer reply.Body.Close()
	data, err := io.ReadAll(io.LimitReader(reply.Body, 2048))
	if err != nil {
		recordNetworkError(err, r)
		return
	}
	r.Status = reply.StatusCode
	r.ResponseBytes = len(data)
	r.BodyOK = bytes.Equal(data, bytes.Repeat([]byte("S"), 1024))
	r.Protocol = reply.Proto
}

func recordNetworkError(err error, r *Result) {
	r.Error = err.Error()
	var ne net.Error
	if errors.As(err, &ne) {
		r.Timeout = ne.Timeout()
	}
}

func udpPayload(f Fixture) []byte {
	header := f.Nonce + "|"
	if f.Marker {
		header += "NGFW_M3_UDP_TEST_|"
	}
	return []byte(header + strings.Repeat("u", 256-len(header)))
}

func requestUDP(ctx context.Context, p Plan, f Fixture, r *Result) {
	remote, _ := net.ResolveUDPAddr("udp", f.Destination)
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(f.Source), Port: f.SourcePort}, remote)
	if err != nil {
		r.Error = err.Error()
		return
	}
	defer conn.Close()
	r.Local = conn.LocalAddr().String()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	body := udpPayload(f)
	if _, err = conn.Write(body); err != nil {
		r.Error = err.Error()
		return
	}
	r.Attempts = 1
	r.WriteNS = mono()
	reply := make([]byte, 2048)
	n, err := conn.Read(reply)
	if err != nil {
		recordNetworkError(err, r)
		return
	}
	r.FirstNS = mono()
	r.Status = 200
	r.ResponseBytes = n
	r.BodyOK = bytes.Equal(reply[:n], body)
	r.Protocol = "UDP"
}

func traffic(p Plan, out string) error {
	if err := validate(p); err != nil {
		return err
	}
	order, _ := vector(p.Workload)
	count := int(math.Ceil(p.Rate * p.Seconds))
	counts := map[string]int{}
	manifest, err := os.OpenFile(filepath.Join(out, "expected.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encoded := json.NewEncoder(manifest)
	// Freeze every expected transaction before opening any data-plane socket.
	for i := 0; i < count; i++ {
		class := order[i%100]
		f, err := fixture(p, i, counts[class], class)
		if err != nil {
			manifest.Close()
			return err
		}
		counts[class]++
		if err = encoded.Encode(f); err != nil {
			manifest.Close()
			return err
		}
	}
	if err = manifest.Close(); err != nil {
		return err
	}
	client, err := clients(p)
	if err != nil {
		return err
	}
	defer func() {
		for _, c := range client {
			c.transport.CloseIdleConnections()
		}
	}()
	file, err := os.OpenFile(filepath.Join(out, "client.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	results := make(chan Result, 1024)
	var writer sync.WaitGroup
	writer.Add(1)
	var writeErr error
	go func() {
		defer writer.Done()
		enc := json.NewEncoder(file)
		for row := range results {
			if err := enc.Encode(row); err != nil && writeErr == nil {
				writeErr = err
				stop()
			}
		}
	}()
	slots := make(chan struct{}, p.MaxInFlight)
	var jobs sync.WaitGroup
	started := time.Now()
	startedMono := mono()
	startUTC := time.Now().UnixNano()
	counts = map[string]int{}
	if err = writeJSON(filepath.Join(out, "started.json"), map[string]any{"monotonic_ns": startedMono, "utc_ns": startUTC, "scheduled_count": count, "plan": p}); err != nil {
		close(results)
		writer.Wait()
		return err
	}
	for i := 0; i < count; i++ {
		class := order[i%100]
		f, _ := fixture(p, i, counts[class], class)
		counts[class]++
		scheduled := started.Add(time.Duration(f.ScheduledNS))
		delay := time.Until(scheduled)
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
		}
		if ctx.Err() != nil {
			results <- Result{Fixture: f, NotStarted: true, Error: ctx.Err().Error(), FinishedNS: mono()}
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			results <- Result{Fixture: f, NotStarted: true, Error: "generator concurrency exhausted", FinishedNS: mono()}
			continue
		}
		jobs.Add(1)
		go func(f Fixture) {
			defer jobs.Done()
			defer func() { <-slots }()
			r := Result{Fixture: f, SentNS: mono(), SentUTCNS: time.Now().UnixNano()}
			r.LatenessNS = r.SentNS - startedMono - f.ScheduledNS
			limit := p.TimeoutMS
			if f.ExpectedOrigin == 0 && strings.HasPrefix(f.Class, "routed_") {
				limit = p.DropWaitMS
			}
			requestCtx, cancel := context.WithDeadline(ctx, started.Add(time.Duration(f.ScheduledNS)+time.Duration(limit)*time.Millisecond))
			defer cancel()
			var timer *time.Timer
			if f.PlannedCancel {
				timer = time.AfterFunc(time.Duration(p.CancelAfterMS)*time.Millisecond, cancel)
				defer timer.Stop()
			}
			switch f.Class {
			case "routed_tcp_ids", "routed_tcp_ips":
				requestTCP(requestCtx, p, f, &r)
			case "routed_udp_ips":
				requestUDP(requestCtx, p, f, &r)
			default:
				requestHTTP(requestCtx, p, f, client[f.Source], &r)
			}
			r.FinishedNS = mono()
			results <- r
		}(f)
	}
	jobs.Wait()
	close(results)
	writer.Wait()
	if writeErr != nil {
		return writeErr
	}
	return writeJSON(filepath.Join(out, "finished.json"), map[string]any{"monotonic_ns": mono(), "utc_ns": time.Now().UnixNano(), "scheduled_count": count, "classes": counts, "interrupted": ctx.Err() != nil})
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}

func udpOrigin(out string) error {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("10.20.0.10"), Port: 18054})
	if err != nil {
		return err
	}
	defer listener.Close()
	f, err := os.OpenFile(filepath.Join(out, "origin.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	buf := make([]byte, 2048)
	for {
		n, peer, err := listener.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		data := buf[:n]
		digest := sha256.Sum256(data)
		nonce := strings.SplitN(string(data), "|", 2)[0]
		if err = enc.Encode(map[string]any{"nonce": nonce, "peer": peer.String(), "bytes": n, "sha256": hex.EncodeToString(digest[:]), "monotonic_ns": mono()}); err != nil {
			return err
		}
		if _, err = listener.WriteToUDP(data, peer); err != nil {
			return err
		}
	}
}

func background(out string, sockets int) error {
	if sockets < 1 || sockets > 10000 {
		return fmt.Errorf("background sockets must be between 1 and 10000: %d", sockets)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	connections := make([]*net.UDPConn, 0, sockets)
	defer func() {
		for _, conn := range connections {
			conn.Close()
		}
	}()
	remote := &net.UDPAddr{IP: net.ParseIP("10.20.0.10"), Port: 18053}
	var sent, received, errs atomic.Int64
	for i := 0; i < sockets; i++ {
		conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP("192.0.2.180"), Port: 30000 + i}, remote)
		if err != nil {
			return err
		}
		connections = append(connections, conn)
	}
	cycle := 0
	for ctx.Err() == nil {
		started := time.Now()
		for i, conn := range connections {
			if ctx.Err() != nil {
				break
			}
			if delay := time.Until(started.Add(time.Duration(i) * 2 * time.Millisecond)); delay > 0 {
				time.Sleep(delay)
			}
			data := []byte(fmt.Sprintf("background-%05d-%09d", i, cycle))
			_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			if _, err := conn.Write(data); err != nil {
				errs.Add(1)
				continue
			}
			sent.Add(1)
			buf := make([]byte, 128)
			n, err := conn.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], data) {
				errs.Add(1)
			} else {
				received.Add(1)
			}
		}
		cycle++
		if err := writeJSON(filepath.Join(out, "background.json"), map[string]any{"cycles": cycle, "sockets": len(connections), "sent": sent.Load(), "received": received.Load(), "errors": errs.Load(), "monotonic_ns": mono()}); err != nil {
			return err
		}
		if delay := time.Until(started.Add(20 * time.Second)); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
		}
	}
	return nil
}

func main() {
	mode := flag.String("mode", "traffic", "traffic, udp-origin or background")
	plan := flag.String("plan", "", "registered JSON plan")
	out := flag.String("output", "", "new owned output directory")
	backgroundSockets := flag.Int("background-sockets", 10000, "number of owned background sessions")
	flag.Parse()
	if *out == "" {
		panic("output required")
	}
	if err := os.MkdirAll(*out, 0700); err != nil {
		panic(err)
	}
	var err error
	switch *mode {
	case "traffic":
		var p Plan
		data, e := os.ReadFile(*plan)
		if e != nil {
			err = e
			break
		}
		if e = json.Unmarshal(data, &p); e != nil {
			err = e
			break
		}
		err = traffic(p, *out)
	case "udp-origin":
		err = udpOrigin(*out)
	case "background":
		err = background(*out, *backgroundSockets)
	default:
		err = errors.New("invalid mode")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

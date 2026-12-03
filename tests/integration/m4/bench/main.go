// Command bench supplies a verified TLS client and an independently logged
// origin for the M4 namespace benchmark. All requests contain synthetic data.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var mode = flag.String("mode", "client", "client or origin")
var output = flag.String("output", "", "output directory")
var certRoot = flag.String("cert-root", "", "certificate directory")
var protocol = flag.String("protocol", "h2", "h2 or h1")
var workload = flag.String("workload", "W1", "W1, W2, W3")
var rate = flag.Float64("rate", 20, "scheduled requests per second")
var seconds = flag.Float64("seconds", 120, "minimum arrival window")
var minimum = flag.Int("minimum", 2000, "minimum request count")
var connections = flag.Int("connections", 1, "downstream connections and source addresses")
var streams = flag.Int("streams", 32, "maximum outstanding requests per connection")
var runID = flag.String("run-id", "run", "synthetic nonce prefix")
var markerEvery = flag.Int("marker-every", 20, "one blocking marker every N requests, zero disables")
var cancelEvery = flag.Int("cancel-every", 0, "cancel before verdict every N requests")
var cancelAfter = flag.Duration("cancel-after", 3*time.Millisecond, "intentional cancellation delay")
var bodyBytes = flag.Int("body-bytes", -1, "override raw fixture bytes")
var encoding = flag.String("encoding", "", "gzip, gzip-safe, bad-gzip or unsupported encoding")
var expectedStatus = flag.Int("expect-status", 0, "override expected HTTP status")
var headerCount = flag.Int("header-count", 0, "additional synthetic headers")
var queryBytes = flag.Int("query-bytes", 0, "synthetic query size")
var markerKind = flag.String("marker-kind", "sql", "sql or xss fixture")
var wrongHost = flag.Bool("wrong-host", false, "use a mismatched HTTP Host")
var freshTLS = flag.Bool("fresh-tls", false, "use a new verified TLS connection per request")
var timeout = flag.Duration("timeout", 5*time.Second, "request deadline")

func main() {
	flag.Parse()
	if err := os.MkdirAll(*output, 0700); err != nil {
		panic(err)
	}
	if *mode == "origin" {
		origin()
		return
	}
	if err := client(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func origin() {
	file, err := os.OpenFile(filepath.Join(*output, "origin.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		panic(err)
	}
	var mu sync.Mutex
	write := func(v any) { mu.Lock(); defer mu.Unlock(); _ = json.NewEncoder(file).Encode(v) }
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		write(map[string]any{"event": "start", "path": r.URL.Path, "at_ns": time.Now().UnixNano()})
		body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		if err != nil {
			http.Error(w, "body read failed", 400)
			return
		}
		sum := sha256.Sum256(body)
		result := map[string]any{"event": "complete", "path": r.URL.Path, "at_ns": time.Now().UnixNano(), "body_bytes": len(body), "body_sha256": hex.EncodeToString(sum[:]), "protocol": r.Proto, "host": r.Host}
		write(result)
		w.Header().Set("Content-Type", "application/json")
		data, _ := json.Marshal(result)
		if len(data) < 1024 {
			data = append(data, bytes.Repeat([]byte(" "), 1024-len(data))...)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	})
	server := &http.Server{Addr: "10.20.0.10:443", Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := http.ListenAndServe("10.20.0.10:80", handler); err != nil {
			panic(err)
		}
	}()
	if err := server.ListenAndServeTLS(filepath.Join(*certRoot, "backend.crt"), filepath.Join(*certRoot, "backend.key")); err != nil {
		panic(err)
	}
}

type observation struct {
	Attempts     int    `json:"transport_attempts"`
	RawBytes     int    `json:"raw_bytes"`
	DecodedBytes int    `json:"decoded_fixture_bytes"`
	Index        int    `json:"index"`
	Nonce        string `json:"nonce"`
	Expected     int    `json:"expected_status"`
	Status       int    `json:"status"`
	Protocol     string `json:"protocol"`
	ScheduledNS  int64  `json:"scheduled_ns"`
	SentNS       int64  `json:"sent_ns"`
	TTFBNS       int64  `json:"ttfb_ns"`
	TotalNS      int64  `json:"total_ns"`
	QueueNS      int64  `json:"client_queue_ns"`
	Reused       bool   `json:"reused"`
	Verified     bool   `json:"verified_tls"`
	BodyOK       bool   `json:"body_ok"`
	Cancelled    bool   `json:"cancelled"`
	Error        string `json:"error,omitempty"`
}

func client() error {
	if *rate <= 0 || *connections < 1 || *connections > 32 || *streams < 1 {
		return fmt.Errorf("invalid client limits")
	}
	ca, err := os.ReadFile(filepath.Join(*certRoot, "frontend.ca.crt"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return fmt.Errorf("invalid test CA")
	}
	transports := make([]*http.Transport, *connections)
	clients := make([]*http.Client, *connections)
	slots := make([]chan struct{}, *connections)
	for i := range clients {
		address := i + 1
		if address >= 2 {
			address++
		}
		local := &net.TCPAddr{IP: net.ParseIP("192.0.2." + strconv.Itoa(address))}
		dialer := &net.Dialer{Timeout: 3 * time.Second, LocalAddr: local}
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "published.example.test", MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: *protocol == "h2", MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, MaxIdleConns: 1, IdleConnTimeout: 30 * time.Second}
		transport.DisableKeepAlives = *freshTLS
		if *protocol == "h1" {
			transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			target := "192.0.2.2:8443"
			if *protocol == "plain" {
				target = "192.0.2.2:8080"
			}
			return dialer.DialContext(ctx, network, target)
		}
		transports[i] = transport
		clients[i] = &http.Client{Transport: transport, Timeout: *timeout}
		slots[i] = make(chan struct{}, *streams)
		defer transport.CloseIdleConnections()
	}
	count := max(*minimum, int(*seconds**rate))
	file, err := os.Create(filepath.Join(*output, "client.jsonl"))
	if err != nil {
		return err
	}
	defer file.Close()
	results := make(chan observation, 1024)
	done := make(chan struct{})
	var bad atomic.Int64
	go func() {
		defer close(done)
		enc := json.NewEncoder(file)
		for result := range results {
			_ = enc.Encode(result)
			if result.Attempts > 1 || result.Error != "" && !result.Cancelled || result.Status != result.Expected && !result.Cancelled || result.Status == 200 && !result.BodyOK {
				bad.Add(1)
			}
		}
	}()
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < count; i++ {
		scheduled := start.Add(time.Duration(float64(i) * float64(time.Second) / *rate))
		if delay := time.Until(scheduled); delay > 0 {
			time.Sleep(delay)
		}
		wg.Add(1)
		go func(index int, scheduled time.Time) {
			defer wg.Done()
			clientID := index % len(clients)
			slots[clientID] <- struct{}{}
			defer func() { <-slots[clientID] }()
			nonce := fmt.Sprintf("/m4b/%s/%07d", *runID, index)
			marker := *markerEvery > 0 && index%*markerEvery == 0
			payload := []byte(nil)
			method := "GET"
			if *workload != "W1" || *bodyBytes >= 0 {
				method = "POST"
				size := 2048
				if *workload == "W3" {
					size = 48 << 10
				}
				if *bodyBytes >= 0 {
					size = *bodyBytes
				}
				payload = bytes.Repeat([]byte("x"), size)
				if *workload == "W2" && len(payload) >= 11 {
					copy(payload, []byte("{\"data\":\""))
					copy(payload[len(payload)-2:], []byte("\"}"))
				}
				if marker {
					markerBytes := []byte("UNION SELECT")
					if *markerKind == "xss" {
						markerBytes = []byte("<script")
					}
					copy(payload[len(payload)/2:], markerBytes)
				}
			}
			decodedFixtureBytes := len(payload)
			contentEncoding := *encoding
			if contentEncoding == "mixed-gzip" {
				contentEncoding = ""
				if index%2 == 0 {
					contentEncoding = "gzip-safe"
				}
			}
			if contentEncoding == "gzip" || contentEncoding == "gzip-safe" || contentEncoding == "gzip-balanced" {
				if contentEncoding == "gzip-safe" {
					_, _ = rand.New(rand.NewSource(int64(index))).Read(payload)
				}
				if contentEncoding == "gzip-balanced" {
					block := make([]byte, 16<<10)
					_, _ = rand.New(rand.NewSource(int64(index))).Read(block)
					for p := range payload {
						payload[p] = block[p%len(block)]
					}
				}
				if marker {
					markerBytes := []byte("UNION SELECT")
					if *markerKind == "xss" {
						markerBytes = []byte("<script")
					}
					copy(payload[len(payload)/2:], markerBytes)
				}
				var compressed bytes.Buffer
				encoder := gzip.NewWriter(&compressed)
				_, _ = encoder.Write(payload)
				_ = encoder.Close()
				payload = compressed.Bytes()
				contentEncoding = "gzip"
			}
			if *encoding == "bad-gzip" {
				payload = []byte("not a gzip stream")
				contentEncoding = "gzip"
			}
			path := nonce
			if marker && *workload == "W1" {
				path += "?words=UNION-and-SELECT"
				if *markerKind == "xss" {
					path = nonce + "?tag=%3Cscript"
				}
			}
			if *queryBytes > 0 {
				path += "?padding=" + strings.Repeat("x", *queryBytes)
			}
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			cancelled := *cancelEvery > 0 && index%*cancelEvery == 0
			var timer *time.Timer
			if cancelled {
				timer = time.AfterFunc(*cancelAfter, cancel)
				defer timer.Stop()
			}
			scheme, port := "https", "8443"
			if *protocol == "plain" {
				scheme, port = "http", "8080"
			}
			req, _ := http.NewRequestWithContext(ctx, method, scheme+"://published.example.test:"+port+path, bytes.NewReader(payload))
			if contentEncoding != "" {
				req.Header.Set("Content-Encoding", contentEncoding)
			}
			if *wrongHost {
				req.Host = "wrong.example.test"
			}
			for h := 0; h < *headerCount; h++ {
				req.Header.Set(fmt.Sprintf("X-M4-Header-%d", h), "fixture")
			}
			if *workload == "W2" {
				req.Header.Set("Content-Type", "application/json")
			} else {
				req.Header.Set("Content-Type", "application/octet-stream")
			}
			sent := time.Now()
			obs := observation{RawBytes: len(payload), DecodedBytes: decodedFixtureBytes, Index: index, Nonce: nonce, Expected: 200, ScheduledNS: scheduled.UnixNano(), SentNS: sent.UnixNano(), QueueNS: sent.Sub(scheduled).Nanoseconds(), Cancelled: cancelled}
			if marker {
				obs.Expected = 403
			}
			if *expectedStatus != 0 {
				obs.Expected = *expectedStatus
			}
			var attempts atomic.Int32
			var firstByte atomic.Int64
			var reused atomic.Bool
			trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte.Store(time.Since(scheduled).Nanoseconds()) }, GotConn: func(info httptrace.GotConnInfo) { attempts.Add(1); reused.Store(info.Reused) }}
			response, err := clients[clientID].Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
			if err != nil {
				obs.Error = err.Error()
			} else {
				obs.Status = response.StatusCode
				obs.Protocol = response.Proto
				obs.Verified = *protocol == "plain" || response.TLS != nil && len(response.TLS.VerifiedChains) > 0
				data, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil {
					obs.Error = readErr.Error()
				}
				if obs.Status == 200 {
					var body struct {
						Path  string `json:"path"`
						Hash  string `json:"body_sha256"`
						Bytes int    `json:"body_bytes"`
					}
					sum := sha256.Sum256(payload)
					obs.BodyOK = json.Unmarshal(data, &body) == nil && body.Path == nonce && body.Hash == hex.EncodeToString(sum[:]) && body.Bytes == len(payload)
				}
				if !obs.Verified || *protocol == "h2" && response.ProtoMajor != 2 || *protocol == "h1" && response.ProtoMajor != 1 {
					obs.Error = "TLS/protocol assertion failed"
				}
			}
			obs.Attempts = int(attempts.Load())
			obs.TTFBNS = firstByte.Load()
			obs.Reused = reused.Load()
			obs.TotalNS = time.Since(scheduled).Nanoseconds()
			results <- obs
		}(i, scheduled)
	}
	wg.Wait()
	close(results)
	<-done
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"requests": count, "errors": bad.Load(), "elapsed_seconds": time.Since(start).Seconds(), "workload": *workload, "rate": *rate, "protocol": *protocol, "run_id": *runID, "cancel_every": *cancelEvery, "created": time.Now().UTC().Format(time.RFC3339Nano), "fixture_only": strings.HasPrefix(*runID, "m4")})
}

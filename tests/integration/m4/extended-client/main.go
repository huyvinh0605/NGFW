// Verified, interactive H2 client for deterministic VM acceptance barriers.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type command struct {
	Op         string              `json:"op"`
	ID         string              `json:"id"`
	Path       string              `json:"path"`
	Method     string              `json:"method"`
	Body       string              `json:"body"`
	BodyBase64 string              `json:"body_base64"`
	Encoding   string              `json:"encoding"`
	Headers    map[string][]string `json:"headers"`
	TimeoutMS  int                 `json:"timeout_ms"`
}

func main() {
	root := flag.String("cert-root", "", "directory containing frontend.ca.crt")
	expired := flag.Bool("issue-expired", false, "issue an expired synthetic backend certificate")
	flag.Parse()
	if *expired {
		if err := issueExpired(*root); err != nil {
			panic(err)
		}
		return
	}
	ca, err := os.ReadFile(filepath.Join(*root, "frontend.ca.crt"))
	if err != nil {
		panic(err)
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(ca) {
		panic("invalid lab CA")
	}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: trust, ServerName: "published.example.test", MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1,
		MaxIdleConns: 1, IdleConnTimeout: 10 * time.Minute,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, "192.0.2.2:8443")
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	var outputMu, stateMu sync.Mutex
	var pending sync.WaitGroup
	cancellations := map[string]context.CancelFunc{}
	encode := func(value any) {
		outputMu.Lock()
		defer outputMu.Unlock()
		if err := json.NewEncoder(os.Stdout).Encode(value); err != nil {
			panic(err)
		}
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 4096), 2<<20)
	for input.Scan() {
		var item command
		if err := json.Unmarshal(input.Bytes(), &item); err != nil {
			encode(map[string]any{"event": "input_error", "error": err.Error()})
			continue
		}
		if item.Op == "close" {
			break
		}
		if item.Op == "cancel" {
			stateMu.Lock()
			cancel := cancellations[item.ID]
			stateMu.Unlock()
			if cancel != nil {
				cancel()
			}
			encode(map[string]any{"event": "cancelled", "id": item.ID, "found": cancel != nil})
			continue
		}
		if item.Op != "request" || item.ID == "" {
			encode(map[string]any{"event": "input_error", "error": "request needs id"})
			continue
		}
		if item.TimeoutMS <= 0 {
			item.TimeoutMS = 15000
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(item.TimeoutMS)*time.Millisecond)
		stateMu.Lock()
		_, duplicate := cancellations[item.ID]
		if !duplicate {
			cancellations[item.ID] = cancel
		}
		stateMu.Unlock()
		if duplicate {
			cancel()
			encode(map[string]any{"event": "input_error", "error": "duplicate id", "id": item.ID})
			continue
		}
		pending.Add(1)
		go func(item command, ctx context.Context, cancel context.CancelFunc) {
			defer pending.Done()
			defer cancel()
			defer func() { stateMu.Lock(); delete(cancellations, item.ID); stateMu.Unlock() }()
			method := item.Method
			if method == "" {
				method = "GET"
			}
			started := time.Now()
			payload := []byte(item.Body)
			if item.BodyBase64 != "" {
				var decodeErr error
				payload, decodeErr = base64.StdEncoding.DecodeString(item.BodyBase64)
				if decodeErr != nil {
					encode(map[string]any{"event": "response", "id": item.ID, "error": decodeErr.Error()})
					return
				}
			}
			request, err := http.NewRequestWithContext(ctx, method, "https://published.example.test:8443"+item.Path, bytes.NewReader(payload))
			if err != nil {
				encode(map[string]any{"event": "response", "id": item.ID, "error": err.Error()})
				return
			}
			request.GetBody = nil // An accepted POST must never be replayed after a generation change.
			for key, values := range item.Headers {
				for _, value := range values {
					request.Header.Add(key, value)
				}
			}
			if item.Encoding != "" {
				request.Header.Set("Content-Encoding", item.Encoding)
			}
			var traceMu sync.Mutex
			attempts, reused, connection := 0, false, ""
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				traceMu.Lock()
				defer traceMu.Unlock()
				attempts++
				reused, connection = info.Reused, fmt.Sprintf("%p", info.Conn)
			}}
			response, err := client.Do(request.WithContext(httptrace.WithClientTrace(ctx, trace)))
			row := map[string]any{"event": "response", "id": item.ID, "path": item.Path,
				"started_ns": started.UnixNano(), "elapsed_ns": time.Since(started).Nanoseconds()}
			if err != nil {
				row["error"] = err.Error()
			} else {
				body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
				_ = response.Body.Close()
				row["status"], row["protocol"] = response.StatusCode, response.Proto
				row["verified"] = response.TLS != nil && len(response.TLS.VerifiedChains) > 0
				row["alpn"] = response.TLS.NegotiatedProtocol
				if readErr != nil {
					row["error"] = readErr.Error()
				}
				var receipt map[string]any
				if json.Unmarshal(body, &receipt) == nil {
					row["origin_receipt"] = receipt
				}
			}
			traceMu.Lock()
			row["attempts"], row["reused"], row["connection"] = attempts, reused, connection
			traceMu.Unlock()
			sum := sha256.Sum256(payload)
			row["raw_body_sha256"] = hex.EncodeToString(sum[:])
			row["finished_ns"] = time.Now().UnixNano()
			encode(row)
		}(item, ctx, cancel)
	}
	stateMu.Lock()
	for _, cancel := range cancellations {
		cancel()
	}
	stateMu.Unlock()
	pending.Wait()
	if err := input.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

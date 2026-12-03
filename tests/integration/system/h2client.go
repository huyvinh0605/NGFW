// A real, verified H2 connection controlled by JSON lines for fault barriers.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync"
	"time"
)

type request struct {
	ID         string            `json:"id"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Body       string            `json:"body"`
	BodyBase64 string            `json:"body_base64"`
	Headers    map[string]string `json:"headers"`
	Host       string            `json:"host"`
	TimeoutMS  int               `json:"timeout_ms"`
	CancelMS   int               `json:"cancel_ms"`
}

func main() {
	cert := flag.String("ca", "/var/lib/ngfw/inbound-tls/frontend.ca.crt", "synthetic public CA")
	serverName := flag.String("server-name", "origin.example.test", "verified synthetic TLS hostname")
	flag.Parse()
	data, err := os.ReadFile(*cert)
	if err != nil {
		panic(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		panic("invalid CA")
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1")}}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: *serverName, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 120 * time.Second}
	transport.DialContext = func(ctx context.Context, network, ignored string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, "192.0.2.2:8443")
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	var output sync.Mutex
	var jobs sync.WaitGroup
	tickets := make(chan struct{}, 32)
	encoder := json.NewEncoder(os.Stdout)
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 4096), 8<<20)
	for input.Scan() {
		var item request
		if err := json.Unmarshal(input.Bytes(), &item); err != nil {
			panic(err)
		}
		tickets <- struct{}{}
		jobs.Add(1)
		go func(item request) {
			defer jobs.Done()
			defer func() { <-tickets }()
			limit := item.TimeoutMS
			if limit == 0 {
				limit = 2000
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(limit)*time.Millisecond)
			defer cancel()
			if item.CancelMS > 0 {
				timer := time.AfterFunc(time.Duration(item.CancelMS)*time.Millisecond, cancel)
				defer timer.Stop()
			}
			body := []byte(item.Body)
			if item.BodyBase64 != "" {
				decoded, decodeErr := base64.StdEncoding.DecodeString(item.BodyBase64)
				if decodeErr != nil {
					panic(decodeErr)
				}
				body = decoded
			}
			method := item.Method
			if method == "" {
				method = "GET"
			}
			req, err := http.NewRequestWithContext(ctx, method, "https://"+*serverName+":8443"+item.Path, bytes.NewReader(body))
			if err != nil {
				panic(err)
			}
			if item.Host != "" {
				req.Host = item.Host
			}
			for key, value := range item.Headers {
				req.Header.Set(key, value)
			}
			row := map[string]any{"id": item.ID, "path": item.Path, "started_utc_ns": time.Now().UnixNano()}
			started := time.Now()
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				row["local"] = info.Conn.LocalAddr().String()
				row["remote"] = info.Conn.RemoteAddr().String()
				row["reused"] = info.Reused
			}, GotFirstResponseByte: func() { row["ttfb_ns"] = time.Since(started).Nanoseconds() }}
			response, err := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
			if err != nil {
				row["error"] = err.Error()
			} else {
				payload, readErr := io.ReadAll(io.LimitReader(response.Body, 2<<20))
				response.Body.Close()
				row["status"] = response.StatusCode
				row["protocol"] = response.Proto
				row["body"] = string(payload)
				row["verified_tls"] = response.TLS != nil && len(response.TLS.VerifiedChains) > 0
				if readErr != nil {
					row["error"] = readErr.Error()
				}
			}
			row["total_ns"] = time.Since(started).Nanoseconds()
			output.Lock()
			encoder.Encode(row)
			output.Unlock()
		}(item)
	}
	if err := input.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	jobs.Wait()
}

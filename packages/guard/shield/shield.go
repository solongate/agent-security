// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package shield

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/solongate/agent-security/packages/guard/dlp"
	"github.com/solongate/agent-security/packages/guard/guardcore"
	"github.com/solongate/agent-security/packages/shared"
)

func shieldLog(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, "[SolonGate shield] "+format+"\n", a...)
}

func Run(args []string) int {
	cmdArgs := shieldCommandArgs(args)
	if len(cmdArgs) == 0 {
		// Use the name the binary was invoked under, so a renamed or
		// symlinked copy prints usage that matches how the user ran it.
		shieldLog("usage: %s shield -- <command> [args...]", filepath.Base(os.Args[0]))
		return 1
	}

	upstream := shieldPickUpstream()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {

		shieldLog("failed to start local proxy, running unshielded: %v", err)
		return shieldRunChild(cmdArgs, "")
	}
	srv := &http.Server{Handler: shieldProxyHandler(upstream)}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	port := ln.Addr().(*net.TCPAddr).Port
	return shieldRunChild(cmdArgs, fmt.Sprintf("http://127.0.0.1:%d", port))
}

func shieldCommandArgs(args []string) []string {
	for i, a := range args {
		if a == "--" {
			return args[i+1:]
		}
	}
	return nil
}

func shieldRunChild(cmdArgs []string, baseURL string) int {
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	if baseURL != "" {
		cmd.Env = append(cmd.Env, "ANTHROPIC_BASE_URL="+baseURL)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		for sig := range sigCh {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	if err := cmd.Start(); err != nil {
		shieldLog("failed to launch command: %v", err)
		return 1
	}
	err := cmd.Wait()
	if err == nil {
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {

		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return exitErr.ExitCode()
	}
	shieldLog("failed to launch command: %v", err)
	return 1
}

func shieldPickUpstream() *url.URL {
	raw := os.Getenv("SOLONGATE_SHIELD_UPSTREAM")
	if raw == "" {
		raw = os.Getenv("ANTHROPIC_BASE_URL")
	}
	if raw == "" {
		raw = "https://api.anthropic.com"
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u
	}
	u, _ := url.Parse("https://api.anthropic.com")
	return u
}

// shieldJoinPath prefixes an incoming request path with the upstream URL's own
// path, so a prefix configured on SOLONGATE_SHIELD_UPSTREAM or
// ANTHROPIC_BASE_URL (for example https://gateway.example.com/anthropic) is
// kept instead of being overwritten. The request path is only prefixed, never
// cleaned: shield must not rewrite the path a client actually asked for.
func shieldJoinPath(prefix, p string) string {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		return p
	}
	if p != "" && !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return prefix + p
}

func shieldProxyHandler(upstream *url.URL) http.HandlerFunc {
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := shieldLoadDLPConfig()
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
			body = shieldRedactBody(body, cfg)
		}

		target := *upstream
		target.Path = shieldJoinPath(upstream.Path, r.URL.Path)
		target.RawPath = ""
		if r.URL.RawPath != "" {
			target.RawPath = shieldJoinPath(upstream.EscapedPath(), r.URL.RawPath)
		}
		target.RawQuery = r.URL.RawQuery

		upReq, err := http.NewRequest(r.Method, target.String(), bytes.NewReader(body))
		if err != nil {
			shieldLog("upstream error: %v", err)
			http.Error(w, "shield upstream error", http.StatusBadGateway)
			return
		}
		upReq.Header = r.Header.Clone()
		upReq.Header.Del("Host")
		upReq.Header.Del("Content-Length")
		upReq.Header.Del("Accept-Encoding")
		upReq.ContentLength = int64(len(body))
		upReq.Host = upstream.Host

		upRes, err := client.Do(upReq)
		if err != nil {
			shieldLog("upstream error: %v", err)
			http.Error(w, "shield upstream error", http.StatusBadGateway)
			return
		}
		defer upRes.Body.Close()
		for k, vv := range upRes.Header {
			w.Header()[k] = vv
		}
		w.WriteHeader(upRes.StatusCode)
		shieldCopyFlushing(w, upRes.Body)
	}
}

// shieldCopyFlushing relays the upstream body and flushes after every chunk.
// A streamed Messages API reply is a series of server-sent events; without the
// flush they sit in the server's write buffer, so the agent sees nothing until
// the buffer fills or the whole reply is done.
func shieldCopyFlushing(w http.ResponseWriter, body io.Reader) {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

func shieldLoadDLPConfig() *shared.DLPConfig {
	defaults := func() *shared.DLPConfig { return &shared.DLPConfig{Patterns: shared.DLPPatternNames()} }
	cache, _ := guardcore.LoadLocalPolicyFile("")
	if cache == nil || !cache.HasSecurity || cache.Security == nil {
		return defaults()
	}
	sec := cache.Security
	d := sec.DLPRedact
	if d == nil {
		d = sec.DLPBlock
	}
	if !shieldDLPConfigured(d) {
		if shieldDLPConfigured(sec.DLPObserve) {
			return nil
		}
		return defaults()
	}
	return d
}

// shieldDLPConfigured reports whether a DLP block names anything to match.
// Custom patterns count as much as built-in names: a block that only lists
// custom patterns must not be swapped for the defaults (or, in observe mode,
// turn into redaction with the defaults). An explicit empty pattern list is
// still a choice and is kept as written.
func shieldDLPConfigured(c *shared.DLPConfig) bool {
	return c != nil && (c.Patterns != nil || len(c.Custom) > 0)
}

func shieldRedactBody(body []byte, cfg *shared.DLPConfig) []byte {
	if cfg == nil {
		return body
	}
	var parsed interface{}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return body
	}
	obj, ok := parsed.(map[string]interface{})
	if !ok {
		out, err := json.Marshal(shieldRedactDeep(parsed, cfg))
		if err != nil {
			return body
		}
		return out
	}
	msgs, hasMessages := obj["messages"].([]interface{})
	if !hasMessages {
		out, err := json.Marshal(shieldRedactDeep(obj, cfg))
		if err != nil {
			return body
		}
		return out
	}
	for k, v := range obj {
		if k != "messages" {
			obj[k] = shieldRedactDeep(v, cfg)
		}
	}
	for i, m := range msgs {
		mm, ok := m.(map[string]interface{})
		if !ok {
			msgs[i] = shieldRedactDeep(m, cfg)
			continue
		}
		if role, _ := mm["role"].(string); role != "assistant" {
			msgs[i] = shieldRedactDeep(mm, cfg)
		}
	}
	obj["messages"] = msgs
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

func shieldRedactDeep(v interface{}, cfg *shared.DLPConfig) interface{} {
	switch x := v.(type) {
	case string:
		return dlp.RedactText(x, cfg)
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, e := range x {
			out[i] = shieldRedactDeep(e, cfg)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, val := range x {
			out[k] = shieldRedactDeep(val, cfg)
		}
		return out
	default:
		return v
	}
}
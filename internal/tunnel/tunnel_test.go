package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/hughcube/agy-hub/internal/config"
)

func generateTestClientKeyAndFile(t *testing.T, dir string) (ssh.Signer, string) {
	t.Helper()
	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	pemBlk, err := ssh.MarshalPrivateKey(clientPriv, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "tunnel.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlk), 0o600); err != nil {
		t.Fatal(err)
	}
	return clientSigner, keyPath
}

func generateTestHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestFilterSupportedGoSSHCiphers(t *testing.T) {
	got := filterSupportedGoSSHCiphers("aes128-gcm@openssh.com, madeup-cipher@example, chacha20-poly1305@openssh.com")
	if len(got) != 2 || got[0] != "aes128-gcm@openssh.com" || got[1] != "chacha20-poly1305@openssh.com" {
		t.Fatalf("unexpected filtered ciphers: %v", got)
	}
	if none := filterSupportedGoSSHCiphers("totally-unsupported-cipher"); len(none) != 0 {
		t.Fatalf("expected empty slice when no cipher is supported, got %v", none)
	}
}

func TestKnownHostsAlgorithms(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSSH, err := ssh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSSH, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSSH, err := ssh.NewPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	khPath := filepath.Join(tmp, "known_hosts")
	content := strings.Join([]string{
		"# comment line",
		"",
		fmt.Sprintf("[tunnel.example.com]:50101 %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSSH)))),
		fmt.Sprintf("[tunnel.example.com]:50101 %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaSSH)))),
		fmt.Sprintf("[tunnel.example.com]:50101 %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSSH)))),
		fmt.Sprintf("@revoked [tunnel.example.com]:50101 %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecSSH)))),
		fmt.Sprintf("other.example.com %s", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecSSH)))),
		"malformed line without key",
	}, "\n") + "\n"
	if err := os.WriteFile(khPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got := knownHostsAlgorithms(khPath, "tunnel.example.com", 50101)
	want := []string{"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	if !slices.Equal(got, want) {
		t.Fatalf("knownHostsAlgorithms mismatch: got %v, want %v", got, want)
	}

	gotOther := knownHostsAlgorithms(khPath, "other.example.com", 22)
	wantOther := []string{"ecdsa-sha2-nistp256"}
	if !slices.Equal(gotOther, wantOther) {
		t.Fatalf("knownHostsAlgorithms(other) mismatch: got %v, want %v", gotOther, wantOther)
	}

	if none := knownHostsAlgorithms(khPath, "unknown.example.com", 22); len(none) != 0 {
		t.Fatalf("expected empty algorithms for unknown host, got %v", none)
	}
	if missing := knownHostsAlgorithms(filepath.Join(tmp, "missing"), "tunnel.example.com", 50101); len(missing) != 0 {
		t.Fatalf("expected empty algorithms for missing file, got %v", missing)
	}

	// Verify OpenSSH hashed known_hosts (|1|<salt>|<hmac>) entries are matched.
	salt := []byte("0123456789abcdef0123")
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte("[hashed.example]:2222"))
	hashedHost := "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	hashedPath := filepath.Join(tmp, "known_hosts_hashed")
	hashedContent := hashedHost + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edSSH))) + "\n"
	if err := os.WriteFile(hashedPath, []byte(hashedContent), 0o600); err != nil {
		t.Fatal(err)
	}
	gotHashed := knownHostsAlgorithms(hashedPath, "hashed.example", 2222)
	if !slices.Equal(gotHashed, []string{"ssh-ed25519"}) {
		t.Fatalf("hashed known_hosts mismatch: got %v, want [ssh-ed25519]", gotHashed)
	}
}

func TestGoSSHHandshakeAbortOnCancel(t *testing.T) {
	// Accept TCP connection and stall forever during SSH handshake.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				time.Sleep(15 * time.Second)
				_ = conn.Close()
			}(c)
		}
	}()

	tmp := t.TempDir()
	_, keyPath := generateTestClientKeyAndFile(t, tmp)
	khPath := filepath.Join(tmp, "known_hosts")
	if err := os.WriteFile(khPath, []byte("127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := ln.Addr().(*net.TCPAddr)
	cfg := config.Default()
	cfg.SSH.Host = "127.0.0.1"
	cfg.SSH.Port = addr.Port
	cfg.SSH.ConnectTimeout = 10
	cfg.SSH.KeyPath = keyPath
	cfg.SSH.KnownHostsPath = khPath

	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	sup := NewSupervisor(cfg, paths, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	rc, _, _ := sup.runGoSSHOnce(ctx)
	elapsed := time.Since(t0)
	if rc != 0 {
		t.Fatalf("expected clean cancel rc=0, got %d", rc)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("handshake did not abort promptly on ctx cancel (took %v, ConnectTimeout=10s)", elapsed)
	}
}

func TestGoSSHReverseTunnelEndToEndAndCancel(t *testing.T) {
	tmp := t.TempDir()
	clientSigner, keyPath := generateTestClientKeyAndFile(t, tmp)

	// Start a local echo-until-EOF service simulating ProxyPort.
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localLn.Close()
	localPort := localLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := localLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				body, _ := io.ReadAll(conn)
				_, _ = conn.Write([]byte("echo:" + string(body)))
			}(c)
		}
	}()

	// Generate RSA server host key (pinned in known_hosts; negotiated via rsa-sha2-512/256)
	// plus an ED25519 host key so the client must honor knownHostsAlgorithms.
	srvRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srvRSASigner, err := ssh.NewSignerFromKey(srvRSA)
	if err != nil {
		t.Fatal(err)
	}
	srvEDSigner := generateTestHostSigner(t)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	sshAddr := sshLn.Addr().(*net.TCPAddr)

	khPath := filepath.Join(tmp, "known_hosts")
	khEntry := fmt.Sprintf("[127.0.0.1]:%d %s\n", sshAddr.Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srvRSASigner.PublicKey()))))
	if err := os.WriteFile(khPath, []byte(khEntry), 0o600); err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if string(pub.Marshal()) == string(clientSigner.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	srvCfg.AddHostKey(srvEDSigner)
	srvCfg.AddHostKey(srvRSASigner)

	// Wait until supervisor reports "connected" (meaning client.Listen completed forwards.add)
	// before opening forwarded-tcpip from the mock server.
	connectedCh := make(chan struct{}, 1)
	echoedCh := make(chan string, 1)
	go func() {
		raw, err := sshLn.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		sconn, chans, reqs, err := ssh.NewServerConn(raw, srvCfg)
		if err != nil {
			return
		}
		defer sconn.Close()
		go func() {
			for nc := range chans {
				_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			}
		}()
		for req := range reqs {
			switch req.Type {
			case "tcpip-forward":
				var payload struct {
					Addr string
					Port uint32
				}
				_ = ssh.Unmarshal(req.Payload, &payload)
				_ = req.Reply(true, ssh.Marshal(struct{ Port uint32 }{Port: payload.Port}))
				go func() {
					select {
					case <-connectedCh:
					case <-time.After(2 * time.Second):
						return
					}
					type fwdPayload struct {
						Addr       string
						Port       uint32
						OriginAddr string
						OriginPort uint32
					}
					ch, reqs2, oerr := sconn.OpenChannel("forwarded-tcpip", ssh.Marshal(fwdPayload{
						Addr:       payload.Addr,
						Port:       payload.Port,
						OriginAddr: "127.0.0.1",
						OriginPort: 12345,
					}))
					if oerr != nil {
						return
					}
					go ssh.DiscardRequests(reqs2)
					defer ch.Close()
					_, _ = ch.Write([]byte("hello-tunnel"))
					_ = ch.CloseWrite()
					resp, _ := io.ReadAll(ch)
					select {
					case echoedCh <- string(resp):
					default:
					}
				}()
			case "keepalive@openssh.com":
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()

	cfg := config.Default()
	cfg.ProxyHost = "127.0.0.1"
	cfg.ProxyPort = localPort
	cfg.SSH.Host = "127.0.0.1"
	cfg.SSH.Port = sshAddr.Port
	cfg.SSH.RemotePort = 4400
	cfg.SSH.User = "tunnel"
	cfg.SSH.ConnectTimeout = 5
	cfg.SSH.KeepaliveInterval = 1
	cfg.SSH.KeepaliveCountMax = 2
	cfg.SSH.KeyPath = keyPath
	cfg.SSH.KnownHostsPath = khPath

	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
	var sup *Supervisor
	sup = NewSupervisor(cfg, paths, func() {
		if sup != nil && sup.State() == "connected" {
			select {
			case connectedCh <- struct{}{}:
			default:
			}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		rc, _, _ := sup.runGoSSHOnce(ctx)
		done <- rc
	}()

	select {
	case got := <-echoedCh:
		if got != "echo:hello-tunnel" {
			cancel()
			t.Fatalf("expected echoed payload 'echo:hello-tunnel', got %q", got)
		}
	case <-time.After(4 * time.Second):
		cancel()
		t.Fatalf("expected end-to-end forwarded tunnel echo; state=%s lastErr=%q", sup.State(), sup.LastError())
	}

	if gotState := sup.State(); gotState != "connected" {
		cancel()
		t.Fatalf("expected supervisor state=connected, got %q", gotState)
	}
	if gotErr := sup.LastError(); gotErr != "" {
		cancel()
		t.Fatalf("expected empty LastError when connected, got %q", gotErr)
	}
	cancel()

	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("expected clean exit rc=0 on cancel, got %d", rc)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runGoSSHOnce did not shut down promptly on cancel")
	}
}

func TestGoSSHHostKeyMismatchBackoff(t *testing.T) {
	t.Run("hostkey_mismatch", func(t *testing.T) {
		tmp := t.TempDir()
		_, keyPath := generateTestClientKeyAndFile(t, tmp)
		srvActualSigner := generateTestHostSigner(t)
		srvDifferentSigner := generateTestHostSigner(t)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addr := ln.Addr().(*net.TCPAddr)

		// Pin a DIFFERENT host key in known_hosts to trigger *knownhosts.KeyError.
		khPath := filepath.Join(tmp, "known_hosts")
		khEntry := fmt.Sprintf("[127.0.0.1]:%d %s\n", addr.Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srvDifferentSigner.PublicKey()))))
		if err := os.WriteFile(khPath, []byte(khEntry), 0o600); err != nil {
			t.Fatal(err)
		}

		srvCfg := &ssh.ServerConfig{
			NoClientAuth: true,
		}
		srvCfg.AddHostKey(srvActualSigner)
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _, _, _ = ssh.NewServerConn(c, srvCfg)
				}(raw)
			}
		}()

		cfg := config.Default()
		cfg.SSH.Host = "127.0.0.1"
		cfg.SSH.Port = addr.Port
		cfg.SSH.User = "tunnel"
		cfg.SSH.ConnectTimeout = 5
		cfg.SSH.KeyPath = keyPath
		cfg.SSH.KnownHostsPath = khPath

		paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
		sup := NewSupervisor(cfg, paths, nil)

		var mu sync.Mutex
		var delays []time.Duration
		sleepEntered := make(chan time.Duration, 4)
		sup.sleepFn = func(ctx context.Context, d time.Duration) {
			mu.Lock()
			delays = append(delays, d)
			mu.Unlock()
			select {
			case sleepEntered <- d:
			default:
			}
			<-ctx.Done()
		}

		sup.Start(context.Background())
		select {
		case d := <-sleepEntered:
			if d != permanentFailureBackoff {
				sup.Stop()
				t.Fatalf("expected %v backoff on host key mismatch, got %v", permanentFailureBackoff, d)
			}
		case <-time.After(4 * time.Second):
			sup.Stop()
			t.Fatal("timed out waiting for backoff on host key mismatch")
		}

		if sup.Reconnects() < 1 {
			sup.Stop()
			t.Fatalf("expected Reconnects >= 1, got %d", sup.Reconnects())
		}
		if errStr := sup.LastError(); errStr == "" || !strings.Contains(errStr, "knownhosts") {
			sup.Stop()
			t.Fatalf("expected redacted hostkey LastError, got %q", errStr)
		}
		sup.Stop()
		if sup.State() != "stopped" {
			t.Fatalf("expected state=stopped after Stop, got %q", sup.State())
		}
	})

	t.Run("auth_rejection_and_secret_redaction", func(t *testing.T) {
		tmp := t.TempDir()
		_, keyPath := generateTestClientKeyAndFile(t, tmp)
		srvSigner := generateTestHostSigner(t)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		addr := ln.Addr().(*net.TCPAddr)

		khPath := filepath.Join(tmp, "known_hosts")
		khEntry := fmt.Sprintf("[127.0.0.1]:%d %s\n", addr.Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srvSigner.PublicKey()))))
		if err := os.WriteFile(khPath, []byte(khEntry), 0o600); err != nil {
			t.Fatal(err)
		}

		srvCfg := &ssh.ServerConfig{
			PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
				return nil, fmt.Errorf("permission denied")
			},
		}
		srvCfg.AddHostKey(srvSigner)
		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _, _, _ = ssh.NewServerConn(c, srvCfg)
				}(raw)
			}
		}()

		cfg := config.Default()
		cfg.SSH.Host = "127.0.0.1"
		cfg.SSH.Port = addr.Port
		cfg.SSH.User = "tunnel"
		cfg.SSH.ConnectTimeout = 5
		cfg.SSH.KeyPath = keyPath
		cfg.SSH.KnownHostsPath = khPath

		paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
		sup := NewSupervisor(cfg, paths, nil)

		sleepEntered := make(chan time.Duration, 4)
		sup.sleepFn = func(ctx context.Context, d time.Duration) {
			select {
			case sleepEntered <- d:
			default:
			}
			<-ctx.Done()
		}

		sup.Start(context.Background())
		select {
		case d := <-sleepEntered:
			if d != permanentFailureBackoff {
				sup.Stop()
				t.Fatalf("expected %v backoff on auth rejection, got %v", permanentFailureBackoff, d)
			}
		case <-time.After(4 * time.Second):
			sup.Stop()
			t.Fatal("timed out waiting for backoff on auth rejection")
		}
		if errStr := sup.LastError(); errStr == "" {
			sup.Stop()
			t.Fatal("expected non-empty LastError on auth rejection")
		}
		sup.Stop()
	})

	t.Run("invalid_private_key_parse_error", func(t *testing.T) {
		tmp := t.TempDir()
		keyPath := filepath.Join(tmp, "tunnel.key")
		if err := os.WriteFile(keyPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot-valid-key-data\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		khPath := filepath.Join(tmp, "known_hosts")
		if err := os.WriteFile(khPath, []byte("127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		cfg := config.Default()
		cfg.SSH.Host = "127.0.0.1"
		cfg.SSH.Port = 2222
		cfg.SSH.KeyPath = keyPath
		cfg.SSH.KnownHostsPath = khPath

		paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})
		sup := NewSupervisor(cfg, paths, nil)

		rc, _, perm := sup.runGoSSHOnce(context.Background())
		if rc != -1 || !perm {
			t.Fatalf("expected rc=-1 permanent=true for invalid key, got rc=%d perm=%v", rc, perm)
		}
		if !strings.Contains(sup.LastError(), "parse private key failed") {
			t.Fatalf("expected parse private key LastError, got %q", sup.LastError())
		}
	})
}

func TestGoSSHStopCleanly(t *testing.T) {
	tmp := t.TempDir()
	clientSigner, keyPath := generateTestClientKeyAndFile(t, tmp)
	srvSigner := generateTestHostSigner(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)

	khPath := filepath.Join(tmp, "known_hosts")
	khEntry := fmt.Sprintf("[127.0.0.1]:%d %s\n", addr.Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srvSigner.PublicKey()))))
	if err := os.WriteFile(khPath, []byte(khEntry), 0o600); err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if string(pub.Marshal()) == string(clientSigner.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	srvCfg.AddHostKey(srvSigner)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go func() {
					for nc := range chans {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}()
				for req := range reqs {
					if req.Type == "tcpip-forward" {
						var payload struct {
							Addr string
							Port uint32
						}
						_ = ssh.Unmarshal(req.Payload, &payload)
						_ = req.Reply(true, ssh.Marshal(struct{ Port uint32 }{Port: payload.Port}))
					} else if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}(raw)
		}
	}()

	cfg := config.Default()
	cfg.SSH.Host = "127.0.0.1"
	cfg.SSH.Port = addr.Port
	cfg.SSH.RemotePort = 4400
	cfg.SSH.User = "tunnel"
	cfg.SSH.ConnectTimeout = 5
	cfg.SSH.KeepaliveInterval = 1
	cfg.SSH.KeepaliveCountMax = 2
	cfg.SSH.KeyPath = keyPath
	cfg.SSH.KnownHostsPath = khPath

	paths := config.ResolvePaths(cfg, tmp, filepath.Join(tmp, "config.json"), config.Overrides{})

	connectedCh := make(chan struct{}, 4)
	var sup *Supervisor
	sup = NewSupervisor(cfg, paths, func() {
		if sup.State() == "connected" {
			select {
			case connectedCh <- struct{}{}:
			default:
			}
		}
	})

	// Start and Stop cleanly twice to verify doneCh parameter isolation across restarts.
	for iter := 0; iter < 2; iter++ {
		sup.Start(context.Background())
		select {
		case <-connectedCh:
		case <-time.After(4 * time.Second):
			sup.Stop()
			t.Fatalf("iter %d: timed out waiting for connected state (state=%s, err=%q)", iter, sup.State(), sup.LastError())
		}
		sup.Stop()
		if got := sup.State(); got != "stopped" {
			t.Fatalf("iter %d: expected state=stopped after Stop, got %q", iter, got)
		}
	}
}

func TestActivityConnTracksInboundReadActivity(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ac := newActivityConn(c1)
	// Simulate an older monotonic read offset (10s earlier than current base).
	ac.base = time.Now().Add(-10 * time.Second)
	ac.lastReadOffset.Store(0)
	if ac.lastReadAge() < 9*time.Second {
		t.Fatalf("expected stale read age >= 9s, got %v", ac.lastReadAge())
	}

	go func() {
		_, _ = c2.Write([]byte("ping"))
	}()
	buf := make([]byte, 16)
	n, err := ac.Read(buf)
	if err != nil || n != 4 {
		t.Fatalf("Read failed: n=%d err=%v", n, err)
	}
	if age := ac.lastReadAge(); age > time.Second {
		t.Fatalf("expected lastReadAge to reset on Read, got %v", age)
	}
}

func TestKnownHostsAlgorithmsNon22ExcludesBareHost(t *testing.T) {
	tmp := t.TempDir()
	khPath := filepath.Join(tmp, "known_hosts")

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := ssh.NewPublicKey(edPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPub, err := ssh.NewPublicKey(&ecdsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	content := fmt.Sprintf("tunnel.example.com %s[tunnel.example.com]:2222 %s",
		string(ssh.MarshalAuthorizedKey(ecdsaPub)),
		string(ssh.MarshalAuthorizedKey(edPub)),
	)
	if err := os.WriteFile(khPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	algos := knownHostsAlgorithms(khPath, "tunnel.example.com", 2222)
	if !slices.Contains(algos, ssh.KeyAlgoED25519) {
		t.Fatalf("expected ed25519 for port 2222, got %v", algos)
	}
	if slices.Contains(algos, ssh.KeyAlgoECDSA256) {
		t.Fatalf("port 2222 must not inherit bare port-22 host algorithm, got %v", algos)
	}
}

func TestKnownHostsAlgorithmsMixedCaseHashedAndSkipsCertAuthority(t *testing.T) {
	tmp := t.TempDir()
	khPath := filepath.Join(tmp, "known_hosts")

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := ssh.NewPublicKey(edPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPub, err := ssh.NewPublicKey(&ecdsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	salt := []byte("0123456789abcdef0123")
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte("[tunnel.example.com]:2222"))
	hashedHost := fmt.Sprintf("|1|%s|%s", base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(mac.Sum(nil)))

	content := fmt.Sprintf("@cert-authority [tunnel.example.com]:2222 %s%s %s",
		string(ssh.MarshalAuthorizedKey(ecdsaPub)),
		hashedHost,
		string(ssh.MarshalAuthorizedKey(edPub)),
	)
	if err := os.WriteFile(khPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	algos := knownHostsAlgorithms(khPath, "Tunnel.Example.COM", 2222)
	if !slices.Contains(algos, ssh.KeyAlgoED25519) {
		t.Fatalf("expected mixed-case host to match lowercase hashed entry, got %v", algos)
	}
	if slices.Contains(algos, ssh.KeyAlgoECDSA256) {
		t.Fatalf("@cert-authority entry must not be included in host key algorithms, got %v", algos)
	}
}

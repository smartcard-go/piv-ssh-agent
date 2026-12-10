package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// isolateEnv clears user config and PIV environment variables so CLI tests
// never depend on the host environment or ~/.config.
func isolateEnv(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	for _, k := range []string{
		"PIV_READER",
		"PIV_SSH_AGENT_CONFIG",
		"PIV_SSH_AGENT_READER",
		"PIV_SSH_AGENT_SOCKET",
		"PIV_SSH_AGENT_DEBUG",
		"PIV_SSH_AGENT_CONFIRM",
	} {
		t.Setenv(k, "")
	}
}

func newTestApp() (*App, *syncBuf, *syncBuf) {
	out, errOut := &syncBuf{}, &syncBuf{}
	a := &App{
		In:  strings.NewReader(""),
		Out: out,
		Err: errOut,
	}
	return a, out, errOut
}

func addCardInReader(t *testing.T, svc *pcsctest.Service, name pcsc.Reader, cn string) (*ecdsa.PrivateKey, *atomic.Int64) {
	t.Helper()
	c := pivtest.NewCard()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c.SetKey(piv.SlotCardAuthentication, key)
	c.SetCertificate(piv.SlotCardAuthentication, cert)
	var apdus atomic.Int64
	svc.AddReader(name, &pcsctest.Card{
		ATR: "\x3B\xFD",
		Respond: func(cmd []byte) ([]byte, error) {
			apdus.Add(1)
			return c.Respond(cmd)
		},
	})
	return key, &apdus
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	// A short path: macOS takes 104 bytes at most for a Unix socket path,
	// which t.TempDir's can exceed.
	dir, err := os.MkdirTemp("", "psa") //nolint:usetesting // t.TempDir's path is too long for a socket on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "agent.sock")
	if l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("binding a Unix socket is not permitted here: %v", err)
		}
		t.Fatal(err)
	} else {
		_ = l.Close()
		_ = os.Remove(socket)
	}
	return socket
}

func TestAgentUnixSocketPinnedReader(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)
	addCardInReader(t, svc, "Reader 0", "Card Zero")
	_, r1APDUs := addCardInReader(t, svc, "Reader 1", "Card One")

	socket := shortSocketPath(t)
	t.Setenv("SSH_ASKPASS", "/bin/false")

	a, _, errOut := newTestApp()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() {
		done <- a.Run(ctx, []string{"-a", socket, "-r", "Reader 0"})
	}()

	var conn net.Conn
	for range 200 {
		var err error
		if conn, err = (&net.Dialer{}).DialContext(t.Context(), "unix", socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		cancel()
		t.Fatalf("the agent did not listen (exit %d): %s", <-done, errOut.String())
	}
	defer conn.Close()

	if fi, err := os.Stat(socket); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the socket's mode: %v, %v", fi.Mode(), err)
	}

	client := sshagent.NewClient(conn)
	var keys []*sshagent.Key
	for range 200 {
		keys, _ = client.List()
		if len(keys) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(keys) != 1 {
		t.Fatalf("got %d keys, want 1", len(keys))
	}
	if !strings.Contains(keys[0].Comment, "Card Zero") || !strings.Contains(keys[0].Comment, "Reader 0") {
		t.Errorf("unexpected key comment: %q", keys[0].Comment)
	}
	if got := r1APDUs.Load(); got != 0 {
		t.Errorf("Reader 1 received %d APDUs, want 0", got)
	}

	pub, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := client.Sign(pub, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify([]byte("data"), sig); err != nil {
		t.Error(err)
	}

	cancel()
	if code := <-done; code != clierr.ExitOK {
		t.Errorf("the agent stopped with exit %d: %s", code, errOut.String())
	}
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Error("the socket outlived the agent")
	}
}

func TestInvalidOrAmbiguousReaderExitsWithoutCreatingSocket(t *testing.T) {
	t.Run("ambiguous substring", func(t *testing.T) {
		isolateEnv(t)
		svc := pcsctest.Use(t)
		svc.AddReader("Reader 0", nil)
		svc.AddReader("Reader 1", nil)

		socket := filepath.Join(t.TempDir(), "should-not-exist.sock")
		a, _, errOut := newTestApp()
		code := a.Run(t.Context(), []string{"-a", socket, "-r", "Reader"})
		if code != clierr.ExitUsage {
			t.Fatalf("exit code = %d, want %d (stderr: %s)", code, clierr.ExitUsage, errOut.String())
		}
		if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("socket file %s was created despite invalid -r", socket)
		}
	})

	t.Run("out of range index", func(t *testing.T) {
		isolateEnv(t)
		svc := pcsctest.Use(t)
		svc.AddReader("Reader 0", nil)

		socket := filepath.Join(t.TempDir(), "should-not-exist.sock")
		a, _, errOut := newTestApp()
		code := a.Run(t.Context(), []string{"-a", socket, "-r", "5"})
		if code != clierr.ExitUsage {
			t.Fatalf("exit code = %d, want %d (stderr: %s)", code, clierr.ExitUsage, errOut.String())
		}
		if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("socket file %s was created despite out-of-range -r", socket)
		}
	})

	t.Run("overflowing numeric index", func(t *testing.T) {
		isolateEnv(t)
		svc := pcsctest.Use(t)
		svc.AddReader("Reader 0", nil)

		socket := filepath.Join(t.TempDir(), "should-not-exist.sock")
		a, _, errOut := newTestApp()
		code := a.Run(t.Context(), []string{"-a", socket, "-r", "99999999999999999999999"})
		if code != clierr.ExitUsage {
			t.Fatalf("exit code = %d, want %d (stderr: %s)", code, clierr.ExitUsage, errOut.String())
		}
		if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("socket file %s was created despite overflowing -r", socket)
		}
	})

	t.Run("numeric index with no readers", func(t *testing.T) {
		isolateEnv(t)
		pcsctest.Use(t)

		for _, sel := range []string{"0", "99999999999999999999999"} {
			socket := filepath.Join(t.TempDir(), "should-not-exist.sock")
			a, _, errOut := newTestApp()
			code := a.Run(t.Context(), []string{"-a", socket, "-r", sel})
			if code != clierr.ExitNoCard {
				t.Fatalf("-r %q exit code = %d, want %d (stderr: %s)", sel, code, clierr.ExitNoCard, errOut.String())
			}
			if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("socket file %s was created despite missing readers for -r %q", socket, sel)
			}
		}
	})
}

func TestTheSocketDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	path, err := socketPath("")
	if err != nil || path != filepath.Join(dir, "piv-ssh-agent", "agent.sock") {
		t.Errorf("socketPath = %q, %v", path, err)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("its directory: %v, %v", fi, err)
	}

	home := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", home)
	if path, err := socketPath(""); err != nil || path != filepath.Join(home, ".piv-ssh-agent.sock") {
		t.Errorf("without XDG_RUNTIME_DIR, socketPath = %q, %v", path, err)
	}
	if path, err := socketPath(filepath.Join(home, "s")); err != nil || path != filepath.Join(home, "s") {
		t.Errorf("named, socketPath = %q, %v", path, err)
	}
}

func TestRefusesToRemoveNonSocketFile(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "important.txt")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, errOut := newTestApp()
	if code := a.Run(t.Context(), []string{"-a", target}); code == 0 {
		t.Fatalf("expected failure when -a points to regular file, got exit 0 (stderr: %s)", errOut.String())
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "keep me" {
		t.Fatalf("regular file at -a path was modified or deleted: %q, %v", got, err)
	}
}

func TestHelpVersionAndUnknownFlags(t *testing.T) {
	isolateEnv(t)

	a, out, errOut := newTestApp()
	if code := a.Run(t.Context(), []string{"-h"}); code != 0 || !strings.Contains(out.String(), "piv-ssh-agent") {
		t.Errorf("-h exits %d, out=%q, err=%q", code, out.String(), errOut.String())
	}

	a, out, errOut = newTestApp()
	if code := a.Run(t.Context(), []string{"--version"}); code != 0 || !strings.HasPrefix(out.String(), "piv-ssh-agent ") {
		t.Errorf("--version exits %d, out=%q, err=%q", code, out.String(), errOut.String())
	}

	a, _, errOut = newTestApp()
	if code := a.Run(t.Context(), []string{"--slots", "9a"}); code != clierr.ExitUsage {
		t.Errorf("unknown flag exits %d, want %d (err=%q)", code, clierr.ExitUsage, errOut.String())
	}

	a, _, errOut = newTestApp()
	if code := a.Run(t.Context(), []string{"unexpected-arg"}); code != clierr.ExitUsage {
		t.Errorf("unexpected positional arg exits %d, want %d (err=%q)", code, clierr.ExitUsage, errOut.String())
	}
}

func TestReadersCommand(t *testing.T) {
	t.Run("no readers", func(t *testing.T) {
		isolateEnv(t)
		pcsctest.Use(t)

		a, out, errOut := newTestApp()
		if code := a.Run(t.Context(), []string{"readers"}); code != 0 {
			t.Fatalf("readers exit %d: %s", code, errOut.String())
		}
		if strings.TrimSpace(out.String()) != "no readers attached" {
			t.Errorf("output = %q, want %q", out.String(), "no readers attached")
		}

		a, out, errOut = newTestApp()
		if code := a.Run(t.Context(), []string{"readers", "--json"}); code != 0 {
			t.Fatalf("readers --json exit %d: %s", code, errOut.String())
		}
		var rows []ReaderJSON
		if err := json.Unmarshal([]byte(out.String()), &rows); err != nil {
			t.Fatalf("unmarshal json: %v (output=%q)", err, out.String())
		}
		if len(rows) != 0 {
			t.Errorf("rows = %+v, want empty", rows)
		}
	})

	t.Run("multiple readers table and json", func(t *testing.T) {
		isolateEnv(t)
		svc := pcsctest.Use(t)
		svc.AddReader("Yubico YubiKey 00 00", nil)
		svc.AddReader("Built-in Smartcard Reader", nil)

		a, out, errOut := newTestApp()
		if code := a.Run(t.Context(), []string{"readers"}); code != 0 {
			t.Fatalf("readers exit %d: %s", code, errOut.String())
		}
		got := out.String()
		for _, want := range []string{"INDEX", "READER", "0", "Yubico YubiKey 00 00", "1", "Built-in Smartcard Reader"} {
			if !strings.Contains(got, want) {
				t.Errorf("readers table missing %q:\n%s", want, got)
			}
		}

		a, out, errOut = newTestApp()
		if code := a.Run(t.Context(), []string{"readers", "--json"}); code != 0 {
			t.Fatalf("readers --json exit %d: %s", code, errOut.String())
		}
		var rows []ReaderJSON
		if err := json.Unmarshal([]byte(out.String()), &rows); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if len(rows) != 2 || rows[0].Reader != "Yubico YubiKey 00 00" || rows[1].Reader != "Built-in Smartcard Reader" {
			t.Errorf("unexpected JSON rows: %+v", rows)
		}
	})
}

func TestConfigPrecedenceAndSecretRejection(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		isolateEnv(t)
		a, out, errOut := newTestApp()
		if code := a.Run(t.Context(), []string{"config", "show", "--json"}); code != 0 {
			t.Fatalf("config show --json exit %d: %s", code, errOut.String())
		}
		var cfg ResolvedConfigJSON
		if err := json.Unmarshal([]byte(out.String()), &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if cfg != (ResolvedConfigJSON{}) {
			t.Errorf("default config = %+v, want zero", cfg)
		}

		a, out, errOut = newTestApp()
		if code := a.Run(t.Context(), []string{"config", "show"}); code != 0 {
			t.Fatalf("config show exit %d: %s", code, errOut.String())
		}
		for _, want := range []string{"Config file", "(none)", "Reader", "(all)", "Socket", "Debug", "false", "Confirm"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("config show table missing %q:\n%s", want, out.String())
			}
		}
	})

	t.Run("precedence CLI > PIV_SSH_AGENT_* > PIV_READER > YAML > defaults", func(t *testing.T) {
		isolateEnv(t)
		cfgDir := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "piv-ssh-agent")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "config.yaml")
		yamlBody := "reader: FromYAML\nsocket: /tmp/yaml.sock\ndebug: true\nconfirm: true\n"
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatal(err)
		}

		readCfg := func(args ...string) ResolvedConfigJSON {
			t.Helper()
			a, out, errOut := newTestApp()
			full := append(args, "config", "show", "--json")
			if code := a.Run(t.Context(), full); code != 0 {
				t.Fatalf("args %q exit %d: %s", full, code, errOut.String())
			}
			var cfg ResolvedConfigJSON
			if err := json.Unmarshal([]byte(out.String()), &cfg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			return cfg
		}

		// 1. YAML config overrides defaults.
		got := readCfg()
		if got.ConfigFile != cfgPath || got.Reader != "FromYAML" || got.Socket != "/tmp/yaml.sock" || !got.Debug || !got.Confirm {
			t.Errorf("from YAML = %+v", got)
		}

		// 2. PIV_READER overrides YAML config reader.
		t.Setenv("PIV_READER", "FromPIVReader")
		got = readCfg()
		if got.Reader != "FromPIVReader" {
			t.Errorf("PIV_READER should override YAML: got %q, want FromPIVReader", got.Reader)
		}

		// 3. PIV_SSH_AGENT_* overrides PIV_READER and YAML.
		t.Setenv("PIV_SSH_AGENT_READER", "FromAgentEnv")
		t.Setenv("PIV_SSH_AGENT_SOCKET", "/tmp/env.sock")
		t.Setenv("PIV_SSH_AGENT_DEBUG", "false")
		got = readCfg()
		if got.Reader != "FromAgentEnv" || got.Socket != "/tmp/env.sock" || got.Debug {
			t.Errorf("PIV_SSH_AGENT_* override failed: %+v", got)
		}

		// 4. Explicit CLI flags override everything.
		got = readCfg("-r", "FromFlag", "-a", "/tmp/flag.sock", "-d", "--confirm=false")
		if got.Reader != "FromFlag" || got.Socket != "/tmp/flag.sock" || !got.Debug || got.Confirm {
			t.Errorf("CLI flag override failed: %+v", got)
		}
	})

	t.Run("secret key in config file rejected with exit 2", func(t *testing.T) {
		isolateEnv(t)
		cfgPath := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(cfgPath, []byte("reader: YubiKey\npin: \"123456\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		a, _, errOut := newTestApp()
		code := a.Run(t.Context(), []string{"--config", cfgPath, "config", "show"})
		if code != clierr.ExitUsage {
			t.Fatalf("secret key config exit = %d, want %d (stderr: %s)", code, clierr.ExitUsage, errOut.String())
		}
		if !strings.Contains(errOut.String(), "pin") {
			t.Errorf("stderr should mention forbidden key 'pin': %s", errOut.String())
		}
	})
}

func TestCompletions(t *testing.T) {
	isolateEnv(t)
	svc := pcsctest.Use(t)
	svc.AddReader("Yubico YubiKey 00 00", nil)
	svc.AddReader("Built-in Reader", nil)

	// Bad config file must NOT break __complete, completion, or help.
	badCfg := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badCfg, []byte("pin: \"123456\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PIV_SSH_AGENT_CONFIG", badCfg)

	runComplete := func(args ...string) string {
		t.Helper()
		a, out, errOut := newTestApp()
		full := append([]string{"__complete"}, args...)
		if code := a.Run(t.Context(), full); code != 0 {
			t.Fatalf("__complete %q exit %d: %s", args, code, errOut.String())
		}
		return out.String()
	}

	// --reader completes attached readers with NoFileComp (:4).
	got := runComplete("--reader", "")
	if !strings.Contains(got, "Yubico YubiKey 00 00\treader 0") || !strings.Contains(got, "Built-in Reader\treader 1") || !strings.Contains(got, ":4") {
		t.Errorf("--reader completion unexpected:\n%s", got)
	}

	// --config filters config extensions (:8).
	got = runComplete("--config", "")
	if !strings.Contains(got, "yaml") || !strings.Contains(got, "toml") || !strings.Contains(got, "json") || !strings.Contains(got, ":8") {
		t.Errorf("--config completion unexpected:\n%s", got)
	}

	// --socket filters .sock extension (:8).
	got = runComplete("--socket", "")
	if !strings.Contains(got, "sock") || !strings.Contains(got, ":8") {
		t.Errorf("--socket completion unexpected:\n%s", got)
	}

	// NoFileCompletions (:4) on readers and config show.
	got = runComplete("readers", "")
	if !strings.Contains(got, ":4") {
		t.Errorf("readers completion missing NoFileComp (:4):\n%s", got)
	}
	got = runComplete("config", "show", "")
	if !strings.Contains(got, ":4") {
		t.Errorf("config show completion missing NoFileComp (:4):\n%s", got)
	}

	// Root & config subcommand completions.
	got = runComplete("")
	for _, sub := range []string{"readers", "config", "completion", "help"} {
		if !strings.Contains(got, sub) {
			t.Errorf("root completion missing %q:\n%s", sub, got)
		}
	}
	got = runComplete("config", "")
	if !strings.Contains(got, "show") {
		t.Errorf("config completion missing 'show':\n%s", got)
	}

	// Built-in completion script generation and help succeed even with bad config.
	a, out, errOut := newTestApp()
	if code := a.Run(t.Context(), []string{"completion", "bash"}); code != 0 || !strings.Contains(out.String(), "piv-ssh-agent") {
		t.Errorf("completion bash exit %d, err=%s", code, errOut.String())
	}
	a, out, errOut = newTestApp()
	if code := a.Run(t.Context(), []string{"help", "readers"}); code != 0 || !strings.Contains(out.String(), "readers") {
		t.Errorf("help readers exit %d, err=%s", code, errOut.String())
	}
}

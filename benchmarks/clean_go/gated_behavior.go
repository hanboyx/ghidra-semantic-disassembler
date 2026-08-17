package main

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

// This is a source-controlled static-analysis fixture, not malware. The
// behavior-bearing calls remain in the binary, but normal execution is inert.
// A developer must explicitly opt in with FRIDASCOPE_FIXTURE_RUN=1; even then
// the network target is loopback and the command/file operations are benign.
func main() {
	if os.Getenv("FRIDASCOPE_FIXTURE_RUN") != "1" {
		return
	}
	command := exec.Command("cmd.exe", "/c", "echo", "fridascope-go-fixture")
	if os.PathSeparator == '/' {
		command = exec.Command("/bin/echo", "fridascope-go-fixture")
	}
	_, _ = command.Output()
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/fridascope", nil)
	if err == nil {
		_, _ = http.DefaultClient.Do(request)
	}
	path := filepath.Join(os.TempDir(), "fridascope-go-fixture.txt")
	_ = os.WriteFile(path, []byte("static-analysis fixture\n"), 0o600)
}

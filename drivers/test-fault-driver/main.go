package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

var driverVersion = "0.0.0"

func main() {
	faultMode := flag.String("mode", "", "fault mode: truncate-mid-json | unterminated-valid-json | oversize-frame | wrong-selected-mode | sigabrt | sigkill | sleep-hang | stdin-stall | leak-descendant-stderr | descendant-sleep | substitute-refusal | unexpected-unsupported")
	flag.Parse()

	if *faultMode == "descendant-sleep" {
		time.Sleep(10 * time.Second)
		return
	}

	scanner := bufio.NewScanner(os.Stdin)
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 512*1024)
	if !scanner.Scan() {
		os.Exit(1)
	}
	var hello struct {
		Protocol      string `json:"protocol"`
		Type          string `json:"type"`
		RequestedMode string `json:"requested_mode"`
	}
	_ = json.Unmarshal(scanner.Bytes(), &hello)

	selectedMode := hello.RequestedMode
	if *faultMode == "wrong-selected-mode" {
		selectedMode = "ed25519-zip215-unexpected"
	}

	ack := map[string]any{
		"protocol":       "cofferpresser-driver/v0",
		"type":           "hello_ack",
		"driver_id":      "test-fault-driver",
		"driver_version": driverVersion,
		"selected_mode":  selectedMode,
		"engine": map[string]string{
			"library_name":      "test-fault-driver",
			"library_version":   driverVersion,
			"curve_backend":     "synthetic-control",
			"native_lineage":    "dalek-rust",
			"acceleration_path": "none",
			"toolchain":         "go-control",
		},
		"capabilities": []string{
			"op:verify-detached",
			"op:decode-public-key",
			"key-rep:urn:3leaps:crucible:identity-evidence:key-rep:ed25519-raw:v0",
			"proof-suite:urn:3leaps:crucible:identity-evidence:proof-suite:ed25519-rfc8032-strict:v0",
		},
	}
	_ = json.NewEncoder(os.Stdout).Encode(ack)

	if *faultMode == "stdin-stall" {
		// Stop reading stdin completely to test parent write/read deadline supervision.
		time.Sleep(10 * time.Second)
		return
	}

	for scanner.Scan() {
		var req struct {
			Type   string `json:"type"`
			Seq    int    `json:"seq"`
			CaseID string `json:"case_id"`
		}
		_ = json.Unmarshal(scanner.Bytes(), &req)
		if req.Type == "goodbye" {
			if *faultMode == "leak-descendant-stderr" {
				if exePath, err := os.Executable(); err == nil {
					child := exec.Command(exePath, "-mode", "descendant-sleep")
					child.Stderr = os.Stderr
					_ = child.Start()
				}
			}
			return
		}
		switch *faultMode {
		case "truncate-mid-json":
			_, _ = os.Stdout.WriteString(`{"type":"case_response","seq":1,"case_id":"truncated`)
			_ = os.Stdout.Sync()
			os.Exit(1)
		case "unterminated-valid-json":
			// Valid JSON without trailing LF before EOF must be rejected.
			fmt.Printf("{\"type\":\"case_response\",\"seq\":%d,\"case_id\":%q,\"disposition\":\"rejected\",\"refusal_code\":\"proof-invalid\",\"driver_elapsed_ns\":100}", req.Seq, req.CaseID)
			_ = os.Stdout.Sync()
			os.Exit(0)
		case "oversize-frame":
			pad := strings.Repeat("A", 300*1024)
			fmt.Printf("{\"type\":\"case_response\",\"seq\":%d,\"case_id\":%q,\"disposition\":\"rejected\",\"refusal_code\":\"proof-invalid\",\"detail\":%q}\n", req.Seq, req.CaseID, pad)
			return
		case "sigabrt":
			// Replace Go runtime signal handlers via execve so SIG_DFL delivers genuine kernel SIGABRT to this PID.
			_ = syscall.Exec("/bin/sh", []string{"sh", "-c", "kill -ABRT $$"}, []string{"LC_ALL=C"})
			os.Exit(2)
		case "sigkill":
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		case "sleep-hang":
			time.Sleep(10 * time.Second)
		case "substitute-refusal":
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"type":              "case_response",
				"seq":               req.Seq,
				"case_id":           req.CaseID,
				"disposition":       "rejected",
				"refusal_code":      "unsupported-crypto-suite",
				"detail":            "control substituted refusal code",
				"driver_elapsed_ns": 100,
			})
		case "unexpected-unsupported":
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"type":              "case_response",
				"seq":               req.Seq,
				"case_id":           req.CaseID,
				"disposition":       "unsupported",
				"refusal_code":      "unsupported-operation",
				"detail":            "control unexpected unsupported on applicable strict case",
				"driver_elapsed_ns": 100,
			})
		default:
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"type":              "case_response",
				"seq":               req.Seq,
				"case_id":           req.CaseID,
				"disposition":       "rejected",
				"refusal_code":      "proof-invalid",
				"driver_elapsed_ns": 100,
			})
		}
	}
}

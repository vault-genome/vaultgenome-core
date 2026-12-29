// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package tee

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const gpuTokenCommand = "../../../scripts/hardware-test/azure-cgpu/gpu-token.py"

// gpuTokenOn runs the operator's command where there is neither a GPU nor a
// network: the driver's library and NVIDIA's service give what the captured
// machine gave, or fail as they are told to. What each was asked goes to a file.
const gpuTokenOn = `
import importlib.util, io, json, sys, urllib.error
script, capture, asked, fault = sys.argv[1:5]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("gpu_token", script)
command = importlib.util.module_from_spec(spec)
spec.loader.exec_module(command)
read = lambda name: open(capture + "/" + name, "rb").read()
said = {"nonces": [], "open": 0}

def put(array, raw):  # what lies past the size, a certificate there too, is not a part of it
    past = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    array[:] = (raw + past).ljust(len(array), b"\xee")
    return len(raw)

class Driver:
    def __init__(self):
        self.nvmlErrorString = lambda code: {3: b"Not Supported", 9: b"Driver Not Loaded"}[code]
    def nvmlInit_v2(self):
        if fault == "no driver": return 9
        said["open"] += 1
        return 0
    def nvmlShutdown(self):
        said["open"] -= 1
    def nvmlDeviceGetCount_v2(self, count):
        count._obj.value = {"no GPU": 0, "two GPUs": 2}.get(fault, 1)
        return 0
    def nvmlDeviceGetHandleByIndex_v2(self, index, gpu):
        gpu._obj.value = 0x7f0000000000 + index.value
        return 0
    def nvmlDeviceGetConfComputeGpuAttestationReport(self, gpu, report):
        if fault == "not confidential": return 3
        said["nonces"].append([gpu.value, bytes(report._obj.nonce).hex()])
        report._obj.attestationReportSize = put(report._obj.attestationReport, read("gpu0-attestation-report.bin"))
        return 0
    def nvmlDeviceGetConfComputeGpuCertificate(self, gpu, certificate):
        raw = b"" if fault == "no certificate" else read("gpu0-cert-chain.pem")
        certificate._obj.attestationCertChainSize = put(certificate._obj.attestationCertChain, raw)
        return 0

def service(request, timeout):
    said.update(url=request.full_url, sent=json.loads(request.data), type=request.get_header("Content-type"), timeout=timeout)
    if fault == "refused": raise urllib.error.HTTPError(request.full_url, 400, "Bad Request", {}, io.BytesIO(b"no such claims " + b"x" * 1000))
    if fault == "not there": raise urllib.error.URLError("no route to host")
    return io.BytesIO(b"<html>" if fault == "another answers" else read("nras-response.json"))

command.ctypes.CDLL = lambda name: said.update(library=name) or Driver()
command.urllib.request.urlopen = service
code = command.main(sys.argv[5])
json.dump(said, open(asked, "w"))
sys.exit(code)
`

// The operator's command prints what the producer reads: the service's answer,
// and the evidence that the service was given, byte for byte the driver's.
func TestGPUTokenCommand(t *testing.T) {
	t.Parallel()
	nonce := strings.Repeat("0a1B", 16)
	type gpu struct{ Evidence, Certificate []byte }
	run := func(t *testing.T, fault, nonce string) (out []byte, asked struct {
		Library, URL, Type string
		Nonces             [][]any
		Open, Timeout      int
		Sent               struct {
			Nonce, Arch   string
			ClaimsVersion string `json:"claims_version"`
			EvidenceList  []gpu  `json:"evidence_list"`
		}
	}, err error) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "asked.json")
		out, err = runCommand(time.Minute, "python3", "-c", gpuTokenOn, gpuTokenCommand, azureCGPUCapture, file, fault, nonce)
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr, "%v", err)
		require.NoError(t, json.Unmarshal(raw, &asked))
		require.Zero(t, asked.Open, "the driver's library is closed again")
		return out, asked, err
	}
	report, err := os.ReadFile(filepath.Join(azureCGPUCapture, "gpu0-attestation-report.bin"))
	require.NoError(t, err)
	chain, err := os.ReadFile(filepath.Join(azureCGPUCapture, "gpu0-cert-chain.pem"))
	require.NoError(t, err)
	answer, err := os.ReadFile(filepath.Join(azureCGPUCapture, "nras-response.json"))
	require.NoError(t, err)

	for fault, gpus := range map[string]int{"": 1, "two GPUs": 2} {
		out, asked, err := run(t, fault, nonce)
		require.NoError(t, err)
		token, items, err := parseGPUAttestOutput(out)
		require.NoError(t, err)
		require.JSONEq(t, string(answer), string(token))
		require.Len(t, items, gpus)
		require.Len(t, asked.Sent.EvidenceList, gpus)
		require.Len(t, asked.Nonces, gpus)
		for i := range gpus {
			require.Equal(t, gpu{report, chain}, asked.Sent.EvidenceList[i])
			require.Equal(t, gpu{report, chain}, gpu{items[i].Report, items[i].CertChain})
			require.Equal(t, []any{float64(0x7f0000000000 + i), strings.ToLower(nonce)}, asked.Nonces[i])
		}
		require.Equal(t, "libnvidia-ml.so.1", asked.Library)
		// NVIDIA's service reads the evidence of a newer driver at no other
		// address and with no earlier version of the claims.
		require.Equal(t, "https://nras.attestation.nvidia.com/v4/attest/gpu", asked.URL)
		require.Equal(t, "4.0", asked.Sent.ClaimsVersion)
		require.Equal(t, "HOPPER", asked.Sent.Arch)
		require.Equal(t, strings.ToLower(nonce), asked.Sent.Nonce)
		require.Equal(t, "application/json", asked.Type)
		require.Equal(t, 90, asked.Timeout, "less than the two minutes that the producer gives the command")
	}

	for fault, says := range map[string]string{
		"no driver":        "exit status 1: no evidence of the GPU: nvmlInit_v2: Driver Not Loaded",
		"not confidential": "exit status 1: no evidence of the GPU: nvmlDeviceGetConfComputeGpuAttestationReport: Not Supported",
		"no GPU":           "exit status 1: no evidence of the GPU: the driver knows none",
		"no certificate":   "exit status 1: no evidence of the GPU: the driver gave no certificate",
		"refused":          "exit status 1: NVIDIA's service: HTTP 400: no such claims " + strings.Repeat("x", 285),
		"not there":        "exit status 1: NVIDIA's service: <urlopen error no route to host>",
		"another answers":  "exit status 1: NVIDIA's service: Expecting value: line 1 column 1 (char 0)",
	} {
		out, _, err := run(t, fault, nonce)
		require.EqualError(t, err, "python3: "+says, fault)
		require.Empty(t, out, fault)
	}
	for _, short := range []string{"", nonce[1:], nonce + "00", "g" + nonce[1:], hex.EncodeToString([]byte("a"))} {
		_, asked, err := run(t, "", short)
		require.EqualError(t, err, "python3: exit status 2: the nonce must be 64 hexadecimal characters")
		require.Empty(t, asked.Library, "nobody is asked")
	}
}

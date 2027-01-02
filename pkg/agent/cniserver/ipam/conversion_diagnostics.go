// Copyright 2026 Antrea Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ipam

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"runtime/debug"
	runtimemetrics "runtime/metrics"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containernetworking/cni/pkg/types"
	types040 "github.com/containernetworking/cni/pkg/types/040"
	current "github.com/containernetworking/cni/pkg/types/100"
	"k8s.io/klog/v2"

	"antrea.io/antrea/v2/pkg/version"
)

// Both delegated IPAM drivers share the process-wide CNI converter registry.
// A nil monitor keeps the original conversion path and only logs failures.
var conversionMonitor *conversionDiagnostics

const diagnosticsDirEnv = "ANTREA_CNI_CONVERSION_DIAGNOSTICS_DIR"

type conversionDiagnostics struct {
	started      time.Time
	dir          string
	firstFailure sync.Once
	lastSuccess  atomic.Int64
	lastCheck    atomic.Int64
}

// StartConversionDiagnostics enables temporary checks and first-failure capture
// only when ANTREA_CNI_CONVERSION_DIAGNOSTICS_DIR is set. Call once before serving CNI.
func StartConversionDiagnostics(stopCh <-chan struct{}) {
	dir := os.Getenv(diagnosticsDirEnv)
	if dir == "" {
		return
	}
	d := &conversionDiagnostics{dir: dir, started: time.Now()}
	conversionMonitor = d
	klog.InfoS("Enabled CNI conversion diagnostics", "directory", dir)
	d.check("startup")
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				d.check("periodic")
			}
		}
	}()
}

// Limit recovery to the CNI conversion call. A corrupt converter can panic even on
// a synthetic result. Return an error so the caller can still roll back IPAM ADD.
func convertResult(r types.Result) (result *current.Result, err error) {
	defer func() {
		if recover() != nil {
			klog.ErrorS(nil, "Panic during CNI result conversion", "stack", string(debug.Stack()))
			err = errors.New("panic during CNI result conversion")
		}
	}()
	return current.NewResultFromResult(r)
}

func (d *conversionDiagnostics) convertIPAMResult(r types.Result, plugin, container string) (*current.Result, error) {
	if r == nil {
		err := errors.New("missing delegated IPAM result")
		d.report("IPAMResult", "", plugin, container, err)
		return nil, err
	}
	var result *current.Result
	var err error
	if d == nil {
		result, err = current.NewResultFromResult(r)
	} else {
		result, err = convertResult(r)
	}
	if err != nil {
		d.report("IPAMResult", r.Version(), plugin, container, err)
		return nil, err
	}
	if d != nil {
		d.lastSuccess.Store(time.Now().UnixNano())
	}
	return result, nil
}

// Use the same conversion entry point as ADD without executing plugins or retaining
// references to converter objects.
func probeConversions() map[string]string {
	checks := make(map[string]string)
	for _, r := range []types.Result{
		&types040.Result{CNIVersion: "0.3.0"},
		&types040.Result{CNIVersion: "0.4.0"},
		&current.Result{CNIVersion: "1.0.0"},
	} {
		source := r.Version()
		result, err := convertResult(r)
		switch {
		case err != nil:
			checks[source] = err.Error()
		case result == nil || result.Version() != current.ImplementedSpecVersion:
			checks[source] = "unexpected conversion result"
		default:
			checks[source] = "ok"
		}
	}
	return checks
}

func (d *conversionDiagnostics) check(stage string) {
	checks := probeConversions()
	for source, status := range checks {
		if status != "ok" {
			d.report(stage, source, "", "", errors.New(status))
			return
		}
	}
	d.lastCheck.Store(time.Now().UnixNano())
	klog.V(4).InfoS("CNI conversion self-test passed", "stage", stage)
}

type conversionSnapshot struct {
	Timestamp                              time.Time
	Stage, Plugin, ContainerID             string
	SourceVersion, TargetVersion, Error    string
	AgentVersion, GoVersion                string
	DiagnosticsAgeSeconds                  int64
	LastSuccessUnixNano, LastCheckUnixNano int64
	HeapBytes                              uint64
	GC                                     debug.GCStats
	Probes                                 map[string]string
	Build                                  map[string]string
}

// Only include known build settings. Linker flags and environment variables may
// contain credentials or other sensitive values.
func conversionBuildInfo() map[string]string {
	build := map[string]string{"GOARCH": runtime.GOARCH, "GOOS": runtime.GOOS, "gitSHA": version.GetGitSHA()}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "CGO_ENABLED", "GOFIPS140", "GOAMD64", "GOEXPERIMENT":
				build[setting.Key] = setting.Value
			}
		}
		for _, dep := range info.Deps {
			if dep.Path == "github.com/containernetworking/cni" {
				if dep.Replace != nil {
					dep = dep.Replace
				}
				build["cni"] = dep.Version
				break
			}
		}
	}
	return build
}

func (d *conversionDiagnostics) report(stage, source, plugin, container string, err error) {
	klog.ErrorS(err, "Failed to convert CNI result", "stage", stage, "plugin", plugin, "container", container,
		"sourceVersion", source, "targetVersion", current.ImplementedSpecVersion)
	if d == nil {
		return
	}
	d.firstFailure.Do(func() {
		// Record the failure before running further probes. Avoid ReadMemStats, which
		// stops the world, and never force a GC while collecting evidence.
		samples := []runtimemetrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		runtimemetrics.Read(samples)
		now := time.Now()
		snapshot := conversionSnapshot{
			Timestamp: now.UTC(), Stage: stage, Plugin: plugin, ContainerID: container,
			SourceVersion: source, TargetVersion: current.ImplementedSpecVersion, Error: err.Error(),
			AgentVersion: version.GetFullVersion(), GoVersion: runtime.Version(),
			DiagnosticsAgeSeconds: int64(now.Sub(d.started).Seconds()),
			LastSuccessUnixNano:   d.lastSuccess.Load(), LastCheckUnixNano: d.lastCheck.Load(),
			HeapBytes: samples[0].Value.Uint64(),
		}
		debug.ReadGCStats(&snapshot.GC)
		klog.InfoS("First CNI conversion failure", "agentVersion", snapshot.AgentVersion, "goVersion", snapshot.GoVersion,
			"diagnosticsAgeSeconds", snapshot.DiagnosticsAgeSeconds, "gcCycles", snapshot.GC.NumGC, "lastGC", snapshot.GC.LastGC,
			"heapBytes", snapshot.HeapBytes, "lastSuccessUnixNano", snapshot.LastSuccessUnixNano, "lastCheckUnixNano", snapshot.LastCheckUnixNano)
		// Never block IPAM rollback on profiling or disk I/O.
		go func() {
			snapshot.Probes = probeConversions()
			klog.InfoS("CNI conversion self-test after first failure", "results", snapshot.Probes)
			snapshot.Build = conversionBuildInfo()
			if err := writeSnapshot(d.dir, snapshot); err != nil {
				klog.ErrorS(err, "Failed to capture CNI conversion diagnostics")
			}
		}()
	})
}

func writeSnapshot(parent string, snapshot conversionSnapshot) (err error) {
	dir, err := os.MkdirTemp(parent, "cni-conversion-")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	klog.InfoS("Capturing CNI conversion diagnostics", "directory", dir)
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	if err := root.WriteFile("conversion.json", data, 0600); err != nil {
		return err
	}
	var errs []error
	for _, name := range []string{"heap", "goroutine"} {
		file, err := root.OpenFile(name+".pprof", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		writeErr := pprof.Lookup(name).WriteTo(file, 0)
		errs = append(errs, writeErr, file.Close())
	}
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/self/maps")
		if err == nil {
			err = root.WriteFile("maps", data, 0600)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

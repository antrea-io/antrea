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
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/containernetworking/cni/pkg/invoke"
	"github.com/containernetworking/cni/pkg/types"
	types040 "github.com/containernetworking/cni/pkg/types/040"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConversionDiagnostics(t *testing.T) {
	d := &conversionDiagnostics{started: time.Now()}
	d.check("startup")
	require.Positive(t, d.lastCheck.Load())
	assert.Equal(t, map[string]string{"0.3.0": "ok", "0.4.0": "ok", "1.0.0": "ok"}, probeConversions())
	assert.Zero(t, d.lastSuccess.Load())

	result, err := d.convertIPAMResult(&types040.Result{CNIVersion: "0.3.0"}, ipamHostLocal, "id")
	require.NoError(t, err)
	assert.Equal(t, current.ImplementedSpecVersion, result.Version())
	lastSuccess := d.lastSuccess.Load()
	assert.Positive(t, lastSuccess)
	// A mismatched concrete type causes the CNI converter to panic.
	_, err = convertResult(&current.Result{CNIVersion: "0.3.0"})
	require.ErrorContains(t, err, "panic during CNI result conversion")
}

func TestConversionFailureRollback(t *testing.T) {
	oldExec, oldAdd, oldDel, oldMonitor := defaultExec, execPluginWithResultFunc, execPluginNoResultFunc, conversionMonitor
	t.Cleanup(func() {
		defaultExec, execPluginWithResultFunc, execPluginNoResultFunc, conversionMonitor = oldExec, oldAdd, oldDel, oldMonitor
	})
	defaultExec = &mockExec{}
	conversionMonitor = nil
	execPluginWithResultFunc = func(context.Context, string, []byte, invoke.CNIArgs, invoke.Exec) (types.Result, error) {
		return &current.Result{CNIVersion: "unknown"}, nil
	}
	calls := 0
	execPluginNoResultFunc = func(_ context.Context, _ string, _ []byte, args invoke.CNIArgs, _ invoke.Exec) error {
		calls++
		assert.Equal(t, "DEL", args.(*invoke.Args).Command)
		return nil
	}
	d := &IPAMDelegator{pluginType: ipamHostLocal}
	owned, result, err := d.Add(&invoke.Args{ContainerID: "id"}, nil, testNetworkConfig)
	require.ErrorContains(t, err, "no converter for CNI result version unknown")
	assert.True(t, owned)
	assert.Nil(t, result)
	assert.Equal(t, 1, calls)
}

func TestFirstConversionFailureSnapshot(t *testing.T) {
	dir := t.TempDir()
	d := &conversionDiagnostics{started: time.Now(), dir: dir}
	d.check("startup")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := d.convertIPAMResult(&current.Result{CNIVersion: "unknown"}, ipamHostLocal, "id")
			assert.Error(t, err)
		})
	}
	wg.Wait()
	var path string
	require.Eventually(t, func() bool {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			return false
		}
		path = filepath.Join(dir, entries[0].Name())
		last := "goroutine.pprof"
		if runtime.GOOS == "linux" {
			last = "maps"
		}
		info, err := os.Stat(filepath.Join(path, last))
		return err == nil && info.Size() > 0
	}, 10*time.Second, 10*time.Millisecond)
	for _, name := range []string{"", "conversion.json", "heap.pprof", "goroutine.pprof"} {
		info, err := os.Stat(filepath.Join(path, name))
		require.NoError(t, err)
		if runtime.GOOS != "windows" {
			assert.Zero(t, info.Mode().Perm()&0077)
		}
		if name != "" {
			assert.Positive(t, info.Size())
		}
	}
	data, err := os.ReadFile(filepath.Join(path, "conversion.json"))
	require.NoError(t, err)
	var snapshot conversionSnapshot
	require.NoError(t, json.Unmarshal(data, &snapshot))
	assert.Equal(t, "id", snapshot.ContainerID)
	assert.Equal(t, ipamHostLocal, snapshot.Plugin)
	assert.Equal(t, "unknown", snapshot.SourceVersion)
	assert.Equal(t, current.ImplementedSpecVersion, snapshot.TargetVersion)
	assert.Equal(t, probeConversions(), snapshot.Probes)
	assert.Equal(t, d.lastCheck.Load(), snapshot.LastCheckUnixNano)
	assert.Equal(t, runtime.Version(), snapshot.GoVersion)
	assert.Equal(t, runtime.GOARCH, snapshot.Build["GOARCH"])
	assert.Error(t, writeSnapshot(filepath.Join(dir, "missing"), snapshot))
}

func TestStartConversionDiagnostics(t *testing.T) {
	for _, dir := range []string{"", t.TempDir()} {
		synctest.Test(t, func(t *testing.T) {
			previous := conversionMonitor
			defer func() { conversionMonitor = previous }()
			conversionMonitor = nil
			t.Setenv(diagnosticsDirEnv, dir)
			stop := make(chan struct{})
			StartConversionDiagnostics(stop)
			d := conversionMonitor
			if dir == "" {
				require.Nil(t, d)
				_, err := d.convertIPAMResult(nil, ipamHostLocal, "id")
				require.ErrorContains(t, err, "missing delegated IPAM result")
				close(stop)
				return
			}
			require.NotNil(t, d)
			assert.Equal(t, dir, d.dir)
			startup := d.lastCheck.Load()
			assert.Positive(t, startup)
			synctest.Wait()
			time.Sleep(time.Minute + time.Second)
			synctest.Wait()
			last := d.lastCheck.Load()
			assert.Greater(t, last, startup)
			close(stop)
			synctest.Wait()
			time.Sleep(2 * time.Minute)
			assert.Equal(t, last, d.lastCheck.Load())
		})
	}
}

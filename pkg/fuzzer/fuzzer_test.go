// Copyright 2024 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package fuzzer

import (
	"bytes"
	"context"
	"fmt"
	"hash/crc32"
	"math/rand"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/syzkaller/pkg/corpus"
	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/pkg/execbackend"
	"github.com/google/syzkaller/pkg/flatrpc"
	"github.com/google/syzkaller/pkg/fuzzer/queue"
	"github.com/google/syzkaller/pkg/testutil"
	"github.com/google/syzkaller/prog"
	"github.com/google/syzkaller/sys/targets"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFuzz(t *testing.T) {
	t.Cleanup(checkGoroutineLeaks)

	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64Fuzz)
	if err != nil {
		t.Fatal(err)
	}
	sysTarget := targets.Get(target.OS, target.Arch)
	if sysTarget.BrokenCompiler != "" {
		t.Skipf("skipping, broken cross-compiler: %v", sysTarget.BrokenCompiler)
	}
	executor := csource.BuildExecutor(t, target, "../..", "-fsanitize-coverage=trace-pc", "-g")

	ctx := t.Context()

	corpusUpdates := make(chan corpus.NewItemEvent)
	fuzzer := NewFuzzer(ctx, &Config{
		Debug:  true,
		Corpus: corpus.NewMonitoredCorpus(ctx, corpusUpdates),
		Logf: func(level int, msg string, args ...any) {
			if level > 1 {
				return
			}
			t.Logf(msg, args...)
		},
		Coverage: true,
		EnabledCalls: map[*prog.Syscall]bool{
			target.SyscallMap["syz_test_fuzzer1"]: true,
		},
	}, rand.New(testutil.RandSource(t)), target)

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case u := <-corpusUpdates:
				t.Logf("new prog:\n%s", u.ProgData)
			}
		}
	}()

	tf := &testFuzzer{
		t:         t,
		target:    target,
		fuzzer:    fuzzer,
		executor:  executor,
		iterLimit: 10000,
		expectedCrashes: map[string]bool{
			"first bug":  true,
			"second bug": true,
		},
	}
	tf.run()

	t.Logf("resulting corpus:")
	for _, p := range fuzzer.Config.Corpus.Programs() {
		t.Logf("-----")
		t.Logf("%s", p.Serialize())
	}
}

func BenchmarkFuzzer(b *testing.B) {
	b.ReportAllocs()
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64Fuzz)
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	calls := map[*prog.Syscall]bool{}
	for _, c := range target.Syscalls {
		calls[c] = true
	}
	fuzzer := NewFuzzer(ctx, &Config{
		Corpus:       corpus.NewCorpus(ctx),
		Coverage:     true,
		EnabledCalls: calls,
	}, rand.New(rand.NewSource(time.Now().UnixNano())), target)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := fuzzer.Next()
			res, _, _ := emulateExec(req)
			req.Done(res)
		}
	})
}

// Based on the example from Go documentation.
var crc32q = crc32.MakeTable(0xD5828281)

func emulateExec(req *queue.Request) (*queue.Result, string, error) {
	serializedLines := bytes.Split(req.Prog.Serialize(), []byte("\n"))
	var info flatrpc.ProgInfo
	for i, call := range req.Prog.Calls {
		cover := []uint64{uint64(call.Meta.ID*1024) +
			uint64(crc32.Checksum(serializedLines[i], crc32q)%4)}
		callInfo := &flatrpc.CallInfo{}
		if req.ExecOpts.ExecFlags&flatrpc.ExecFlagCollectCover > 0 {
			callInfo.Cover = cover
		}
		if req.ExecOpts.ExecFlags&flatrpc.ExecFlagCollectSignal > 0 {
			callInfo.Signal = cover
		}
		info.Calls = append(info.Calls, callInfo)
	}
	return &queue.Result{Info: &info}, "", nil
}

// emulateExecWithComps is emulateExec that also reports comparisons for every const argument
// and reports successful fault injection for small nth.
func emulateExecWithComps(req *queue.Request) (*queue.Result, error) {
	res, _, err := emulateExec(req)
	if err != nil {
		return nil, err
	}
	for i, call := range req.Prog.Calls {
		info := res.Info.Calls[i]
		if req.ExecOpts.ExecFlags&flatrpc.ExecFlagCollectComps != 0 {
			argIdx := uint64(0)
			prog.ForeachArg(call, func(arg prog.Arg, _ *prog.ArgCtx) {
				argIdx++
				if a, ok := arg.(*prog.ConstArg); ok {
					// The PC must be stable across executions, and distinct enough to pass the hints limiter.
					pc := uint64(call.Meta.ID)<<48 | argIdx<<32 | a.Val&0xffffffff
					info.Comps = append(info.Comps, &flatrpc.ComparisonRawT{Pc: pc, Op1: a.Val, Op2: a.Val ^ 0xff})
				}
			})
		}
		if nth := call.Props.FailNth; nth > 0 && nth <= 3 {
			info.Flags |= flatrpc.CallFlagFaultInjected
		}
	}
	return res, nil
}

type testFuzzer struct {
	t               testing.TB
	target          *prog.Target
	fuzzer          *Fuzzer
	executor        string
	mu              sync.Mutex
	crashes         map[string]int
	expectedCrashes map[string]bool
	iter            int
	iterLimit       int
	done            func()
	finished        atomic.Bool
}

func (f *testFuzzer) run() {
	f.crashes = make(map[string]int)
	ctx, done := context.WithCancel(context.Background())
	f.done = done

	cfg := execbackend.LocalConfig{
		Target:      f.target,
		ExecutorBin: f.executor,
		Dir:         f.t.TempDir(),
		Source:      f,
	}

	reps, err := execbackend.RunLocal(ctx, cfg)
	if err != nil && err != context.Canceled {
		f.t.Fatal(err)
	}
	if len(reps) > 0 {
		f.t.Logf("crash: %s\noutput:\n%s", reps[0].Title, reps[0].Output)
	}

	assert.Equal(f.t, len(f.expectedCrashes), len(f.crashes), "not all expected crashes were found")
	assert.NotEmpty(f.t, f.fuzzer.Config.Corpus.StatProgs.Val(), "must have non-empty corpus")
	assert.NotEmpty(f.t, f.fuzzer.Config.Corpus.StatSignal.Val(), "must have non-empty signal")
}

func (f *testFuzzer) Next() *queue.Request {
	if f.finished.Load() {
		return nil
	}
	req := f.fuzzer.Next()
	req.ExecOpts.EnvFlags |= flatrpc.ExecEnvSignal | flatrpc.ExecEnvSandboxNone
	req.ReturnOutput = true
	req.ReturnError = true
	req.OnDone(f.OnDone)
	return req
}

func (f *testFuzzer) OnDone(req *queue.Request, res *queue.Result) bool {
	// TODO: support hints emulation.
	match := crashRe.FindSubmatch(res.Output)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finished.Load() {
		// Don't touch f.crashes in this case b/c it can cause races with the main goroutine,
		// and logging can cause "Log in goroutine after TestFuzz has completed" panic.
		return true
	}
	if match != nil {
		crash := string(match[1])
		f.t.Logf("CRASH: %s", crash)
		res.Status = queue.Crashed
		if !f.expectedCrashes[crash] {
			f.t.Errorf("unexpected crash: %q", crash)
		}
		f.crashes[crash]++
	}
	f.iter++
	corpusProgs := f.fuzzer.Config.Corpus.StatProgs.Val()
	signal := f.fuzzer.Config.Corpus.StatSignal.Val()
	if f.iter%100 == 0 {
		f.t.Logf("<iter %d>: corpus %d, signal %d, max signal %d, crash types %d, running jobs %d",
			f.iter, corpusProgs, signal, len(f.fuzzer.Cover.maxSignal),
			len(f.crashes), f.fuzzer.statJobs.Val())
	}
	criteriaMet := len(f.crashes) == len(f.expectedCrashes) &&
		corpusProgs > 0 && signal > 0
	if f.iter > f.iterLimit || criteriaMet {
		f.done()
		f.finished.Store(true)
	}
	return true
}

var crashRe = regexp.MustCompile(`{{CRASH: (.*?)}}`)

func checkGoroutineLeaks() {
	// Inspired by src/net/http/main_test.go.
	buf := make([]byte, 2<<20)
	err := ""
	for range 3 {
		buf = buf[:runtime.Stack(buf, true)]
		err = ""
		for g := range strings.SplitSeq(string(buf), "\n\n") {
			if !strings.Contains(g, "pkg/fuzzer/fuzzer.go") {
				continue
			}
			err = fmt.Sprintf("%sLeaked goroutine:\n%s", err, g)
		}
		if err == "" {
			return
		}
		// Give ctx.Done() a chance to propagate to all goroutines.
		time.Sleep(100 * time.Millisecond)
	}
	if err != "" {
		panic(err)
	}
}

func TestFuzzLineage(t *testing.T) {
	target, err := prog.GetTarget(targets.TestOS, targets.TestArch64Fuzz)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// With a few syscalls coverage saturates quickly, so the triage queue does not starve
	// the smash queue, and hints and fault injection jobs make progress.
	calls := map[*prog.Syscall]bool{}
	for _, c := range target.Syscalls {
		if strings.HasPrefix(c.Name, "mutate") {
			calls[c] = true
		}
	}
	rnd := rand.New(testutil.RandSource(t))
	fuzzer := NewFuzzer(ctx, &Config{
		Corpus:         corpus.NewCorpus(ctx),
		Coverage:       true,
		FaultInjection: true,
		Comparisons:    true,
		Collide:        true,
		EnabledCalls:   calls,
	}, rand.New(rand.NewSource(rnd.Int63())), target)

	var candidates []Candidate
	for i := range 6 {
		data := target.Generate(rnd, 10, fuzzer.ChoiceTable()).Serialize()
		p, err := target.Deserialize(data, prog.NonStrict)
		require.NoError(t, err)
		flags := ProgFlags(0)
		if i%2 == 0 {
			flags = ProgFromCorpus | ProgMinimized
		}
		candidates = append(candidates, Candidate{Prog: p, Flags: flags})
	}
	fuzzer.AddCandidates(candidates)

	singleStepFamilies := map[prog.LineageOp]string{
		prog.LineageHint:           "hint",
		prog.LineageFaultInjection: "fault-injection",
		prog.LineageMinimize:       "minimize",
	}
	isCollide := func(op prog.LineageOp) bool {
		return op >= prog.LineageCollideDoubleExec && op <= prog.LineageCollideRerun
	}
	executed := make(map[uuid.UUID]string)
	families := make(map[string]int)
	for range 2000 {
		req := fuzzer.Next()
		// Hint and minimization candidates are modified after execution, take a snapshot before Done.
		id := req.Prog.UUID
		parents := slices.Clone(req.Prog.Parents)
		steps := slices.Clone(req.Prog.LastSteps)
		content := string(req.Prog.Serialize())

		require.NotEqual(t, uuid.Nil, id)
		if prev, ok := executed[id]; ok {
			assert.Equal(t, prev, content, "the same UUID with different content")
		}
		seen := make(map[uuid.UUID]bool)
		for _, parent := range parents {
			assert.Contains(t, executed, parent, "the parent was not executed before")
			assert.False(t, seen[parent], "duplicate parent %v", parent)
			seen[parent] = true
		}
		for op, family := range singleStepFamilies {
			if slices.Contains(steps, op) {
				assert.Equal(t, []prog.LineageOp{op}, steps)
				assert.Len(t, parents, 1)
				families[family]++
			}
		}
		if i := slices.IndexFunc(steps, isCollide); i != -1 {
			assert.True(t, !slices.ContainsFunc(steps[i:], func(op prog.LineageOp) bool {
				return !isCollide(op)
			}), "collide steps are not at the end: %v", steps)
			families["collide"]++
		}
		if slices.ContainsFunc(steps, func(op prog.LineageOp) bool {
			return op >= prog.LineageSquash && op <= prog.LineageRemoveCall
		}) {
			families["mutation"]++
		}
		if len(parents) == 0 {
			assert.True(t, !slices.ContainsFunc(steps, func(op prog.LineageOp) bool {
				return !isCollide(op)
			}), "no parents, but steps %v", steps)
		}
		executed[id] = content

		res, err := emulateExecWithComps(req)
		require.NoError(t, err)
		req.Done(res)
	}
	cancel()

	for _, p := range fuzzer.Config.Corpus.Programs() {
		content, ok := executed[p.UUID]
		if assert.True(t, ok, "corpus program was not executed") {
			assert.Equal(t, content, string(p.Serialize()))
		}
	}
	t.Logf("executed %v programs, lineage families: %v", len(executed), families)
	for _, family := range []string{"mutation", "collide", "hint", "fault-injection", "minimize"} {
		assert.NotZero(t, families[family], "no %v steps", family)
	}
}

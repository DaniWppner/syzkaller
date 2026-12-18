// Copyright 2021 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssignRandomAsync(t *testing.T) {
	tests := []struct {
		os    string
		arch  string
		orig  string
		check func(*Prog) bool
	}{
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
write(r0, &AUTO="01010101", 0x4)
read(r0, &AUTO=""/4, 0x4)
close(r0)
`,
			func(p *Prog) bool {
				return !p.Calls[0].Props.Async
			},
		},
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
nanosleep(&AUTO={0x0,0x4C4B40}, &AUTO={0,0})
write(r0, &AUTO="01010101", 0x4)
read(r0, &AUTO=""/4, 0x4)
close(r0)
`,
			func(p *Prog) bool {
				return !p.Calls[0].Props.Async || !p.Calls[1].Props.Async
			},
		},
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
r3 = dup(r2)
r4 = dup(r3)
`,
			func(p *Prog) bool {
				for _, call := range p.Calls[0 : len(p.Calls)-1] {
					if call.Props.Async {
						return false
					}
				}
				return true
			},
		},
	}
	_, rs, iters := initTest(t)
	r := rand.New(rs)
	anyAsync := false
	for _, test := range tests {
		target, err := GetTarget(test.os, test.arch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := target.Deserialize([]byte(test.orig), Strict)
		if err != nil {
			t.Fatal(err)
		}
		for range iters {
			collided := AssignRandomAsync(p, r)
			if !test.check(collided) {
				t.Fatalf("bad async assignment:\n%s", collided.Serialize())
			}
			for _, call := range collided.Calls {
				anyAsync = anyAsync || call.Props.Async
			}
		}
	}
	if !anyAsync {
		t.Fatalf("not a single async was assigned")
	}
}

func TestDoubleExecCollide(t *testing.T) {
	tests := []struct {
		os         string
		arch       string
		orig       string
		duplicated string
		shouldFail bool
	}{
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
r3 = dup(r2)
r4 = dup(r2)
r5 = dup(r3)
`,
			`r0 = openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
r3 = dup(r2)
dup(r2)
dup(r3)
openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
dup(r0)
dup(r1)
dup(r2)
dup(r2)
dup(r3)
`,
			false,
		},
	}
	_, rs, iters := initTest(t)
	r := rand.New(rs)
	for _, test := range tests {
		target, err := GetTarget(test.os, test.arch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := target.Deserialize([]byte(test.orig), Strict)
		if err != nil {
			t.Fatal(err)
		}
		for range iters {
			collided, err := DoubleExecCollide(p, r)
			if test.shouldFail && err == nil {
				t.Fatalf("expected to fail, but it hasn't")
			} else if !test.shouldFail && err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if test.duplicated != "" {
				woProps := collided.Clone()
				for _, c := range woProps.Calls {
					c.Props = CallProps{}
				}
				serialized := string(woProps.Serialize())
				if serialized != test.duplicated {
					t.Fatalf("expected:%s\ngot:%s", test.duplicated, serialized)
				}
			}
			// TODO: also test the `async` assignment.
		}
	}
}

func TestDupCallCollide(t *testing.T) {
	tests := []struct {
		os   string
		arch string
		orig string
		rets []string
	}{
		{
			"linux",
			"amd64",
			`r0 = openat(0xffffffffffffff9c, &AUTO='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
dup(r2)
`,
			[]string{
				`r0 = openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
dup(r0) (async)
r1 = dup(r0)
r2 = dup(r1)
dup(r2)
`,
				`r0 = openat(0xffffffffffffff9c, &(0x7f0000000040)='./file1\x00', 0x42, 0x1ff)
r1 = dup(r0)
r2 = dup(r1)
dup(r2) (async)
dup(r2)
`,
			},
		},
	}
	_, rs, iters := initTest(t)
	// Let's save resources -- we don't need that many for these small tests.
	iters = min(iters, 100)
	r := rand.New(rs)
	for _, test := range tests {
		target, err := GetTarget(test.os, test.arch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := target.Deserialize([]byte(test.orig), Strict)
		if err != nil {
			t.Fatal(err)
		}
		detected := map[string]struct{}{}
		for range iters {
			collided, err := DupCallCollide(p, r)
			assert.NoError(t, err)
			detected[string(collided.Serialize())] = struct{}{}
		}
		for _, variant := range test.rets {
			_, exists := detected[variant]
			assert.True(t, exists)
		}
	}
}

func TestCollideLineage(t *testing.T) {
	target := initTargetTest(t, "test", "64")
	r := rand.New(rand.NewSource(0))
	tests := []struct {
		name      string
		ncalls    int
		transform func(*Prog) (*Prog, error)
		steps     []LineageOp
	}{
		{
			name:   "async",
			ncalls: 5,
			transform: func(p *Prog) (*Prog, error) {
				return AssignRandomAsync(p, r), nil
			},
			steps: []LineageOp{LineageCollideAsync},
		},
		{
			name:   "rerun",
			ncalls: 5,
			transform: func(p *Prog) (*Prog, error) {
				p1 := AssignRandomAsync(p, r)
				AssignRandomRerun(p1, r)
				return p1, nil
			},
			steps: []LineageOp{LineageCollideAsync, LineageCollideRerun},
		},
		{
			name:   "double-exec",
			ncalls: 5,
			transform: func(p *Prog) (*Prog, error) {
				return DoubleExecCollide(p, r)
			},
			steps: []LineageOp{LineageCollideDoubleExec},
		},
		{
			name:   "double-exec-too-big",
			ncalls: MaxCalls/2 + 1,
			transform: func(p *Prog) (*Prog, error) {
				return DoubleExecCollide(p, r)
			},
		},
		{
			name:   "dup-call",
			ncalls: 5,
			transform: func(p *Prog) (*Prog, error) {
				return DupCallCollide(p, r)
			},
			steps: []LineageOp{LineageCollideDupCall},
		},
		{
			name:   "dup-call-too-small",
			ncalls: 1,
			transform: func(p *Prog) (*Prog, error) {
				return DupCallCollide(p, r)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, err := target.Deserialize([]byte(strings.Repeat("mutate0()\n", test.ncalls)), Strict)
			require.NoError(t, err)
			p.DeriveLineage(uuid.New(), LineageMutateArg)
			// Spare capacity makes an append to a shared backing array visible below.
			p.LastSteps = append(make([]LineageOp, 0, 8), p.LastSteps...)
			p1, err := test.transform(p)
			assert.Equal(t, []LineageOp{LineageMutateArg, LineageInvalid}, p.LastSteps[:2])
			if test.steps == nil {
				assert.Error(t, err)
				assert.Nil(t, p1)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, p.UUID, p1.UUID)
			assert.Equal(t, p.Parents, p1.Parents)
			assert.Equal(t, append([]LineageOp{LineageMutateArg}, test.steps...), p1.LastSteps)
		})
	}
}

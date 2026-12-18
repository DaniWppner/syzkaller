# Prog lineage: implementation plan

This document is the step-by-step implementation of the design in `lineage_plan`.
Read `lineage_plan` first; everything else needed to implement the patch is here.

* Baseline: the local tree as of 2026-12-18. It matches upstream HEAD except `prog/hints.go`,
  which predates upstream's latest hints changes. Line numbers refer to the local tree.
* Conventions: follow `GEMINI.md` and `docs/review_guidelines.md` (testify assertions,
  table-driven tests, `iota` enums with an invalid zero value, no needless helpers, 120-column lines).
* Footprint: no new source files. The lineage type and its two helpers go into `prog/prog.go`, and the
  remaining changes are small edits where programs are created or modified.

---

## 1. Goal and scope

**Goal.** Every program that the fuzzer submits for execution during a campaign carries:

* `UUID`: a fresh random identity, assigned once per batch of modifications that produces a new
  program to be executed;
* `Parents`: the identities of its immediate parents;
* `LastSteps`: the operations that produced it from its first parent.

The information only has to be *available* on `*prog.Prog`. Logging and persistence are future work.

**In scope** (the fuzzing algorithm in `pkg/fuzzer` and the `prog` operations it uses):

| Origin of an executed program | UUID | Parents | LastSteps |
|---|---|---|---|
| `Deserialize` (corpus.db, seeds, hub, manager HTTP candidates, any other text) | new | empty | empty |
| `Generate` | new | empty | empty |
| `Mutate`/`MutateWithOpts` (fuzz loop mutation and smash) | new | `[original, donors...]` | every mutation operator applied, in order |
| `MutateWithHints` (one per candidate executed) | new | `[seed]` | `[hint]` |
| `faultInjectionJob` (one per `nth`) | new | `[injected program]` | `[fault injection]` |
| `Minimize` (one per candidate executed) | new | `[triaged program]` | `[minimize]` |
| Collide transformations | unchanged | unchanged | previous steps + the collide steps |
| `FilterInplace` (`pkg/manager.FilterCandidates`) | unchanged | unchanged | unchanged |
| Re-executions of an unchanged program (deflake, candidate retries, hint seed runs, `queue.Tee`) | unchanged | unchanged | unchanged |

**Out of scope** (no lineage guarantees; such programs may have a nil UUID or a root lineage):

* programs built as struct literals that are never mutated, minimized or used as a hints seed:
  `pkg/rpcserver` idle keepalive (`&prog.Prog{}`), `prog.Builder` (`MakeProgGen`, used by
  `syz-trace2syz`), `DataMmapProg`. The struct literals that do reach those operations get a UUID
  at construction (Step 1);
* executions that are not part of the fuzzing algorithm: VM feature and syscall checks
  (`pkg/vminfo`, including `DataMmapProg`), crash reproduction (`pkg/repro`, `pkg/csource`;
  `Minimize` will assign identities there as a harmless side effect), tools (`syz-execprog`,
  `syz-mutate`, `syz-db`, `syz-expand`, ...), the dashboard and `syz-hub`;
* persistence: lineage is never written to corpus.db and never survives `Serialize`/`Deserialize`;
* serialization of lineage for logging (`lineage_plan`, "Interact with lineage"), see section 6;
* tracing across campaigns or across managers.

---

## 2. Definitions and invariants

* **Batch.** All modifications applied to a program between two executions. A batch produces exactly
  one new UUID. Operations applied to a program that has not been executed yet (collide after
  generation or mutation) extend the current batch instead of starting a new one.
* **First parent.** `Parents[0]` is always the program the new program was derived from
  (the cloned original). `Parents[1:]` are donors.
* **Donor.** A program whose calls were included in the new program by the operation: the program
  chosen by `splice`, or the corpus program chosen by `resourceCentric` during `insertCall` or
  `mutateArg`. A donor is recorded even if its calls are later trimmed or removed.
* **Corpus identity.** A corpus program is identified by its first appearance. When the same content
  is saved again, the corpus keeps the first `*prog.Prog`, so `ChooseProgram` and `Programs` only
  return the first identity. An identical program produced independently still has its own UUID.

Invariants the implementation must keep (each one is covered by a test in section 5):

* **I1.** Every program returned by `Deserialize`, `Generate`, `GenerateAllSyzProg` or `GenSampleProg`
  has a non-nil UUID, and so does every other program that can reach `Mutate`, `MutateWithHints`,
  `Minimize` or fault injection.
* **I2.** `Clone` copies `UUID`, `Parents` and `LastSteps`. The clone's slices do not share backing
  arrays with the original's.
* **I3.** `Parents` has no duplicates. A donor equal to an existing parent is not added again
  (for example, splicing the original program into itself).
* **I4.** Any operation that starts a new batch sets `Parents[0]` before adding donors.
* **I5.** Lineage operations never write to a program other than the one being modified. In
  particular they never write to corpus programs or to the input of `Minimize`: `triageJob` shares
  `job.p` between concurrent `handleCall` goroutines.
* **I6.** A UUID identifies exactly one content: two executed programs with the same UUID are
  identical.
* **I7.** The program that `Minimize` returns carries the UUID of the last accepted candidate that
  was actually executed, or the UUID of its input if nothing was accepted.
* **I8.** The random stream of the caller's `rand.Source` is unchanged by lineage (UUIDs come from
  `github.com/google/uuid`, which reads `crypto/rand`).
* **I9.** Minimization behavior is unchanged: the `dedup` map, its key (`hash.String(p.Serialize())`)
  and its verdicts stay exactly as they are. Lineage only adds bookkeeping around them.
* **I10.** Parents always have an identity. `DeriveLineage` with a nil parent and `addLineageDonor`
  with a nil donor are bugs and panic.

---

## 3. Additions to `prog/prog.go`

The lineage fields are exported plain fields, like `Target`, `Calls` and `Comments`, so other
packages (`pkg/fuzzer`, tests, future logging) read and write them directly. There are no
accessor methods and no new source file.

```go
type Prog struct {
	Target   *Target
	Calls    []*Call
	Comments []string

	// Lineage of the program within the current fuzzing campaign.
	// UUID identifies the program. Parents[0] is the program it was derived from,
	// Parents[1:] are donors whose calls were included into it.
	// LastSteps are the operations that produced it from Parents[0].
	// Deserialized and generated programs have a new UUID and no Parents or LastSteps.
	UUID      uuid.UUID
	Parents   []uuid.UUID
	LastSteps []LineageOp

	// Was deserialized using Unsafe mode, so can do unsafe things.
	isUnsafe bool
}

// LineageOp is an operation recorded in Prog.LastSteps.
type LineageOp int

const (
	LineageInvalid LineageOp = iota
	LineageSquash
	LineageSplice
	LineageInsertCall
	LineageMutateArg
	LineageRemoveCall
	LineageHint
	LineageFaultInjection
	LineageMinimize
	LineageCollideDoubleExec
	LineageCollideDupCall
	LineageCollideAsync
	LineageCollideRerun
)

// DeriveLineage starts a new batch: p gets a fresh identity derived from parent.
func (p *Prog) DeriveLineage(parent uuid.UUID, steps ...LineageOp) {
	if parent == uuid.Nil {
		panic("lineage parent without UUID")
	}
	p.UUID = uuid.New()
	p.Parents = []uuid.UUID{parent}
	p.LastSteps = slices.Clone(steps)
}

func (p *Prog) addLineageDonor(donor uuid.UUID) {
	if donor == uuid.Nil {
		panic("lineage donor without UUID")
	}
	if !slices.Contains(p.Parents, donor) {
		p.Parents = append(p.Parents, donor)
	}
}
```

Notes:

* `prog/prog.go` gains an import of `github.com/google/uuid` (already a direct dependency in
  `go.mod`; `slices` is already imported). `prog/generation.go`, `prog/encoding.go`, `prog/rand.go`
  and `prog/minimization.go` need the same import for the steps below.
* `LineageInvalid` is the zero value, as `docs/review_guidelines.md` requires for `iota` enums
  ("make `Invalid` the first value (0) to catch uninitialized fields"). It is never recorded.
* Recording a step is a plain `p.LastSteps = append(p.LastSteps, LineageX)` at the place where the
  operation happens. There is no helper for it.
* `DeriveLineage` and `addLineageDonor` fail fast on a nil UUID (I10). `addLineageDonor` also keeps
  `Parents` free of duplicates (I3).
* Failing fast in `DeriveLineage` requires every program that reaches `Mutate`, `MutateWithHints`,
  `Minimize` or fault injection to have a UUID (I1). Three struct literals reach them today without
  one, and Step 1 gives them a UUID at construction:
  * `pkg/repro/repro.go:503`: the concatenated program is passed to `Minimize` (line 548). This is
    production code, exercised by `TestProgConcatenation`.
  * `prog/rand.go` `GenerateAllSyzProg`: `pkg/csource` `testTarget` (run by `TestGenerate` in full
    mode) passes it to `Minimize`.
  * `prog/expr_test.go` `genConditionalFieldProg`: `TestMutateConditionalFields` passes it to `Mutate`.
* All other callers of these operations (in `prog`, `pkg/fuzzer`, `pkg/repro`, `pkg/csource`,
  `syz-execprog`, `syz-mutate`, `prog/test`) use programs from `Deserialize`, `ParseLog`, `Generate`
  or `Clone` of those.

---

## 4. Implementation steps

Each step compiles and passes the existing tests on its own (with the `expr_test.go` helper change
from Step 1). Section 7 gives the commit series.

### Step 1: lineage fields, `Clone`, roots

Files: `prog/prog.go`, `prog/clone.go`, `prog/generation.go`, `prog/encoding.go`, `prog/rand.go`,
`prog/expr_test.go`, `pkg/repro/repro.go`.

1. Add the fields, `LineageOp`, `DeriveLineage` and `addLineageDonor` from section 3 to `prog/prog.go`.
2. `prog/clone.go` `cloneWithMap` (line 15): copy the lineage fields (I2).
   ```go
   p1 := &Prog{
   	Target:    p.Target,
   	Calls:     cloneCalls(p.Calls, newargs),
   	UUID:      p.UUID,
   	Parents:   slices.Clone(p.Parents),
   	LastSteps: slices.Clone(p.LastSteps),
   }
   ```
   Deep copies are required: collide functions append to the clone's `LastSteps`, and a shared
   backing array with spare capacity would let that append write into the original.
   `Comments` and `isUnsafe` keep their current behavior (not cloned).
3. `prog/generation.go` `Generate`: create the program with `UUID: uuid.New()`.
   `Parents` and `LastSteps` stay empty.
4. `prog/encoding.go` `Target.Deserialize` (line 274): set `prog.UUID = uuid.New()` just before
   the final `return prog, nil` (line 309), so only successfully parsed programs get an identity.
   `Parents` and `LastSteps` stay empty.
5. `prog/rand.go` `GenerateAllSyzProg` (line 673) and `GenSampleProg` (line 709): create the program
   with `UUID: uuid.New()`, like `Generate`. `GenerateAllSyzProg` reaches `Minimize` in
   `pkg/csource` tests. `GenSampleProg` does not reach any lineage operation today, but it is the
   same kind of generator and would otherwise be a trap.
6. `prog/expr_test.go` `genConditionalFieldProg` (line 207): add `UUID: uuid.New()` to the struct
   literal (and import `github.com/google/uuid`). This is the one existing test change in the patch.
7. `pkg/repro/repro.go` `concatenateProgs` (line 503): add `UUID: uuid.New()` to the concatenated
   `&prog.Prog{}`. From the fuzzer's point of view it is a new starting program, like a
   deserialized one. `pkg/repro` gains an import of `github.com/google/uuid`.
8. Do not change `Serialize`, `SerializeVerbose`, `SerializeForExec`, `FilterInplace`, `RemoveCall`,
   `DataMmapProg`, `prog.Builder` or the `pkg/rpcserver` keepalive program.

Items 5–7 are not needed until later steps call `DeriveLineage` (Step 2 for `Mutate`, Step 4 for
`Minimize`), but doing them here keeps every later commit green.

Done when: `go test ./prog/ ./pkg/repro/` passes, and the new tests P1–P4 (section 5.2) pass.

### Step 2: mutation

Files: `prog/mutation.go`, `prog/rand.go`.

1. `prog/rand.go` `randGen` (line 38): add a field that collects resourceCentric donors.
   ```go
   // Corpus programs that resourceCentric took resources from; consumed by the mutator.
   resourceDonors []uuid.UUID
   ```
2. `prog/rand.go` `resourceCentric` (line 1015): keep a reference to the chosen `corpusProg`, and
   once a resource is found (`resource != nil`) append `corpusProg.UUID` to `r.resourceDonors`.
   The signature does not change. During `Generate` the corpus is nil, so nothing is recorded.
3. `prog/mutation.go` `MutateWithOpts` (line 57): start the batch before the loop.
   ```go
   p.DeriveLineage(p.UUID)
   ```
   Reset `r.resourceDonors = r.resourceDonors[:0]` at the start of every loop iteration, so donors
   picked by an operator that was not applied are dropped.
4. Add a mutator method used by `insertCall` and `mutateArg`:
   ```go
   func (ctx *mutator) addResourceDonors() {
   	for _, donor := range ctx.r.resourceDonors {
   		ctx.p.addLineageDonor(donor)
   	}
   	ctx.r.resourceDonors = ctx.r.resourceDonors[:0]
   }
   ```
5. Record each operator where it modifies the program, not from the dispatcher's `ok`:
   * `splice` (line 122): after the calls are inserted,
     `p.LastSteps = append(p.LastSteps, LineageSplice)` and `p.addLineageDonor(p0.UUID)`.
   * `squashAny` (line 143): append `LineageSquash` once, as soon as the program is changed, i.e.
     right after `p.Target.squashPtr(ptr.arg)` (line 157), or before the blob mutation (line 182)
     if the pointer was already an ANY. `squashAny` returns `false` when the squashed pointer has
     no blobs, but by then `squashPtr` has already changed the program, so the dispatcher's `ok`
     cannot be used.
   * `insertCall` (line 193): after `p.insertBefore`, append `LineageInsertCall` and call
     `ctx.addResourceDonors()`.
   * `removeCall` (line 213): append `LineageRemoveCall`.
   * `mutateArg` (line 224): one `LineageMutateArg` per `mutateArg` invocation that changed at least
     one argument. Before `p.Target.mutateArg` remember `mark := len(r.resourceDonors)`. If `ok1`
     is false, truncate to `mark`. After a successful iteration, call `ctx.addResourceDonors()`.
     Append the step on the first successful iteration. Later iterations can return `false` after
     an earlier one already changed the program (the `len(ma.args) == 0` early return).
6. An operator that is chosen but does not change the program (it returns `false` before
   modifying anything) is not recorded. `LastSteps` keeps order and repetitions, e.g.
   `[mutate-arg insert-call mutate-arg]`.
7. Tests that build a `mutator` literal directly (`TestMutateArgument`, `TestSizeMutateArg`,
   `TestMutateSplice`, `runMutationTests`) skip `DeriveLineage`. The operators then append to the
   program's existing lineage, which is harmless. Their corpus programs are deserialized, so they
   have UUIDs and `addLineageDonor` does not panic.

Done when: the existing mutation tests pass unchanged, and M1–M4 pass.

### Step 3: hints

File: `prog/hints.go` `MutateWithHints` (line 102).

`MutateWithHints` reuses one cloned object for every candidate. It patches an argument, executes,
and restores the argument. Each executed candidate therefore needs a fresh identity with the seed
as its only parent:

```go
func (p *Prog) MutateWithHints(callIndex int, comps CompMap, exec func(p *Prog) bool) {
	parent := p.UUID
	p = p.Clone()
	...
	execValidate := func() bool {
		// ... existing sanitize/checkConditions rejections (not executed, no identity) ...
		p.DeriveLineage(parent, LineageHint)
		p.debugValidate()
		doMore = exec(p)
		return doMore
	}
```

Call `DeriveLineage` after the rejection checks, so candidates that are thrown away get no UUID.
After a rebase onto upstream the function body differs; the call still goes immediately before
`exec(p)`.

`hintsJob.run` (`pkg/fuzzer/job.go` line 539) needs no change. The three comparison-collection
runs execute the unchanged seed under its own UUID.

Done when: the hints tests pass unchanged, and H1 passes.

### Step 4: minimization

File: `prog/minimization.go` `Minimize` (line 55).

All candidates have the triaged program (the input `p0`) as their only parent and `[minimize]` as
their steps. The existing deduplication stays exactly as it is (I9): same map, same key, same
verdicts, same calls to `pred0`. Lineage needs bookkeeping around it for two reasons:

* **In-place revert.** Some minimizers change `ctx.p` in place and revert the change when `pred`
  rejects the candidate. In `BufferType.minimize` an accepted shrink is followed by further shrinks
  of the same object. A rejected one is reverted (`a.data = a.Data()[:len(a.Data())+step]`). The
  object is then committed with `*ctx.p0 = ctx.p`. Without restoring the lineage on rejection, the
  committed program, and the corpus item saved from it, would carry the UUID of the rejected
  candidate. `minimizeInt` and `ResourceType.minimize` also revert in place.
* **Accepted duplicates.** A candidate whose content was already tried is not executed: `pred`
  returns the cached verdict. If that verdict is "accepted", the candidate can be committed, and it
  must carry the UUID of the identical candidate that was executed. This is rare (minimization only
  moves towards smaller or default programs), but if it happens the result must still satisfy I6.

Current code (lines 55–68):

```go
func Minimize(p0 *Prog, callIndex0 int, mode MinimizeMode, pred0 func(*Prog, int) bool) (*Prog, int) {
	// Generally we try to avoid generating duplicates, but in some cases they are hard to avoid.
	// For example, if we have an array with several equal elements, removing them leads to the same program.
	dedup := make(map[string]bool)
	pred := func(p *Prog, callIndex int, what *stat.Val, path string) bool {
		// Note: path is unused, but is useful for manual debugging.
		what.Add(1)
		p.sanitizeFix()
		p.debugValidate()
		id := hash.String(p.Serialize())
		if _, ok := dedup[id]; !ok {
			dedup[id] = pred0(p, callIndex)
		}
		return dedup[id]
	}
```

New code. Only lines are added; every existing line stays as it is:

```go
func Minimize(p0 *Prog, callIndex0 int, mode MinimizeMode, pred0 func(*Prog, int) bool) (*Prog, int) {
	// All minimization candidates descend from the program being minimized.
	parent := p0.UUID
	// UUIDs of the accepted candidates, keyed like dedup.
	accepted := make(map[string]uuid.UUID)
	restoreLineage := func(p *Prog, id uuid.UUID, parents []uuid.UUID, steps []LineageOp) {
		p.UUID, p.Parents, p.LastSteps = id, parents, steps
	}
	// Generally we try to avoid generating duplicates, but in some cases they are hard to avoid.
	// For example, if we have an array with several equal elements, removing them leads to the same program.
	dedup := make(map[string]bool)
	pred := func(p *Prog, callIndex int, what *stat.Val, path string) bool {
		// Note: path is unused, but is useful for manual debugging.
		what.Add(1)
		p.sanitizeFix()
		p.debugValidate()
		id := hash.String(p.Serialize())
		if _, ok := dedup[id]; !ok {
			prevUUID, prevParents, prevSteps := p.UUID, p.Parents, p.LastSteps
			p.DeriveLineage(parent, LineageMinimize)
			dedup[id] = pred0(p, callIndex)
			if dedup[id] {
				accepted[id] = p.UUID
			} else {
				// Rejected candidates are discarded or reverted in place,
				// restore the lineage that matches the reverted content.
				restoreLineage(p, prevUUID, prevParents, prevSteps)
			}
		} else if dedup[id] {
			// The same content was already executed and accepted, reuse its identity.
			restoreLineage(p, accepted[id], []uuid.UUID{parent}, []LineageOp{LineageMinimize})
		}
		return dedup[id]
	}
```

* `prog/minimization.go` gains an import of `github.com/google/uuid`.
* The key is computed before `DeriveLineage` and does not depend on lineage anyway, because
  `Serialize` does not print it.
* Every candidate passed to `pred` is a clone (`p0.Clone()`, `ctx.p`), never `p0`. Keep it that
  way (I5): concurrent `handleCall` goroutines minimize the same `job.p`.
* If nothing is accepted, `Minimize` returns the input object, so the corpus program keeps the
  triaged UUID.
* `triageJob.minimize` (`pkg/fuzzer/job.go` line 351) needs no change. Its up to 3 executions of a
  candidate all use the same UUID.
* `pkg/repro` calls `Minimize` too and will get identities as a side effect. That is harmless and
  out of scope.

Done when: `TestMinimize`, `TestMinimizeRandom` and `TestMinimizeCallIndex` pass unchanged, and
N1–N3 pass.

### Step 5: collide

File: `prog/collide.go`.

Collide transformations extend the current batch: the UUID and parents come through `Clone`
unchanged, and the operation is appended to `LastSteps`.

* `AssignRandomAsync` (line 24): `prog.LastSteps = append(prog.LastSteps, LineageCollideAsync)`
  before returning.
* `AssignRandomRerun` (line 64): append `LineageCollideRerun` (it works in place on the result of
  `AssignRandomAsync`).
* `DoubleExecCollide` (line 83), `DupCallCollide` (line 103): append the step on the success path
  only. On error they return `nil` and `randomCollide` falls through to the next transformation.

A step is recorded whenever the transformation is applied, even if its random choices left every
property unchanged. This mirrors the decisions taken in `randomCollide`.

`lineage_plan` places this under `randomCollide` (`pkg/fuzzer/job.go` line 483). Recording inside the
`prog` functions gives the same result for the only caller and makes the behavior unit-testable in
`prog`. `randomCollide` itself needs no change. The input of a collide transformation is never
modified (I5); this matters when the input is shared.

Done when: the collide tests pass unchanged, and C1 passes.

### Step 6: fault injection

File: `pkg/fuzzer/job.go` `faultInjectionJob.run` (line 511).

```go
newProg := job.p.Clone()
newProg.Calls[job.call].Props.FailNth = nth
newProg.DeriveLineage(job.p.UUID, prog.LineageFaultInjection)
```

Each `nth` is a separately executed program with its own UUID. All of them have the injected
program as their parent.

Done when: `go test ./pkg/fuzzer/` passes, and F1 passes.

### Step 7: corpus documentation

File: `pkg/corpus/corpus.go`.

No behavior change is needed. When `Save` (line 142) finds an existing item (line 154), it already
keeps `old.Prog`. `ChooseProgram` and `Programs` therefore only ever return the first program with
that content, with its UUID. Document it:

* on `Item.Prog`: "The first saved program with this content. Its UUID is the identity the corpus
  exposes for this content."
* in the existing-item branch of `Save`: "The corpus identifies a program by its first appearance:
  keep old.Prog and its lineage. inp.Prog is not modified (it may be shared, see triageJob)."

`lineage_plan` asks `Save` to copy the existing program's UUID onto the saved one. Section 6 explains
why this plan does not do that.

`ChooseProgram` (`pkg/corpus/prio.go`): no change.

Done when: `go test -race ./pkg/corpus/` passes, and K1 passes.

### Step 8: final verification

1. `go build ./...` (tools such as `syz-mutate` and `syz-execprog` keep compiling: no public
   signature changed).
2. `go vet ./prog/ ./pkg/fuzzer/... ./pkg/corpus/`
3. `make format` and `make lint` (or `./tools/syz-env make lint`).
4. The full test plan in section 5, including `-race`.
5. Benchmarks before and after (section 5.4).

---

## 5. Test plan

New tests go into the existing test file of the code they cover (no `lineage_test.go`). Their names
end in `Lineage` so they can be selected with `-run Lineage`. They read and write the lineage fields
directly.

### 5.1 Existing tests: expected impact

One existing test file changes: `prog/expr_test.go`, where the helper `genConditionalFieldProg` builds
a struct literal that `TestMutateConditionalFields` mutates (Step 1, item 6). No other existing test
should need changes. The reasons:

* UUIDs do not come from the test's `rand.Source` (I8), so seeded tests keep their random streams;
* `Serialize`/`SerializeVerbose` output is unchanged;
* the minimization dedup is unchanged (I9);
* no test compares `*prog.Prog` values structurally. Tests compare serialized bytes, `Props` or
  `Comments`. For example, `pkg/db/db_test.go:381` compares serialized programs and
  `prog/encoding_test.go:537` compares `Props`;
* every program that a test mutates, minimizes, uses as a hints seed or as a donor is deserialized
  or generated, so neither `DeriveLineage` nor `addLineageDonor` panics. The only exception,
  `genConditionalFieldProg`, is fixed in Step 1. The other struct-literal programs in tests
  (`any_test.go`, `expr_test.go:268`, `expr_test.go:302`) never reach a lineage operation.

Run them as regression canaries. A failure means the implementation broke one of the reasons above.

| Package | Tests | What a failure would mean |
|---|---|---|
| `prog` | `TestSerialize`, `TestSerializeVerbose`, all `testDeserializeHelper` table tests in `encoding_test.go` | Lineage leaked into serialization |
| `prog` | `TestDeterminism` (`rand_test.go`) | Lineage consumed the caller's random source nondeterministically |
| `prog` | `TestMutateSplice`, `TestResourceCentricRelocate`, `TestMutateArgument`, `TestSizeMutateArg`, `TestMutateTable`, `TestMutateRandom`, `TestMutateCorpus`, `TestMutationFlags`, `TestNegativeMutations` | Mutation behavior or random stream changed, or a nil donor was recorded |
| `prog` | `TestMutateConditionalFields` (`expr_test.go`) | Panics if `genConditionalFieldProg` has no UUID |
| `prog` | `TestMinimize`, `TestMinimizeRandom`, `TestMinimizeCallIndex` | Minimization behavior changed (I9) |
| `prog` | all `hints_test.go` tests | Hint candidates changed |
| `prog` | `TestAssignRandomAsync`, `TestDoubleExecCollide`, `TestDupCallCollide` | Collide output changed |
| `prog` | `TestClone`, `TestGeneration`, `TestSanitizeRandom` | Clone/Generate broken |
| `pkg/corpus` | all, especially `TestCorpusSaveConcurrency` under `-race` | Lineage introduced a data race on shared corpus programs |
| `pkg/fuzzer` | `TestFuzz` (needs a built executor), `TestDeflake` | Fuzzer pipeline broken |
| `pkg/repro` | `TestProgConcatenation` | Panics if the concatenated program has no UUID |
| `pkg/csource` | `TestGenerate` (full mode, needs a C compiler) | Panics if `GenerateAllSyzProg` has no UUID |
| `pkg/db`, `pkg/manager`, `pkg/repro` | all | Deserialize/Minimize side effects |

### 5.2 New tests in package `prog`

Use `require`/`assert` from testify and `initTest(t)` / `testutil.RandSource` as the other `prog`
tests do. Run the random ones for `iters` iterations.

`prog/prog_test.go`:

* **P1 `TestDeserializeLineage`.** Deserializing the same text twice gives two different non-nil
  UUIDs, both with empty `Parents` and `LastSteps`. Cover `Strict`, `NonStrict` and `StrictUnsafe`.
* **P2 `TestGenerateLineage`.** Table-driven over `Generate`, `GenerateAllSyzProg` and
  `GenSampleProg`: each gives a non-nil UUID, empty `Parents` and `LastSteps`, and distinct UUIDs
  across calls.
* **P3 `TestDeriveLineage`.** A fresh UUID on each call, `Parents == [parent]`, and `LastSteps` equal
  to the given steps but not aliased to the argument slice. A nil parent panics (`assert.Panics`).
* **P4 `TestDonorLineage`.** Table-driven: a new donor is appended after `Parents[0]`; a
  donor already present (including `Parents[0]`) is not added again; `uuid.Nil` panics
  (`assert.Panics`).

`prog/mutation_test.go`:

* **M1 `TestCloneLineage`.** A clone has the same `UUID`, `Parents` and `LastSteps`
  (`assert.Equal`). Independence: appending to the clone's `LastSteps`, adding a donor to the clone,
  and calling `DeriveLineage` on the clone leave the original unchanged. Build the original's slices
  with spare capacity (`make([]LineageOp, 1, 8)`) so an aliasing bug would show up.
* **M2 `TestMutateLineage`** (random). Build a corpus of generated programs. For each iteration,
  `p := corpus[i].Clone(); p.Mutate(rs, ncalls, ct, nil, corpus)`. Assert:
  * `p.UUID` is non-nil and differs from `corpus[i].UUID`;
  * `p.Parents[0] == corpus[i].UUID`, no duplicates, and `p.Parents[1:]` are all corpus UUIDs;
  * `p.LastSteps` is non-empty and contains only squash, splice, insert-call, mutate-arg and
    remove-call;
  * if `len(p.Parents) > 1`, then `p.LastSteps` contains splice, insert-call or mutate-arg;
  * `corpus[i]`'s lineage is unchanged (I5).
* **M3 `TestMutateSpliceLineage`.** Use the `TestMutateSplice` setup with `mutator.splice()` called
  directly. Before: `p.DeriveLineage(orig)`. After: `p.LastSteps == [splice]` and
  `p.Parents == [orig, p0.UUID]`. A second case splices a program into itself: `Parents` stays
  `[orig]` (I3).
* **M4 `TestResourceCentricLineage`.** Use the `TestResourceCentricRelocate` setup. After
  `r.resourceCentric(...)` succeeds, `r.resourceDonors == [p0.UUID]`. Then go through
  `mutator.insertCall()` with a corpus that only offers that resource and check that the donor
  ends up in `Parents[1:]` and that `insert-call` is in `LastSteps`.

`prog/hints_test.go`:

* **H1 `TestHintsLineage`.** Based on `TestHintsRandom` (reuse `extractValues`). For a generated
  seed, run `MutateWithHints` with a callback that records the `UUID`, `Parents`, `LastSteps` and
  serialization of every candidate. Assert:
  * all UUIDs are distinct and differ from the seed's;
  * every `Parents` is `[seed.UUID]` and every `LastSteps` is `[hint]`;
  * the seed's lineage is unchanged after the call.

`prog/minimization_test.go`:

* **N1 `TestMinimizeRandomLineage`.** Based on `TestMinimizeRandom`. In `pred`, accept randomly and
  record `UUID -> (serialized content, accepted)` for every call. Assert:
  * every candidate seen by `pred` has `Parents == [p.UUID]` (the input) and
    `LastSteps == [minimize]`;
  * no UUID is seen twice with different content (I6);
  * if no candidate was accepted, the result's UUID is the input's UUID;
  * otherwise the result's UUID was recorded as accepted, and its recorded content equals the
    result's serialization (I7);
  * the input's lineage is unchanged (I5).
* **N2 `TestMinimizeBufferRevertLineage`.** A deterministic regression test for the in-place revert
  (Step 4). Use a program with a `BufferBlobRand` argument (for example from the `test/64` target,
  or an existing buffer case of `TestMinimize`) in `MinimizeCorpus` mode. The `pred` accepts the
  first shrink and rejects every later one. Assert the result's UUID is the UUID of the accepted
  candidate, not of the last rejected one.
* **N3 `TestMinimizeDedupLineage`.** Checks that I9 holds with lineage in place. Use a program with
  an array of several equal elements (the case named in the `dedup` comment) and a `pred` that
  rejects everything, so removing different elements produces identical candidates. Assert:
  * `pred` is called exactly once per distinct serialized candidate;
  * the result's serialization is the same as the input's, and its UUID is the input's UUID.

`prog/collide_test.go`:

* **C1 `TestCollideLineage`.** Table-driven over the four transformations. Start from a program
  with `DeriveLineage(parent, LineageMutateArg)` applied. Assert:
  * the result has the same `UUID` and `Parents`;
  * `LastSteps` is the old steps followed by the expected collide step(s): async, then async
    plus rerun for `AssignRandomRerun`;
  * the input's `LastSteps` length and contents are unchanged (I2 aliasing check);
  * on error (a program too big for `DoubleExecCollide`, too small for `DupCallCollide`) nothing is
    recorded.

### 5.3 New tests in other packages

* **F1 `TestFuzzLineage`** (`pkg/fuzzer/fuzzer_test.go`). This is the end-to-end check of the
  invariants over the real job pipeline, without an executor:
  * Set up the fuzzer like `BenchmarkFuzzer`, but on a test context and with
    `Collide`, `FaultInjection` and `Comparisons` enabled.
  * Add an executor emulation `emulateExecWithComps`: `emulateExec`, plus comparison operands for
    `ExecFlagCollectComps` requests (for every const argument value `v` in the program, report a
    comparison `(v, v^0xff)`), so hints jobs produce candidates. For fault-injection requests, set
    `CallFlagFaultInjected` on the injected call for small `nth`, so the job runs several steps.
  * Seed the run with a few `AddCandidates` built from `Deserialize`.
  * Run a serial loop of N iterations (N ~ 2000; fewer with `testing.Short()`):
    `req := fuzzer.Next()`. Snapshot `UUID`, `Parents`, `LastSteps` (copies) and the
    serialization *before* `req.Done`, because hint and minimization candidates are modified after
    execution. Then `req.Done(res)`. Cancel the context at the end.
  * Assert for every request:
    * the UUID is non-nil;
    * the same UUID never appears with different content (I6);
    * every parent was submitted earlier in the run;
    * parents have no duplicates;
    * steps containing `hint`, `fault-injection` or `minimize` consist of exactly that one step,
      with exactly one parent;
    * collide steps only appear at the end of `LastSteps`;
    * an empty `Parents` only appears with steps that are empty or collide-only.
  * After the loop, assert every corpus program's UUID was submitted, and that its content equals
    the content recorded for that UUID.
  * Also check that every step family occurred at least once (mutation, hint, fault-injection,
    minimize, collide), so the test exercises all paths. Run it with `-race`.
* **K1 `TestCorpusFirstAppearanceLineage`** (`pkg/corpus/corpus_test.go`). Save program `p` with
  signal. Deserialize the same text into `p2` (same content, different UUID) and save it with new
  signal. Assert:
  * the item's `Prog` is `p` and `ChooseProgram` returns `p`;
  * `p2`'s lineage was not modified;
  * the item's signal was merged.

### 5.4 Commands

```sh
go test ./prog/ ./pkg/fuzzer/... ./pkg/corpus/ ./pkg/db/ ./pkg/manager/ ./pkg/repro/ ./pkg/csource/
go test -race -run 'Lineage|Clone|Collide|Hints|Minimize|Corpus|Fuzz' ./prog/ ./pkg/corpus/ ./pkg/fuzzer/
go test -run=NONE -bench 'Mutate|Generate|Hints' -benchmem ./prog/
go test -run=NONE -bench Fuzzer -benchmem ./pkg/fuzzer/
```

Compare the benchmarks with the baseline. Expected overhead: one `uuid.New()` (a `crypto/rand`
read) per `Generate`, `Deserialize`, `Mutate`, hint candidate, minimization candidate and fault
injection step, and up to two extra small allocations per `Clone` of a program with lineage.

---

## 6. Decisions and deviations from `lineage_plan`

* **Exported fields.** `lineage_plan` lists `uuid`, `parents` and `lastSteps`. They are exported as
  `UUID`, `Parents` and `LastSteps` because there are no accessor methods: `pkg/fuzzer` (fault
  injection), the `pkg/fuzzer` and `pkg/corpus` tests, and future logging need to read them.
* **No new source file.** `LineageOp`, `DeriveLineage` and `addLineageDonor` live in `prog/prog.go`;
  `restoreLineage` is a closure inside `Minimize`.
* **`LastSteps` type** is the `LineageOp` enum (section 3), not strings. There is no `String` method;
  names can be added together with the logging work.
* **Nil identities.** A nil parent or donor panics (I10). The three struct literals that reach
  lineage operations get a UUID at construction (Step 1), including the concatenated program in
  `pkg/repro`, which is otherwise out of scope.
* **Collide recording location**: inside the `prog/collide.go` functions instead of `randomCollide`
  (Step 5). The result is identical.
* **What counts as a mutation step**: an operator is recorded when it changes the program. An
  operator that is chosen but does not apply is not recorded.
* **Self-splice** does not duplicate the first parent (I3).
* **`corpus.Save` does not copy the existing program's UUID** (deviation, Step 7):
  * The plan's goal (the first saved program is the identity the corpus exposes) is already met:
    the existing-item branch keeps `old.Prog`, and `ChooseProgram`/`Programs` only return it.
  * The copy would have no reader. In `triageJob.handleCall` the smash, hints and fault-injection
    jobs clone `p` *before* `Save` is called, and nothing uses `inp.Prog` after `Save`.
  * The copy would be a data race. For candidates with `ProgMinimized` (corpus.db candidates),
    every `handleCall` goroutine of a triage job passes the same `job.p` to `Save` concurrently,
    while the other goroutines read it (`Clone`, `Serialize`). If that content is already in the
    corpus, `Save` would write to a shared object.
  * It would also conflict with the rule that an independently produced identical program keeps
    its own UUID.
* **Lineage in `SerializeVerbose`** (`lineage_plan`, "Interact with lineage") is not part of this
  patch. If it is added later, it should not reuse the `Verbose` flag:
  * `TestSerializeVerbose` round-trips verbose output through `Deserialize`, which assigns a new
    UUID, so the output would no longer match;
  * every `testDeserializeHelper` table compares the verbose output with expected text;
  * `syz-expand` prints verbose output for users.

  A dedicated `SerializeFlag` would avoid all three.

---

## 7. Commit series

Commit subjects follow `dir: lowercase description`. Each commit builds and passes tests.

1. `prog: add program lineage` (Step 1 items 1–6 and 8, tests P1–P4, M1)
2. `pkg/repro: assign a UUID to concatenated programs` (Step 1 item 7)
3. `prog: record lineage in mutation` (Step 2, tests M2–M4)
4. `prog: record lineage in hints` (Step 3, test H1)
5. `prog: record lineage in minimization` (Step 4, tests N1–N3)
6. `prog: record lineage in collide transformations` (Step 5, test C1)
7. `pkg/fuzzer: record lineage in fault injection` (Step 6, test F1)
8. `pkg/corpus: document program identity on deduplication` (Step 7, test K1)
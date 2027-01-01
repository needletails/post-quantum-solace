# Benchmarks

Creating an account, and messages between two people from `send` until the other has read and stored them.

A package of its own, so that nothing that depends on this one downloads the benchmark tool
([ordo-one/benchmark](https://github.com/ordo-one/benchmark)). Run it from the repository's folder:

```bash
xcrun swift package --package-path Benchmarks benchmark
```

Add `--filter '<name>.*'` for some of them. To see what a change did, keep the numbers from before it and compare:

```bash
xcrun swift package --package-path Benchmarks --allow-writing-to-package-directory benchmark baseline update before
```

```bash
xcrun swift package --package-path Benchmarks benchmark baseline compare before
```

Close other apps and compare runs of the same machine only. Allocations hardly vary between runs, so trust them
first. The tool reports success even when a benchmark fails: look for "failed with" in what it prints.

The store and the server are in memory (`MemoryStore.swift`, `Network.swift`), so the times leave out the database and the network. The audit log is off.

On Linux the tool also needs `libjemalloc-dev` (`apt-get install libjemalloc-dev`).

## Real results

The benchmark tool builds with optimisation (release) unless told otherwise, so the commands above give real numbers
as they are. Numbers from a debug build, or from the tests in Xcode, say nothing about speed. Run on mains power:
on battery the times swing by up to half.

## Reading the results

Each benchmark prints a table with one row for each thing measured:

```
│ Metric                   │        p0 │       p25 │       p50 │       p75 │       p90 │       p99 │      p100 │   Samples │
│ Malloc (total) *         │        21 │        21 │        21 │        21 │        21 │        21 │        21 │       299 │
│ Time (wall clock) (ns) * │      3234 │      3301 │      3336 │      3385 │      3420 │      3541 │      3635 │       299 │
```

- **Samples** is how many times the benchmark ran. The other columns sort those runs: `p50` is the middle one, the
  number to quote. `p0` is the fastest and `p100` the slowest. `p99` is what the slowest one in a hundred takes.
- **The unit is in the row's name** and changes from row to row: `ns` (billionths of a second), `μs` (millionths),
  `ms` (thousandths). `(K)` and `(M)` mean thousands and millions, also for allocations.
- **Time (wall clock)** is the time that passed, waiting included. **Time (total CPU)** is the work done, over all
  cores, so it can be more than the wall clock. Much wall clock with little CPU means waiting, not slow code.
- **Malloc (total)** counts allocations. It is almost the same on every run, so a change there is real.
- A `*` means the value is for one pass of the measured loop.
- `p50` and `p99` far apart, or few samples, mean a noisy row: run it again before believing it.

A comparison with a baseline prints both runs and the difference in percent. Believe any change in allocations. For
times, a few percent either way is noise; run both again, one after the other, and believe a difference that stays.

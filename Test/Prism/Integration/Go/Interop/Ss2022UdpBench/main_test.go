package main

import "testing"

func TestTicksToNanoseconds(t *testing.T) {
	t.Parallel()
	if got, want := ticksToNanoseconds(1, 10_000_000), int64(100); got != want {
		t.Fatalf("ticksToNanoseconds() = %d, want %d", got, want)
	}
	if got, want := ticksToNanoseconds(10_000_001, 10_000_000), int64(1_000_000_100); got != want {
		t.Fatalf("ticksToNanoseconds() = %d, want %d", got, want)
	}
}

func TestQuantileUsesNearestRank(t *testing.T) {
	t.Parallel()
	values := []int64{40, 10, 30, 20, 50}
	if got, want := quantile(values, 0.50), int64(30); got != want {
		t.Fatalf("quantile(p50) = %d, want %d", got, want)
	}
	if got, want := quantile(values, 0.95), int64(50); got != want {
		t.Fatalf("quantile(p95) = %d, want %d", got, want)
	}
}

func TestSplitCountKeepsTotalAndFrontLoadsRemainder(t *testing.T) {
	t.Parallel()
	var total uint64
	got := make([]uint64, 0, 3)
	for index := uint(0); index < 3; index++ {
		count := splitCount(10, 3, index)
		got = append(got, count)
		total += count
	}
	if total != 10 {
		t.Fatalf("splitCount total = %d, want 10", total)
	}
	want := []uint64{4, 3, 3}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("splitCount()[%d] = %d, want %d", index, got[index], want[index])
		}
	}
}

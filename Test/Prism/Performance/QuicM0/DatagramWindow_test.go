package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestExpiredDatagramKeepsLateReplyAndReleasesWindow(t *testing.T) {
	Association := NewDatagramAssociation(1, nil, nil)
	Sequence, Ok := Association.Reserve(context.Background(), make(chan struct{}))
	if !Ok {
		t.Fatal("reserve failed")
	}
	Association.CompleteWrite(Sequence, true)
	Association.ReclaimExpired(Association.WindowEpoch.Add(2 * time.Second))
	if !Association.Observe(Sequence) || !Association.Observe(Sequence) {
		t.Fatal("late or duplicate reply rejected")
	}
	Expired, Unanswered := Association.ExpiredAccepted()
	if Association.VerifiedAccepted() != 1 || Expired != 1 || Unanswered != 0 || Association.Duplicates != 1 {
		t.Fatalf("incorrect accounting: verified=%d expired=%d unanswered=%d duplicates=%d",
			Association.VerifiedAccepted(), Expired, Unanswered, Association.Duplicates)
	}
	if len(Association.WindowBySequence) != 0 {
		t.Fatal("expired slot remained reserved")
	}
}

func TestReplyConcurrentWithWriteCompletion(t *testing.T) {
	Association := NewDatagramAssociation(1, nil, nil)
	for Index := 0; Index < 1000; Index++ {
		Sequence, Ok := Association.Reserve(context.Background(), make(chan struct{}))
		if !Ok {
			t.Fatal("reserve failed")
		}
		var Wait sync.WaitGroup
		Wait.Add(1)
		go func() {
			defer Wait.Done()
			if !Association.Observe(Sequence) {
				t.Error("reply rejected")
			}
		}()
		Association.CompleteWrite(Sequence, true)
		Wait.Wait()
	}
	if Association.Sent.Load() != 1000 || Association.Verified.Load() != 1000 ||
		Association.VerifiedAccepted() != 1000 || len(Association.WindowBySequence) != 0 {
		t.Fatal("concurrent completion accounting differs")
	}
}

func TestFullDatagramWindowHonorsCancellation(t *testing.T) {
	Association := NewDatagramAssociation(1, nil, nil)
	Stop := make(chan struct{})
	for Index := 0; Index < DatagramWindow; Index++ {
		Sequence, Ok := Association.Reserve(context.Background(), Stop)
		if !Ok {
			t.Fatal("window filled prematurely")
		}
		Association.CompleteWrite(Sequence, true)
	}
	Ctx, Cancel := context.WithCancel(context.Background())
	Cancel()
	if _, Ok := Association.Reserve(Ctx, Stop); Ok {
		t.Fatal("canceled reserve succeeded")
	}
}

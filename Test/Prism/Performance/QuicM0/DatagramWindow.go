package main

import (
	"context"
	"math/bits"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const DatagramWindow = 32768
const DatagramBatch = uint64(64)
const DatagramWindowExpiry = time.Second
const DatagramMonitorInterval = 250 * time.Millisecond

// 单个发送协程按序登记；链表保持登记时间顺序，槽位在应答或过期时移除。
type DatagramPending struct {
	Sequence uint64
	Deadline time.Duration
	SentAt   time.Time
	Previous uint32
	Next     uint32
}

type DatagramAssociation struct {
	Index                int
	Conn                 net.PacketConn
	FinishAck            chan struct{}
	WindowMutex          sync.Mutex
	WindowWake           chan struct{}
	WindowWaiting        bool
	WindowEpoch          time.Time
	WindowEntries        []DatagramPending
	WindowBySequence     map[uint64]uint32
	WindowFree           uint32
	WindowHead           uint32
	WindowTail           uint32
	Latency              *DatagramLatencyObserver
	ObservationClock     func() time.Time
	FirstPayloadSent     time.Time
	FirstPayloadEcho     time.Time
	FirstPayloadStatus   string
	FirstPayloadError    string
	PendingDeadline      time.Duration
	PendingDuplicates    uint64
	UnacceptedSequence   uint64
	HasUnaccepted        bool
	Seen                 []uint64
	Expired              []uint64
	Issued               atomic.Uint64
	Sent                 atomic.Uint64
	Verified             atomic.Uint64
	SenderDone           atomic.Bool
	Attempts             uint64
	AcceptedAfterCutoff  uint64
	PartialBytes         uint64
	SendErrors           uint64
	SendError            string
	ReceiveErrors        uint64
	ReceiveError         string
	ValidationErrors     uint64
	Duplicates           uint64
	ExpiredDuplicates    uint64
	UnacceptedDuplicates uint64
	Unexpected           uint64
	OtherControls        uint64
	DataAfterDrainWait   uint64
	WindowWaits          uint64
	First                time.Time
	Ended                time.Time
}

func NewDatagramAssociation(Index int, Conn net.PacketConn, Latency *DatagramLatencyObserver) *DatagramAssociation {
	Association := &DatagramAssociation{Index: Index, Conn: Conn, FinishAck: make(chan struct{}, 1),
		WindowWake: make(chan struct{}, 1), WindowEpoch: time.Now(),
		WindowEntries:    make([]DatagramPending, DatagramWindow+1),
		WindowBySequence: make(map[uint64]uint32, DatagramWindow), WindowFree: 1,
		Seen: make([]uint64, DatagramMaxRecords/64), Expired: make([]uint64, DatagramMaxRecords/64),
		Latency: Latency}
	for Index := uint32(1); Index < DatagramWindow; Index++ {
		Association.WindowEntries[Index].Next = Index + 1
	}
	return Association
}

func (Association *DatagramAssociation) Reserve(Ctx context.Context, Stop <-chan struct{}) (uint64, bool) {
	Waited := false
	for {
		select {
		case <-Ctx.Done():
			return 0, false
		case <-Stop:
			return 0, false
		default:
		}
		Association.WindowMutex.Lock()
		if Association.WindowFree != 0 {
			Sequence := Association.Sent.Load()
			Association.RegisterLocked(Sequence)
			Association.WindowMutex.Unlock()
			return Sequence, true
		}
		if !Waited {
			Association.WindowWaits++
			Waited = true
		}
		Association.WindowWaiting = true
		Association.WindowMutex.Unlock()
		select {
		case <-Association.WindowWake:
		case <-Ctx.Done():
			Association.CancelWindowWait()
			return 0, false
		case <-Stop:
			Association.CancelWindowWait()
			return 0, false
		}
	}
}

func (Association *DatagramAssociation) CancelWindowWait() {
	Association.WindowMutex.Lock()
	Association.WindowWaiting = false
	Association.WindowMutex.Unlock()
}

func (Association *DatagramAssociation) RegisterLocked(Sequence uint64) {
	Index := Association.WindowFree
	Entry := &Association.WindowEntries[Index]
	Association.WindowFree = Entry.Next
	Association.PendingDeadline = time.Since(Association.WindowEpoch) + DatagramWindowExpiry
	var SentAt time.Time
	if Association.Latency != nil {
		SentAt = time.Now()
	}
	*Entry = DatagramPending{Sequence: Sequence, Deadline: Association.PendingDeadline, SentAt: SentAt,
		Previous: Association.WindowTail}
	if Sequence == 0 && Association.Latency != nil {
		Association.FirstPayloadSent = SentAt
	}
	if Association.WindowTail != 0 {
		Association.WindowEntries[Association.WindowTail].Next = Index
	} else {
		Association.WindowHead = Index
	}
	Association.WindowTail = Index
	Association.WindowBySequence[Sequence] = Index
	Association.Issued.Store(Sequence + 1)
}

// WindowMutex 串行化应答、过期和失败写入；只有链表中仍存在的槽位可释放。
func (Association *DatagramAssociation) ReleaseLocked(Index uint32) {
	Entry := &Association.WindowEntries[Index]
	if Entry.Previous == 0 {
		Association.WindowHead = Entry.Next
	} else {
		Association.WindowEntries[Entry.Previous].Next = Entry.Next
	}
	if Entry.Next == 0 {
		Association.WindowTail = Entry.Previous
	} else {
		Association.WindowEntries[Entry.Next].Previous = Entry.Previous
	}
	delete(Association.WindowBySequence, Entry.Sequence)
	Entry.Previous, Entry.Next = 0, Association.WindowFree
	Association.WindowFree = Index
	if Association.WindowWaiting {
		Association.WindowWaiting = false
		select {
		case Association.WindowWake <- struct{}{}:
		default:
		}
	}
}

// 允许 WriteTo 返回前收到应答，但只有完整写入成功后才计入已发送和已验证。
func (Association *DatagramAssociation) CompleteWrite(Sequence uint64, Accepted bool) {
	Association.WindowMutex.Lock()
	defer Association.WindowMutex.Unlock()
	if Accepted {
		Association.Sent.Add(1)
		if Association.Seen[Sequence/64]&(uint64(1)<<(Sequence%64)) != 0 {
			Association.Verified.Add(1)
		}
	} else {
		Association.HasUnaccepted = true
		Association.UnacceptedSequence = Sequence
		Association.UnacceptedDuplicates += Association.PendingDuplicates
		if Index, Ok := Association.WindowBySequence[Sequence]; Ok {
			Association.ReleaseLocked(Index)
		}
	}
	Association.PendingDuplicates = 0
}

// 定期扫描最旧登记，时间以登记时的单调时钟为准，不为包分配 timer。
func (Association *DatagramAssociation) ReclaimExpired(Now time.Time) {
	Association.WindowMutex.Lock()
	defer Association.WindowMutex.Unlock()
	Elapsed := Now.Sub(Association.WindowEpoch)
	for Association.WindowHead != 0 {
		Index := Association.WindowHead
		Entry := &Association.WindowEntries[Index]
		if Entry.Deadline > Elapsed {
			break
		}
		Sequence := Entry.Sequence
		Association.Expired[Sequence/64] |= uint64(1) << (Sequence % 64)
		Association.ReleaseLocked(Index)
	}
}

// Observe 只在 observer 开启时为逐包测量读取一次单调时钟。
func (Association *DatagramAssociation) Observe(Sequence uint64) bool {
	var ReceivedAt time.Time
	if Association.Latency != nil {
		if Association.ObservationClock != nil {
			ReceivedAt = Association.ObservationClock()
		} else {
			ReceivedAt = time.Now()
		}
	}
	return Association.ObserveAt(Sequence, ReceivedAt)
}

// 完整验证后的首次应答只释放仍在链表中的槽；过期应答和重复应答仍保留。
func (Association *DatagramAssociation) ObserveAt(Sequence uint64, ReceivedAt time.Time) bool {
	Association.WindowMutex.Lock()
	defer Association.WindowMutex.Unlock()
	if Sequence >= DatagramMaxRecords || Sequence >= Association.Issued.Load() {
		Association.Unexpected++
		return false
	}
	Word, Mask := Sequence/64, uint64(1)<<(Sequence%64)
	if Association.Seen[Word]&Mask != 0 {
		Association.Duplicates++
		if Association.Expired[Word]&Mask != 0 {
			Association.ExpiredDuplicates++
		}
		if Sequence >= Association.Sent.Load() {
			if Association.HasUnaccepted && Sequence == Association.UnacceptedSequence {
				Association.UnacceptedDuplicates++
			} else {
				Association.PendingDuplicates++
			}
		}
		return true
	}
	Late := Association.Expired[Word]&Mask != 0
	var SentAt time.Time
	if Index, Ok := Association.WindowBySequence[Sequence]; Ok {
		Elapsed := Association.observationElapsed(ReceivedAt)
		Late = Elapsed >= Association.WindowEntries[Index].Deadline
		SentAt = Association.WindowEntries[Index].SentAt
		if Late {
			Association.Expired[Word] |= Mask
		}
		Association.ReleaseLocked(Index)
	} else if Association.Expired[Word]&Mask == 0 {
		if !Association.HasUnaccepted || Sequence != Association.UnacceptedSequence {
			Association.Unexpected++
			return false
		}
		Late = Association.observationElapsed(ReceivedAt) >= Association.PendingDeadline
		if Late {
			Association.Expired[Word] |= Mask
		}
	}
	if SentAt.IsZero() && Sequence == 0 {
		SentAt = Association.FirstPayloadSent
	}
	Association.Seen[Word] |= Mask
	if Sequence < Association.Sent.Load() {
		Association.Verified.Add(1)
	}
	Association.observeLatency(Sequence, SentAt, ReceivedAt, Late)
	return true
}

func (Association *DatagramAssociation) observationElapsed(ReceivedAt time.Time) time.Duration {
	if ReceivedAt.IsZero() {
		return time.Since(Association.WindowEpoch)
	}
	return ReceivedAt.Sub(Association.WindowEpoch)
}

func (Association *DatagramAssociation) observeLatency(Sequence uint64, SentAt, ReceivedAt time.Time, Late bool) {
	if Association.Latency == nil {
		return
	}
	if Late {
		Association.Latency.LateSamples++
		if Sequence == 0 && Association.FirstPayloadStatus == "" {
			Association.FirstPayloadEcho = ReceivedAt
			Association.FirstPayloadStatus = "late_rejected"
			Association.FirstPayloadError = "expired_before_verified_echo"
		}
		return
	}
	if SentAt.IsZero() || ReceivedAt.IsZero() {
		Association.Latency.InvalidSamples++
		return
	}
	Association.Latency.Observe(Sequence, SentAt, ReceivedAt)
	if Sequence == 0 && Association.FirstPayloadStatus == "" {
		Association.FirstPayloadEcho = ReceivedAt
		Association.FirstPayloadStatus = "completed"
	}
}

func (Association *DatagramAssociation) SnapshotLatency() *DatagramLatencyObserver {
	Association.WindowMutex.Lock()
	defer Association.WindowMutex.Unlock()
	return Association.Latency.Clone()
}

// 写入失败的最后一包可能已被对端收到，只统计最终成功接受的序号前缀。
func (Association *DatagramAssociation) VerifiedAccepted() uint64 {
	Sent := Association.Sent.Load()
	var Count uint64
	for Index := uint64(0); Index < Sent/64; Index++ {
		Count += uint64(bits.OnesCount64(Association.Seen[Index]))
	}
	if Rest := Sent % 64; Rest != 0 {
		Count += uint64(bits.OnesCount64(Association.Seen[Sent/64] & ((uint64(1) << Rest) - 1)))
	}
	return Count
}

// 返回已接受发送中曾过期的包，以及其中接收结束时仍未应答的包。
func (Association *DatagramAssociation) ExpiredAccepted() (uint64, uint64) {
	Sent := Association.Sent.Load()
	var Expired, Unanswered uint64
	for Index := uint64(0); Index < (Sent+63)/64; Index++ {
		Mask := ^uint64(0)
		if Index == Sent/64 && Sent%64 != 0 {
			Mask = (uint64(1) << (Sent % 64)) - 1
		}
		Word := Association.Expired[Index] & Mask
		Expired += uint64(bits.OnesCount64(Word))
		Unanswered += uint64(bits.OnesCount64(Word &^ Association.Seen[Index]))
	}
	return Expired, Unanswered
}

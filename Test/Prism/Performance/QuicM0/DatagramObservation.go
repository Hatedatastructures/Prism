package main

import (
	"math/bits"
	"sort"
	"time"
)

const DatagramLatencyRawLimit = 8192
const durationHistogramSubBuckets = 64
const durationHistogramBucketCount = 4096

// DatagramPercentileMilliseconds 是持续时间分布的三分位点，单位均为毫秒。
type DatagramPercentileMilliseconds struct {
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
}

// DatagramDistributionStats 汇总单个持续时间或延迟维度。
type DatagramDistributionStats struct {
	SampleCount    uint64                         `json:"samples"`
	MinMS          float64                        `json:"min_ms"`
	MeanMS         float64                        `json:"mean_ms"`
	MaxMS          float64                        `json:"max_ms"`
	PercentilesMS  DatagramPercentileMilliseconds `json:"percentiles_ms"`
	QuantileSource string                         `json:"quantile_source"`
}

// DatagramSetupResult 是一条 association 从 Listen 开始到 probe 完成的时间样本。
type DatagramSetupResult struct {
	StartedUTC *string  `json:"started_utc"`
	ReadyUTC   *string  `json:"ready_utc"`
	DurationMS *float64 `json:"duration_ms"`
	Status     string   `json:"status"`
	Error      *string  `json:"error"`
}

// DatagramFirstPayloadResult 只在首个 verified echo 到达时记录成功 RTT。
type DatagramFirstPayloadResult struct {
	Sequence        uint64   `json:"sequence"`
	SentUTC         *string  `json:"sent_utc"`
	VerifiedEchoUTC *string  `json:"verified_echo_utc"`
	RTTMS           *float64 `json:"rtt_ms"`
	Status          string   `json:"status"`
	Error           *string  `json:"error"`
}

// DatagramLatencyRawSample 是有界原始逐包样本；第一包 jitter 明确输出 null。
type DatagramLatencyRawSample struct {
	Sequence    uint64   `json:"sequence"`
	SentUTC     *string  `json:"sent_utc"`
	ReceivedUTC *string  `json:"received_utc"`
	RTTMS       float64  `json:"rtt_ms"`
	JitterMS    *float64 `json:"jitter_ms"`
}

// DatagramLatencyReport 同时保存有界原始样本和全量固定桶分位数。
type DatagramLatencyReport struct {
	SampleCount    uint64                     `json:"sample_count"`
	RawSampleLimit int                        `json:"raw_sample_limit"`
	RawSampleCount int                        `json:"raw_sample_count"`
	RawOmitted     uint64                     `json:"raw_omitted"`
	LateSamples    uint64                     `json:"late_invalid_samples"`
	InvalidSamples uint64                     `json:"other_invalid_samples"`
	RTT            *DatagramDistributionStats `json:"rtt_ms"`
	Jitter         *DatagramDistributionStats `json:"jitter_ms"`
	RawSamples     []DatagramLatencyRawSample `json:"raw_samples"`
}

// DatagramMeasurementResult 是跨四个 association 的 run-level 聚合。
type DatagramMeasurementResult struct {
	SetupSamples        []DatagramSetupResult        `json:"setup_samples"`
	Setup               *DatagramDistributionStats   `json:"setup_ms"`
	FirstPayloadSamples []DatagramFirstPayloadResult `json:"first_payload_samples"`
	FirstPayload        *DatagramDistributionStats   `json:"first_payload_ms"`
	Latency             *DatagramLatencyReport       `json:"latency"`
}

// DatagramMinuteSample 是相对 common interval 起点的一分钟 verified 快照。
type DatagramMinuteSample struct {
	Minute      int                        `json:"minute"`
	StartedUTC  string                     `json:"started_utc"`
	EndedUTC    string                     `json:"ended_utc"`
	Seconds     float64                    `json:"seconds"`
	Verified    uint64                     `json:"verified_echo_datagrams"`
	VerifiedPPS float64                    `json:"verified_echo_pps"`
	RTT         *DatagramDistributionStats `json:"rtt_ms"`
	Jitter      *DatagramDistributionStats `json:"jitter_ms"`
}

// DatagramLatencyObserver 只由单个 association 的接收协程访问。
type DatagramLatencyObserver struct {
	RTT            durationHistogram
	Jitter         durationHistogram
	Raw            []DatagramLatencyRawSample
	RawLimit       int
	PreviousRTT    time.Duration
	CurrentJitter  time.Duration
	HasPreviousRTT bool
	LateSamples    uint64
	InvalidSamples uint64
}

type durationHistogram struct {
	Counts []uint64
	Count  uint64
	Total  time.Duration
}

func NewDatagramMeasurementResult() DatagramMeasurementResult {
	return DatagramMeasurementResult{
		SetupSamples:        make([]DatagramSetupResult, 0, StreamCount),
		FirstPayloadSamples: make([]DatagramFirstPayloadResult, 0, StreamCount),
	}
}

func NewDatagramSetupResult(Started, Ready time.Time, Status, Failure string) DatagramSetupResult {
	return DatagramSetupResult{
		StartedUTC: UTCTimestampPointer(Started),
		ReadyUTC:   UTCTimestampPointer(Ready),
		DurationMS: DurationBetweenMillisecondsPointer(Started, Ready),
		Status:     Status,
		Error:      StringPointer(Failure),
	}
}

func NewDatagramFirstPayloadResult(Sequence uint64, Sent, Echo time.Time, Status, Failure string) DatagramFirstPayloadResult {
	return DatagramFirstPayloadResult{
		Sequence:        Sequence,
		SentUTC:         UTCTimestampPointer(Sent),
		VerifiedEchoUTC: UTCTimestampPointer(Echo),
		RTTMS:           DurationBetweenMillisecondsPointer(Sent, Echo),
		Status:          Status,
		Error:           StringPointer(Failure),
	}
}

func NewDatagramLatencyObserver() *DatagramLatencyObserver {
	return &DatagramLatencyObserver{RawLimit: DatagramLatencyRawLimit,
		Raw: make([]DatagramLatencyRawSample, 0, min(DatagramLatencyRawLimit, 1024))}
}

func (Observer *DatagramLatencyObserver) Observe(Sequence uint64, Sent, Received time.Time) {
	RTT := Received.Sub(Sent)
	if RTT < 0 {
		Observer.InvalidSamples++
		return
	}
	Observer.RTT.Add(RTT)
	var Jitter *float64
	if Observer.HasPreviousRTT {
		Delta := RTT - Observer.PreviousRTT
		if Delta < 0 {
			Delta = -Delta
		}
		Observer.CurrentJitter += (Delta - Observer.CurrentJitter) / 16
		Observer.Jitter.Add(Observer.CurrentJitter)
		Jitter = FloatMillisecondsPointer(Observer.CurrentJitter)
	}
	Observer.PreviousRTT = RTT
	Observer.HasPreviousRTT = true
	if len(Observer.Raw) < Observer.RawLimit {
		Observer.Raw = append(Observer.Raw, DatagramLatencyRawSample{
			Sequence:    Sequence,
			SentUTC:     UTCTimestampPointer(Sent),
			ReceivedUTC: UTCTimestampPointer(Received),
			RTTMS:       Milliseconds(RTT),
			JitterMS:    Jitter,
		})
	}
}

func (Observer *DatagramLatencyObserver) Report() *DatagramLatencyReport {
	if Observer == nil {
		return nil
	}
	RTTValues := make([]time.Duration, 0, min(len(Observer.Raw), int(Observer.RTT.Count)))
	JitterValues := make([]time.Duration, 0, min(len(Observer.Raw), int(Observer.Jitter.Count)))
	for _, Sample := range Observer.Raw {
		RTTValues = append(RTTValues, MillisecondsToDuration(Sample.RTTMS))
		if Sample.JitterMS != nil {
			JitterValues = append(JitterValues, MillisecondsToDuration(*Sample.JitterMS))
		}
	}
	Raw := Observer.Raw
	if Raw == nil {
		Raw = make([]DatagramLatencyRawSample, 0)
	}
	SampleCount := Observer.RTT.Count
	RawOmitted := uint64(0)
	if SampleCount > uint64(len(Raw)) {
		RawOmitted = SampleCount - uint64(len(Raw))
	}
	return &DatagramLatencyReport{
		SampleCount:    SampleCount,
		RawSampleLimit: Observer.RawLimit,
		RawSampleCount: len(Raw),
		RawOmitted:     RawOmitted,
		LateSamples:    Observer.LateSamples,
		InvalidSamples: Observer.InvalidSamples,
		RTT:            Observer.RTT.Stats(RTTValues),
		Jitter:         Observer.Jitter.Stats(JitterValues),
		RawSamples:     Raw,
	}
}

func MergeDatagramLatencyObservers(Observers []*DatagramLatencyObserver) *DatagramLatencyReport {
	if len(Observers) == 0 {
		return nil
	}
	Merged := NewDatagramLatencyObserver()
	HasObserver := false
	for _, Observer := range Observers {
		if Observer == nil {
			continue
		}
		HasObserver = true
		Merged.RTT.Merge(Observer.RTT)
		Merged.Jitter.Merge(Observer.Jitter)
		Merged.LateSamples += Observer.LateSamples
		Merged.InvalidSamples += Observer.InvalidSamples
		for _, Sample := range Observer.Raw {
			if len(Merged.Raw) >= Merged.RawLimit {
				break
			}
			Merged.Raw = append(Merged.Raw, Sample)
		}
	}
	if !HasObserver {
		return nil
	}
	return Merged.Report()
}

func (Observer *DatagramLatencyObserver) Clone() *DatagramLatencyObserver {
	if Observer == nil {
		return nil
	}
	Clone := &DatagramLatencyObserver{
		RTT:            Observer.RTT.Clone(),
		Jitter:         Observer.Jitter.Clone(),
		RawLimit:       0,
		Raw:            make([]DatagramLatencyRawSample, 0),
		PreviousRTT:    Observer.PreviousRTT,
		CurrentJitter:  Observer.CurrentJitter,
		HasPreviousRTT: Observer.HasPreviousRTT,
		LateSamples:    Observer.LateSamples,
		InvalidSamples: Observer.InvalidSamples,
	}
	return Clone
}

func DeltaDatagramLatencyObservers(Current, Previous []*DatagramLatencyObserver) (*DatagramLatencyReport, bool) {
	if len(Current) != len(Previous) {
		return nil, false
	}
	Delta := make([]*DatagramLatencyObserver, 0, len(Current))
	for Index := range Current {
		if Current[Index] == nil || Previous[Index] == nil {
			if Current[Index] != nil || Previous[Index] != nil {
				return nil, false
			}
			continue
		}
		RTTHistogram, Ok := Current[Index].RTT.Subtract(Previous[Index].RTT)
		if !Ok {
			return nil, false
		}
		JitterHistogram, Ok := Current[Index].Jitter.Subtract(Previous[Index].Jitter)
		if !Ok || Current[Index].LateSamples < Previous[Index].LateSamples ||
			Current[Index].InvalidSamples < Previous[Index].InvalidSamples {
			return nil, false
		}
		Delta = append(Delta, &DatagramLatencyObserver{
			RTT:            RTTHistogram,
			Jitter:         JitterHistogram,
			RawLimit:       0,
			Raw:            make([]DatagramLatencyRawSample, 0),
			LateSamples:    Current[Index].LateSamples - Previous[Index].LateSamples,
			InvalidSamples: Current[Index].InvalidSamples - Previous[Index].InvalidSamples,
		})
	}
	return MergeDatagramLatencyObservers(Delta), true
}

func SummarizeDatagramDurations(Values []time.Duration) *DatagramDistributionStats {
	if len(Values) == 0 {
		return nil
	}
	return StatsFromRawDurations(Values)
}

func (Histogram *durationHistogram) Add(Value time.Duration) {
	if Value < 0 {
		return
	}
	if Histogram.Counts == nil {
		Histogram.Counts = make([]uint64, durationHistogramBucketCount)
	}
	Histogram.Counts[durationHistogramIndex(Value)]++
	Histogram.Count++
	Histogram.Total += Value
}

func (Histogram *durationHistogram) Merge(Other durationHistogram) {
	if Other.Count == 0 {
		return
	}
	if Histogram.Counts == nil {
		Histogram.Counts = make([]uint64, durationHistogramBucketCount)
	}
	for Index, Count := range Other.Counts {
		Histogram.Counts[Index] += Count
	}
	Histogram.Count += Other.Count
	Histogram.Total += Other.Total
}

func (Histogram durationHistogram) Clone() durationHistogram {
	var Counts []uint64
	if Histogram.Counts != nil {
		Counts = append([]uint64(nil), Histogram.Counts...)
	}
	return durationHistogram{Counts: Counts, Count: Histogram.Count, Total: Histogram.Total}
}

func (Histogram durationHistogram) Subtract(Previous durationHistogram) (durationHistogram, bool) {
	if Histogram.Count < Previous.Count || Histogram.Total < Previous.Total {
		return durationHistogram{}, false
	}
	Length := max(len(Histogram.Counts), len(Previous.Counts))
	var Counts []uint64
	if Length > 0 {
		Counts = make([]uint64, Length)
	}
	for Index := range Length {
		var CurrentCount, PreviousCount uint64
		if Index < len(Histogram.Counts) {
			CurrentCount = Histogram.Counts[Index]
		}
		if Index < len(Previous.Counts) {
			PreviousCount = Previous.Counts[Index]
		}
		if CurrentCount < PreviousCount {
			return durationHistogram{}, false
		}
		Counts[Index] = CurrentCount - PreviousCount
	}
	return durationHistogram{Counts: Counts, Count: Histogram.Count - Previous.Count,
		Total: Histogram.Total - Previous.Total}, true
}

func (Histogram durationHistogram) Stats(Raw []time.Duration) *DatagramDistributionStats {
	if Histogram.Count == 0 {
		return nil
	}
	if uint64(len(Raw)) == Histogram.Count {
		return StatsFromRawDurations(Raw)
	}
	return Histogram.statsFromBuckets()
}

func StatsFromRawDurations(Values []time.Duration) *DatagramDistributionStats {
	if len(Values) == 0 {
		return nil
	}
	Sorted := append([]time.Duration(nil), Values...)
	sort.Slice(Sorted, func(Left, Right int) bool { return Sorted[Left] < Sorted[Right] })
	var Total time.Duration
	for _, Value := range Sorted {
		Total += Value
	}
	return &DatagramDistributionStats{
		SampleCount: uint64(len(Sorted)),
		MinMS:       Milliseconds(Sorted[0]),
		MeanMS:      Milliseconds(Total / time.Duration(len(Sorted))),
		MaxMS:       Milliseconds(Sorted[len(Sorted)-1]),
		PercentilesMS: DatagramPercentileMilliseconds{
			P50: Milliseconds(NearestRankDuration(Sorted, 50)),
			P95: Milliseconds(NearestRankDuration(Sorted, 95)),
			P99: Milliseconds(NearestRankDuration(Sorted, 99)),
		},
		QuantileSource: "raw_exact",
	}
}

func (Histogram durationHistogram) statsFromBuckets() *DatagramDistributionStats {
	var Minimum, Maximum time.Duration
	for Index, Count := range Histogram.Counts {
		if Count == 0 {
			continue
		}
		Value := durationHistogramValue(Index)
		if Minimum == 0 || Value < Minimum {
			Minimum = Value
		}
		if Value > Maximum {
			Maximum = Value
		}
	}
	return &DatagramDistributionStats{
		SampleCount: Histogram.Count,
		MinMS:       Milliseconds(Minimum),
		MeanMS:      Milliseconds(Histogram.Total / time.Duration(Histogram.Count)),
		MaxMS:       Milliseconds(Maximum),
		PercentilesMS: DatagramPercentileMilliseconds{
			P50: Milliseconds(Histogram.Quantile(50)),
			P95: Milliseconds(Histogram.Quantile(95)),
			P99: Milliseconds(Histogram.Quantile(99)),
		},
		QuantileSource: "histogram_approx",
	}
}

func (Histogram durationHistogram) Quantile(Percentile int) time.Duration {
	if Histogram.Count == 0 {
		return 0
	}
	Rank := (uint64(Percentile)*Histogram.Count + 99) / 100
	if Rank == 0 {
		Rank = 1
	}
	var Seen uint64
	for Index, Count := range Histogram.Counts {
		Seen += Count
		if Seen >= Rank {
			return durationHistogramValue(Index)
		}
	}
	return 0
}

func NearestRankDuration(Sorted []time.Duration, Percentile int) time.Duration {
	if len(Sorted) == 0 {
		return 0
	}
	Rank := (Percentile*len(Sorted) + 99) / 100
	return Sorted[max(0, min(len(Sorted)-1, Rank-1))]
}

func durationHistogramIndex(Value time.Duration) int {
	Nanoseconds := uint64(Value)
	if Nanoseconds < durationHistogramSubBuckets {
		return int(Nanoseconds)
	}
	Exponent := bits.Len64(Nanoseconds) - 1
	Shift := max(0, Exponent-6)
	SubBucket := int((Nanoseconds >> Shift) - durationHistogramSubBuckets)
	return Exponent*durationHistogramSubBuckets + SubBucket
}

func durationHistogramValue(Index int) time.Duration {
	if Index < durationHistogramSubBuckets {
		return time.Duration(Index)
	}
	Exponent := Index / durationHistogramSubBuckets
	SubBucket := Index % durationHistogramSubBuckets
	Shift := max(0, Exponent-6)
	Width := uint64(1) << Shift
	Nanoseconds := (uint64(1) << Exponent) + uint64(SubBucket)*Width + Width/2
	return time.Duration(Nanoseconds)
}

func UTCTimestampPointer(Value time.Time) *string {
	if Value.IsZero() {
		return nil
	}
	Result := Value.UTC().Format(time.RFC3339Nano)
	return &Result
}

func DurationBetweenMillisecondsPointer(Start, End time.Time) *float64 {
	if Start.IsZero() || End.IsZero() || End.Before(Start) {
		return nil
	}
	return FloatMillisecondsPointer(End.Sub(Start))
}

func FloatMillisecondsPointer(Value time.Duration) *float64 {
	Result := Milliseconds(Value)
	return &Result
}

func StringPointer(Value string) *string {
	if Value == "" {
		return nil
	}
	return &Value
}

func Milliseconds(Value time.Duration) float64 {
	return float64(Value) / float64(time.Millisecond)
}

func MillisecondsToDuration(Value float64) time.Duration {
	return time.Duration(Value*float64(time.Millisecond) + 0.5)
}

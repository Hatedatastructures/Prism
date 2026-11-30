package main

func ticksToNanoseconds(delta, frequency int64) int64 {
	if delta <= 0 || frequency <= 0 {
		return 0
	}
	return delta/frequency*1_000_000_000 + (delta%frequency)*1_000_000_000/frequency
}

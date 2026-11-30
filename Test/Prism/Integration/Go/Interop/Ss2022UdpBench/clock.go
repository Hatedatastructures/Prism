package main

// ticksToNanoseconds converts a non-negative tick delta without overflowing
// for the multi-second benchmark windows used by this client.
func ticksToNanoseconds(delta, frequency int64) int64 {
	if delta <= 0 || frequency <= 0 {
		return 0
	}
	return delta/frequency*1_000_000_000 +
		(delta%frequency)*1_000_000_000/frequency
}

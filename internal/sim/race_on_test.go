//go:build race

package sim

// The race detector makes everything many times slower. What it looks for shows
// up in short runs too, so the runs over weeks are left to normal tests.
const racing = true

//go:build !windows

package main

import (
	"os"
	"time"
)

func clockNow() int64                    { return time.Now().UnixNano() }
func clockFrequency() int64              { return 1000000000 }
func windowFileTransient(err error) bool { return os.IsNotExist(err) }

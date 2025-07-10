package watcher

import (
	"context"
	"time"
)

type NetEvent struct {
	SrcIP     string
	DstIP     string
	DstPort   int
	Proto     uint8
	Datas     uint32
	Timestamp time.Time
}

type Watcher interface {
	Start(ctx context.Context) <-chan error
	Stop()
	Receive() <-chan NetEvent
}

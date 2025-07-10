package watcher

import (
	"context"
	"errors"
	"net"
	"time"

	"k8s.io/klog/v2"
)

var BUFFERLEN = 100

type tcpConn struct {
	events  chan NetEvent
	watcher net.Listener
	stop    chan struct{}
}

func NewTcpConn() *tcpConn {
	return &tcpConn{
		events: make(chan NetEvent, BUFFERLEN),
		stop:   make(chan struct{}),
	}
}

func (w *tcpConn) Start(ctx context.Context) <-chan error {
	errChan := make(chan error)
	var err error
	w.watcher, err = net.Listen("tcp", ":80")
	if err != nil {
		errChan <- err
		return errChan
	}

	go func() {
		defer close(errChan)
		defer w.watcher.Close()
		for {
			select {
			case <-w.stop:
				return
			case <-ctx.Done():
				return
			default:
				conn, err := w.watcher.Accept()
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						errChan <- err
					}
					continue
				}
				klog.Info("receive event from tcp")
				w.events <- NetEvent{
					Datas:     0,
					DstIP:     conn.LocalAddr().(*net.TCPAddr).IP.String(),
					DstPort:   conn.LocalAddr().(*net.TCPAddr).Port,
					Proto:     6,
					SrcIP:     conn.RemoteAddr().(*net.TCPAddr).IP.String(),
					Timestamp: time.Now(),
				}
				conn.Close()
			}
		}
	}()

	return errChan
}

func (w *tcpConn) Stop() {
	close(w.stop)
	w.watcher.Close()
	close(w.events)
}

func (w *tcpConn) Receive() <-chan NetEvent {
	return w.events
}

package watcher

import (
	"context"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"k8s.io/klog/v2"
)

type WatchManager struct {
	watchers   []Watcher
	done       chan struct{}
	stopOnce   sync.Once
	errChan    chan error
	closeOnce  sync.Once
	eventsChan <-chan NetEvent
}

func NewWatchManager() *WatchManager {
	return &WatchManager{
		done:     make(chan struct{}, 0),
		errChan:  make(chan error),
		watchers: make([]Watcher, 0),
	}
}

func (w *WatchManager) AddWatcher(watcher Watcher) {
	w.watchers = append(w.watchers, watcher)
}

func (w *WatchManager) Start() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-w.done
		cancel()
		w.closeOnce.Do(
			func() {
				close(w.errChan)
			})
	}()
	for _, watcher := range w.watchers {
		go func(watcher Watcher) {
			errChan := watcher.Start(ctx)
			for err := range errChan {
				w.errChan <- err
			}
		}(watcher)
	}
	chans := make([]<-chan NetEvent, len(w.watchers))
	for i, w := range w.watchers {
		chans[i] = w.Receive()
	}
	w.eventsChan = mergeChans(chans...)
	return ctx
}

func (w *WatchManager) Stop() {
	w.stopOnce.Do(
		func() {
			for _, w := range w.watchers {
				w.Stop()
			}
			close(w.done)
		})
}

func mergeChans(chans ...<-chan NetEvent) <-chan NetEvent {
	var wg sync.WaitGroup
	out := make(chan NetEvent)

	output := func(c <-chan NetEvent) {
		for n := range c {
			out <- n
		}
		defer func() {
			if r := recover(); r != nil {
				log.Println("channel receice panic:", r)
			}
		}()
		defer wg.Done()
	}

	wg.Add(len(chans))
	for _, c := range chans {
		go output(c)
	}

	go func() {
		wg.Wait()
		close(out)
	}()

	return out
}

func Start() {
	wManager := NewWatchManager()
	wManager.AddWatcher(NewTcpConn())
	wManager.Start()

	defer wManager.Stop()
	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan
		wManager.Stop()
	}()

dataloop:
	for {
		select {
		case data, ok := <-wManager.eventsChan:
			if !ok {
				break dataloop
			}
			klog.Info("received data", "data", data)
		case err, ok := <-wManager.errChan:
			if !ok {
				log.Println("Error channel closed")
				break dataloop
			}
			klog.Error(err, "error while receiving data, ", err)
		}
	}

	klog.Info("exiting")
}

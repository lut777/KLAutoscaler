package ebpf

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	"github.com/lut777/KLAutoscaler/pkg/k8s/data"
)

type EbpfManager struct {
	InfoChannel chan data.ServiceElement
	ctx         context.Context
	log         logr.Logger
	Listens     *data.ListenElement
}

func NewEbpfManager(InfoListen chan data.ServiceElement, log logr.Logger, le *data.ListenElement, ctx context.Context) *EbpfManager {
	return &EbpfManager{
		InfoChannel: InfoListen,
		ctx:         ctx,
		log:         log,
		Listens:     le,
	}
}

func (e *EbpfManager) Start() {
	e.log.Info("EbpfManager started")

	go e.monitor()
	for {
		select {
		case <-e.ctx.Done():
			return
		case info := <-e.InfoChannel:
			e.log.Info("eBPF Info received", "Service Name", info.Name, "Namespace", info.Namespace)
			e.Listens.AddService(info)
		}
	}
}

func (e *EbpfManager) monitor() {
	e.log.Info("EbpfManager monitor started")
	for {
		// 每隔5秒输出一次结果
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(5 * time.Second):
			svcs := e.Listens.GetServices()
			for _, svc := range svcs {
				e.log.Info("Service", "Name", svc.Name, "Namespace", svc.Namespace, "Ports", svc.Ports, "NodePorts", svc.NodePorts, "DeployLister", svc.DeployLister)
			}
		}
	}
}

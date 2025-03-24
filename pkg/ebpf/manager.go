package ebpfManager

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/go-logr/logr"
	"github.com/lut777/KLAutoscaler/pkg/ebpf/scaffold"
	"github.com/lut777/KLAutoscaler/pkg/k8s/data"
)

type EbpfManager struct {
	InfoChannel     chan data.ServiceElement
	ctx             context.Context
	log             logr.Logger
	Listens         *data.ListenElement
	klaTargetMapAct chan scaffold.KlaTargetMapAction
	klaResultMap    chan scaffold.XdpResultT
	klaNodeportsAct chan scaffold.KlaNodePortsAction
}

func init() {
	// NodePorts := data.NewNodePort()
}
func NewEbpfManager(InfoListen chan data.ServiceElement, log logr.Logger, le *data.ListenElement, ctx context.Context) *EbpfManager {
	return &EbpfManager{
		InfoChannel:     InfoListen,
		ctx:             ctx,
		log:             log,
		Listens:         le,
		klaTargetMapAct: make(chan scaffold.KlaTargetMapAction),
		klaResultMap:    make(chan scaffold.XdpResultT),
		klaNodeportsAct: make(chan scaffold.KlaNodePortsAction),
	}
}

func (e *EbpfManager) Start() {
	e.log.Info("EbpfManager started")

	scaObj := scaffold.NewLoader(e.klaTargetMapAct, e.klaResultMap, e.klaNodeportsAct, "ens", e.log, e.ctx)
	go scaObj.LoadEbpf()

	ip := "192.168.115.151"
	examIP := net.ParseIP(ip).To4()
	examIPNum := binary.LittleEndian.Uint32(examIP)
	// 16进制输出 examIPNum
	fmt.Printf("examIPNum: %x\n", examIPNum)
	exampValue := scaffold.XdpTargetKey{
		Ip4:      examIPNum,
		Nodeport: 80,
		Port:     80,
	}
	exampTarAct := scaffold.KlaTargetMapAction{
		Action: scaffold.ActionAdd,
		Svc:    exampValue,
	}

	e.klaTargetMapAct <- exampTarAct

	go e.readRingBuffer()
	go e.monitorSvc()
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

func (e *EbpfManager) monitorSvc() {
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

func (e *EbpfManager) readRingBuffer() {
	e.log.Info("EbpfManager readRingBuffer started")
	for {
		select {
		case <-e.ctx.Done():
			return
		case event := <-e.klaResultMap:
			e.log.Info("revoke", "port", event.Key.Port, "ip", event.Key.Ip4)
		}
	}
}

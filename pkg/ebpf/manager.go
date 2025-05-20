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
	"github.com/lut777/KLAutoscaler/pkg/k8s/scaler"
)

type EbpfManager struct {
	InfoChannel     chan data.ServiceEleAction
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
func NewEbpfManager(InfoListen chan data.ServiceEleAction, log logr.Logger, le *data.ListenElement, ctx context.Context) *EbpfManager {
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

	scaObj := scaffold.NewLoader(e.klaTargetMapAct, e.klaResultMap, e.klaNodeportsAct, "enaa", e.log, e.ctx)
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

	go e.sendInfos()

	scaler := scaler.NewScaler(e.klaResultMap, e.Listens, e.log, e.ctx)
	go scaler.Start()
	// go e.monitorSvc()

}

func convertSvcToTarget(svcEle data.ServiceElement) (scaffold.XdpTargetKey, error) {
	rslt := scaffold.XdpTargetKey{}
	ip := net.ParseIP(svcEle.IP)
	if ip == nil {
		return rslt, fmt.Errorf("invalid IP address")
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return rslt, fmt.Errorf("invalid IPv4 address")
	}
	tatgIP := binary.LittleEndian.Uint32(ip4)
	rslt.Ip4 = tatgIP
	rslt.Port = uint16(svcEle.Ports[0])
	return rslt, nil
}

func (e *EbpfManager) sendInfos() {
	for {
		select {
		case <-e.ctx.Done():
			return
		case actInfo := <-e.InfoChannel:
			targSvc, err := convertSvcToTarget(actInfo.SvcEle)
			if err != nil {
				e.log.Error(err, "convertSvcToTarget failed", "Service Name", actInfo.SvcEle.Name, "Namespace", actInfo.SvcEle.Namespace)
				continue
			}
			if actInfo.Action == scaffold.ActionAdd {
				info := actInfo.SvcEle
				e.log.Info("eBPF add Info received", "Service Name", info.Name, "Namespace", info.Namespace, "service ip", targSvc.Ip4, "origin IP", info.IP)

				if _, exist := e.Listens.GetService(info.Name, info.Namespace); exist {
					e.log.Info("Service already exists", "Name", info.Name, "Namespace", info.Namespace)
					added, deled, err := e.Listens.UpdateService(info)
					if err != nil {
						e.log.Error(err, "UpdateService failed", "Service Name", info.Name, "Namespace", info.Namespace)
					}
					for _, np := range added {
						e.log.Info("Added NodePort", "NodePort", np)
						e.klaNodeportsAct <- scaffold.KlaNodePortsAction{
							Action:   scaffold.ActionAdd,
							Nodeport: uint16(np),
						}
					}
					for _, np := range deled {
						e.log.Info("Deleted NodePort", "NodePort", np)
						e.klaNodeportsAct <- scaffold.KlaNodePortsAction{
							Action:   scaffold.ActionAdd,
							Nodeport: uint16(np),
						}
					}
					e.klaTargetMapAct <- scaffold.KlaTargetMapAction{
						Action: scaffold.ActionAdd,
						Svc:    targSvc,
					}
				}
				e.Listens.AddService(info)
				e.log.Info("Service added", "Name", info.Name, "Namespace", info.Namespace)
				e.klaTargetMapAct <- scaffold.KlaTargetMapAction{
					Action: scaffold.ActionAdd,
					Svc:    targSvc,
				}
			} else if actInfo.Action == scaffold.ActionDelete {
				info := actInfo.SvcEle
				e.log.Info("eBPF delete Info received", "Service Name", info.Name, "Namespace", info.Namespace)

				svc, exist := e.Listens.GetService(info.Name, info.Namespace)
				if !exist {
					e.log.Info("Service not found", "Name", info.Name, "Namespace", info.Namespace)
					continue
				}
				e.Listens.DeleteService(info.Name, info.Namespace)
				if len(svc.NodePorts) > 0 {
					for _, np := range svc.NodePorts {
						e.log.Info("Deleted NodePort", "NodePort", np)
						e.klaNodeportsAct <- scaffold.KlaNodePortsAction{
							Action:   scaffold.ActionDelete,
							Nodeport: uint16(np),
						}
					}
				}
				e.klaTargetMapAct <- scaffold.KlaTargetMapAction{
					Action: scaffold.ActionDelete,
					Svc:    targSvc,
				}
			}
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
				e.log.Info("Service", "Name", svc.Name, "Namespace", svc.Namespace, "IP", svc.IP, "Ports", svc.Ports, "NodePorts", svc.NodePorts, "DeployLister", svc.DeployLister)
				ip4s := uint32(50880522)
				// 改变一下ip4s的端序
				ip4 := binary.LittleEndian.Uint32(binary.BigEndian.AppendUint32(nil, ip4s))
				_, exist := e.Listens.GetWithIp(ip4)
				if !exist {
					e.log.Info("Scaler Service not found", "ip", ip4)
					return
				}
			}
		}
	}
}

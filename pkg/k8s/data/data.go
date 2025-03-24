package data

import (
	"fmt"
	"sync"
)

var (
	AutoScalerAnnotation = "autoscaler.klautoscaler.io/scaling"
	KLAFinalizer         = "autoscaler.klautoscaler.io/finalizer"
)

type ServiceElement struct {
	Name         string
	Namespace    string
	IP           string
	Ports        []int
	NodePorts    []int
	DeployLister map[string]DeploymentElement
}

type DeploymentElement struct {
	Name      string
	Namespace string
	Replicas  int32
}

type ListenElement struct {
	Service map[string]ServiceElement
	Mux     sync.RWMutex
}

type NodePort struct {
	nodePorts    map[uint16]string
	svcNodePorts map[string][]uint16
	Mux          sync.Mutex
}

func NewNodePort() *NodePort {
	return &NodePort{
		nodePorts:    make(map[uint16]string),
		svcNodePorts: make(map[string][]uint16),
	}
}

func (n *NodePort) GetNodePort(svcName string) ([]uint16, bool) {
	n.Mux.Lock()
	defer n.Mux.Unlock()
	nps, exist := n.svcNodePorts[svcName]
	if exist {
		return nps, exist
	}
	return nil, exist
}

func (n *NodePort) AddNodePort(svcName string, nodePorts []uint16) error {
	n.Mux.Lock()
	defer n.Mux.Unlock()
	if len(nodePorts) == 0 {
		return fmt.Errorf("nodePorts is empty")
	}
	if _, exist := n.svcNodePorts[svcName]; exist {
		return fmt.Errorf("service %s already exists", svcName)
	}
	n.svcNodePorts[svcName] = nodePorts
	for _, np := range nodePorts {
		n.nodePorts[np] = svcName
	}
	return nil
}

func (n *NodePort) DeleteNodePort(svcName string) {
	n.Mux.Lock()
	defer n.Mux.Unlock()
	for _, np := range n.svcNodePorts[svcName] {
		delete(n.nodePorts, np)
	}
	delete(n.svcNodePorts, svcName)
}

func (n *NodePort) UpdateNodePort(svcName string, nodePorts []uint16) (added []uint16, deled []uint16, err error) {
	n.Mux.Lock()
	defer n.Mux.Unlock()
	if len(nodePorts) == 0 {
		return nil, nil, fmt.Errorf("nodePorts is empty")
	}
	nps, exist := n.svcNodePorts[svcName]
	if !exist {
		return nil, nil, fmt.Errorf("service %s not exist", svcName)
	}
	added = make([]uint16, 0)
	deled = make([]uint16, 0)
	for _, np := range nps {
		if !contain(nodePorts, np) {
			deled = append(deled, np)
			delete(n.nodePorts, np)
		}
	}
	for _, np := range nodePorts {
		if _, exist := n.nodePorts[np]; !exist {
			added = append(added, np)
			n.nodePorts[np] = svcName
		}
	}
	n.svcNodePorts[svcName] = nodePorts
	return added, deled, nil
}

func contain(nodePorts []uint16, np uint16) bool {
	for _, p := range nodePorts {
		if p == np {
			return true
		}
	}
	return false
}

func NewListenElement() *ListenElement {
	return &ListenElement{
		Service: make(map[string]ServiceElement),
	}
}

func (l *ListenElement) AddService(svc ServiceElement) {
	l.Mux.Lock()
	defer l.Mux.Unlock()
	l.Service[svc.Name+"/"+svc.Namespace] = svc
}

func (l *ListenElement) DeleteService(name, namespace string) {
	l.Mux.Lock()
	defer l.Mux.Unlock()
	delete(l.Service, name+"/"+namespace)
}

func (l *ListenElement) GetService(name, namespace string) (ServiceElement, bool) {
	l.Mux.RLock()
	defer l.Mux.RUnlock()
	svc, ok := l.Service[name+"/"+namespace]
	return svc, ok
}

func (l *ListenElement) GetServices() map[string]ServiceElement {
	l.Mux.RLock()
	defer l.Mux.RUnlock()
	return l.Service
}

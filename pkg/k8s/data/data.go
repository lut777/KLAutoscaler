package data

import (
	"fmt"
	"net"
	"sync"
)

var (
	AutoScalerAnnotation = "autoscaler.klautoscaler.io/scaling"
	KLAFinalizer         = "autoscaler.klautoscaler.io/finalizer"
	ScalerOne            = 1
)

type ServiceElement struct {
	Name         string
	Namespace    string
	IP           string
	IP6          string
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
	Services  map[string]ServiceElement
	nodePorts map[int]string
	Mux       sync.RWMutex
}

type ServiceEleAction struct {
	Action uint32
	SvcEle ServiceElement
}

func NewListenElement() *ListenElement {
	return &ListenElement{
		Services:  make(map[string]ServiceElement),
		Mux:       sync.RWMutex{},
		nodePorts: make(map[int]string),
	}
}

func (l *ListenElement) GetWithIp(ip uint32) (svcEle ServiceElement, exist bool) {
	ipString := net.IPv4(byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip)).String()
	l.Mux.Lock()
	defer l.Mux.Unlock()
	for _, svcEle := range l.Services {
		if svcEle.IP == ipString {
			return svcEle, true
		}
	}
	return svcEle, false
}

func (l *ListenElement) DelWithIP(ip uint32) {
	ipString := net.IPv4(byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip)).String()
	l.Mux.Lock()
	defer l.Mux.Unlock()
	for _, svcEle := range l.Services {
		if svcEle.IP == ipString {
			for _, np := range svcEle.NodePorts {
				delete(l.nodePorts, np)
			}
			delete(l.Services, svcEle.Name+"/"+svcEle.Namespace)
		}
	}
}

func (n *ListenElement) GetNodePort(svcName string) ([]int, bool) {
	n.Mux.Lock()
	defer n.Mux.Unlock()
	svc, exist := n.Services[svcName]
	if exist {
		return svc.NodePorts, exist
	}
	return nil, exist
}

func (l *ListenElement) UpdateService(newSvc ServiceElement) (added []int, deled []int, err error) {
	l.Mux.Lock()
	defer l.Mux.Unlock()

	svcName := newSvc.Name + "/" + newSvc.Namespace
	oldSvc, ok := l.Services[svcName]
	if !ok {
		return nil, nil, fmt.Errorf("service %s/%s does not exist, please add first", newSvc.Name, newSvc.Namespace)
	}
	oldNps := oldSvc.NodePorts
	newNps := newSvc.NodePorts
	added = make([]int, 0)
	deled = make([]int, 0)
	for _, np := range oldNps {
		if !contain(newNps, np) {
			deled = append(deled, np)
			delete(l.nodePorts, np)
		}
	}
	for _, np := range newNps {
		if _, exist := l.nodePorts[np]; !exist {
			added = append(added, np)
			l.nodePorts[np] = svcName
		}
	}
	l.Services[svcName] = newSvc
	return added, deled, nil
}

func contain(nodePorts []int, np int) bool {
	for _, p := range nodePorts {
		if p == np {
			return true
		}
	}
	return false
}

func (l *ListenElement) AddService(svc ServiceElement) error {
	l.Mux.Lock()
	defer l.Mux.Unlock()
	if _, ok := l.Services[svc.Name+"/"+svc.Namespace]; ok {
		return fmt.Errorf("service %s/%s already exists", svc.Name, svc.Namespace)
	}
	l.Services[svc.Name+"/"+svc.Namespace] = svc
	for _, np := range svc.NodePorts {
		l.nodePorts[np] = svc.Name + "/" + svc.Namespace
	}
	return nil
}

func (l *ListenElement) DeleteService(name, namespace string) {
	l.Mux.Lock()
	defer l.Mux.Unlock()
	svc, ok := l.Services[name+"/"+namespace]
	if !ok {
		return
	}
	for _, np := range svc.NodePorts {
		delete(l.nodePorts, np)
	}
	delete(l.Services, name+"/"+namespace)
}

func (l *ListenElement) GetService(name, namespace string) (ServiceElement, bool) {
	l.Mux.RLock()
	defer l.Mux.RUnlock()
	svc, ok := l.Services[name+"/"+namespace]
	return svc, ok
}

func (l *ListenElement) GetServices() map[string]ServiceElement {
	l.Mux.RLock()
	defer l.Mux.RUnlock()
	return l.Services
}

package data

import "sync"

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

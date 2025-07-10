package scaler

import (
	"context"
	"encoding/binary"
	"os"

	"github.com/go-logr/logr"
	"github.com/lut777/KLAutoscaler/pkg/ebpf/scaffold"
	"github.com/lut777/KLAutoscaler/pkg/k8s/data"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type Scaler struct {
	client       *kubernetes.Clientset
	klaResultMap chan scaffold.XdpResultT
	Listens      *data.ListenElement
	log          logr.Logger
	ctx          context.Context
}

func NewScaler(klaResultMap chan scaffold.XdpResultT, le *data.ListenElement, log logr.Logger, ctx context.Context) *Scaler {

	kubeconfig := os.Getenv("KUBECONFIG")
	var config *rest.Config
	var err error
	if kubeconfig == "" {
		config, err = clientcmd.BuildConfigFromFlags("", clientcmd.RecommendedHomeFile)
		if err != nil {
			panic(err)
		}
	} else {
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			panic(err)
		}
	}

	kubeClient, err := kubernetes.NewForConfig(config)
	if err != nil {
		panic(err)
	}

	return &Scaler{
		client:       kubeClient,
		klaResultMap: klaResultMap,
		Listens:      le,
		log:          log,
		ctx:          ctx,
	}
}

func (s *Scaler) Start() {
	s.log.Info("EbpfManager readRingBuffer started")
	for {
		select {
		case <-s.ctx.Done():
			return
		case result := <-s.klaResultMap:
			s.log.Info("receive event")
			ip4b := result.Key.Ip4
			ip4 := binary.LittleEndian.Uint32(binary.BigEndian.AppendUint32(nil, ip4b))
			s.log.Info("receive event", "ip", ip4)
			svcEle, exist := s.Listens.GetWithIp(ip4)
			if !exist {
				s.log.Info("Scaler Service not found", "ip", ip4)
				continue
			}
			s.Listens.DelWithIP(ip4)
			s.scale(svcEle)
		}
	}
}

func (s *Scaler) scale(svcEle data.ServiceElement) {
	var choseName, choseNS string
	for _, depEle := range svcEle.DeployLister {
		if depEle.Replicas == 0 && depEle.Name != "" {
			choseName = depEle.Name
			choseNS = depEle.Namespace
		}
	}
	deployObj, err := s.client.AppsV1().Deployments(choseNS).Get(s.ctx, choseName, metav1.GetOptions{})
	if err != nil {
		s.log.Error(err, "Failed to get Deployment to scale", "Name", choseName, "Namespace", choseNS)
		return
	}
	one := int32(data.ScalerOne)
	deployObj.Spec.Replicas = &one
	_, err = s.client.AppsV1().Deployments(choseNS).Update(s.ctx, deployObj, metav1.UpdateOptions{})
	if err != nil {
		s.log.Error(err, "Failed to update Deployment to scale", "Name", choseName, "Namespace", choseNS)
		return
	}
	s.log.Info("Deployment scaled", "Name", choseName, "Namespace", choseNS)
}

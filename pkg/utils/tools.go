package utils

import (
	"os"

	"github.com/lut777/KLAutoscaler/pkg/k8s/data"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// GetPodNamespace returns the namespace for the pod
func GetPodNamespace() string {
	ns, found := os.LookupEnv("POD_NAMESPACE")
	if !found {
		return "keda"
	}
	return ns
}

func IsRemoveString(slice []string, s string) ([]string, bool) {
	is := false
	for i, v := range slice {
		if v == s {
			slice = append(slice[:i], slice[i+1:]...)
			is = true
			break
		}
	}
	return slice, is
}

func CompareMaps(desired, actual map[string]string) bool {
	if desired == nil && actual == nil {
		return true
	}
	if desired == nil || actual == nil {
		return false
	}
	if len(desired) != len(actual) {
		return false
	}
	for k, v := range desired {
		if actualv, ok := actual[k]; !ok || actualv != v {
			return false
		}
	}
	return true
}

func GetNodePorts(svc *corev1.Service) (result []int) {
	for _, port := range svc.Spec.Ports {
		if port.NodePort != 0 {
			result = append(result, int(port.NodePort))
		}
	}
	return
}

func GetDpEle(dps []appsv1.Deployment) map[string]data.DeploymentElement {
	result := make(map[string]data.DeploymentElement)
	for _, dp := range dps {
		result[dp.Name+"/"+dp.Namespace] = data.DeploymentElement{
			Name:      dp.Name,
			Namespace: dp.Namespace,
			Replicas:  *dp.Spec.Replicas,
		}
	}
	return result
}

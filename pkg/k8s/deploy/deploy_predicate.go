package deploy

import (
	"github.com/lut777/KLAutoscaler/pkg/utils"
	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

type DeployLabelChangedPredicate struct {
	predicate.Funcs
}

func (r *DeployLabelChangedPredicate) Update(e event.UpdateEvent) bool {
	_, ok1 := e.ObjectOld.(*appsv1.Deployment)
	_, ok2 := e.ObjectNew.(*appsv1.Deployment)
	if ok1 && ok2 {
		return !utils.CompareMaps(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
	}
	return false
}

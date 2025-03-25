package service

import (
	"context"

	"github.com/lut777/KLAutoscaler/pkg/ebpf/scaffold"
	"github.com/lut777/KLAutoscaler/pkg/k8s/data"
	"github.com/lut777/KLAutoscaler/pkg/utils"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

type ServiceReconciler struct {
	client.Client
	Scheme      *runtime.Scheme
	InfoChannel chan data.ServiceEleAction
	Listens     *data.ListenElement
}

// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
func (r *ServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)

	svcObject := &corev1.Service{}
	if err := r.Get(ctx, req.NamespacedName, svcObject); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}

	log.Info("find init Service", "Name", svcObject.Name, "Namespace", svcObject.Namespace)

	if !svcObject.ObjectMeta.DeletionTimestamp.IsZero() {

		finalizers := svcObject.GetFinalizers()
		newFinalizers, is := utils.IsRemoveString(finalizers, data.KLAFinalizer)
		if is {
			svcObject.SetFinalizers(newFinalizers)
			if err := r.Update(ctx, svcObject); err != nil {
				log.Error(err, "Failed to update Service finalizers", "Name", svcObject.Name, "Namespace", svcObject.Namespace)
				return ctrl.Result{}, err
			}
		} else {
			log.Info("Deployment finalizer not found", "Name", svcObject.Name, "Namespace", svcObject.Namespace)
			return ctrl.Result{}, nil
		}

		delSvc, exist := r.Listens.GetService(svcObject.Name, svcObject.Namespace)
		if exist {
			infoC := data.ServiceElement{
				Name:         delSvc.Name,
				Namespace:    delSvc.Namespace,
				IP:           delSvc.IP,
				Ports:        delSvc.Ports,
				NodePorts:    delSvc.NodePorts,
				DeployLister: delSvc.DeployLister}
			r.InfoChannel <- data.ServiceEleAction{
				Action: scaffold.ActionDelete,
				SvcEle: infoC,
			}
		}

		log.Info("Service safely deleted", "Name", svcObject.Name, "Namespace", svcObject.Namespace)
		return ctrl.Result{}, nil
	}

	labels := svcObject.GetAnnotations()
	if labels[data.AutoScalerAnnotation] != "yes" {
		r.Listens.DeleteService(svcObject.Name, svcObject.Namespace)
		log.Info("No annotation found for Service", "Name", svcObject.Name, "Namespace", svcObject.Namespace)
		return ctrl.Result{}, nil
	}

	svcSelector := svcObject.Spec.Selector
	if len(svcSelector) == 0 {
		r.Listens.DeleteService(svcObject.Name, svcObject.Namespace)
		log.Info("No selector found for Service", "Name", svcObject.Name, "Namespace", svcObject.Namespace)
		return ctrl.Result{}, nil
	}

	finalizers := svcObject.GetFinalizers()
	newFinalizers, is := utils.IsRemoveString(finalizers, data.KLAFinalizer)
	if !is {
		newFinalizers = append(newFinalizers, data.KLAFinalizer)
		svcObject.SetFinalizers(newFinalizers)
		if err := r.Update(ctx, svcObject); err != nil {
			log.Error(err, "Failed to add finalizer for Deployment", "Name", svcObject.Name, "Namespace", svcObject.Namespace)
			return ctrl.Result{}, err
		}
	}

	var alldps appsv1.DeploymentList
	listOpts := []client.ListOption{
		client.InNamespace(svcObject.Namespace),
	}

	log.Info("start finding Deployments for service", "Name", svcObject.Name, "Namespace", svcObject.Namespace, "selectors", svcSelector)
	if err := r.List(ctx, &alldps, listOpts...); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}

	dps := []appsv1.Deployment{}
	for _, dp := range alldps.Items {
		if utils.CompareMaps(dp.Spec.Template.GetObjectMeta().GetLabels(), svcSelector) {
			log.Info("find 1 Deployment for service", "Name", dp.Name, "Namespace", dp.Namespace, "service name", svcObject.Name)
			dps = append(dps, dp)
		}
	}

	if len(dps) == 0 {
		log.Info(" No Deployment found for Service", "Name", svcObject.Name, "Namespace", svcObject.Namespace, "selectors", svcSelector)
		return ctrl.Result{}, nil
	} else if len(dps) > 1 {
		for _, dp := range dps {
			log.Info("Multiple Deployments found for Service", "Name", dp.Name, "Namespace", dp.Namespace)
		}
		log.Info("Multiple Deployments found for Service, consider 1st deployment to use")
	}

	ports := make([]int, 0, len(svcObject.Spec.Ports))
	for _, port := range svcObject.Spec.Ports {
		ports = append(ports, int(port.Port))
	}
	replicaCount := dps[0].Spec.Replicas
	if *replicaCount == 0 {
		nodePorts := utils.GetNodePorts(svcObject)
		deploys := utils.GetDpEle(dps)
		infoC := data.ServiceElement{
			Name:         svcObject.Name,
			Namespace:    svcObject.Namespace,
			IP:           svcObject.Spec.ClusterIP,
			Ports:        ports,
			NodePorts:    nodePorts,
			DeployLister: deploys}
		log.Info("insert ebpf Service", "Name", infoC.Name, "Namespace", infoC.Namespace, "info", infoC)
		r.InfoChannel <- data.ServiceEleAction{
			Action: scaffold.ActionAdd,
			SvcEle: infoC,
		}
	}

	log.Info("Service Reconcile", "Name", svcObject.Name, "Namespace", svcObject.Namespace, "selectors", svcSelector, "replicas", replicaCount)
	return ctrl.Result{}, nil
}

func (r *ServiceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}).
		Named("ServiceLister").
		Complete(r)
}

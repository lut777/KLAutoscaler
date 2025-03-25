package deploy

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

type DevelopmentReconciler struct {
	client.Client
	Scheme      *runtime.Scheme
	InfoChannel chan data.ServiceEleAction
	Listens     *data.ListenElement
}

// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch;create;update;patch;delete
func (r *DevelopmentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := log.FromContext(ctx)

	deployObject := &appsv1.Deployment{}
	if err := r.Get(ctx, req.NamespacedName, deployObject); client.IgnoreNotFound(err) != nil {
		log.Info("Deployment not found", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
		return ctrl.Result{}, err
	}
	log.Info("init Deployment", "Name", deployObject.Name, "Namespace", deployObject.Namespace, "Labels", deployObject.Labels, "timestamp", deployObject.ObjectMeta.DeletionTimestamp)
	log.Info("finalizer", "Deployment meta", deployObject.GetObjectMeta())

	if !deployObject.ObjectMeta.DeletionTimestamp.IsZero() {

		finalizers := deployObject.GetFinalizers()
		newFinalizers, is := utils.IsRemoveString(finalizers, data.KLAFinalizer)
		if is {
			deployObject.SetFinalizers(newFinalizers)
			if err := r.Update(ctx, deployObject); err != nil {
				log.Error(err, "Failed to update Deployment finalizers", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
				return ctrl.Result{}, err
			}
		} else {
			log.Info("Deployment finalizer not found", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
			return ctrl.Result{}, nil
		}

		svcs := r.Listens.GetServices()
		var delSvc data.ServiceElement
		for _, svc := range svcs {
			for key := range svc.DeployLister {
				if key == deployObject.Name+"/"+deployObject.Namespace && len(svc.DeployLister) == 1 {
					log.Info("delete ebpf Service", "Name", svc.Name, "Namespace", svc.Namespace)
					delSvc = svc
				}
			}
		}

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

		log.Info("Deployment safely deleted", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
		return ctrl.Result{}, nil
	}

	matchingLabel := deployObject.Spec.Template.Labels
	var svcList corev1.ServiceList
	listOpts := []client.ListOption{
		client.InNamespace(deployObject.Namespace),
	}

	if err := r.List(ctx, &svcList, listOpts...); client.IgnoreNotFound(err) != nil {
		return ctrl.Result{}, err
	}

	svcs := []corev1.Service{}
	for _, svc := range svcList.Items {
		if utils.CompareMaps(matchingLabel, svc.Spec.Selector) && len(matchingLabel) > 0 {
			log.Info("find 1 Service for Deployment", "Name", svc.Name, "Namespace", svc.Namespace, "Deployment name", deployObject.Name, "selectors", svc.Spec.Selector, "matching", matchingLabel)
			svcs = append(svcs, svc)
		}
	}

	if len(svcs) == 0 {
		log.Info("No Service found for Deployment", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
		return ctrl.Result{}, nil
	}
	if len(svcs) > 1 {
		log.Info("Multiple Services found for Deployment", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
	}

	labels := svcs[0].GetAnnotations()
	if labels[data.AutoScalerAnnotation] != "yes" {
		log.Info("No annotation found for service of Deployment", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
		return ctrl.Result{}, nil
	}

	finalizers := deployObject.GetFinalizers()
	newFinalizers, is := utils.IsRemoveString(finalizers, data.KLAFinalizer)
	if !is {
		newFinalizers = append(newFinalizers, data.KLAFinalizer)
		deployObject.SetFinalizers(newFinalizers)
		if err := r.Update(ctx, deployObject); err != nil {
			log.Error(err, "Failed to add finalizer for Deployment", "Name", deployObject.Name, "Namespace", deployObject.Namespace)
			return ctrl.Result{}, err
		}
	}

	if *deployObject.Spec.Replicas == 0 {
		log.Info("insert ebpf deploy", "Name", svcs[0].Name, "Namespace", svcs[0].Namespace)
		nodePorts := utils.GetNodePorts(&svcs[0])
		deploys := map[string]data.DeploymentElement{}
		deploys[deployObject.Name+"/"+deployObject.Namespace] = data.DeploymentElement{
			Name:      deployObject.Name,
			Namespace: deployObject.Namespace,
			Replicas:  *deployObject.Spec.Replicas,
		}

		ports := make([]int, 0, len(svcs[0].Spec.Ports))
		for _, port := range svcs[0].Spec.Ports {
			ports = append(ports, int(port.Port))
		}
		infoC := data.ServiceElement{
			Name:         svcs[0].Name,
			Namespace:    svcs[0].Namespace,
			IP:           svcs[0].Spec.ClusterIP,
			Ports:        ports,
			NodePorts:    nodePorts,
			DeployLister: deploys}
		r.InfoChannel <- data.ServiceEleAction{
			Action: scaffold.ActionAdd,
			SvcEle: infoC,
		}
		//		r.Listens.AddService(infoC)
	} else if *deployObject.Spec.Replicas > 0 {
		r.Listens.DeleteService(svcs[0].Name, svcs[0].Namespace)
	}

	log.Info("Deployment Reconcile", "Name", deployObject.Name, "Namespace", deployObject.Namespace, "selectors", matchingLabel, "replicas", *deployObject.Spec.Replicas)
	return ctrl.Result{}, nil
}

func (r *DevelopmentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&appsv1.Deployment{}).
		Named("DeployLister").
		Complete(r)
}

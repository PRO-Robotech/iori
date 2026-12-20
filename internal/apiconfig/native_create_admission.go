// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
)

type assignmentNativeCreateAdmission struct {
	Listen       HTTPSListener           `json:"listen"`
	ManagedHTTPS *assignmentManagedHTTPS `json:"managedHTTPS,omitempty"`
}

func (w *loadedAssignmentInstallationWorkload) openNativeWorkloadAdmission(cfg assignmentControllerConfig,
	controller *assignmentcontroller.Controller,
) (*http.Server, error) {
	if w == nil || w.config.NativeAdmission == nil {
		return nil, nil
	}
	profile := w.config.NativeAdmission
	if w.updates == nil {
		return nil, errors.New("native workload admission requires a controller dispatch registry")
	}
	const admissionTimeout = 3 * time.Second
	server, err := admissionListener(profile.Listen, "native workload admission", admissionTimeout)
	if err != nil {
		return nil, err
	}
	parent, err := kubeobserve.NewProfileIdentityReader(w.identity)
	if err != nil {
		return nil, err
	}
	tokenScope := w.tokenScope
	create, err := nativeadmission.NewNativeCreate(nativeadmission.NativeCreateConfig{
		ClusterID: w.config.ClusterID, InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID,
		WriterUsername: tokenScope.writerUsername(),
		ReadPrepared: func(ctx context.Context, key kubeobserve.PreparedWorkloadCreateKey) (kubeobserve.PreparedWorkloadCreate, error) {
			return assignmentcontroller.ReadPreparedWorkloadCreate(ctx, cfg.StateDirectory, key)
		},
		RecordAllowed: func(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate, reviewUID string, candidateUID kubeobserve.UID) error {
			return assignmentcontroller.RecordNativeCreateWitness(ctx, cfg.StateDirectory, prepared, reviewUID, candidateUID)
		},
		CheckLive: func(ctx context.Context, record kubeobserve.PreparedWorkloadCreate) error {
			ctx, cancel := context.WithTimeout(ctx, admissionTimeout)
			defer cancel()
			if record.Actor.PodName != tokenScope.podName || record.Actor.PodUID != tokenScope.podUID {
				return errors.New("prepared write belongs to a different controller Pod lifetime")
			}
			address := record.Scope.Address
			switch record.Key.Kind {
			case "Namespace":
			case "ServiceAccount":
				if err := parent.CheckNamespace(ctx, record.Key.ClusterID, address.AccountID, record.NamespaceUID); err != nil {
					return err
				}
			case "Deployment":
				if err := parent.Check(ctx, kubeobserve.ProfileIdentityQuery{
					ClusterID: record.Key.ClusterID, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
					NamespaceUID: record.NamespaceUID, ServiceAccountUID: record.ServiceAccountUID,
				}); err != nil {
					return err
				}
			default:
				return errors.New("unexpected native resource kind")
			}
			return controller.CheckPreparedWorkloadCreate(ctx, record)
		},
	})
	if err != nil {
		return nil, err
	}
	update, err := nativeadmission.NewNativeUpdate(nativeadmission.NativeUpdateConfig{
		WriterUsername: tokenScope.writerUsername(), Resolve: w.updates.resolve,
	})
	if err != nil {
		return nil, err
	}
	material, err := nativeadmission.NewMaterialCreateRegistry(nativeadmission.MaterialCreateConfig{
		ClusterID: w.config.ClusterID, InstallationID: cfg.InstallationID,
		WriterUsername: tokenScope.writerUsername(), WriterPodName: tokenScope.podName, WriterPodUID: tokenScope.podUID,
		CheckLive: func(ctx context.Context, prepared kubeobserve.PreparedDeliveryMaterialCreate) error {
			ctx, cancel := context.WithTimeout(ctx, admissionTimeout)
			defer cancel()
			return parent.CheckDeliveryMaterialSlot(ctx, prepared, map[string]string{
				assignmentWorkloadEnvironmentLabel: prepared.Scope.EnvironmentID,
			})
		},
	})
	if err != nil {
		return nil, err
	}
	w.materialCreates = material
	handler := mountEffectReaderPath(create, nativeadmission.NativeUpdatePath, update)
	handler = mountEffectReaderPath(handler, nativeadmission.MaterialCreatePath, material)
	handler, err = w.mountNativeJobAdmission(handler)
	if err != nil {
		return nil, err
	}
	embedded := w.owner.EmbeddedWorkload
	if embedded.LocalPlan != nil && embedded.LocalPlan.Preparation != nil {
		launch, err := launchadmission.New(launchadmission.Config{
			CarrierImage: embedded.Render.CarrierImage, ResolveDirectDeployment: w.resolveDirectDeployment,
			RegisterDeploymentPod: w.registerDeploymentPod,
			AuthorizeDeploymentCreate: func(ctx context.Context, username, uid string) error {
				const namespace, serviceAccount = "kube-system", "replicaset-controller"
				if username != "system:serviceaccount:"+namespace+":"+serviceAccount {
					return errors.New("unexpected native ReplicaSet controller")
				}
				return parent.CheckServiceAccount(ctx, namespace, serviceAccount, kubeobserve.UID(uid))
			},
		})
		if err != nil {
			return nil, err
		}
		handler = mountEffectReaderPath(handler, launchadmission.MutatePath, launch)
		handler = mountEffectReaderPath(handler, launchadmission.ValidatePath, withDeploymentPodApproval(launch))
	}
	if w.config.DatabaseOrderRegistry != nil {
		ctx, cancel := context.WithTimeout(context.Background(), admissionTimeout)
		defer cancel()
		admission, err := w.openCNPGInstallationAdmission(ctx, cfg.InstallationID, parent)
		if err != nil {
			return nil, err
		}
		handler = mountEffectReaderPath(handler, dbordereffect.AdmissionPath, admission)
		w.databaseAdmission = admission
	}
	if profile.ManagedHTTPS != nil {
		ctx, cancel := context.WithTimeout(context.Background(), admissionTimeout)
		defer cancel()
		managed, err := w.openManagedHTTPS(ctx, cfg, profile.ManagedHTTPS, parent)
		if err != nil {
			return nil, err
		}
		handler = mountEffectReaderPath(handler, nativeadmission.ManagedHTTPSCreatePath, managed.guard)
		w.managedHTTPSRuntime = managed
		closePlan := w.embedded.local.close
		w.embedded.local.close = func() {
			managed.close()
			closePlan()
		}
	}
	server.Handler = handler
	return server, nil
}

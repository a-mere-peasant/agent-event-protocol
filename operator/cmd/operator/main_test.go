package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestStripPodTransformRemovesSecretsAndHeavyFields(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "agent-1",
			Namespace:   "default",
			Annotations: map[string]string{"aep.dev/injected": "true"},
			ManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: "kube-controller-manager"},
			},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name: "app",
					Env:  []corev1.EnvVar{{Name: "SECRET_KEY", Value: "super-secret"}},
				},
			},
			InitContainers: []corev1.Container{{Name: "init"}},
			Volumes:        []corev1.Volume{{Name: "vol"}},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady}},
		},
	}

	gotObj, err := stripPodTransform(pod)
	if err != nil {
		t.Fatalf("stripPodTransform returned error: %v", err)
	}
	got := gotObj.(*corev1.Pod)
	if len(got.ManagedFields) != 0 {
		t.Error("expected ManagedFields stripped")
	}
	if len(got.Spec.Containers) != 1 || got.Spec.Containers[0].Name != "app" || len(got.Spec.Containers[0].Env) != 0 {
		t.Errorf("expected container name kept and env stripped, got %+v", got.Spec.Containers)
	}
	if len(got.Spec.InitContainers) != 0 || len(got.Spec.Volumes) != 0 {
		t.Error("expected initContainers and volumes stripped")
	}
	if got.Status.Phase != corev1.PodRunning || len(got.Status.Conditions) != 0 {
		t.Errorf("expected only status.phase retained, got %+v", got.Status)
	}
}

func TestManifestsSecurityInvariants(t *testing.T) {
	root := filepath.Join("..", "..")
	mustContain := func(rel string, substr string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("reading %s: %v", rel, err)
		}
		if !strings.Contains(string(b), substr) {
			t.Errorf("%s missing expected snippet %q", rel, substr)
		}
	}
	mustNotContain := func(rel string, substr string) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("reading %s: %v", rel, err)
		}
		if strings.Contains(string(b), substr) {
			t.Errorf("%s unexpectedly contains %q", rel, substr)
		}
	}

	// MutatingWebhookConfiguration must use top-level webhooks:, never spec.webhooks.
	for _, rel := range []string{
		"config/webhook/manifests.yaml",
		"helm/aep-operator/templates/webhook/mutatingwebhookconfiguration.yaml",
	} {
		mustContain(rel, "\nwebhooks:\n")
		mustNotContain(rel, "\nspec:\n  webhooks:")
		mustContain(rel, "kube-node-lease")
	}

	// manager.yaml exposes 9443 and Helm wires --enable-webhook.
	mustContain("config/manager/manager.yaml", "containerPort: 9443")
	mustContain("helm/aep-operator/templates/deployment.yaml", "--enable-webhook={{ .Values.webhook.enabled }}")

	// ClusterRoles must not hold cluster-wide leases or unused events permissions.
	for _, rel := range []string{
		"config/rbac/role.yaml",
		"helm/aep-operator/templates/clusterrole.yaml",
	} {
		mustNotContain(rel, "leases")
		mustNotContain(rel, "events")
	}

	// Namespace-scoped leader-election Role/RoleBinding must exist.
	mustContain("config/rbac/role_binding.yaml", "kind: Role")
	mustContain("helm/aep-operator/templates/leader-election-rbac.yaml", "kind: Role")

	// Both CRDs require [name, key] for apiKeySecretRef.
	for _, rel := range []string{
		"config/crd/aep.dev_agentinstrumentations.yaml",
		"helm/aep-operator/crds/agentinstrumentations.yaml",
	} {
		mustContain(rel, "required: [name, key]")
	}
}

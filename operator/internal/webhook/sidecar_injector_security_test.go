package webhook_test

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	aepv1alpha1 "github.com/surpradhan/aep-operator/api/v1alpha1"
	"github.com/surpradhan/aep-operator/internal/webhook"
)

func TestHandle_PodSelectorFiltering(t *testing.T) {
	scheme := testScheme(t)
	ainstr := &aepv1alpha1.AgentInstrumentation{
		ObjectMeta: metav1.ObjectMeta{Name: "ai-only"},
		Spec: aepv1alpha1.AgentInstrumentationSpec{
			Enabled: true,
			PodSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"role": "agent"},
			},
		},
	}
	matching := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "p1", Namespace: "default",
			Labels:      map[string]string{"role": "agent"},
			Annotations: map[string]string{webhook.InjectAnnotation: "true"},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "x"}}},
	}
	nonMatching := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "p2", Namespace: "default",
			Labels:      map[string]string{"role": "worker"},
			Annotations: map[string]string{webhook.InjectAnnotation: "true"},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "x"}}},
	}

	inj := newInjector(t, scheme, plainNS("default"), ainstr)

	respMatch := inj.Handle(context.Background(), podRequest(t, matching))
	requireAllowed(t, respMatch)
	if sidecarFromPatches(t, respMatch.Patches) == nil {
		t.Fatal("expected injection for pod matching podSelector")
	}
	if got := patchedAnnotation(respMatch.Patches, webhook.InstrumentationAnnotation); got != "ai-only" {
		t.Errorf("aep.dev/instrumentation=%q, want ai-only", got)
	}

	respNoMatch := inj.Handle(context.Background(), podRequest(t, nonMatching))
	requireAllowed(t, respNoMatch)
	if len(respNoMatch.Patches) != 0 {
		t.Errorf("expected no patches for pod not matching podSelector, got %d", len(respNoMatch.Patches))
	}
}

func TestHandle_SkipsExistingSidecarContainer(t *testing.T) {
	scheme := testScheme(t)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "p", Namespace: "default",
			Annotations: map[string]string{webhook.InjectAnnotation: "true"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "app", Image: "x"},
				{Name: webhook.SidecarContainerName, Image: "already"},
			},
		},
	}
	inj := newInjector(t, scheme, plainNS("default"), enabledAinstr("g", nil))

	resp := inj.Handle(context.Background(), podRequest(t, pod))
	requireAllowed(t, resp)
	if len(resp.Patches) != 0 {
		t.Errorf("expected no patches when aep-sidecar already exists, got %d", len(resp.Patches))
	}
}

func TestHandle_SkipsJobOwnedPodUnlessOptedIn(t *testing.T) {
	scheme := testScheme(t)
	jobOwner := []metav1.OwnerReference{
		{APIVersion: "batch/v1", Kind: "Job", Name: "my-job"},
	}
	jobPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "job-pod", Namespace: "default",
			OwnerReferences: jobOwner,
			Annotations:     map[string]string{webhook.InjectAnnotation: "true"},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "x"}}},
	}
	optedInJobPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "job-pod-optin", Namespace: "default",
			OwnerReferences: jobOwner,
			Annotations: map[string]string{
				webhook.InjectAnnotation:     "true",
				webhook.InjectJobsAnnotation: "true",
			},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "x"}}},
	}

	inj := newInjector(t, scheme, plainNS("default"), enabledAinstr("g", nil))

	respSkip := inj.Handle(context.Background(), podRequest(t, jobPod))
	requireAllowed(t, respSkip)
	if len(respSkip.Patches) != 0 {
		t.Errorf("expected Job-owned pod to be skipped, got %d patches", len(respSkip.Patches))
	}

	respInject := inj.Handle(context.Background(), podRequest(t, optedInJobPod))
	requireAllowed(t, respInject)
	if sidecarFromPatches(t, respInject.Patches) == nil {
		t.Fatal("expected opted-in Job-owned pod to be injected")
	}
}

func TestHandle_RestrictedPodSecurityAndDefaults(t *testing.T) {
	scheme := testScheme(t)
	ainstr := &aepv1alpha1.AgentInstrumentation{
		ObjectMeta: metav1.ObjectMeta{Name: "restricted"},
		Spec: aepv1alpha1.AgentInstrumentationSpec{
			Enabled: true,
			Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{},
				Limits:   corev1.ResourceList{},
			},
			Env: []corev1.EnvVar{
				{Name: "AEP_SERVER_URL", Value: "http://override:9999"},
				{Name: "CUSTOM_KEY", Value: "first"},
				{Name: "CUSTOM_KEY", Value: "second"},
			},
		},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "agent-", Namespace: "default",
			Annotations: map[string]string{webhook.InjectAnnotation: "true"},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "x"}}},
	}

	req := podRequest(t, pod)
	req.Namespace = ""
	req.Name = ""

	inj := newInjector(t, scheme, plainNS("default"), ainstr)
	resp := inj.Handle(context.Background(), req)
	requireAllowed(t, resp)

	sidecar := sidecarFromPatches(t, resp.Patches)
	if sidecar == nil {
		t.Fatal("expected sidecar injection with fallback pod namespace")
	}
	sc := sidecar.SecurityContext
	if sc == nil || sc.SeccompProfile == nil || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("expected SeccompProfile=RuntimeDefault, got %+v", sc)
	}
	if sc.RunAsUser == nil || *sc.RunAsUser != 65532 {
		t.Fatalf("expected RunAsUser=65532, got %+v", sc.RunAsUser)
	}
	if sidecar.Resources.Requests[corev1.ResourceCPU] != resource.MustParse("5m") {
		t.Fatalf("expected empty resource maps to fall back to defaults, got %+v", sidecar.Resources)
	}

	urlCount := 0
	customCount := 0
	for _, ev := range sidecar.Env {
		if ev.Name == "AEP_SERVER_URL" {
			urlCount++
			if ev.Value != "http://override:9999" {
				t.Errorf("AEP_SERVER_URL=%q, want http://override:9999", ev.Value)
			}
		}
		if ev.Name == "CUSTOM_KEY" {
			customCount++
			if ev.Value != "second" {
				t.Errorf("CUSTOM_KEY=%q, want second", ev.Value)
			}
		}
	}
	if urlCount != 1 {
		t.Errorf("expected deduplicated AEP_SERVER_URL count=1, got %d", urlCount)
	}
	if customCount != 1 {
		t.Errorf("expected deduplicated CUSTOM_KEY count=1, got %d", customCount)
	}
}

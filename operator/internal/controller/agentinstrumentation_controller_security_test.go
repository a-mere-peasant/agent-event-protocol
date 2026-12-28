package controller_test

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	aepv1alpha1 "github.com/surpradhan/aep-operator/api/v1alpha1"
	"github.com/surpradhan/aep-operator/internal/controller"
)

type countingStatusWriter struct {
	client.SubResourceWriter
	patches int
}

func (w *countingStatusWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	w.patches++
	return w.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

type countingStatusClient struct {
	client.Client
	writer *countingStatusWriter
}

func (c *countingStatusClient) Status() client.SubResourceWriter {
	return c.writer
}

func TestReconcile_CountsOnlyActiveOwnedPods(t *testing.T) {
	now := metav1.NewTime(time.Now())
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}
	activeOwned := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "active-owned", Namespace: "default",
			Annotations: map[string]string{
				controller.SidecarAnnotation:         "true",
				controller.InstrumentationAnnotation: "ai-a",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	activeOtherOwner := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "active-other", Namespace: "default",
			Annotations: map[string]string{
				controller.SidecarAnnotation:         "true",
				controller.InstrumentationAnnotation: "ai-b",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	terminating := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "terminating", Namespace: "default",
			DeletionTimestamp: &now,
			Finalizers:        []string{"test/hold"},
			Annotations: map[string]string{
				controller.SidecarAnnotation:         "true",
				controller.InstrumentationAnnotation: "ai-a",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	succeeded := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "succeeded", Namespace: "default",
			Annotations: map[string]string{
				controller.SidecarAnnotation:         "true",
				controller.InstrumentationAnnotation: "ai-a",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	failed := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "failed", Namespace: "default",
			Annotations: map[string]string{
				controller.SidecarAnnotation:         "true",
				controller.InstrumentationAnnotation: "ai-a",
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed},
	}
	ainstr := &aepv1alpha1.AgentInstrumentation{
		ObjectMeta: metav1.ObjectMeta{Name: "ai-a", Generation: 1},
		Spec:       aepv1alpha1.AgentInstrumentationSpec{Enabled: true},
	}

	scheme := testScheme(t)
	base := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(ainstr, ns, activeOwned, activeOtherOwner, terminating, succeeded, failed).
		WithStatusSubresource(ainstr).
		Build()
	writer := &countingStatusWriter{SubResourceWriter: base.Status()}
	c := &countingStatusClient{Client: base, writer: writer}
	r := &controller.AgentInstrumentationReconciler{Client: c, Scheme: scheme}

	if _, err := reconcile(t, r, "ai-a"); err != nil {
		t.Fatalf("first reconcile failed: %v", err)
	}
	updated := &aepv1alpha1.AgentInstrumentation{}
	if err := base.Get(context.Background(), types.NamespacedName{Name: "ai-a"}, updated); err != nil {
		t.Fatalf("fetching status: %v", err)
	}
	if updated.Status.InjectedCount != 1 {
		t.Fatalf("expected InjectedCount=1 (active owned only), got %d", updated.Status.InjectedCount)
	}
	if writer.patches != 1 {
		t.Fatalf("expected 1 status patch on first reconcile, got %d", writer.patches)
	}

	// Second reconcile with no state change must skip the no-op status patch.
	if _, err := reconcile(t, r, "ai-a"); err != nil {
		t.Fatalf("second reconcile failed: %v", err)
	}
	if writer.patches != 1 {
		t.Fatalf("expected no-op second reconcile to skip status patch, got %d patches", writer.patches)
	}
}

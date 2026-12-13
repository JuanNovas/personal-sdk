package juannovas_sdk_go

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNotifierSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
	))
	defer server.Close()

	notifier := NewNotifier(server.URL, "token", nil)
	defer notifier.Destroy()

	err := notifier.Send("title", "message", NotificationPriorityNormal)

	if err != nil {
		t.Fatal(err)
	}
}

func TestNotifierFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		},
	))
	defer server.Close()

	notifier := NewNotifier(server.URL, "token", nil)
	defer notifier.Destroy()

	err := notifier.Send("title", "message", NotificationPriorityNormal)

	if err == nil {
		t.Fatal("expected an error")
	}
}

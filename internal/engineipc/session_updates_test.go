package engineipc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
)

type updateRuntimeService struct{ fakeRuntimeService }

func (updateRuntimeService) ReadSessionUpdates(_ context.Context, id string, after uint64) (domain.SessionUpdatePage, error) {
	if id == "full" {
		return domain.SessionUpdatePage{}, domain.ErrSessionWatchCapacity
	}
	return domain.SessionUpdatePage{SessionID: id, StreamID: "watch", NextSequence: after + 1, RetentionSeconds: 10, Items: []domain.SessionDelta{{Sequence: after + 1, ObservedAt: time.Now().UTC(), Changes: map[string]string{"bytes_original": "18446744073709551615"}}}}, nil
}
func TestSessionDeltaIPC(t *testing.T) {
	socket, cancel := startRuntimeTestServer(t, updateRuntimeService{}, nil)
	defer cancel()
	client := NewRuntimeClient(socket)
	page, err := client.ReadSessionUpdates(context.Background(), "sess-A", 7)
	if err != nil || page.SessionID != "sess-A" || page.NextSequence != 8 || len(page.Items) != 1 || page.Items[0].Changes["bytes_original"] != "18446744073709551615" {
		t.Fatalf("IPC lost delta data: %+v %v", page, err)
	}
	_, err = client.ReadSessionUpdates(context.Background(), "full", 0)
	var remote *RemoteError
	if !errors.As(err, &remote) || remote.Code != "RESOURCE_EXHAUSTED" {
		t.Fatalf("capacity error lost: %v", err)
	}
}

package mock_test

import (
	"context"
	"errors"
	"testing"

	"proxybridge/internal/providers/mock"
	"proxybridge/pkg/provider"
)

func TestMockProviderTracksAndErrUnsupported(t *testing.T) {
	ctx := context.Background()
	mp := mock.NewMockProvider()

	opAuth := provider.AuthMaterial{Track: provider.TrackOperatorAPI, Secret: []byte("op-secret")}
	hpAuth := provider.AuthMaterial{Track: provider.TrackHostedProxy, Secret: []byte("hp-secret")}

	if _, err := mp.ValidateCredentials(ctx, opAuth); err != nil {
		t.Fatalf("ValidateCredentials failed: %v", err)
	}
	if _, err := mp.Usage(ctx, opAuth); err != nil {
		t.Fatalf("Usage failed: %v", err)
	}

	client, err := mp.CreateClient(ctx, opAuth, provider.ClientSpec{CorrelationTag: "tag-c1", Label: "c1"})
	if err != nil {
		t.Fatalf("CreateClient failed: %v", err)
	}
	clients, err := mp.ListClients(ctx, opAuth)
	if err != nil || len(clients) != 1 || clients[0].ExternalID != client.ExternalID {
		t.Fatalf("ListClients mismatch: %+v, err=%v", clients, err)
	}

	// Track isolation: passing TrackHostedProxy to ListClients must return ErrUnsupported.
	if _, err := mp.ListClients(ctx, hpAuth); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for wrong track on ListClients, got %v", err)
	}

	// SDK track unsupported on MockProvider -> ErrUnsupported.
	if _, err := mp.DialSDK(ctx, provider.AuthMaterial{Track: provider.TrackSDK}, "us", "tcp", "example.com:443"); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported for DialSDK, got %v", err)
	}

	if err := mp.DeleteClient(ctx, opAuth, client.ExternalID); err != nil {
		t.Fatalf("DeleteClient failed: %v", err)
	}
}

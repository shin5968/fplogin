package applekit

import (
	"context"
	"strings"
	"testing"

	"github.com/hyperion-cs/appleseum/applekit/internal/testfixture"
)

// TestStoreAMDProvisioningState covers the Store AMD (Type-2) exchange state
// machine behind fplogin sapd /store/start, /store/finish and /store/erase:
// session superseding, failed finish, and erase leave the device unprovisioned.
func TestStoreAMDProvisioningState(t *testing.T) {
	d := testfixture.Load(t)
	store := fileDeviceStore(t.TempDir() + "/device.json")
	if err := store.Save(DeviceRecord{Uuid: d.Uuid, LocalUser: strings.Repeat("AB", 32), Settings: DefDeviceSettings()}); err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthenticator(AuthenticatorOptions{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.StoreAMDHeaders(context.Background()); err != ErrStoreAMDNotProvisioned {
		t.Fatalf("headers before provisioning: %v", err)
	}
	cpim, first, err := a.StoreAMDBegin(d.Amd.Spim)
	if err != nil || len(cpim) == 0 || first == 0 {
		t.Fatalf("begin = %d bytes, id %d, err %v", len(cpim), first, err)
	}
	cpim2, second, err := a.StoreAMDBegin(d.Amd.Spim)
	if err != nil || second == first || len(cpim2) == 0 {
		t.Fatalf("second begin = id %d (first %d), %d bytes, err %v", second, first, len(cpim2), err)
	}
	if err := a.StoreAMDFinish(first, d.Amd.Ptm, d.Amd.TrustKey); err != ErrStoreAMDNoSession {
		t.Fatalf("superseded finish err = %v", err)
	}
	if err := a.StoreAMDFinish(second, d.Amd.Ptm[:len(d.Amd.Ptm)-1], d.Amd.TrustKey); err == nil {
		t.Fatal("malformed finish succeeded")
	}
	if _, err := a.StoreAMDHeaders(context.Background()); err != ErrStoreAMDNotProvisioned {
		t.Fatalf("headers after failed finish: %v", err)
	}
	if err := a.StoreAMDErase(); err != nil {
		t.Fatalf("erase: %v", err)
	}
	if _, err := a.StoreAMDHeaders(context.Background()); err != ErrStoreAMDNotProvisioned {
		t.Fatalf("headers after erase: %v", err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatalf("state reload: %v", err)
	}
}

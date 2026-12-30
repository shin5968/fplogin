package applekit

import (
	"context"

	"github.com/hyperion-cs/appleseum/applekit/internal/storekit"
)

// Acquisition reports a successful free-app acquisition or renewal of an
// existing license.
type Acquisition = storekit.Acquisition

// PurchaseError preserves Apple's structured buyProduct failure fields.
type PurchaseError = storekit.PurchaseError

var (
	ErrAppNotFound             = storekit.ErrAppNotFound
	ErrPaidApp                 = storekit.ErrPaidApp
	ErrSubscriptionRequired    = storekit.ErrSubscriptionRequired
	ErrTermsAcceptanceRequired = storekit.ErrTermsAcceptanceRequired
)

// AcquireFree acquires a free App Store license for appId using the signed-in
// account. It never attempts to purchase a paid app.
func (c *Client) AcquireFree(ctx context.Context, appId int64) (Acquisition, error) {
	return c.s.AcquireFree(ctx, appId)
}

package icap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/kltngfw/ngfw/internal/gateipc"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// PoolInspector connects F42 to F49 without importing the native library into
// the ICAP process. The decoded view remains borrowed for the entire exchange;
// native ownership is retained by Pool before serialization and survives reap.
type PoolInspector struct {
	Pool    WorkerPool
	Timeout time.Duration
}

// Both a single-profile waf.Pool and the prepared runtime's bounded profile
// dispatcher implement this seam. ICAP never loads a native library itself.
type WorkerPool interface {
	Inspect(context.Context, waf.WorkerJob, *body.BudgetLease, body.Owner, body.Owner) (waf.InspectionResult, error)
}

func (p *PoolInspector) Inspect(ctx context.Context, claim ClaimedRequest, view body.InspectionView) (result waf.InspectionResult, err error) {
	if p == nil || p.Pool == nil || ctx == nil || p.Timeout < time.Millisecond || p.Timeout > 10*time.Second || claim.Lease == nil || claim.Owner.Role != body.ICAPOwner || claim.Binding.Validate() != nil {
		return result, waf.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	ctx, cancelRequest := context.WithDeadline(ctx, claim.Deadline)
	defer cancelRequest()
	if err = ctx.Err(); err != nil {
		return result, err
	}
	var token [16]byte
	if _, err = rand.Read(token[:]); err != nil {
		return result, waf.ErrUnavailable
	}
	native := body.Owner{Role: body.NativeOwner, Token: hex.EncodeToString(token[:])}
	err = view.Visit(func(head body.Head, decoded []byte, transform string) error {
		deadline, _ := ctx.Deadline()
		remaining := time.Until(deadline) / time.Millisecond
		if remaining < 1 {
			return context.DeadlineExceeded
		}
		headers := make(waf.WorkerHeaders, len(head.Headers))
		for i, v := range head.Headers {
			headers[i] = waf.WorkerHeader{Name: v.Name, Value: v.Value}
		}
		job := waf.WorkerJob{Header: waf.JobHeader{Version: 1, Binding: claim.Binding, Head: waf.WorkerHead{Method: head.Method, Scheme: head.Scheme, Authority: head.Authority, Target: head.Target, Version: head.Version, Headers: headers}, Transform: transform, ClientIP: claim.ClientIP, ClientPort: claim.ClientPort, ServerIP: claim.ServerIP, ServerPort: claim.ServerPort, RemainingMS: uint32(remaining), BodyBytes: gateipc.WebUint64(len(decoded))}, Body: decoded}
		var exchangeErr error
		result, exchangeErr = p.Pool.Inspect(ctx, job, claim.Lease, claim.Owner, native)
		return exchangeErr
	})
	return result, err
}

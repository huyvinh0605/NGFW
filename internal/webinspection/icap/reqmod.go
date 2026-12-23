package icap

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/inspection"
	"github.com/kltngfw/ngfw/internal/webinspection/body"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

type ClaimedRequest struct {
	LeaseID                string
	Ordinal                uint64
	Binding                waf.Binding
	Lease                  *body.BudgetLease
	Owner                  body.Owner
	Scheme                 string
	ClientIP, ServerIP     string
	ClientPort, ServerPort uint16
	Deadline               time.Time
	Cancellation           context.Context // broker-owned revocation; no M2 lifetime changes
}

// TicketBroker owns only request metadata/quota. ClaimICAP atomically consumes
// the ticket for the exact header digest and retains the ICAP child reference.
// It must not track, close or extend M2/conntrack sessions.
type TicketBroker interface {
	ClaimICAP(context.Context, string, string) (ClaimedRequest, error)
	BindDecision(context.Context, ClaimedRequest, Decision) error
	// Synchronous local bookkeeping, including cancellation after a failed
	// response write. It must work even when the request context has expired.
	FinishICAP(ClaimedRequest, bool)
}
type Inspector interface {
	Inspect(context.Context, ClaimedRequest, body.InspectionView) (waf.InspectionResult, error)
}
type Evaluation struct {
	Preview     *domain.RequestBodyPreview
	Context     domain.RequestContext
	Request     ClaimedRequest
	RawDigest   string
	EntityBytes uint64
	Result      *waf.InspectionResult
	Failure     string
}
type DecisionGate interface {
	Evaluate(context.Context, Evaluation) (Decision, error)
}

// Handler composes existing ownership primitives. No native library is loaded
// here and there is no local OPEN/CLOSE policy: only the authenticated engine
// gate may return an ALLOW, and Squid still needs its separate release permit.
type Handler struct {
	Limits    Limits
	Tag       string
	Broker    TicketBroker
	Inspector Inspector
	Gate      DecisionGate
}

func (h *Handler) HandleREQMOD(ctx context.Context, e Envelope, reader *bufio.Reader, writer net.Conn) error {
	if h == nil || ctx == nil || h.Broker == nil || h.Inspector == nil || h.Gate == nil || writer == nil {
		return ErrFraming
	}
	head, length, err := ReadHTTPHead(reader, e, h.Limits, "")
	if err != nil {
		return err
	}
	headerDigest, err := body.RawDigest(head, nil)
	if err != nil {
		return err
	}
	claim, err := h.Broker.ClaimICAP(ctx, e.Ticket, headerDigest)
	if err != nil {
		return err
	}
	if claim.Owner.Role != body.ICAPOwner {
		return ErrFraming
	}
	delivered := false
	defer func() { h.Broker.FinishICAP(claim, delivered) }()
	// The claimed reference has one owner on every exit, including failures
	// before HeldRequest construction. Release is idempotent for that owner.
	defer claim.Lease.Release(claim.Owner)
	if claim.Scheme != head.Scheme || claim.Deadline.IsZero() {
		return ErrFraming
	}
	ctx, cancel := context.WithDeadline(ctx, claim.Deadline)
	defer cancel()
	if claim.Cancellation != nil {
		stop := context.AfterFunc(claim.Cancellation, cancel)
		defer stop()
		if claim.Cancellation.Err() != nil {
			cancel()
		}
	}
	stopIO := context.AfterFunc(ctx, func() { _ = writer.SetDeadline(time.Now()) })
	defer stopIO()
	deadline, _ := ctx.Deadline()
	if err = writer.SetDeadline(deadline); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	entity, err := NewEntityReader(reader, e, h.Limits)
	if err != nil {
		return err
	}
	held, err := body.ReadHeldRequest(ctx, entity, head, length, claim.Lease, claim.Owner)
	if err != nil {
		return err
	}
	defer held.Close()
	digest, size, err := held.Digest()
	if err != nil {
		return err
	}
	claim.Binding.RawDigest = digest
	headPreview := previewHead(head)
	evaluation := Evaluation{Request: claim, RawDigest: digest, EntityBytes: size, Failure: "NONE", Preview: &domain.RequestBodyPreview{Head: headPreview, Format: "unavailable"}}
	path, _, hasQuery := strings.Cut(head.Target, "?")
	evaluation.Context = domain.RequestContext{RequestID: claim.Binding.RequestID, ConnectionID: claim.Binding.ConnectionID, RequestOrdinal: claim.Ordinal, HTTPVersion: head.Version, Method: head.Method, Scheme: head.Scheme, Host: head.Authority, Path: path, QueryPresent: hasQuery, HeaderBytes: e.HeaderBytes, BodyBytes: int(size)}
	view, err := body.NormalizeForWAF(ctx, held)
	if err != nil {
		switch {
		case errors.Is(err, inspection.ErrGateUnsupportedEncoding):
			evaluation.Failure = "UNSUPPORTED_ENCODING"
		case errors.Is(err, inspection.ErrGateDecompressionLimit):
			evaluation.Failure = "BODY_LIMIT"
		default:
			evaluation.Failure = "BODY_PARSE_ERROR"
		}
	} else {
		err = view.Visit(func(head body.Head, decoded []byte, transform string) error {
			evaluation.Context.DecodedBodyBytes = len(decoded)
			var digestErr error
			claim.Binding.InspectionDigest, digestErr = body.InspectionDigest(head, decoded, claim.Binding.ProfileDigest, transform)
			return digestErr
		})
		if err != nil || claim.Binding.Validate() != nil {
			return ErrFraming
		}
		result, inspectErr := h.Inspector.Inspect(ctx, claim, view)
		if inspectErr != nil {
			evaluation.Failure = "NATIVE_ERROR"
			switch {
			case errors.Is(inspectErr, context.DeadlineExceeded):
				evaluation.Failure = "NATIVE_TIMEOUT"
			case errors.Is(inspectErr, body.ErrCapacity):
				evaluation.Failure = "QUEUE_FULL"
			case errors.Is(inspectErr, waf.ErrUnavailable):
				evaluation.Failure = "WORKER_UNAVAILABLE"
			}
		} else {
			if result.Validate(claim.Binding) != nil {
				return waf.ErrEvidence
			}
			evaluation.Result = &result
			_ = view.Visit(func(head body.Head, decoded []byte, _ string) error {
				evaluation.Preview = previewBody(head, decoded)
				evaluation.Preview.Head = headPreview
				return nil
			})
		}
		evaluation.Request = claim
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	decision, err := h.Gate.Evaluate(ctx, evaluation)
	if err != nil || ctx.Err() != nil {
		if err != nil {
			return err
		}
		return ctx.Err()
	}
	if err = validateDecision(decision); err != nil {
		return err
	}
	if decision.Action != "BLOCK" && (decision.Action != "ALLOW" || decision.RawDigest != digest || decision.EntityBytes != size) {
		return ErrFraming
	}
	if err = h.Broker.BindDecision(ctx, claim, decision); err != nil {
		return err
	}
	err = WriteDecision(writer, decision, held, h.Tag)
	delivered = err == nil
	return err
}

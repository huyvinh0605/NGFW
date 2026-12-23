package engine

import (
	"github.com/kltngfw/ngfw/internal/domain"
	"github.com/kltngfw/ngfw/internal/webinspection/waf"
)

// decideWebInspection implements the web failure matrix independently of the
// legacy Suricata SID/action interpreter. Identity, current policy and replay
// ownership must already have been checked by EvaluateWebRequest.
func decideWebInspection(base domain.RequestDecision, result *waf.InspectionResult, failure string, mode string, failMode domain.GateFailMode) (domain.RequestDecision, error) {
	base.Verdict, base.HTTPStatus, base.Coverage = domain.RequestBlock, 503, domain.RequestCoverageUnavailable
	base.ReasonCode = "WEB_INSPECTION_UNAVAILABLE"
	if (mode != domain.WebEnforce && mode != domain.WebDetectOnly) || !failMode.Valid() {
		return base, waf.ErrEvidence
	}
	if result != nil {
		if failure != "NONE" || result.Validate(result.Binding) != nil {
			return base, waf.ErrEvidence
		}
		base.Coverage = domain.RequestCoverage(result.Coverage)
		if result.Completed && result.WouldBlock {
			base.HTTPStatus, base.ReasonCode = 403, "WEB_WAF_BLOCK"
			if mode == domain.WebDetectOnly {
				base.Verdict, base.HTTPStatus, base.ReasonCode = domain.RequestAllow, 0, "WEB_WAF_DETECT_ONLY"
			}
			return base, nil // legitimate early disruptive stop remains PARTIAL
		}
		if result.Completed && result.Coverage == "COMPLETE" {
			base.Verdict, base.HTTPStatus, base.ReasonCode = domain.RequestAllow, 0, "WEB_INSPECTION_COMPLETE"
			return base, nil
		}
		failure = result.ProcessorError
	} else if failure == "NONE" {
		return base, waf.ErrEvidence
	}
	base.Coverage = domain.RequestCoverageUnavailable
	switch failure {
	case "BODY_PARSE_ERROR":
		base.HTTPStatus, base.ReasonCode = 400, "WEB_REQUEST_MALFORMED"
	case "BODY_LIMIT":
		base.HTTPStatus, base.ReasonCode = 413, "WEB_BODY_LIMIT"
	case "UNSUPPORTED_ENCODING":
		base.ReasonCode = "WEB_ENCODING_UNSUPPORTED"
	case "NATIVE_ERROR", "NATIVE_TIMEOUT", "WORKER_UNAVAILABLE", "QUEUE_FULL":
		base.ReasonCode = "WEB_" + failure
		if failMode == domain.GateFailOpen {
			base.Verdict, base.HTTPStatus = domain.RequestAllow, 0
		}
	default:
		return base, waf.ErrEvidence
	}
	return base, nil
}

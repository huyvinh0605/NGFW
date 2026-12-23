package netserviceexec

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

type ServiceID string

const (
	FRRService        ServiceID = "frr.service" // vendor instance with the audited NGFW drop-in
	HAProxyService    ServiceID = "ngfw-haproxy.service"
	KeepalivedService ServiceID = "ngfw-keepalived.service"
)

type ServiceAction string

const (
	Start  ServiceAction = "start"
	Reload ServiceAction = "reload"
	Stop   ServiceAction = "stop"
)

type ServiceState struct {
	Loaded   bool
	Active   bool
	SubState string
	PID      int
	Result   string
	CGroup   string // trusted unit ControlGroup, not a Candidate-supplied path
}
type ServiceManager interface {
	Inspect(context.Context, ServiceID) (ServiceState, error)
	Ensure(context.Context, ServiceID, ServiceAction) error
}
type Systemd struct{ Runner Runner }

func validService(s ServiceID) bool {
	return s == FRRService || s == HAProxyService || s == KeepalivedService
}
func (s Systemd) Inspect(ctx context.Context, id ServiceID) (ServiceState, error) {
	if s.Runner == nil || !validService(id) {
		return ServiceState{}, errors.New("M5_FIELD_INVALID: service")
	}
	r, e := s.Runner.Run(ctx, Command{Tool: Systemctl, Phase: Status, Args: []string{"show", "--no-pager", "--property=LoadState,ActiveState,SubState,MainPID,Result,ControlGroup", string(id)}})
	if e != nil {
		return ServiceState{}, e
	}
	if r.ExitCode != 0 || r.Truncated || r.HadStderr || len(r.Stderr) != 0 {
		return ServiceState{}, errors.New("M5_VERIFY_FAILED: incomplete service output")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(r.Stdout), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			if _, duplicate := fields[k]; duplicate {
				return ServiceState{}, errors.New("M5_VERIFY_FAILED: duplicate service field")
			}
			fields[k] = v
		}
	}
	pid, e := strconv.Atoi(fields["MainPID"])
	if e != nil || pid < 0 || fields["ActiveState"] == "" || fields["SubState"] == "" || fields["LoadState"] == "" {
		return ServiceState{}, errors.New("M5_VERIFY_FAILED: incomplete service status")
	}
	return ServiceState{Loaded: fields["LoadState"] == "loaded", Active: fields["ActiveState"] == "active", SubState: fields["SubState"], PID: pid, Result: fields["Result"], CGroup: fields["ControlGroup"]}, nil
}
func (s Systemd) Ensure(ctx context.Context, id ServiceID, a ServiceAction) error {
	if s.Runner == nil || !validService(id) || (a != Start && a != Reload && a != Stop) {
		return errors.New("M5_FIELD_INVALID: service action")
	}
	r, e := s.Runner.Run(ctx, Command{Tool: Systemctl, Phase: Apply, Args: []string{string(a), string(id)}})
	if e != nil {
		return e
	}
	if r.ExitCode != 0 || r.Truncated || r.HadStderr || len(r.Stderr) != 0 {
		return errors.New("M5_APPLY_FAILED: service action incomplete")
	}
	return nil
}

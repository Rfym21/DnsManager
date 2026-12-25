package automation

import (
	"context"
	"errors"

	"github.com/dns-manager/dnsmgr/server/internal/store"
)

// All registrations happen at package initialization. Build the bound handlers
// per Runner so that multiple workers never share a store or provider factory.
type featureJob func(*Runner, context.Context, store.Job) (any, error)
type jobCheck func(*Runner, context.Context, store.Job, store.Principal) error
type jobLocks func(*Worker, context.Context, store.Job) ([]string, error)
type jobGuard func(*Runner, context.Context, store.Job) error
type scheduleOwner func(*Runner, context.Context, store.Object) (bool, error)
type scheduleTask func(*Runner, context.Context) error

var (
	featureJobs    = make(map[string]featureJob)
	featureChecks  = make(map[string]jobCheck)
	featureLocks   = make(map[string]jobLocks)
	jobGuards      []jobGuard
	scheduleOwners []scheduleOwner
	schedules      []scheduleTask
)

func registerJobHandler(kind string, h featureJob) {
	if h == nil || kind == "" || featureJobs[kind] != nil {
		panic("invalid or duplicate job handler: " + kind)
	}
	featureJobs[kind] = h
}
func registerJobCheck(kind string, f jobCheck) {
	if f == nil || kind == "" || featureChecks[kind] != nil {
		panic("invalid or duplicate job check: " + kind)
	}
	featureChecks[kind] = f
}
func registerJobLocks(kind string, f jobLocks) {
	if f == nil || kind == "" || featureLocks[kind] != nil {
		panic("invalid or duplicate job lock policy: " + kind)
	}
	featureLocks[kind] = f
}
func registerJobGuard(f jobGuard)           { jobGuards = append(jobGuards, f) }
func registerScheduleOwner(f scheduleOwner) { scheduleOwners = append(scheduleOwners, f) }
func registerSchedule(f scheduleTask)       { schedules = append(schedules, f) }

func (r *Runner) checkGuards(ctx context.Context, j store.Job) error {
	for _, f := range jobGuards {
		if err := f(r, ctx, j); err != nil {
			return err
		}
	}
	return nil
}

// A failed module must not prevent the other modules from scheduling their work.
func (r *Runner) tickFeatures(ctx context.Context) error {
	var errs []error
	for _, f := range schedules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := f(r, ctx); err != nil && !errors.Is(err, store.ErrResourceBusy) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"time"

	"golang.org/x/sys/unix"
)

type pacedConfig struct {
	runID, role    string
	cycle          []string
	offeredOps     float64
	warmup, width  time.Duration
	startNS        int64
	observeEffects bool
}

func workerClock() (int64, error) {
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		return 0, err
	}
	return clock.Nano(), nil
}

type batchObservation struct {
	Type                string                `json:"type"`
	RunID               string                `json:"run_id"`
	Role                string                `json:"role"`
	Phase               string                `json:"phase"`
	Index               int                   `json:"batch_index"`
	ScheduledNS         int64                 `json:"scheduled_offset_ns"`
	StartedNS           *int64                `json:"started_offset_ns"`
	ElapsedNS           *int64                `json:"elapsed_ns"`
	ScheduledOps        int                   `json:"scheduled_ops"`
	NotStartedOps       int                   `json:"not_started_ops"`
	SucceededInWindow   int                   `json:"succeeded_in_window"`
	FinishedAfterWindow int                   `json:"finished_after_window"`
	ClassCounts         map[string]classCount `json:"class_counts"`
}

type phaseObservation struct {
	Type                  string                `json:"type"`
	RunID                 string                `json:"run_id"`
	Role                  string                `json:"role"`
	Phase                 string                `json:"phase"`
	StartedUTC            time.Time             `json:"started_utc"`
	FinishedUTC           time.Time             `json:"finished_utc"`
	PlannedSeconds        float64               `json:"planned_seconds"`
	ElapsedSeconds        float64               `json:"elapsed_seconds"`
	PlannedStartNS        int64                 `json:"planned_start_monotonic_ns"`
	PlannedEndNS          int64                 `json:"planned_end_monotonic_ns"`
	StartedNS             int64                 `json:"started_monotonic_ns"`
	FinishedNS            int64                 `json:"finished_monotonic_ns"`
	ConfiguredOfferedRate float64               `json:"configured_offered_ops_per_second"`
	ClassCycle            []string              `json:"class_cycle"`
	ScheduledOps          int                   `json:"scheduled_ops"`
	NotStartedOps         int                   `json:"not_started_ops"`
	SucceededInWindow     int                   `json:"succeeded_in_window"`
	FinishedAfterWindow   int                   `json:"finished_after_window"`
	ActualOfferedRate     float64               `json:"scheduled_ops_per_second"`
	AchievedRate          float64               `json:"completed_ops_per_second"`
	ClassCounts           map[string]classCount `json:"class_counts"`
	CPUUserSeconds        *float64              `json:"cpu_user_seconds"`
	CPUSysSeconds         *float64              `json:"cpu_sys_seconds"`
	CPUTotalSeconds       *float64              `json:"cpu_total_seconds"`
	CPUUsecPerAttempt     *float64              `json:"cpu_usec_per_attempt"`
	CPUError              string                `json:"cpu_error,omitempty"`
}

func pacedWork(out io.Writer, cfg pacedConfig) error {
	if cfg.runID == "" || cfg.role == "" || len(cfg.cycle) == 0 || !isFinitePositive(cfg.offeredOps) ||
		cfg.width <= 0 || cfg.warmup < 0 {
		return fmt.Errorf("paced mode requires run ID, role, cycle, positive duration and offered rate")
	}
	batchRate := cfg.offeredOps / float64(len(cfg.cycle))
	for _, width := range []time.Duration{cfg.warmup, cfg.width} {
		if width > 0 && (width.Seconds()*batchRate < 1 || width.Seconds()*cfg.offeredOps > 10_000_000) {
			return fmt.Errorf("phase of %s must schedule at least one batch and at most ten million operations", width)
		}
	}
	writer := json.NewEncoder(out)
	if cfg.startNS < 0 {
		return fmt.Errorf("start-monotonic-ns must be nonnegative")
	}
	if cfg.startNS > 0 {
		now, err := workerClock()
		if err != nil {
			return err
		}
		if now >= cfg.startNS {
			return fmt.Errorf("workload started after the common start: worker clock %d >= %d", now, cfg.startNS)
		}
		if err := writer.Encode(map[string]any{
			"type": "scheduled", "run_id": cfg.runID, "role": cfg.role, "common_start_monotonic_ns": cfg.startNS,
		}); err != nil {
			return err
		}
	}
	if cfg.warmup > 0 {
		if err := measurePhase(writer, cfg, "stabilization", cfg.warmup, batchRate, cfg.startNS); err != nil {
			return err
		}
	}
	startNS := cfg.startNS
	if startNS > 0 {
		startNS += cfg.warmup.Nanoseconds()
	}
	return measurePhase(writer, cfg, "measurement", cfg.width, batchRate, startNS)
}

func isFinitePositive(x float64) bool {
	return x > 0 && !math.IsInf(x, 0)
}

func measurePhase(writer *json.Encoder, cfg pacedConfig, phase string, width time.Duration, batchRate float64, plannedStart int64) error {
	plannedBatches := int(math.Floor(width.Seconds() * batchRate))
	clock, err := workerClock()
	if err != nil {
		return err
	}
	start := time.Now()
	if plannedStart > 0 {
		start = start.Add(time.Duration(plannedStart - clock))
		if wait := time.Until(start); wait > 0 {
			time.Sleep(wait)
		}
	} else {
		plannedStart = clock
	}
	cpuStart, cpuStartErr := readCPUUsage()
	actualStart := time.Now()
	startNS, err := workerClock()
	if err != nil {
		return err
	}
	deadline := start.Add(width)
	result := phaseObservation{
		Type: "phase", RunID: cfg.runID, Role: cfg.role, Phase: phase,
		StartedUTC: actualStart.UTC(), PlannedSeconds: width.Seconds(), ConfiguredOfferedRate: cfg.offeredOps,
		ClassCycle: cfg.cycle, ClassCounts: make(map[string]classCount), ScheduledOps: plannedBatches * len(cfg.cycle),
		PlannedStartNS: plannedStart, PlannedEndNS: plannedStart + width.Nanoseconds(), StartedNS: startNS,
	}
	if err := writer.Encode(map[string]any{
		"type": "phase_started", "run_id": cfg.runID, "role": cfg.role, "phase": phase,
		"started_utc": actualStart.UTC(), "planned_seconds": width.Seconds(),
		"planned_start_monotonic_ns": plannedStart, "started_monotonic_ns": startNS,
	}); err != nil {
		return err
	}
	batchOffset := func(i int) time.Duration { return time.Duration(float64(time.Second) * float64(i) / batchRate) }
	for i := 0; i < plannedBatches; i++ {
		offset := batchOffset(i)
		batch := batchObservation{
			Type: "batch", RunID: cfg.runID, Role: cfg.role, Phase: phase,
			Index: i, ScheduledNS: offset.Nanoseconds(), ScheduledOps: len(cfg.cycle),
			ClassCounts: make(map[string]classCount),
		}
		if wait := time.Until(start.Add(offset)); wait > 0 {
			time.Sleep(wait)
		}
		began := time.Now()
		// Expired whole batches remain visible as offered work. Do not
		// issue a burst of overdue work that would change the load profile.
		if !began.Before(deadline) || (i+1 < plannedBatches && !began.Before(start.Add(batchOffset(i+1)))) {
			batch.NotStartedOps = len(cfg.cycle)
		} else {
			offsetNS := began.Sub(start).Nanoseconds()
			batch.StartedNS = &offsetNS
			for j, op := range cfg.cycle {
				if !time.Now().Before(deadline) {
					batch.NotStartedOps = len(cfg.cycle) - j
					break
				}
				var opErr error
				var finished time.Time
				if cfg.observeEffects {
					var logErr error
					finished, opErr, logErr = recordAttempt(writer, cfg, phase, i, j, op)
					if logErr != nil {
						return logErr
					}
				} else {
					opErr = runOnce(op)
					finished = time.Now()
				}
				inWindow := finished.Before(deadline)
				c := batch.ClassCounts[op]
				c.Attempted++
				if opErr != nil {
					c.Errors++
				} else {
					c.Succeeded++
					if inWindow {
						batch.SucceededInWindow++
					}
				}
				if !inWindow {
					batch.FinishedAfterWindow++
				}
				batch.ClassCounts[op] = c
			}
			elapsed := time.Since(began).Nanoseconds()
			batch.ElapsedNS = &elapsed
		}
		for op, observed := range batch.ClassCounts {
			prev := result.ClassCounts[op]
			prev.Attempted += observed.Attempted
			prev.Succeeded += observed.Succeeded
			prev.Errors += observed.Errors
			result.ClassCounts[op] = prev
		}
		result.NotStartedOps += batch.NotStartedOps
		result.FinishedAfterWindow += batch.FinishedAfterWindow
		result.SucceededInWindow += batch.SucceededInWindow
		if err := writer.Encode(batch); err != nil {
			return err
		}
	}
	if remaining := time.Until(deadline); remaining > 0 {
		time.Sleep(remaining)
	}
	end := time.Now()
	result.FinishedNS, err = workerClock()
	if err != nil {
		return err
	}
	cpuEnd, cpuEndErr := readCPUUsage()
	result.FinishedUTC = end.UTC()
	result.ElapsedSeconds = end.Sub(start).Seconds()
	result.ActualOfferedRate = float64(result.ScheduledOps) / width.Seconds()
	result.AchievedRate = float64(result.SucceededInWindow) / width.Seconds()
	switch {
	case cpuStartErr != nil:
		result.CPUError = cpuStartErr.Error()
	case cpuEndErr != nil:
		result.CPUError = cpuEndErr.Error()
	default:
		user, system := cpuEnd.user-cpuStart.user, cpuEnd.system-cpuStart.system
		total := user + system
		result.CPUUserSeconds, result.CPUSysSeconds, result.CPUTotalSeconds = &user, &system, &total
		if attempted := result.ScheduledOps - result.NotStartedOps; attempted > 0 {
			usecPerAttempt := total * 1e6 / float64(attempted)
			result.CPUUsecPerAttempt = &usecPerAttempt
		}
	}
	return writer.Encode(result)
}

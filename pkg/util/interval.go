// Copyright (c) 2025 Riptides Labs, Inc.
// SPDX-License-Identifier: MIT

package util

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
)

// ErrInvalidInterval is returned when a non-positive interval is passed to
// RunFuncAtIntervalWithErrorHandler. time.NewTicker panics on such an
// interval; because callers run this helper in a background goroutine, that
// panic would crash the process instead of surfacing as an error.
var ErrInvalidInterval = errors.New("interval must be positive")

func RunFuncAtInterval(ctx context.Context, interval time.Duration, f func(context.Context) error) {
	if err := RunFuncAtIntervalWithErrorHandler(ctx, interval, f, func(err error) error {
		logr.FromContextOrDiscard(ctx).Error(err, "error occurred")

		return nil
	}); err != nil {
		logr.FromContextOrDiscard(ctx).Error(err, "error occurred")
	}
}

func RunFuncAtIntervalWithErrorHandler(ctx context.Context, interval time.Duration, f func(context.Context) error, errorHandler func(err error) error) error {
	if interval <= 0 {
		return fmt.Errorf("%w: %s", ErrInvalidInterval, interval)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	if err := f(ctx); err != nil {
		if err := errorHandler(err); err != nil {
			return err
		}
	}

	for {
		select {
		case <-ticker.C:
			if err := f(ctx); err != nil {
				if err := errorHandler(err); err != nil {
					return err
				}
			}
		case <-ctx.Done():
			return nil
		}
	}
}

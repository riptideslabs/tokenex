// Copyright (c) 2026 Riptides Labs, Inc.
// SPDX-License-Identifier: MIT

package util_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.riptides.io/tokenex/pkg/util"
)

var (
	errHandlerFailed = errors.New("handler failed")
	errRunFailed     = errors.New("run failed")
)

// A non-positive interval must fail as an error, not panic inside
// time.NewTicker: this helper runs in a background goroutine (for example the
// oauth2ac auth-state cleanup), where a panic crashes the whole process.
func TestRunFuncAtIntervalNonPositiveInterval(t *testing.T) {
	t.Parallel()

	for _, interval := range []time.Duration{0, -time.Second} {
		called := false

		err := util.RunFuncAtIntervalWithErrorHandler(context.Background(), interval, func(context.Context) error {
			called = true

			return nil
		}, func(err error) error {
			return err
		})

		require.ErrorIs(t, err, util.ErrInvalidInterval, interval)
		assert.False(t, called, interval)
	}
}

func TestRunFuncAtIntervalRunsImmediatelyAndStopsOnCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())

	called := make(chan struct{}, 1)
	done := make(chan error, 1)

	go func() {
		done <- util.RunFuncAtIntervalWithErrorHandler(ctx, time.Hour, func(context.Context) error {
			select {
			case called <- struct{}{}:
			default:
			}

			return nil
		}, func(err error) error {
			return err
		})
	}()

	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("function was not run immediately")
	}

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop after context cancellation")
	}
}

func TestRunFuncAtIntervalPropagatesHandlerError(t *testing.T) {
	t.Parallel()

	err := util.RunFuncAtIntervalWithErrorHandler(context.Background(), time.Hour, func(context.Context) error {
		return errRunFailed
	}, func(error) error {
		return errHandlerFailed
	})

	assert.ErrorIs(t, err, errHandlerFailed)
}

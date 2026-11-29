// Copyright (c) 2026 Riptides Labs, Inc.
// SPDX-License-Identifier: MIT

package credential_test

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"

	"go.riptides.io/tokenex/pkg/credential"
)

func TestOauth2CredsEqualComparesExpiryInstant(t *testing.T) {
	t.Parallel()

	expiry := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	left := (*credential.Oauth2Creds)(&oauth2.Token{AccessToken: "access", Expiry: expiry})
	otherZone := (*credential.Oauth2Creds)(&oauth2.Token{
		AccessToken: "access",
		Expiry:      expiry.In(time.FixedZone("UTC+1", 3600)),
	})

	assert.True(t, credential.Equal(left, otherZone))

	later := (*credential.Oauth2Creds)(&oauth2.Token{AccessToken: "access", Expiry: expiry.Add(time.Second)})
	assert.False(t, credential.Equal(left, later))
}

func TestAWSCredsEqualComparesExpiresInstant(t *testing.T) {
	t.Parallel()

	expires := time.Now()
	left := (*credential.AWSCreds)(&aws.Credentials{
		AccessKeyID:     "key",
		SecretAccessKey: "secret",
		Expires:         expires,
	})
	withoutMonotonic := (*credential.AWSCreds)(&aws.Credentials{
		AccessKeyID:     "key",
		SecretAccessKey: "secret",
		Expires:         expires.Round(0),
	})

	assert.True(t, credential.Equal(left, withoutMonotonic))

	later := (*credential.AWSCreds)(&aws.Credentials{
		AccessKeyID:     "key",
		SecretAccessKey: "secret",
		Expires:         expires.Add(time.Second),
	})
	assert.False(t, credential.Equal(left, later))
}

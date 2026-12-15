//
// Copyright (c) 2021 Intel Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
// in compliance with the License. You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software distributed under the License
// is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
// or implied. See the License for the specific language governing permissions and limitations under
// the License.
//

package openbao

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/go-mod-secrets/v4/pkg/types"
)

func TestNewClient(t *testing.T) {
	mockLogger := logger.NewMockClient()

	validConfig := types.SecretConfig{
		RootCaCertPath: "", // Leave empty so it uses default HTTP Client
		Authentication: types.AuthenticationInfo{
			AuthToken: "my-unit-test-token",
		},
	}
	noToken := validConfig
	noToken.Authentication.AuthToken = ""

	tests := []struct {
		Name        string
		Config      types.SecretConfig
		ExpectError bool
	}{
		{"Valid", validConfig, false},
		{"Invalid - no token", noToken, true},
	}

	for _, test := range tests {
		t.Run(test.Name, func(t *testing.T) {
			client, err := NewClient(test.Config, nil, true, mockLogger)
			if test.ExpectError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.NotNil(t, client)
		})
	}
}

func TestCreateHTTPClientIdleConnTimeout(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, []byte("not-a-real-cert"), 0600))

	check := func(t *testing.T) {
		caller, err := createHTTPClient(types.SecretConfig{RootCaCertPath: caPath})
		require.NoError(t, err)
		transport := caller.(*http.Client).Transport.(*http.Transport)
		require.Positive(t, transport.IdleConnTimeout, "idle connections must expire so dropped clients don't leak them")
	}
	replaced := map[string]http.RoundTripper{
		"replaced by RoundTripper":           roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil }),
		"replaced by zero-timeout Transport": &http.Transport{},
	}
	t.Run("default transport", check)
	for name, rt := range replaced {
		t.Run(name, func(t *testing.T) {
			orig := http.DefaultTransport
			http.DefaultTransport = rt
			defer func() { http.DefaultTransport = orig }()
			check(t)
		})
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

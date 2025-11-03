/*
Copyright 2018, 2019 the Velero contributors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"regexp"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type mockS3 struct {
	mock.Mock
}

func (m *mockS3) HeadObject(ctx context.Context, input *s3.HeadObjectInput, optFns ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*s3.HeadObjectOutput), args.Error(1)
}

func (m *mockS3) GetObject(ctx context.Context, input *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*s3.GetObjectOutput), args.Error(1)
}

func (m *mockS3) ListObjectsV2(ctx context.Context, input *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*s3.ListObjectsV2Output), args.Error(1)
}

func (m *mockS3) DeleteObject(ctx context.Context, input *s3.DeleteObjectInput, optFns ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	args := m.Called(ctx, input)
	return args.Get(0).(*s3.DeleteObjectOutput), args.Error(1)
}

func TestObjectExists(t *testing.T) {
	tests := []struct {
		name           string
		errorResponse  error
		expectedExists bool
		expectedError  string
	}{
		{
			name:           "exists",
			errorResponse:  nil,
			expectedExists: true,
		},
		{
			name: "doesn't exist",
			errorResponse: &types.NoSuchKey{
				Message: aws.String("no such key"),
			},
			expectedExists: false,
			expectedError:  "NoSuchKey: no such key",
		},
		{
			name:           "error checking for existence",
			errorResponse:  errors.Errorf("bad"),
			expectedExists: false,
			expectedError:  "bad",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := new(mockS3)
			defer s.AssertExpectations(t)

			o := &ObjectStore{
				log: newLogger(),
				s3:  s,
			}

			bucket := "b"
			key := "k"
			req := &s3.HeadObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(key),
			}

			s.On("HeadObject", context.Background(), req).Return(&s3.HeadObjectOutput{}, tc.errorResponse)

			exists, err := o.ObjectExists(bucket, key)

			if tc.expectedError != "" {
				assert.EqualError(t, err, tc.expectedError)
				return
			}
			require.NoError(t, err)

			assert.Equal(t, tc.expectedExists, exists)
		})
	}
}

func TestSSEConfiguration(t *testing.T) {
	testCases := []struct {
		name        string
		config      map[string]string
		expectError bool
		errorMsg    string
	}{
		{
			name: "valid kmsKeyId only",
			config: map[string]string{
				"region":   "us-east-1",
				"kmsKeyId": "test-kms-key",
			},
			expectError: false,
		},
		{
			name: "valid customerKeyEncryptionFile only",
			config: map[string]string{
				"region":                    "us-east-1",
				"customerKeyEncryptionFile": "/path/to/key",
			},
			expectError: false,
		},
		{
			name: "valid customerKeyEncryptionSecret only",
			config: map[string]string{
				"region":                      "us-east-1",
				"customerKeyEncryptionSecret": "secret/key",
			},
			expectError: false,
		},
		{
			name: "error when both kmsKeyId and customerKeyEncryptionFile",
			config: map[string]string{
				"region":                    "us-east-1",
				"kmsKeyId":                  "test-kms-key",
				"customerKeyEncryptionFile": "/path/to/key",
			},
			expectError: true,
			errorMsg:    "you can only use one of: kmsKeyId, customerKeyEncryptionFile, or customerKeyEncryptionSecret",
		},
		{
			name: "error when both kmsKeyId and customerKeyEncryptionSecret",
			config: map[string]string{
				"region":                      "us-east-1",
				"kmsKeyId":                    "test-kms-key",
				"customerKeyEncryptionSecret": "secret/key",
			},
			expectError: true,
			errorMsg:    "you can only use one of: kmsKeyId, customerKeyEncryptionFile, or customerKeyEncryptionSecret",
		},
		{
			name: "error when both customerKeyEncryptionFile and customerKeyEncryptionSecret",
			config: map[string]string{
				"region":                      "us-east-1",
				"customerKeyEncryptionFile":   "/path/to/key",
				"customerKeyEncryptionSecret": "secret/key",
			},
			expectError: true,
			errorMsg:    "you can only use one of: kmsKeyId, customerKeyEncryptionFile, or customerKeyEncryptionSecret",
		},
		{
			name: "error when all three SSE options",
			config: map[string]string{
				"region":                      "us-east-1",
				"kmsKeyId":                    "test-kms-key",
				"customerKeyEncryptionFile":   "/path/to/key",
				"customerKeyEncryptionSecret": "secret/key",
			},
			expectError: true,
			errorMsg:    "you can only use one of: kmsKeyId, customerKeyEncryptionFile, or customerKeyEncryptionSecret",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			o := &ObjectStore{
				log: newLogger(),
			}

			err := o.Init(tc.config)

			if tc.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errorMsg)
			} else {
				// We expect an error because we're not providing valid AWS config/credentials
				// but it should not be the SSE validation error
				if err != nil {
					assert.NotContains(t, err.Error(), "you can only use one of")
				}
			}
		})
	}
}

func TestValidChecksumAlg(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{
			name:     "md5 is invalid",
			input:    "MD5",
			expected: false,
		},
		{
			name:     "sha256 is invalid",
			input:    "sha256",
			expected: false,
		},
		{
			name:     "SHA256 is valid",
			input:    "SHA256",
			expected: true,
		},
		{
			name:     "empty is valid",
			input:    "",
			expected: true,
		},
		{
			name:     "blank string with space is invalid",
			input:    "  ",
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.expected, validChecksumAlg(tc.input))
		})
	}
}

func TestIsProtectedFromDeletion(t *testing.T) {
	tests := []struct {
		name              string
		pattern           string
		key               string
		expectedProtected bool
		expectedPattern   string
	}{
		{
			name:              "no pattern, no protection",
			pattern:           "",
			key:               "backups/my-backup.tar.gz",
			expectedProtected: false,
			expectedPattern:   "",
		},
		{
			name:              "exact match",
			pattern:           "^backups/important\\.tar\\.gz$",
			key:               "backups/important.tar.gz",
			expectedProtected: true,
			expectedPattern:   "^backups/important\\.tar\\.gz$",
		},
		{
			name:              "regex extension match",
			pattern:           ".*\\.log$",
			key:               "backups/application.log",
			expectedProtected: true,
			expectedPattern:   ".*\\.log$",
		},
		{
			name:              "regex prefix match",
			pattern:           ".*important-.*",
			key:               "backups/important-backup.tar.gz",
			expectedProtected: true,
			expectedPattern:   ".*important-.*",
		},
		{
			name:              "full path regex",
			pattern:           "^backups/.*\\.json$",
			key:               "backups/metadata.json",
			expectedProtected: true,
			expectedPattern:   "^backups/.*\\.json$",
		},
		{
			name:              "no match",
			pattern:           ".*\\.log$|.*important-.*",
			key:               "backups/regular-backup.tar.gz",
			expectedProtected: false,
			expectedPattern:   "",
		},
		{
			name:              "multiple patterns with alternation, second matches",
			pattern:           ".*\\.log$|.*\\.json$|.*\\.tar\\.gz$",
			key:               "backups/data.json",
			expectedProtected: true,
			expectedPattern:   ".*\\.log$|.*\\.json$|.*\\.tar\\.gz$",
		},
		{
			name:              "regex matches across path separators",
			pattern:           ".*\\.log$",
			key:               "logs/2024/application.log",
			expectedProtected: true,
			expectedPattern:   ".*\\.log$",
		},
		{
			name:              "single character regex",
			pattern:           ".*backup-.\\.tar\\.gz$",
			key:               "backups/backup-1.tar.gz",
			expectedProtected: true,
			expectedPattern:   ".*backup-.\\.tar\\.gz$",
		},
		{
			name:              "character range pattern",
			pattern:           ".*backup-[0-9]\\.tar\\.gz$",
			key:               "backups/backup-5.tar.gz",
			expectedProtected: true,
			expectedPattern:   ".*backup-[0-9]\\.tar\\.gz$",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var compiledPattern *regexp.Regexp
			if tc.pattern != "" {
				compiledPattern = regexp.MustCompile(tc.pattern)
			}

			o := &ObjectStore{
				log:                       newLogger(),
				deletionProtectionPattern: compiledPattern,
			}

			protected, pattern := o.isProtectedFromDeletion(tc.key)

			assert.Equal(t, tc.expectedProtected, protected)
			assert.Equal(t, tc.expectedPattern, pattern)
		})
	}
}

func TestDeleteObjectWithProtection(t *testing.T) {
	pvcRegex := "zfs.*pvc.*-.{14}$|zfs.*pvc.*-.{14}\\.backup$"
	tests := []struct {
		name         string
		pattern      string
		key          string
		expectDelete bool
	}{
		{
			name:         "delete allowed, no pattern",
			pattern:      "",
			key:          "backups/regular.tar.gz",
			expectDelete: true,
		},
		{
			name:         "delete blocked by pattern, no error returned",
			pattern:      ".*\\.log$",
			key:          "backups/application.log",
			expectDelete: false,
		},
		{
			name:         "delete allowed, pattern doesn't match",
			pattern:      ".*\\.log$",
			key:          "backups/data.tar.gz",
			expectDelete: true,
		},
		{
			name:         "delete blocked by alternation pattern",
			pattern:      ".*\\.xml$|.*\\.json$",
			key:          "backups/metadata.json",
			expectDelete: false,
		},
		{
			name:         "delete blocked by zfs pattern with UUID wildcards",
			pattern:      pvcRegex,
			key:          "/backups/bkp-name/zfs-bkp-name-pvc-2a968e10-499d-45ee-b815-2b55896d7636-bkp-name-20251028163038",
			expectDelete: false,
		},
		{
			name:         "delete allowed when file has extension not in pattern",
			pattern:      pvcRegex,
			key:          "/backups/bkp-name/zfs-bkp-name-pvc-2a968e10-499d-45ee-b815-2b55896d7636-bkp-name-20251028163038.zfsvol",
			expectDelete: true,
		},
		{
			name:         "delete allowed when file has extension not in pattern",
			pattern:      pvcRegex,
			key:          "/backups/bkp-name/zfs-bkp-name-pvc-2a968e10-499d-45ee-b815-2b55896d7636-bkp-name-20251028163038.backup",
			expectDelete: false,
		},
		{
			name:         "delete blocked by zfs pattern with different UUID",
			pattern:      pvcRegex,
			key:          "/backups/bkp-name/zfs-bkp-name-pvc-35f8e444-06f7-4e52-92a3-3f1fcfb144c3-bkp-name-20251028163038",
			expectDelete: false,
		},
		{
			name:         "delete blocked by logs pattern",
			pattern:      pvcRegex,
			key:          "/backups/bkp-name/bkp-name-20251028181057-logs.gz",
			expectDelete: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := new(mockS3)

			var compiledPattern *regexp.Regexp
			if tc.pattern != "" {
				compiledPattern = regexp.MustCompile(tc.pattern)
			}

			o := &ObjectStore{
				log:                       newLogger(),
				s3:                        s,
				deletionProtectionPattern: compiledPattern,
			}

			bucket := "test-bucket"

			if tc.expectDelete {
				// Mock should expect DeleteObject to be called
				s.On("DeleteObject", context.Background(), &s3.DeleteObjectInput{
					Bucket: aws.String(bucket),
					Key:    aws.String(tc.key),
				}).Return(&s3.DeleteObjectOutput{}, nil)
			}

			err := o.DeleteObject(bucket, tc.key)

			// Should never return error, even when protected
			require.NoError(t, err)

			s.AssertExpectations(t)
		})
	}
}

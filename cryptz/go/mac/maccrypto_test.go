// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

package cryptz

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/facebookincubator/optimism/cryptz/go/common"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type keyedStubMAC struct {
	key byte
}

func (m *keyedStubMAC) Mac(message, tag []byte) bool {
	if len(tag) != m.TagSize() {
		return false
	}
	h := hmac.New(sha256.New, []byte{m.key})
	_, _ = h.Write(message)
	copy(tag, h.Sum(nil)[:m.TagSize()])
	return true
}

func (m *keyedStubMAC) IsValidMac(message, tag []byte) bool {
	expected := make([]byte, m.TagSize())
	return m.Mac(message, expected) && hmac.Equal(expected, tag)
}

func (*keyedStubMAC) TagSize() int { return 16 }

func newTestMacCrypto(t *testing.T, keys []Key, current int) MacCrypto {
	t.Helper()
	states, err := NewMacKeyStates(keys, current)
	require.NoError(t, err)
	crypto, err := NewMacCrypto(states)
	require.NoError(t, err)
	return crypto
}

func TestMacCryptoFramesAndVerifiesTag(t *testing.T) {
	crypto := newTestMacCrypto(t, []Key{{Header: []byte{1, 2}, MAC: &keyedStubMAC{key: 3}}}, 0)
	message := []byte("message")
	tag, err := crypto.Mac(message)
	require.NoError(t, err)
	assert.Len(t, tag, 18)
	assert.Equal(t, []byte{1, 2}, tag[:2])
	assert.True(t, crypto.IsValidMac(message, tag))
}

func TestMacCryptoRoutesAcrossRotatedKeys(t *testing.T) {
	keys := []Key{
		{Header: []byte{1}, MAC: &keyedStubMAC{key: 1}},
		{Header: []byte{2}, MAC: &keyedStubMAC{key: 2}},
	}
	tagger := newTestMacCrypto(t, keys, 1)
	verifier := newTestMacCrypto(t, keys, 0)
	tag, err := tagger.Mac([]byte("message"))
	require.NoError(t, err)
	assert.Equal(t, byte(2), tag[0])
	assert.True(t, verifier.IsValidMac([]byte("message"), tag))
}

func TestMacCryptoRejectsMalformedOrTamperedData(t *testing.T) {
	crypto := newTestMacCrypto(t, []Key{{Header: []byte{1}, MAC: &keyedStubMAC{key: 3}}}, 0)
	tag, err := crypto.Mac([]byte("message"))
	require.NoError(t, err)
	assert.False(t, crypto.IsValidMac([]byte("message"), tag[:len(tag)-1]))
	tag[0] ^= 1
	assert.False(t, crypto.IsValidMac([]byte("message"), tag))
	tag[0] ^= 1
	assert.False(t, crypto.IsValidMac([]byte("different"), tag))
}

func TestNewMacCryptoRejectsNilKeyStates(t *testing.T) {
	_, err := NewMacCrypto(nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, common.ErrInitialization))
}

func TestMacCryptoReportsPrimitiveFailure(t *testing.T) {
	crypto := newTestMacCrypto(t, []Key{{MAC: &failingMAC{}}}, 0)
	_, err := crypto.Mac(nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, common.ErrCrypto))
}

type failingMAC struct{}

func (*failingMAC) Mac([]byte, []byte) bool        { return false }
func (*failingMAC) IsValidMac([]byte, []byte) bool { return false }
func (*failingMAC) TagSize() int                   { return 16 }

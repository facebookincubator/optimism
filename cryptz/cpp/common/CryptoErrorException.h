// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed
// licenses.

#pragma once

#include <typeinfo>

#include "xsec_crypto/cryptz/cpp/common/CryptoError.h"

namespace cryptz {

/**
 * Maps a CryptoError to the type of the cryptz exception that represents it:
 *   - NoCurrentKey     -> CryptoMissingKeyException
 *   - EncryptionFailed -> CryptoException
 *   - MissingKey       -> CryptoMissingKeyException
 *   - DecryptionFailed -> CryptoException
 *
 * This is the single source of truth for the CryptoError -> exception-type
 * mapping. It lets the logging path record the exception type without throwing,
 * so the logged type cannot drift from what throwOnError actually throws.
 */
const std::type_info& exceptionTypeForError(CryptoError error) noexcept;

/**
 * Translates a CryptoError into the cryptz exception (type and message) that
 * the throwing crypto APIs raise. The exception type matches
 * exceptionTypeForError(error); this adds the corresponding message and throws.
 * Shared by the throwing wrappers that sit on top of the non-throwing ("try")
 * crypto implementations.
 */
void throwOnError(CryptoError error);

} // namespace cryptz

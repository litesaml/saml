<?php

namespace Litesaml\Models\Messages\Context;

use Litesaml\Enums\EncryptionAlgorithm;

/**
 * Algorithm the identity provider encrypts assertions with, when an attribute is marked encrypted.
 */
readonly class AssertionEncryption implements Context
{
    public const DEFAULT = EncryptionAlgorithm::AES256_GCM;

    public function __construct(
        public EncryptionAlgorithm $algorithm,
    ) {
    }
}

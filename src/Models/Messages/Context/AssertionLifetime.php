<?php

namespace Litesaml\Models\Messages\Context;

/**
 * How long, in seconds, the assertions issued by the identity provider are valid.
 */
readonly class AssertionLifetime implements Context
{
    public const DEFAULT = 300;

    public function __construct(
        public int $seconds,
    ) {
    }
}
